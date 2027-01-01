#!/usr/bin/env python3
"""T-498/T-501 host-only SD card prep for Rev 2.1+ sessions (camera OFF, card in host reader ONLY).

Modes (all destructive steps run ONLY after every precondition and every target file
has been pre-validated):
  --mode clean-candidate : before S0.1. Removes ONLY FW_TEMP.DAT, ._FW_TEMP.DAT,
                           ._FPUPDATE.DAT at card root (never FPUPDATE.DAT, never globs),
                           after verifying root FPUPDATE.DAT is exact candidate
                           579872bb...a9a4. Runs preflight --expect candidate (8 PASS).
  --mode reload-stock    : Phase B one-card stock reload. Removes root FPUPDATE.DAT
                           (candidate), FW_TEMP.DAT and the two ._ sidecars at exact
                           literal paths, then streams genuine stock FPUPDATE.DAT raw
                           bytes via open(src,'rb') -> open(dst,'xb') (T-501: avoids
                           macOS shutil.copyfile/fcopyfile xattr inheritance onto FAT32;
                           source SHA verified BEFORE deleting card files), cleans any
                           genuine OS-materialized AppleDouble ._FPUPDATE.DAT sidecar
                           (magic 00051607, regular file <= 64 KiB) if present, fsyncs,
                           runs preflight --expect stock (8 PASS), and re-checks
                           os.path.lexists on all temp/sidecar names.
Optional --eject runs `diskutil eject <real_vol>` and confirms unmounted.

Hard refusals (exit 2 precondition / exit 3 card-content precondition, nothing deleted):
  - missing --camera-off-confirmed
  - --vol is symlinked, not directly under real /Volumes, or not an active mountpoint
  - camera USB PTP device (idVendor 1227 / idProduct 778) visible on IOUSB bus
  - any removal target exists and is a symlink or non-regular file (e.g. directory)
  - any nested FPUPDATE* exists (preflight also rejects it; never auto-delete subdirs)

This script NEVER touches camera USB (only read-only ioreg listing), NEVER runs rm,
and NEVER touches any repo path for deletion. Pure offline tests inject ismount/usb/eject.
"""
import argparse
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

REPO = Path(__file__).resolve().parents[2]
STOCK_SRC = REPO / "firmware/original/2.00/FPUPDATE.DAT"
CAND_SRC = REPO / "build/images/t482-v1v3-proving-signed.dat"
PREFLIGHT = REPO / "scripts/patches/t482_session_preflight.py"

STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
CAND_SHA = "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4"
IMAGE_SIZE = 165795434
PREFLIGHT_SHA = "691eeeac90eb0e3a1cbc483c409309c822222ebde110a7456d4abc74f316ec3d"

SIDECARS_AND_TEMP = ("FW_TEMP.DAT", "._FW_TEMP.DAT", "._FPUPDATE.DAT")
PREFLIGHT_OK_LINE = "SUMMARY: 8 PASS, 0 FAIL"
APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07"
APPLEDOUBLE_MAX_BYTES = 65536
COPY_CHUNK_BYTES = 1 << 20


def copy_file_data_only(src: Path, dest: Path) -> None:
    """Stream raw bytes from src to newly-created dest without xattr/metadata copy.

    Uses open(src,'rb') -> open(dest,'xb') (never shutil.copyfile / Darwin fcopyfile)
    so source extended attributes (e.g. com.apple.quarantine) are never copied onto
    FAT32 volumes.
    """
    with open(src, "rb") as s_fh, open(dest, "xb") as d_fh:
        while True:
            chunk = s_fh.read(COPY_CHUNK_BYTES)
            if not chunk:
                break
            d_fh.write(chunk)
        d_fh.flush()
        os.fsync(d_fh.fileno())


def maybe_unlink_appledouble_sidecar(vol: Path, name: str = "._FPUPDATE.DAT") -> bool:
    """Unlink a genuine macOS AppleDouble sidecar materialized during copy, if any.

    Refuses symlinks/non-regular entries (raises Refuse). Leaves non-AppleDouble
    regular files untouched so the strict post-check fails closed (rc=4).
    """
    p = vol / name
    if p.parent != vol or p.name != name:
        raise Refuse(f"path construction sanity failed for {name!r}")
    if not os.path.lexists(p):
        return False
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise Refuse(f"refuse non-regular/symlink sidecar created during copy: {p}")
    if st.st_size > APPLEDOUBLE_MAX_BYTES:
        return False
    with open(p, "rb") as fh:
        head = fh.read(len(APPLEDOUBLE_MAGIC))
    if head != APPLEDOUBLE_MAGIC:
        return False
    os.unlink(p)
    return True


class Refuse(Exception):
    pass


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def real_usb_camera_present() -> bool:
    p = subprocess.run(["ioreg", "-p", "IOUSB", "-l", "-w", "0"], capture_output=True, text=True)
    out = p.stdout
    return '"idVendor" = 1227' in out and '"idProduct" = 778' in out


def real_eject(vol: str) -> tuple[int, str]:
    p = subprocess.run(["diskutil", "eject", vol], capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


def run_preflight(vol: Path, expect: str) -> tuple[int, str]:
    if sha256_file(PREFLIGHT) != PREFLIGHT_SHA:
        raise Refuse(f"preflight script SHA mismatch (expected {PREFLIGHT_SHA})")
    p = subprocess.run(
        ["python3", "-B", str(PREFLIGHT), "--card", str(vol), "--expect", expect],
        cwd=str(REPO), capture_output=True, text=True, timeout=300,
    )
    out = p.stdout + p.stderr
    return p.returncode, out


def pre_validate_targets(vol: Path, names: tuple[str, ...]) -> list[Path]:
    targets = []
    for name in names:
        p = vol / name
        if p.parent != vol or p.name != name:
            raise Refuse(f"path construction sanity failed for {name!r}")
        if os.path.lexists(p):
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise Refuse(f"refuse to remove non-regular/symlink entry: {p}")
        targets.append(p)
    return targets


def fsync_file_and_dir(p: Path, vol: Path) -> None:
    fd = os.open(p, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(vol, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def run(
    mode: str,
    vol_arg: str,
    camera_off_confirmed: bool,
    do_eject: bool = False,
    *,
    ismount_fn=os.path.ismount,
    usb_camera_present_fn=real_usb_camera_present,
    eject_fn=real_eject,
    preflight_fn=run_preflight,
    copy_fn=copy_file_data_only,
    vols_root: Path = Path("/Volumes"),
) -> int:
    if not camera_off_confirmed:
        print("REFUSE (rc=2): --camera-off-confirmed is required (owner must confirm camera OFF and card removed only while OFF)")
        return 2
    if mode not in ("clean-candidate", "reload-stock"):
        print("REFUSE (rc=2): unknown mode")
        return 2

    raw = Path(vol_arg)
    if not raw.is_absolute() or os.path.realpath(raw) != os.path.abspath(raw):
        print("REFUSE (rc=2): --vol must be an absolute non-symlinked path")
        return 2
    real_vols = Path(os.path.realpath(vols_root))
    real = Path(os.path.realpath(raw))
    if real.parent != real_vols:
        print(f"REFUSE (rc=2): --vol must be a direct child of {real_vols} (got {real})")
        return 2
    if not real.is_dir() or not ismount_fn(str(real)):
        print(f"REFUSE (rc=2): {real} is not an active mountpoint")
        return 2
    if usb_camera_present_fn():
        print("REFUSE (rc=2): camera USB PTP device (04cb:030a) is present on USB bus; unplug camera before host card prep")
        return 2

    try:
        if mode == "clean-candidate":
            names = SIDECARS_AND_TEMP
            targets = pre_validate_targets(real, names)
            fp = real / "FPUPDATE.DAT"
            if not fp.is_file() or fp.is_symlink():
                raise Refuse("clean-candidate requires existing root FPUPDATE.DAT regular non-symlink file")
            got = sha256_file(fp)
            if got != CAND_SHA or fp.stat().st_size != IMAGE_SIZE:
                raise Refuse(f"root FPUPDATE.DAT is not exact candidate ({got}); refusing without touching card")
            removed = []
            for t in targets:
                if os.path.lexists(t):
                    os.unlink(t)
                    removed.append(t.name)
            print(f"clean-candidate: removed card-root temp/sidecars = {removed}; FPUPDATE.DAT untouched (candidate SHA verified)")
        else:
            # Verify pinned stock SOURCE hash BEFORE deleting anything from card.
            if sha256_file(STOCK_SRC) != STOCK_SHA or STOCK_SRC.stat().st_size != IMAGE_SIZE:
                raise Refuse("pinned stock source file failed SHA/size check — refusing before touching card")
            names = ("FPUPDATE.DAT",) + SIDECARS_AND_TEMP
            targets = pre_validate_targets(real, names)
            removed = []
            for t in targets:
                if os.path.lexists(t):
                    os.unlink(t)
                    removed.append(t.name)
            dest = real / "FPUPDATE.DAT"
            if os.path.lexists(dest):
                raise Refuse("destination FPUPDATE.DAT still exists after unlink")
            print(f"reload-stock: removed card-root files = {removed}")
            copy_fn(STOCK_SRC, dest)
            cleaned_ad = maybe_unlink_appledouble_sidecar(real, "._FPUPDATE.DAT")
            if cleaned_ad:
                print("reload-stock: removed OS-materialized AppleDouble ._FPUPDATE.DAT sidecar")
            fsync_file_and_dir(dest, real)
            got = sha256_file(dest)
            if got != STOCK_SHA or dest.stat().st_size != IMAGE_SIZE:
                raise Refuse(f"copied card FPUPDATE.DAT failed SHA/size verification ({got})")
            print(f"reload-stock: copied stock data-only to {dest} and fsynced (SHA {got})")
    except Refuse as e:
        print(f"REFUSE (rc=3): {e}")
        return 3

    for name in SIDECARS_AND_TEMP:
        if os.path.lexists(real / name):
            print(f"POST-CHECK FAIL: {name} still exists on card")
            return 4

    expect = "candidate" if mode == "clean-candidate" else "stock"
    try:
        rc_pf, out_pf = preflight_fn(real, expect)
    except Refuse as e:
        print(f"POST-CHECK FAIL (rc=4): {e}")
        return 4
    print(f"=== t482_session_preflight.py --card {real} --expect {expect} (exit {rc_pf}) ===")
    print(out_pf.rstrip())
    if rc_pf != 0 or PREFLIGHT_OK_LINE not in out_pf:
        print("POST-CHECK FAIL: card preflight did not pass 8 PASS, 0 FAIL (exit/line check)")
        return 4

    for name in SIDECARS_AND_TEMP:
        if os.path.lexists(real / name):
            print(f"POST-PREFLIGHT FAIL: {name} reappeared on card")
            return 4

    if do_eject:
        rc_e, out_e = eject_fn(str(real))
        print(f"=== diskutil eject {real} (exit {rc_e}) ===")
        print(out_e)
        if rc_e != 0 or ismount_fn(str(real)):
            print("EJECT FAIL: volume still mounted or eject failed — do NOT insert card into camera")
            return 5
        print(f"EJECT OK: {real} is no longer mounted. Safe for owner to insert into powered-OFF camera.")
    else:
        print("NOTE: --eject not passed; volume left mounted. Run with --eject before reinserting into camera.")

    print(f"CARD_PREP PASS: mode={mode} vol={real}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mode", required=True, choices=["clean-candidate", "reload-stock"])
    ap.add_argument("--vol", required=True)
    ap.add_argument("--camera-off-confirmed", action="store_true")
    ap.add_argument("--eject", action="store_true")
    a = ap.parse_args(argv)
    return run(a.mode, a.vol, a.camera_off_confirmed, a.eject)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
