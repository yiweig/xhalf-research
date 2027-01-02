#!/usr/bin/env python3
"""T-510 host-only SD card prep for Stage-1 single-shot .RAW+.JPG sessions (camera OFF ONLY).

Modes (all destructive steps run ONLY after every precondition and every target file
has been pre-validated):
  --mode load-candidate  : Before S0.1 (swaps Card A from stock or old candidate to
                           signed Stage-1 candidate t506-raw-stage1-signed.dat). First
                           verifies host candidate SHA 239519df...f3d0, walks card to
                           confirm zero *.brn / zero firmware* / zero nested FPUPDATE*
                           and presence of DCIM/100_FUJI (>= 1 .jpg) + non-empty root
                           EnablePTPAP.txt, pre-validates literal root targets, removes
                           root FPUPDATE.DAT / FW_TEMP.DAT / ._FW_TEMP.DAT / ._FPUPDATE.DAT,
                           streams candidate raw bytes via open('rb') -> open('xb') +
                           flush + os.fsync, cleans any OS-materialized AppleDouble
                           ._FPUPDATE.DAT (00051607, <= 64 KiB), runs preflight
                           --expect candidate (10 PASS, 0 FAIL), and re-checks absence.
  --mode clean-candidate : Removes ONLY FW_TEMP.DAT, ._FW_TEMP.DAT, ._FPUPDATE.DAT at
                           card root (never FPUPDATE.DAT, never globs), after verifying
                           root FPUPDATE.DAT is exact Stage-1 candidate 239519df...f3d0.
                           Runs preflight --expect candidate (10 PASS, 0 FAIL).
  --mode reload-stock    : Phase B one-card stock reload. Verifies host stock source
                           SHA 3c1c6629...5d68 BEFORE deleting card files, removes root
                           FPUPDATE.DAT / FW_TEMP.DAT / ._FW_TEMP.DAT / ._FPUPDATE.DAT,
                           streams stock raw bytes via copy_file_data_only, cleans any
                           genuine OS-materialized AppleDouble ._FPUPDATE.DAT, fsyncs,
                           runs preflight --expect stock (9 PASS, 0 FAIL), and re-checks
                           os.path.lexists on all temp/sidecar names.
Optional --eject runs `diskutil eject <real_vol>` and confirms unmounted.

Hard refusals (exit 2 precondition / exit 3 card-content precondition, nothing deleted):
  - missing --camera-off-confirmed
  - --vol is symlinked, not directly under real /Volumes, or not an active mountpoint
  - camera USB PTP device (idVendor 1227 / idProduct 778) visible on IOUSB bus
  - any removal target exists and is a symlink or non-regular file (e.g. directory)
  - any *.brn, firmware*, or nested/extra FPUPDATE* (detected pre-delete in load-candidate
    and reload-stock; also verified by preflight rc=4 in all modes before eject)
  - missing DCIM/100_FUJI (.jpg) or EnablePTPAP.txt in load-candidate

This script NEVER touches camera USB (only read-only ioreg listing), NEVER runs rm,
and NEVER touches any repo path for deletion. Pure offline tests inject ismount/usb/eject.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parents[2]
STOCK_SRC = REPO / "firmware/original/2.00/FPUPDATE.DAT"
CAND_SRC = REPO / "build/images/t506-raw-stage1-signed.dat"
PREFLIGHT = REPO / "scripts/patches/t510_session_preflight.py"

STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
CAND_SHA = "239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0"
IMAGE_SIZE = 165795434
PREFLIGHT_SHA = "f6bb0f19caa1bc25d1efce6fc19cda9c7bf2959364785f04fd46d99e8d3dd82a"

SIDECARS_AND_TEMP = ("FW_TEMP.DAT", "._FW_TEMP.DAT", "._FPUPDATE.DAT")
PREFLIGHT_OK_LINES = {
    "candidate": "SUMMARY: 10 PASS, 0 FAIL",
    "stock": "SUMMARY: 9 PASS, 0 FAIL",
}
APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07"
APPLEDOUBLE_MAX_BYTES = 65536
COPY_CHUNK_BYTES = 1 << 20


class Refuse(Exception):
    pass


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
        [sys.executable, "-B", str(PREFLIGHT), "--card", str(vol), "--expect", expect],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=300,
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


def pre_validate_card_safety(vol: Path) -> None:
    """Verify zero *.brn, firmware*, or nested/extra FPUPDATE* before deleting anything."""
    walk_errors: list[str] = []

    def onerr(err: OSError) -> None:
        walk_errors.append(repr(err))

    for dirpath, dirnames, filenames in os.walk(vol, onerror=onerr, followlinks=False):
        dp = Path(dirpath)
        for d in dirnames:
            low = d.lower()
            rel = str((dp / d).relative_to(vol))
            if low.endswith(".brn"):
                raise Refuse(f"forbidden *.brn directory present on card: {rel}")
            if low.startswith("firmware"):
                raise Refuse(f"forbidden firmware* directory present on card: {rel}")
            if low.startswith("fpupdate"):
                raise Refuse(f"forbidden FPUPDATE* directory present on card: {rel}")
        for fn in filenames:
            low = fn.lower()
            full = dp / fn
            rel = str(full.relative_to(vol))
            if low.endswith(".brn"):
                raise Refuse(f"forbidden *.brn file present on card: {rel}")
            if low.startswith("firmware"):
                raise Refuse(f"forbidden firmware* file present on card: {rel}")
            if low.startswith("fpupdate"):
                if full.parent != vol or fn != "FPUPDATE.DAT":
                    raise Refuse(f"nested or extra FPUPDATE* file present on card: {rel}")
    if walk_errors:
        raise Refuse(f"card walk failed with OS errors: {walk_errors[:3]}")


def pre_validate_card_for_candidate(vol: Path) -> None:
    """Verify card safety and DCF/PTP prerequisites before deleting anything in load-candidate."""
    pre_validate_card_safety(vol)

    fuji_dir = vol / "DCIM" / "100_FUJI"
    if not fuji_dir.is_dir() or fuji_dir.is_symlink():
        raise Refuse("DCIM/100_FUJI non-symlink directory missing (required for steady-state DCF pairing)")
    fuji_jpgs = [
        e for e in fuji_dir.iterdir()
        if e.is_file() and not e.is_symlink() and e.name.lower().endswith(".jpg")
    ]
    if not fuji_jpgs:
        raise Refuse("DCIM/100_FUJI contains no .jpg file (required for steady-state DCF pairing)")

    en = vol / "EnablePTPAP.txt"
    if not en.is_file() or en.is_symlink() or en.stat().st_size == 0:
        raise Refuse("root EnablePTPAP.txt missing, symlinked, or empty")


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


def _install_image_to_card(
    vol: Path,
    src_path: Path,
    want_sha: str,
    label: str,
    copy_fn,
) -> None:
    names = ("FPUPDATE.DAT",) + SIDECARS_AND_TEMP
    targets = pre_validate_targets(vol, names)
    removed = []
    for t in targets:
        if os.path.lexists(t):
            os.unlink(t)
            removed.append(t.name)
    dest = vol / "FPUPDATE.DAT"
    if os.path.lexists(dest):
        raise Refuse("destination FPUPDATE.DAT still exists after unlink")
    print(f"{label}: removed card-root files = {removed}")
    copy_fn(src_path, dest)
    cleaned_ad = maybe_unlink_appledouble_sidecar(vol, "._FPUPDATE.DAT")
    if cleaned_ad:
        print(f"{label}: removed OS-materialized AppleDouble ._FPUPDATE.DAT sidecar")
    fsync_file_and_dir(dest, vol)
    got = sha256_file(dest)
    if got != want_sha or dest.stat().st_size != IMAGE_SIZE:
        raise Refuse(f"copied card FPUPDATE.DAT failed SHA/size verification ({got})")
    print(f"{label}: copied data-only to {dest} and fsynced (SHA {got})")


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
    if mode not in ("load-candidate", "clean-candidate", "reload-stock"):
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
        if mode == "load-candidate":
            if not CAND_SRC.is_file() or CAND_SRC.is_symlink():
                raise Refuse(f"pinned candidate source file missing or non-regular: {CAND_SRC}")
            if sha256_file(CAND_SRC) != CAND_SHA or CAND_SRC.stat().st_size != IMAGE_SIZE:
                raise Refuse("pinned candidate source file failed SHA/size check — refusing before touching card")
            pre_validate_card_for_candidate(real)
            _install_image_to_card(real, CAND_SRC, CAND_SHA, "load-candidate", copy_fn)
        elif mode == "clean-candidate":
            targets = pre_validate_targets(real, SIDECARS_AND_TEMP)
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
            dfd = os.open(real, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
            print(f"clean-candidate: removed card-root temp/sidecars = {removed}; FPUPDATE.DAT untouched (candidate SHA verified)")
        else:
            if not STOCK_SRC.is_file() or STOCK_SRC.is_symlink():
                raise Refuse(f"pinned stock source file missing or non-regular: {STOCK_SRC}")
            if sha256_file(STOCK_SRC) != STOCK_SHA or STOCK_SRC.stat().st_size != IMAGE_SIZE:
                raise Refuse("pinned stock source file failed SHA/size check — refusing before touching card")
            pre_validate_card_safety(real)
            _install_image_to_card(real, STOCK_SRC, STOCK_SHA, "reload-stock", copy_fn)
    except Refuse as e:
        print(f"REFUSE (rc=3): {e}")
        return 3

    for name in SIDECARS_AND_TEMP:
        if os.path.lexists(real / name):
            print(f"POST-CHECK FAIL: {name} still exists on card")
            return 4

    expect = "stock" if mode == "reload-stock" else "candidate"
    want_summary = PREFLIGHT_OK_LINES[expect]
    try:
        rc_pf, out_pf = preflight_fn(real, expect)
    except Refuse as e:
        print(f"POST-CHECK FAIL (rc=4): {e}")
        return 4
    print(f"=== t510_session_preflight.py --card {real} --expect {expect} (exit {rc_pf}) ===")
    print(out_pf.rstrip())
    if rc_pf != 0 or want_summary not in out_pf:
        print(f"POST-CHECK FAIL: card preflight did not pass {want_summary!r} (exit/line check)")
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
    ap.add_argument("--mode", required=True, choices=["load-candidate", "clean-candidate", "reload-stock"])
    ap.add_argument("--vol", required=True)
    ap.add_argument("--camera-off-confirmed", action="store_true")
    ap.add_argument("--eject", action="store_true")
    a = ap.parse_args(argv)
    return run(a.mode, a.vol, a.camera_off_confirmed, a.eject)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
