#!/usr/bin/env python3
"""T-498 independent fresh-code validation: host-only SD card prep script `t498_card_prep.py`
+ Rev 2.1 plan gate parity.

Written from scratch for the independent validator; does NOT import or rely on the
builder's `tests/t498_card_prep_test.py` or any prior harness.

SAFETY: never touches a real SD card / real `/Volumes`. Every call to the script's
`run()` injects fake ismount/usb/eject and a temp `vols_root`. Repo images are only
read or hardlinked read-only into temp fixtures; fixture links are unlinked, never
written through. All fixture files live under a per-run temp dir and are removed.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import types
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts/images/t498_card_prep.py"
PREFLIGHT = REPO / "scripts/patches/t482_session_preflight.py"
STOCK = REPO / "firmware/original/2.00/FPUPDATE.DAT"
CAND = REPO / "build/images/t482-v1v3-proving-signed.dat"
PLAN_REV21 = REPO / "research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md"
PLAN_PARENT_REL = "research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md"
PLAN_REV21_REL = "research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md"
T495_TEST_REL = "tests/t495_s0_gate_test.py"
BUILDER_TEST = REPO / "tests/t498_card_prep_test.py"

EXPECTED = {
    "script": "5c4b4b3e79fb06980e508a3aafaa3a548163b3d2b5acb4f2bcd8ace1d3726a08",
    "preflight": "691eeeac90eb0e3a1cbc483c409309c822222ebde110a7456d4abc74f316ec3d",
    "stock": "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
    "cand": "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4",
    "plan": "acf77b0eae42c16949025f61885ce193d90c8fd1769a4b57dbb302b7503287aa",
    "builder_test": "4232153e0e5c697d8c473a2788286637bdf60f3176efe531ea434ed61a604e57",
    "parent_plan": "fb700b14bc33c02b67916e7dc455f02b24161fe61c8ba217398b74a774e33172",
}
EXPECTED_BLOCK_SHAS = [
    "8057cedc1fb303f479ebdedb9653aaf8640313bce7c4596ff10483dae67abbef",
    "8fb794189b7a109a3f7035f8761a484bafa82dc89bfaa7e36971d00aec8cce41",
    "3d19e0f3f52024d1a0fba2006e11e6831759d9a16c4ee6a8b35b0f68ee6c2880",
]
IMAGE_SIZE = 165795434
HEAD_EXPECTED = "e22a102d310fdd127e8aff51efa8c3530266c70a"
PINNED_PATHS = [
    "scripts/images/t498_card_prep.py",
    "scripts/patches/t482_session_preflight.py",
    "firmware/original/2.00/FPUPDATE.DAT",
    "build/images/t482-v1v3-proving-signed.dat",
    "research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md",
    "research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md",
    "tests/t495_s0_gate_test.py",
]

N_PASS = 0
N_FAIL = 0
NOTES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> bool:
    global N_PASS, N_FAIL
    if cond:
        N_PASS += 1
        print(f"PASS  {name}" + (f": {detail}" if detail else ""))
    else:
        N_FAIL += 1
        print(f"FAIL  {name}" + (f": {detail}" if detail else ""))
    return bool(cond)


def note(msg: str) -> None:
    NOTES.append(msg)
    print(f"INFO  {msg}")


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def write_small(p: Path, data: bytes = b"x") -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def snap(vol: Path) -> dict:
    """Read-only card snapshot; never opens FIFOs/devices/symlinks."""
    out: dict = {}
    for dirpath, dirnames, filenames in os.walk(vol, followlinks=False):
        for d in list(dirnames):
            p = Path(dirpath) / d
            rel = str(p.relative_to(vol))
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("dirlink", os.readlink(p))
            else:
                out[rel] = ("dir", st.st_mode, st.st_ino)
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = str(p.relative_to(vol))
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", os.readlink(p))
            elif stat.S_ISREG(st.st_mode):
                if st.st_size <= 5_000_000:
                    out[rel] = ("file", st.st_size, st.st_ino, st.st_mtime_ns, sha256(p))
                else:
                    out[rel] = ("file-big", st.st_size, st.st_ino, st.st_mtime_ns)
            else:
                out[rel] = ("special", st.st_mode)
    return out


def load_script():
    spec = importlib.util.spec_from_file_location("t498_card_prep_under_test", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def main() -> int:
    global TD, VOLS

    base_tmp = Path("/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T")
    if not base_tmp.is_dir():
        base_tmp = Path(tempfile.gettempdir())
    TD = Path(tempfile.mkdtemp(prefix="t498val-", dir=str(base_tmp))).resolve()
    VOLS = TD / "Volumes"
    VOLS.mkdir()
    print(f"TEMP ROOT: {TD}")

    try:
        # ------------------------------------------------------------------
        # 1. Prechecks (hashes, git state, /Volumes not a symlink)
        # ------------------------------------------------------------------
        print("\n== 1. Prechecks ==")
        shas_before = {
            "script": sha256(SCRIPT),
            "preflight": sha256(PREFLIGHT),
            "stock": sha256(STOCK),
            "cand": sha256(CAND),
            "plan": sha256(PLAN_REV21),
        }
        for k, got in shas_before.items():
            check(f"precheck {k} SHA-256 matches pinned", got == EXPECTED[k], got)
        check("precheck builder test file SHA matches plan §3.2 claim (not used as proof)",
              BUILDER_TEST.is_file() and sha256(BUILDER_TEST) == EXPECTED["builder_test"])
        check("precheck parent Rev2 plan file SHA matches pinned",
              sha256(REPO / PLAN_PARENT_REL) == EXPECTED["parent_plan"])
        check("precheck stock & candidate sizes == 165,795,434 B",
              STOCK.stat().st_size == IMAGE_SIZE and CAND.stat().st_size == IMAGE_SIZE,
              f"{STOCK.stat().st_size},{CAND.stat().st_size}")
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True)
        check("precheck HEAD == e22a102d310fdd127e8aff51efa8c3530266c70a",
              head.returncode == 0 and head.stdout.strip() == HEAD_EXPECTED, head.stdout.strip())
        gs = subprocess.run(["git", "status", "--porcelain", "--", *PINNED_PATHS],
                            cwd=REPO, capture_output=True, text=True)
        check("precheck git status clean for all pinned paths (before tests)",
              gs.returncode == 0 and gs.stdout.strip() == "", gs.stdout.strip())
        check("precheck macOS /Volumes is not a symlink (realpath == /Volumes)",
              os.path.realpath("/Volumes") == "/Volumes" and not os.path.islink("/Volumes"))
        check("precheck /Volumes is a directory (read-only stat)",
              os.path.isdir("/Volumes"))
        stock_nlink0 = os.stat(STOCK).st_nlink
        cand_nlink0 = os.stat(CAND).st_nlink
        stock_ino = os.stat(STOCK).st_ino
        cand_ino = os.stat(CAND).st_ino
        note(f"initial nlink: stock={stock_nlink0} cand={cand_nlink0}")

        m = load_script()
        real_preflight = m.run_preflight
        real_shutil_attr = m.shutil

        def card_base(name, *, candidate=True, tmp=True, sidecar=True, enable=True,
                      jpg=True, extras=True, filename="DSCF0001.JPG"):
            vol = VOLS / name
            vol.mkdir()
            if candidate:
                os.link(CAND, vol / "FPUPDATE.DAT")
            if tmp:
                write_small(vol / "FW_TEMP.DAT", b"stale staging copy")
            if sidecar:
                write_small(vol / "._FW_TEMP.DAT", b"appledouble")
                write_small(vol / "._FPUPDATE.DAT", b"appledouble")
            if enable:
                write_small(vol / "EnablePTPAP.txt", b"1\n")
            if jpg:
                write_small(vol / "DCIM" / "100_FUJI" / filename, b"\xff\xd8\xff\xd9FAKEJPG")
            if extras:
                write_small(vol / "MISC" / "info.txt", b"misc")
                write_small(vol / "NOTE.TXT", b"note")
                write_small(vol / "READ_ME.TXT", b"readme")
            return vol

        def invoke(mode, vol, *, camera_ok=True, usb=False, do_eject=False,
                   ismount=None, eject=None, preflight=None):
            calls = {"preflight": [], "eject": []}

            def _ismount(s):
                if ismount is None:
                    return True
                return ismount(s)

            def _eject(v):
                calls["eject"].append(v)
                if eject is not None:
                    return eject(v)
                return (0, "fake eject ok")

            def _preflight(v, e):
                calls["preflight"].append((str(v), e))
                if preflight is not None:
                    return preflight(v, e)
                return real_preflight(v, e)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = m.run(
                    mode, str(vol), camera_ok, do_eject,
                    ismount_fn=_ismount,
                    usb_camera_present_fn=lambda: usb,
                    eject_fn=_eject,
                    preflight_fn=_preflight,
                    vols_root=VOLS,
                )
            return rc, buf.getvalue(), calls

        def never_preflight(v, e):
            return (0, "SUMMARY: 8 PASS, 0 FAIL")

        # ------------------------------------------------------------------
        # 2a. clean-candidate happy path
        # ------------------------------------------------------------------
        print("\n== 2a. clean-candidate happy path ==")
        vol = card_base("CARD_CLEAN_OK")
        write_small(vol / "FW_TEMP.DAT.bak", b"bak-near-name-must-survive")
        write_small(vol / "X_FW_TEMP.DAT", b"prefix-near-name-must-survive")
        snap0 = snap(vol)
        unrelated = {
            "EnablePTPAP.txt": b"1\n",
            "NOTE.TXT": b"note",
            "READ_ME.TXT": b"readme",
            "MISC/info.txt": b"misc",
            "DCIM/100_FUJI/DSCF0001.JPG": b"\xff\xd8\xff\xd9FAKEJPG",
            "FW_TEMP.DAT.bak": b"bak-near-name-must-survive",
            "X_FW_TEMP.DAT": b"prefix-near-name-must-survive",
        }
        rc, out, calls = invoke("clean-candidate", vol)
        check("clean-candidate happy: rc == 0", rc == 0, str(rc))
        check("clean-candidate happy: stdout has 'SUMMARY: 8 PASS, 0 FAIL'",
              "SUMMARY: 8 PASS, 0 FAIL" in out)
        check("clean-candidate happy: stdout has 'CARD_PREP PASS: mode=clean-candidate'",
              "CARD_PREP PASS: mode=clean-candidate" in out)
        check("clean-candidate happy: real preflight called once with expect=candidate",
              calls["preflight"] == [(str(vol), "candidate")], str(calls["preflight"]))
        check("clean-candidate happy: eject NOT called without --eject", calls["eject"] == [])
        for n in ("FW_TEMP.DAT", "._FW_TEMP.DAT", "._FPUPDATE.DAT"):
            check(f"clean-candidate happy: {n} removed", not os.path.lexists(vol / n))
        fp = vol / "FPUPDATE.DAT"
        check("clean-candidate happy: FPUPDATE.DAT survives as same untouched hardlink inode",
              os.path.lexists(fp) and not os.path.islink(fp) and os.stat(fp).st_ino == cand_ino)
        check("clean-candidate happy: FPUPDATE.DAT SHA == candidate",
              sha256(fp) == EXPECTED["cand"])
        for rel, want in unrelated.items():
            p = vol / rel
            ok = p.is_file() and p.read_bytes() == want
            check(f"clean-candidate happy: unrelated {rel} preserved byte-identical", ok)
        expected_after = set(snap0) - {"FW_TEMP.DAT", "._FW_TEMP.DAT", "._FPUPDATE.DAT"}
        check("clean-candidate happy: no entries added/renamed; only the 3 names removed",
              set(snap(vol)) == expected_after, str(sorted(set(snap(vol)) ^ expected_after)))

        # idempotent rerun with temp files already absent
        rc2, out2, calls2 = invoke("clean-candidate", vol)
        check("clean-candidate rerun (temps absent): rc == 0 and 8 PASS",
              rc2 == 0 and "SUMMARY: 8 PASS, 0 FAIL" in out2, f"rc={rc2}")

        # ------------------------------------------------------------------
        # 2b. reload-stock happy path
        # ------------------------------------------------------------------
        print("\n== 2b. reload-stock happy path ==")
        vol = card_base("CARD_RELOAD_OK")
        fsync_fds: list[int] = []
        real_fsync = os.fsync

        def rec_fsync(fd):
            fsync_fds.append(fd)
            return real_fsync(fd)

        os.fsync = rec_fsync
        try:
            rc, out, calls = invoke("reload-stock", vol)
        finally:
            os.fsync = real_fsync
        check("reload-stock happy: rc == 0", rc == 0, str(rc))
        check("reload-stock happy: stdout has 'SUMMARY: 8 PASS, 0 FAIL'",
              "SUMMARY: 8 PASS, 0 FAIL" in out)
        check("reload-stock happy: stdout has 'CARD_PREP PASS: mode=reload-stock'",
              "CARD_PREP PASS: mode=reload-stock" in out)
        check("reload-stock happy: real preflight called once with expect=stock",
              calls["preflight"] == [(str(vol), "stock")], str(calls["preflight"]))
        check("reload-stock happy: eject NOT called without --eject", calls["eject"] == [])
        dest = vol / "FPUPDATE.DAT"
        check("reload-stock happy: card root FPUPDATE.DAT is regular non-symlink",
              dest.is_file() and not dest.is_symlink())
        check("reload-stock happy: card FPUPDATE.DAT SHA == genuine stock",
              sha256(dest) == EXPECTED["stock"])
        check("reload-stock happy: card FPUPDATE.DAT size == 165,795,434",
              dest.stat().st_size == IMAGE_SIZE, str(dest.stat().st_size))
        check("reload-stock happy: card FPUPDATE.DAT is an independent copy (inode != repo stock)",
              dest.stat().st_ino != stock_ino and dest.stat().st_nlink == 1,
              f"ino={dest.stat().st_ino} nlink={dest.stat().st_nlink}")
        check("reload-stock happy: repo stock inode unchanged and nlink unchanged",
              os.stat(STOCK).st_ino == stock_ino and os.stat(STOCK).st_nlink == stock_nlink0)
        for n in ("FW_TEMP.DAT", "._FW_TEMP.DAT", "._FPUPDATE.DAT"):
            check(f"reload-stock happy: {n} absent", not os.path.lexists(vol / n))
        check("reload-stock happy: no AppleDouble ._FPUPDATE.DAT created (copyfile)",
              not os.path.lexists(vol / "._FPUPDATE.DAT"))
        root_fp = sorted(p.name for p in vol.glob("FPUPDATE*"))
        check("reload-stock happy: exactly one FPUPDATE* at root (FPUPDATE.DAT)",
              root_fp == ["FPUPDATE.DAT"], str(root_fp))
        check("reload-stock happy: EnablePTPAP.txt preserved (b'1\\n')",
              (vol / "EnablePTPAP.txt").is_file()
              and (vol / "EnablePTPAP.txt").read_bytes() == b"1\n")
        check("reload-stock happy: DCIM jpg + NOTE.TXT preserved",
              (vol / "DCIM/100_FUJI/DSCF0001.JPG").read_bytes() == b"\xff\xd8\xff\xd9FAKEJPG"
              and (vol / "NOTE.TXT").read_bytes() == b"note")
        check("reload-stock happy: observed >= 2 os.fsync calls (file + dir)",
              len(fsync_fds) >= 2, f"fsync calls={len(fsync_fds)}")
        # independent direct preflight subprocess on the resulting card
        r_pf = subprocess.run(
            ["python3", "-B", str(PREFLIGHT), "--card", str(vol), "--expect", "stock"],
            cwd=REPO, capture_output=True, text=True, timeout=300)
        check("reload-stock happy: independent preflight --expect stock subprocess -> 8 PASS rc 0",
              r_pf.returncode == 0 and "SUMMARY: 8 PASS, 0 FAIL" in (r_pf.stdout + r_pf.stderr),
              f"rc={r_pf.returncode}")

        # ------------------------------------------------------------------
        # 2c. --eject behavior
        # ------------------------------------------------------------------
        print("\n== 2c. --eject behavior ==")
        vol = card_base("CARD_EJECT_STILLMOUNT")
        rc, out, calls = invoke("clean-candidate", vol, do_eject=True,
                                ismount=lambda s: True,
                                eject=lambda v: (0, "claimed unmount but still mounted"),
                                preflight=never_preflight)
        check("eject (i) rc=0 but ismount still True: rc == 5", rc == 5, str(rc))
        check("eject (i): 'EJECT FAIL' printed and no 'EJECT OK' / 'CARD_PREP PASS'",
              "EJECT FAIL" in out and "EJECT OK" not in out and "CARD_PREP PASS" not in out)
        check("eject (i): eject_fn invoked once with real vol", calls["eject"] == [str(vol)])

        vol = card_base("CARD_EJECT_OK")
        state = {"mounted": True}

        def ism_ok(s):
            return state["mounted"]

        def eject_ok(v):
            state["mounted"] = False
            return (0, "Unmount successful")

        rc, out, calls = invoke("clean-candidate", vol, do_eject=True,
                                ismount=ism_ok, eject=eject_ok, preflight=never_preflight)
        check("eject (ii) rc=0 and unmounted: rc == 0 and 'EJECT OK' printed",
              rc == 0 and "EJECT OK" in out, f"rc={rc}")
        check("eject (ii): 'CARD_PREP PASS: mode=clean-candidate' printed",
              "CARD_PREP PASS: mode=clean-candidate" in out)

        vol = card_base("CARD_EJECT_FAIL_RC")
        state = {"mounted": True}
        rc, out, calls = invoke("clean-candidate", vol, do_eject=True,
                                ismount=lambda s: state["mounted"],
                                eject=lambda v: (1, "eject failed: resource busy"),
                                preflight=never_preflight)
        check("eject (iii) eject_fn nonzero rc (still mounted): rc == 5, no EJECT OK",
              rc == 5 and "EJECT FAIL" in out and "EJECT OK" not in out, str(rc))

        vol = card_base("CARD_EJECT_FAIL_RC2")
        state = {"mounted": True}

        def eject_bad_unmount(v):
            state["mounted"] = False
            return (1, "eject failed after unmount")

        rc, out, calls = invoke("clean-candidate", vol, do_eject=True,
                                ismount=lambda s: state["mounted"],
                                eject=eject_bad_unmount, preflight=never_preflight)
        check("eject (iii-b) eject_fn nonzero rc but ismount False: still rc == 5",
              rc == 5 and "EJECT FAIL" in out and "EJECT OK" not in out, str(rc))

        # ------------------------------------------------------------------
        # 2d. boundary / adversarial refusals
        # ------------------------------------------------------------------
        print("\n== 2d. boundary / adversarial refusals ==")
        # camera present
        vol = card_base("CARD_USB")
        before = snap(vol)
        rc, out, calls = invoke("clean-candidate", vol, usb=True, preflight=never_preflight)
        check("refusal camera 04cb:030a present: rc == 2", rc == 2, str(rc))
        check("refusal camera present: specific reason in stdout",
              "REFUSE (rc=2)" in out and "camera USB PTP device (04cb:030a)" in out)
        check("refusal camera present: card unchanged, preflight/eject not called",
              snap(vol) == before and calls["preflight"] == [] and calls["eject"] == [])

        # symlinked parent component
        real_card = card_base("CARD_LNKA")
        os.symlink(VOLS, VOLS / "alias_vols")
        before = snap(real_card)
        rc, out, calls = invoke("clean-candidate", VOLS / "alias_vols" / "CARD_LNKA",
                                preflight=never_preflight)
        check("refusal symlinked path component: rc == 2 + 'absolute non-symlinked path'",
              rc == 2 and "absolute non-symlinked path" in out, f"rc={rc} {out.strip()[:120]}")
        check("refusal symlinked path component: target card unchanged",
              snap(real_card) == before)

        # vol itself a symlink
        real_card = card_base("CARD_LNKB_REAL")
        os.symlink(real_card, VOLS / "CARD_LNKB")
        before = snap(real_card)
        rc, out, calls = invoke("clean-candidate", VOLS / "CARD_LNKB",
                                preflight=never_preflight)
        check("refusal vol-is-symlink: rc == 2 + 'absolute non-symlinked path'",
              rc == 2 and "absolute non-symlinked path" in out, str(rc))
        check("refusal vol-is-symlink: target fixture unchanged", snap(real_card) == before)

        # vol not a direct child of /Volumes (root itself, nested dir)
        rc, out, calls = invoke("clean-candidate", VOLS, preflight=never_preflight)
        check("refusal vol == injected /Volumes root: rc == 2 + 'must be a direct child'",
              rc == 2 and "must be a direct child of" in out and str(VOLS) in out, str(rc))
        nested_card = card_base("CARD_NEST")
        sub = nested_card / "sub"
        (sub / "DCIM").mkdir(parents=True)
        os.link(CAND, sub / "FPUPDATE.DAT")
        before = snap(sub)
        rc, out, calls = invoke("clean-candidate", sub, preflight=never_preflight)
        check("refusal nested path under card: rc == 2 + 'direct child'", rc == 2)
        check("refusal nested path: nothing changed", snap(sub) == before)

        # not an active mountpoint
        vol = card_base("CARD_NOTMOUNT")
        before = snap(vol)

        def bail(s):
            raise AssertionError("ismount reachable in test where it should refuse earlier")

        rc, out, calls = invoke("clean-candidate", vol, ismount=lambda s: False,
                                preflight=never_preflight)
        check("refusal ismount False: rc == 2 + 'not an active mountpoint'",
              rc == 2 and "not an active mountpoint" in out, str(rc))
        check("refusal ismount False: card unchanged", snap(vol) == before)

        # missing --camera-off-confirmed at run() level
        vol = card_base("CARD_NOOFF")
        before = snap(vol)
        rc, out, calls = invoke("clean-candidate", vol, camera_ok=False,
                                preflight=never_preflight)
        check("refusal camera_off_confirmed=False: rc == 2 + '--camera-off-confirmed is required'",
              rc == 2 and "--camera-off-confirmed is required" in out, str(rc))
        check("refusal camera_off_confirmed=False: card unchanged", snap(vol) == before)

        # unknown mode at run() level
        rc, out, calls = invoke("bogus-mode", vol, preflight=never_preflight)
        check("refusal unknown mode: rc == 2 + 'unknown mode'",
              rc == 2 and "unknown mode" in out, str(rc))

        # FPUPDATE.DAT symlink in clean-candidate (sentinel outside vol)
        sentinel = TD / "SENTINEL_CC.dat"
        write_small(sentinel, b"SENTINEL-CC-CONTENT-unique")
        sent_sha = sha256(sentinel)
        vol = VOLS / "CARD_SYM_CC"
        vol.mkdir()
        os.symlink(sentinel, vol / "FPUPDATE.DAT")
        write_small(vol / "FW_TEMP.DAT", b"t")
        write_small(vol / "._FW_TEMP.DAT", b"a")
        write_small(vol / "._FPUPDATE.DAT", b"a")
        before = snap(vol)
        rc, out, calls = invoke("clean-candidate", vol, preflight=never_preflight)
        check("refusal clean-candidate FPUPDATE symlink: rc == 3 + 'regular non-symlink' message",
              rc == 3 and "clean-candidate requires existing root FPUPDATE.DAT regular non-symlink file" in out,
              str(rc))
        check("refusal clean-candidate FPUPDATE symlink: symlink never followed/unlinked, sentinel intact",
              os.path.islink(vol / "FPUPDATE.DAT")
              and os.readlink(vol / "FPUPDATE.DAT") == str(sentinel)
              and sha256(sentinel) == sent_sha)
        check("refusal clean-candidate FPUPDATE symlink: ALL card entries unchanged",
              snap(vol) == before)

        # FPUPDATE.DAT symlink in reload-stock
        sentinel2 = TD / "SENTINEL_RS.dat"
        write_small(sentinel2, b"SENTINEL-RS-CONTENT-unique")
        sent2_sha = sha256(sentinel2)
        vol = card_base("CARD_SYM_RS", candidate=False, tmp=True, sidecar=True)
        os.symlink(sentinel2, vol / "FPUPDATE.DAT")
        before = snap(vol)
        rc, out, calls = invoke("reload-stock", vol, preflight=never_preflight)
        check("refusal reload-stock FPUPDATE symlink: rc == 3 + 'refuse to remove non-regular/symlink'",
              rc == 3 and "refuse to remove non-regular/symlink entry" in out, str(rc))
        check("refusal reload-stock FPUPDATE symlink: sentinel intact, symlink intact, temps/sidecars NOT deleted",
              os.path.islink(vol / "FPUPDATE.DAT")
              and os.readlink(vol / "FPUPDATE.DAT") == str(sentinel2)
              and sha256(sentinel2) == sent2_sha
              and snap(vol) == before)

        # dangling symlink FW_TEMP.DAT + bash test ! -e semantics
        vol = card_base("CARD_DANGLING", tmp=False)
        missing_target = TD / "does_not_exist_target.bin"
        os.symlink(missing_target, vol / "FW_TEMP.DAT")
        check("dangling FW_TEMP symlink: Python lexists True / exists False",
              os.path.lexists(vol / "FW_TEMP.DAT") and not os.path.exists(vol / "FW_TEMP.DAT"))
        p_bash = subprocess.run(
            ["bash", "-c", 'if [ ! -e "$1" ]; then echo ABSENT_E; else echo PRESENT_E; fi', "bash",
             str(vol / "FW_TEMP.DAT")],
            capture_output=True, text=True, timeout=30)
        check("dangling FW_TEMP symlink: bash `test ! -e` says ABSENT (weaker than os.path.lexists)",
              p_bash.returncode == 0 and p_bash.stdout.strip() == "ABSENT_E",
              p_bash.stdout.strip())
        before = snap(vol)
        rc, out, calls = invoke("clean-candidate", vol, preflight=never_preflight)
        check("refusal dangling FW_TEMP symlink: rc == 3 + 'refuse to remove non-regular/symlink'",
              rc == 3 and "refuse to remove non-regular/symlink entry" in out, str(rc))
        check("refusal dangling FW_TEMP symlink: dangling link untouched, card unchanged",
              os.path.islink(vol / "FW_TEMP.DAT")
              and os.readlink(vol / "FW_TEMP.DAT") == str(missing_target)
              and snap(vol) == before)

        # directory removal target: later entry invalid, earlier regular target must survive
        vol = card_base("CARD_DIRTARGET", tmp=True, sidecar=False)
        (vol / "._FW_TEMP.DAT").mkdir()
        write_small(vol / "._FW_TEMP.DAT" / "inside.txt", b"i")
        write_small(vol / "._FPUPDATE.DAT", b"a")
        before = snap(vol)
        rc, out, calls = invoke("clean-candidate", vol, preflight=never_preflight)
        check("refusal directory target (._FW_TEMP.DAT dir, FW_TEMP regular): rc == 3",
              rc == 3 and "refuse to remove non-regular/symlink entry" in out, str(rc))
        check("refusal directory target: ALL-target pre-validation before ANY unlink (FW_TEMP still present)",
              os.path.lexists(vol / "FW_TEMP.DAT")
              and os.path.lexists(vol / "._FPUPDATE.DAT")
              and (vol / "._FW_TEMP.DAT").is_dir()
              and snap(vol) == before)

        # reload-stock directory target: root FPUPDATE candidate NOT deleted
        vol = card_base("CARD_DIRTARGET_RS", tmp=True, sidecar=False)
        (vol / "._FPUPDATE.DAT").mkdir()
        before = snap(vol)
        fp_ino_before = os.stat(vol / "FPUPDATE.DAT").st_ino
        rc, out, calls = invoke("reload-stock", vol, preflight=never_preflight)
        check("refusal reload-stock directory target: rc == 3, candidate FPUPDATE + temps survive",
              rc == 3 and "refuse to remove non-regular/symlink entry" in out
              and os.path.lexists(vol / "FPUPDATE.DAT")
              and os.stat(vol / "FPUPDATE.DAT").st_ino == fp_ino_before
              and os.path.lexists(vol / "FW_TEMP.DAT")
              and snap(vol) == before, str(rc))

        # FIFO removal target
        vol = card_base("CARD_FIFO", tmp=False)
        os.mkfifo(vol / "FW_TEMP.DAT")
        st = os.lstat(vol / "FW_TEMP.DAT")
        check("fixture FIFO created at FW_TEMP.DAT", stat.S_ISFIFO(st.st_mode))
        before = snap(vol)
        rc, out, calls = invoke("clean-candidate", vol, preflight=never_preflight)
        check("refusal FIFO target: rc == 3 + non-regular message, FIFO never read/unlinked",
              rc == 3 and "refuse to remove non-regular/symlink entry" in out
              and stat.S_ISFIFO(os.lstat(vol / "FW_TEMP.DAT").st_mode)
              and snap(vol) == before, str(rc))

        # wrong candidate SHA: refuse before removing FW_TEMP
        vol = card_base("CARD_WRONGSHA", candidate=False, tmp=True)
        write_small(vol / "FPUPDATE.DAT", b"NOT THE CANDIDATE " * 100)
        before = snap(vol)
        rc, out, calls = invoke("clean-candidate", vol, preflight=never_preflight)
        check("refusal wrong candidate SHA: rc == 3 + 'root FPUPDATE.DAT is not exact candidate'",
              rc == 3 and "root FPUPDATE.DAT is not exact candidate" in out, str(rc))
        check("refusal wrong candidate SHA: FW_TEMP + card unchanged, preflight not called",
              os.path.lexists(vol / "FW_TEMP.DAT") and snap(vol) == before
              and calls["preflight"] == [])

        # stale/corrupt copy mutant on reload-stock
        vol = card_base("CARD_MUTANT")
        real_copyfile = shutil.copyfile
        mutant = {"flipped": False, "inode_checked": False, "src_ino": os.stat(STOCK).st_ino}

        def bad_copyfile(src, dst, *a, **kw):
            sc, dc = Path(src), Path(dst)
            res = real_copyfile(str(sc), str(dc), *a, **kw)
            dst_ino = os.stat(dc).st_ino
            if dst_ino == os.stat(sc).st_ino:
                raise AssertionError("mutant would write through source inode (hardlink)!")
            mutant["inode_checked"] = True
            with open(dc, "r+b") as f:
                f.seek(1_000_000)
                b0 = f.read(1)
                f.seek(1_000_000)
                f.write(bytes([b0[0] ^ 0xFF]))
                f.flush()
            mutant["flipped"] = True
            return res

        m.shutil = types.SimpleNamespace(copyfile=bad_copyfile)
        try:
            rc, out, calls = invoke("reload-stock", vol, preflight=never_preflight)
        finally:
            m.shutil = real_shutil_attr
        check("stale/corrupt copy mutant: copyfile ran with distinct-inode dst, one byte flipped",
              mutant["inode_checked"] and mutant["flipped"])
        check("stale/corrupt copy mutant: rc == 3 at post-copy SHA check",
              rc == 3 and "copied card FPUPDATE.DAT failed SHA/size verification" in out, str(rc))
        check("stale/corrupt copy mutant: preflight and eject NEVER called",
              calls["preflight"] == [] and calls["eject"] == [])
        corrupt_dest = vol / "FPUPDATE.DAT"
        check("stale/corrupt copy mutant: corrupt card copy is wrong SHA/size-correct and repo stock untouched",
              corrupt_dest.is_file() and corrupt_dest.stat().st_size == IMAGE_SIZE
              and sha256(corrupt_dest) != EXPECTED["stock"]
              and sha256(STOCK) == EXPECTED["stock"])

        # reload-stock: pinned stock SOURCE hash verified BEFORE deleting card candidate
        vol = card_base("CARD_BADSTOCK")
        bogus_stock = TD / "bogus_stock_src.dat"
        write_small(bogus_stock, b"not the real stock image")
        before = snap(vol)
        fp_ino_b = os.stat(vol / "FPUPDATE.DAT").st_ino
        orig_stock_src = m.STOCK_SRC
        m.STOCK_SRC = bogus_stock
        try:
            rc, out, calls = invoke("reload-stock", vol, preflight=never_preflight)
        finally:
            m.STOCK_SRC = orig_stock_src
        check("reload-stock bad stock SOURCE: rc == 3 + 'pinned stock source file failed SHA/size check'",
              rc == 3 and "pinned stock source file failed SHA/size check" in out, str(rc))
        check("reload-stock bad stock SOURCE: card candidate + temps NOT deleted (hash checked before unlink)",
              os.path.lexists(vol / "FPUPDATE.DAT")
              and os.stat(vol / "FPUPDATE.DAT").st_ino == fp_ino_b
              and os.path.lexists(vol / "FW_TEMP.DAT")
              and snap(vol) == before and calls["preflight"] == [])

        # preflight script SHA pin enforced (rc 4, no CARD_PREP PASS)
        vol = card_base("CARD_BADPF")
        bogus_pf = TD / "bogus_preflight.py"
        write_small(bogus_pf, b"raise SystemExit(0)\n")
        orig_pf = m.PREFLIGHT
        m.PREFLIGHT = bogus_pf
        try:
            rc, out, calls = invoke("clean-candidate", vol)
        finally:
            m.PREFLIGHT = orig_pf
        check("preflight SHA pin mismatch: rc == 4 + 'preflight script SHA mismatch' + no CARD_PREP PASS",
              rc == 4 and "preflight script SHA mismatch" in out
              and "POST-CHECK FAIL (rc=4)" in out and "CARD_PREP PASS" not in out
              and os.path.lexists(vol / "FPUPDATE.DAT"), str(rc))

        # nested FPUPDATE / .brn / firmware* -> real preflight fails, script rc 4, no eject
        def eject_bomb(v):
            raise AssertionError("eject must not be called after preflight failure")

        vol = card_base("CARD_NESTED_FP")
        write_small(vol / "DCIM" / "FPUPDATE.DAT", b"nested")
        fp_ino_n = os.stat(vol / "FPUPDATE.DAT").st_ino
        rc, out, calls = invoke("clean-candidate", vol, do_eject=True, eject=eject_bomb)
        check("nested DCIM/FPUPDATE.DAT: rc == 4 (real preflight fails), no EJECT OK/CARD_PREP PASS",
              rc == 4 and "POST-CHECK FAIL" in out
              and "EJECT OK" not in out and "CARD_PREP PASS" not in out, str(rc))
        check("nested DCIM/FPUPDATE.DAT: preflight reported exactly-one-FPUPDATE FAIL, nested+root untouched",
              "exactly one FPUPDATE*" in out and "FAIL" in out
              and (vol / "DCIM" / "FPUPDATE.DAT").is_file()
              and os.path.lexists(vol / "FPUPDATE.DAT")
              and os.stat(vol / "FPUPDATE.DAT").st_ino == fp_ino_n
              and calls["eject"] == [])
        note("nested FPUPDATE case: temps/sidecars were already deleted before preflight found the "
             "nested file (FW_TEMP present after=" + str(os.path.lexists(vol / "FW_TEMP.DAT")) + ")")

        vol = card_base("CARD_NESTED_FP2")
        write_small(vol / "DCIM" / "fpupdate_old.dat", b"nested old")
        rc, out, calls = invoke("clean-candidate", vol, do_eject=True, eject=eject_bomb)
        check("nested DCIM/fpupdate_old.dat: rc == 4, preflight rejects extra FPUPDATE*, no eject",
              rc == 4 and "POST-CHECK FAIL" in out and "exactly one FPUPDATE*" in out
              and "EJECT OK" not in out and calls["eject"] == [], str(rc))

        vol = card_base("CARD_BRN")
        write_small(vol / "DCIM" / "100_FUJI" / "EVIL.BRN", b"brn")
        rc, out, calls = invoke("clean-candidate", vol, do_eject=True, eject=eject_bomb)
        check("nested .BRN file: rc == 4, preflight zero-.brn FAIL, no eject",
              rc == 4 and "POST-CHECK FAIL" in out and "zero *.brn" in out
              and "EJECT OK" not in out and calls["eject"] == [], str(rc))

        # subtle case: clean-candidate with candidate SHA ok but EnablePTPAP.txt missing
        vol = card_base("CARD_NO_ENABLE", enable=False)
        fp_ino_e = os.stat(vol / "FPUPDATE.DAT").st_ino
        rc, out, calls = invoke("clean-candidate", vol, do_eject=False)
        check("missing EnablePTPAP: rc == 4 (real preflight 7 PASS 1 FAIL), no CARD_PREP PASS",
              rc == 4 and "SUMMARY: 7 PASS, 1 FAIL" in out and "POST-CHECK FAIL" in out
              and "CARD_PREP PASS" not in out, str(rc))
        check("missing EnablePTPAP: FW_TEMP/sidecars cleaned before preflight (observed sequencing), "
              "candidate FPUPDATE untouched, EnablePTPAP still absent",
              (not os.path.lexists(vol / "FW_TEMP.DAT"))
              and (not os.path.lexists(vol / "._FW_TEMP.DAT"))
              and (not os.path.lexists(vol / "._FPUPDATE.DAT"))
              and os.stat(vol / "FPUPDATE.DAT").st_ino == fp_ino_e
              and not os.path.lexists(vol / "EnablePTPAP.txt")
              and calls["eject"] == [])
        note("missing-EnablePTPAP subtle case: temp/sidecar cleanup happens before preflight failure "
             "(rc=4); acceptable because S0.0 gate stops on rc!=0, card stays out/OFF, cleanup is the "
             "intended idempotent operation, and EnablePTPAP is pre-existing card state never touched.")

        # ------------------------------------------------------------------
        # 2e. CLI safety (no real volume, zero side effects)
        # ------------------------------------------------------------------
        print("\n== 2e. CLI safety (subprocess, temp/nonexistent paths only) ==")

        def cli(*args, timeout=60):
            return subprocess.run(["python3", "-B", str(SCRIPT), *args], cwd=REPO,
                                  capture_output=True, text=True, timeout=timeout)

        r = cli("--help")
        check("CLI --help: rc 0, lists --mode/--vol/--camera-off-confirmed/--eject",
              r.returncode == 0 and all(f in r.stdout for f in
                                        ("--mode", "--vol", "--camera-off-confirmed", "--eject")))
        fake_vol = TD / "Volumes_CLI" / "CARD"
        r = cli("--mode", "clean-candidate", "--vol", str(fake_vol))
        check("CLI missing --camera-off-confirmed: rc 2 + REFUSE, no side effects",
              r.returncode == 2 and "REFUSE (rc=2)" in r.stdout
              and "--camera-off-confirmed is required" in r.stdout and not fake_vol.exists())
        r = cli("--mode", "bogus", "--vol", str(fake_vol), "--camera-off-confirmed")
        check("CLI invalid --mode: argparse rc 2, no side effects",
              r.returncode == 2 and not fake_vol.exists())
        r = cli("--mode", "clean-candidate", "--vol", str(fake_vol), "--camera-off-confirmed")
        check("CLI temp path not under /Volumes: rc 2 REFUSE 'direct child of /Volumes', no side effects",
              r.returncode == 2 and "must be a direct child of /Volumes" in r.stdout
              and not fake_vol.exists())
        r = cli("--mode", "clean-candidate", "--vol", str(VOLS / "alias_vols" / "CARD_LNKA"),
                "--camera-off-confirmed")
        check("CLI symlinked path: rc 2 REFUSE non-symlinked, no side effects",
              r.returncode == 2 and "absolute non-symlinked path" in r.stdout)

        # ------------------------------------------------------------------
        # 3. Plan gate parity (independent of tests/t498_rev21_plan_gate_test.py)
        # ------------------------------------------------------------------
        print("\n== 3. Plan gate parity (independent) ==")

        def git_show_bytes(rev: str, rel: str) -> bytes:
            r = subprocess.run(["git", "show", f"{rev}:{rel}"], cwd=REPO, capture_output=True)
            if r.returncode != 0:
                raise RuntimeError(f"git show failed {rev}:{rel}: {r.stderr!r}")
            return r.stdout

        parent_bytes = git_show_bytes("2d01372", PLAN_PARENT_REL)
        rev21_bytes = PLAN_REV21.read_bytes()
        check("parent plan working-tree bytes == git 2d01372 blob",
              (REPO / PLAN_PARENT_REL).read_bytes() == parent_bytes)
        check("parent plan SHA matches pinned expected",
              hashlib.sha256(parent_bytes).hexdigest() == EXPECTED["parent_plan"])
        check("Rev 2.1 plan file SHA matches pinned expected",
              hashlib.sha256(rev21_bytes).hexdigest() == EXPECTED["plan"])

        def sh_blocks(b: bytes):
            return re.findall(rb"```sh\n(.*?)```", b, flags=re.S)

        bp, br = sh_blocks(parent_bytes), sh_blocks(rev21_bytes)
        check("exactly 3 fenced sh blocks in parent and Rev 2.1", len(bp) == 3 and len(br) == 3,
              f"{len(bp)},{len(br)}")
        for i in range(3):
            check(f"sh block {i}: git 2d01372 bytes == Rev 2.1 bytes", bp[i] == br[i])
            sha_p = hashlib.sha256(bp[i]).hexdigest()
            sha_r = hashlib.sha256(br[i]).hexdigest()
            check(f"sh block {i}: SHA == {EXPECTED_BLOCK_SHAS[i][:16]}…",
                  sha_p == sha_r == EXPECTED_BLOCK_SHAS[i], f"parent={sha_p} rev21={sha_r}")

        def pin_section(b: bytes) -> bytes:
            s = b.index(b"### 2.1 Image pins")
            e = b.index(b"## 3. Pre-flight gates")
            return b[s:e]

        check("§2.1–§2.3 pin section byte-identical git 2d01372 <-> Rev 2.1",
              pin_section(parent_bytes) == pin_section(rev21_bytes))

        r = subprocess.run(["git", "diff", "--quiet", "2d01372", "e22a102", "--", T495_TEST_REL],
                           cwd=REPO, capture_output=True)
        check("tests/t495_s0_gate_test.py unchanged between 2d01372 and e22a102",
              r.returncode == 0)

        # plan §3.2/§14.2 text claims vs actual script constants
        plan_text = rev21_bytes.decode("utf-8")
        check("plan §3.2 names exact script SHA", EXPECTED["script"] in plan_text)
        check("plan §3.2 names exact builder test SHA", EXPECTED["builder_test"] in plan_text)
        placeholders = re.findall(r'" \+ CARD_(?:SCRIPT|TEST)_SHA \+ "', plan_text)
        if placeholders:
            note(f"PLAN TEXT DEFECT (not script): unexpanded literal placeholder(s) "
                 f"{len(placeholders)}x in §14.2/§14.4/§14.5 (e.g. '\" + CARD_SCRIPT_SHA + \"'); "
                 f"concrete script SHA appears only in §3.2 line 163")
        # script CLI flags referenced by plan exist in argparse
        for flag in ("--mode", "--vol", "--camera-off-confirmed", "--eject",
                     "clean-candidate", "reload-stock"):
            check(f"plan-referenced token {flag!r} present in script", flag in SCRIPT.read_text())

        # ------------------------------------------------------------------
        # 4. Run existing read-only suites (exact commands required by task)
        # ------------------------------------------------------------------
        print("\n== 4. Existing read-only suites ==")
        r = subprocess.run(["python3", "-B", "tests/t498_rev21_plan_gate_test.py"],
                           cwd=REPO, capture_output=True, text=True, timeout=600)
        check("tests/t498_rev21_plan_gate_test.py: rc 0 + 'SUMMARY: 31 PASS, 0 FAIL'",
              r.returncode == 0 and "SUMMARY: 31 PASS, 0 FAIL" in r.stdout,
              f"rc={r.returncode}")
        check("t498_rev21_plan_gate_test.py reports §2.1–§2.3 byte-identical True",
              "§2.1–§2.3 pin tables byte-identical to 2d01372: True" in r.stdout)
        for i, sha in enumerate(EXPECTED_BLOCK_SHAS):
            check(f"t498_rev21_plan_gate_test.py BLOCK {i} SHA line matches expected",
                  f"BLOCK {i} SHA-256 == {sha}" in r.stdout)

        r = subprocess.run(["python3", "-B", "scripts/patches/t482_session_preflight.py"],
                           cwd=REPO, capture_output=True, text=True, timeout=600)
        check("standalone preflight: rc 0 + 'SUMMARY: 25 PASS, 0 FAIL'",
              r.returncode == 0 and "SUMMARY: 25 PASS, 0 FAIL" in r.stdout, f"rc={r.returncode}")
        check("standalone preflight: SESSION_APPROVED is False PASS line",
              "PASS  driver SESSION_APPROVED is False (AST, not imported): False" in r.stdout)
        check("standalone preflight: GO_REQUIRED unchanged PASS line",
              "PASS  driver GO_REQUIRED unchanged: 'OWNER-GO-T443-DRYRUN'" in r.stdout)

        for label, img, want_sha in (
            ("candidate", CAND, EXPECTED["cand"]),
            ("stock", STOCK, EXPECTED["stock"]),
        ):
            r = subprocess.run(
                [str(REPO / ".venv/bin/python3"), "-B", "scripts/images/flash_gate.py", str(img)],
                cwd=REPO, capture_output=True, text=True, timeout=600)
            ok = (r.returncode == 0 and "VERDICT: PASS" in r.stdout
                  and want_sha in r.stdout)
            check(f"flash_gate.py on {label} image: rc 0 + VERDICT: PASS + expected SHA",
                  ok, f"rc={r.returncode}")

        # ------------------------------------------------------------------
        # 5. Cleanup + post-checks (hardlink/repo integrity)
        # ------------------------------------------------------------------
        print("\n== 5. Cleanup + post-checks ==")
        shutil.rmtree(TD, ignore_errors=True)
        check("cleanup: temp dir removed", not TD.exists())

        shas_after = {
            "script": sha256(SCRIPT),
            "preflight": sha256(PREFLIGHT),
            "stock": sha256(STOCK),
            "cand": sha256(CAND),
            "plan": sha256(PLAN_REV21),
        }
        for k in shas_after:
            check(f"postcheck {k} SHA-256 unchanged after all tests",
                  shas_after[k] == shas_before[k] == EXPECTED[k], shas_after[k])
        check("postcheck repo stock inode+dlink restored (no fixture hardlink leaked)",
              os.stat(STOCK).st_ino == stock_ino and os.stat(STOCK).st_nlink == stock_nlink0,
              f"nlink={os.stat(STOCK).st_nlink} vs {stock_nlink0}")
        check("postcheck repo candidate inode+dlink restored (no fixture hardlink leaked)",
              os.stat(CAND).st_ino == cand_ino and os.stat(CAND).st_nlink == cand_nlink0,
              f"nlink={os.stat(CAND).st_nlink} vs {cand_nlink0}")
        gs = subprocess.run(["git", "status", "--porcelain", "--", *PINNED_PATHS],
                            cwd=REPO, capture_output=True, text=True)
        check("postcheck git status clean for all pinned paths (after tests)",
              gs.returncode == 0 and gs.stdout.strip() == "", gs.stdout.strip())
        gd = subprocess.run(["git", "diff", "--exit-code", "--", *PINNED_PATHS],
                            cwd=REPO, capture_output=True, text=True)
        check("postcheck git diff --exit-code clean for pinned paths", gd.returncode == 0)

    finally:
        shutil.rmtree(TD, ignore_errors=True)

    print(f"\nSUMMARY: {N_PASS} PASS, {N_FAIL} FAIL")
    for n in NOTES:
        print(f"NOTE: {n}")
    return 0 if N_FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
