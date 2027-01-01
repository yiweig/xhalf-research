#!/usr/bin/env python3
"""Offline tests for scripts/images/t498_card_prep.py (no camera/USB/real card touched).

Every negative test captures stdout and asserts the SPECIFIC refusal reason string,
so it cannot pass by tripping an earlier unrelated guard (mutant-gate discipline).
"""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("t498_card_prep", REPO / "scripts/images/t498_card_prep.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)

PASS = 0
FAIL = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {PASS + FAIL:03d}: {name}")
    else:
        FAIL += 1
        print(f"FAIL {PASS + FAIL:03d}: {name} {detail}")


def call_run(*args, **kwargs):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = M.run(*args, **kwargs)
    return rc, buf.getvalue()


def make_fixture(root: Path, kind: str = "candidate_with_temp") -> tuple[Path, Path]:
    vols = root / "Volumes"
    vols.mkdir(parents=True, exist_ok=True)
    vol = vols / "CARD_A"
    vol.mkdir()
    if kind in ("candidate_with_temp", "cand_wrong_sha", "symlink_temp", "dir_sidecar"):
        os.link(M.CAND_SRC, vol / "FPUPDATE.DAT")
        (vol / "EnablePTPAP.txt").write_bytes(b"1\n")
        (vol / "DCIM" / "100_FUJI").mkdir(parents=True)
        (vol / "DCIM" / "100_FUJI" / "DSCF0001.JPG").write_bytes(b"\xff\xd8\xff\xd9")
        if kind == "candidate_with_temp":
            (vol / "FW_TEMP.DAT").write_bytes(b"stale temp")
            (vol / "._FPUPDATE.DAT").write_bytes(b"sidecar")
        elif kind == "cand_wrong_sha":
            os.unlink(vol / "FPUPDATE.DAT")
            (vol / "FPUPDATE.DAT").write_bytes(b"not the candidate")
        elif kind == "symlink_temp":
            (vol / "FW_TEMP.DAT").symlink_to(vol / "FPUPDATE.DAT")
        elif kind == "dir_sidecar":
            (vol / "FW_TEMP.DAT").write_bytes(b"stale temp")
            (vol / "._FW_TEMP.DAT").mkdir()
    elif kind == "stock_with_extras":
        os.link(M.STOCK_SRC, vol / "FPUPDATE.DAT")
        (vol / "EnablePTPAP.txt").write_bytes(b"1\n")
        (vol / "DCIM" / "100_FUJI").mkdir(parents=True)
        (vol / "DCIM" / "100_FUJI" / "DSCF0001.JPG").write_bytes(b"\xff\xd8\xff\xd9")
        (vol / "FW_TEMP.DAT").write_bytes(b"staging copy")
        (vol / "._FW_TEMP.DAT").write_bytes(b"appledouble temp")
        (vol / "._FPUPDATE.DAT").write_bytes(b"appledouble fp")
    return vols.resolve(), vol.resolve()


def never_called(*a, **k):
    raise AssertionError("eject_fn must NOT be called on failure")


def main() -> int:
    ismnt = lambda s: True
    nousb = lambda: False
    base_kwargs = dict(ismount_fn=ismnt, usb_camera_present_fn=nousb, eject_fn=never_called)

    with tempfile.TemporaryDirectory() as td_raw:
        td = Path(td_raw).resolve()  # realpath == abspath on macOS (/var -> /private/var resolved)

        # 1. clean-candidate happy path
        vroot, vol = make_fixture(td / "c1", "candidate_with_temp")
        rc, out = call_run("clean-candidate", str(vol), True, do_eject=False, vols_root=vroot, **base_kwargs)
        check("clean-candidate PASS on fixture with FW_TEMP + ._FPUPDATE.DAT", rc == 0 and "CARD_PREP PASS: mode=clean-candidate" in out, f"got {rc}\n{out}")
        check("clean-candidate removed FW_TEMP.DAT and ._FPUPDATE.DAT",
              not os.path.lexists(vol / "FW_TEMP.DAT") and not os.path.lexists(vol / "._FPUPDATE.DAT"))
        check("clean-candidate left candidate FPUPDATE.DAT exact SHA intact",
              M.sha256_file(vol / "FPUPDATE.DAT") == M.CAND_SHA)

        # 2. reload-stock happy path (real copy + real preflight 8 PASS)
        vroot, vol3 = make_fixture(td / "c2", "candidate_with_temp")
        (vol3 / "._FW_TEMP.DAT").write_bytes(b"temp sidecar")
        rc, out = call_run("reload-stock", str(vol3), True, do_eject=False, vols_root=vroot, **base_kwargs)
        check("reload-stock PASS with real stock copy and real --expect stock 8 PASS", rc == 0 and "SUMMARY: 8 PASS, 0 FAIL" in out, f"got {rc}\n{out[-600:]}")
        check("reload-stock card root FPUPDATE.DAT is exact stock 3c1c6629...", M.sha256_file(vol3 / "FPUPDATE.DAT") == M.STOCK_SHA)
        check("reload-stock removed all 3 temp/sidecar names (test ! -e)",
              all(not os.path.lexists(vol3 / n) for n in M.SIDECARS_AND_TEMP))
        check("reload-stock preserved EnablePTPAP.txt (1\\n) and JPEG",
              (vol3 / "EnablePTPAP.txt").read_bytes() == b"1\n" and (vol3 / "DCIM/100_FUJI/DSCF0001.JPG").is_file())

        # 3. happy-path --eject (simulated unmount)
        vroot, vol4 = make_fixture(td / "c4", "stock_with_extras")
        unmounted = {"v": False}
        def eject_ok(v):
            unmounted["v"] = True
            return 0, "Disk ejected (mock)"
        rc, out = call_run("reload-stock", str(vol4), True, do_eject=True,
                           ismount_fn=lambda s: not unmounted["v"], usb_camera_present_fn=nousb, eject_fn=eject_ok, vols_root=vroot)
        check("reload-stock --eject PASS once mount point unmounted", rc == 0 and unmounted["v"], f"got {rc}\n{out[-400:]}")

        # 4. precondition refusals with SPECIFIC reason substrings
        neg_cases = []
        vroot, v = make_fixture(td / "n_off", "candidate_with_temp")
        neg_cases.append(("missing --camera-off-confirmed", "n_off", v, vroot, dict(camera_off_confirmed=False), {}, "--camera-off-confirmed is required"))

        vroot, v = make_fixture(td / "n_link", "candidate_with_temp")
        linkdir = (td / "n_link").resolve() / "link_vols"
        os.symlink(vroot, linkdir)
        neg_cases.append(("symlinked --vol path", "n_link", linkdir / "CARD_A", vroot, {}, {}, "absolute non-symlinked path"))

        vroot, v = make_fixture(td / "n_child", "candidate_with_temp")
        sub = (td / "n_child").resolve() / "Volumes" / "sub"
        sub.mkdir()
        neg_cases.append(("vol not direct child of /Volumes", "n_child", v, vroot / "sub", {}, {}, "direct child"))

        vroot, v = make_fixture(td / "n_usb", "candidate_with_temp")
        neg_cases.append(("camera USB PTP present on bus", "n_usb", v, vroot, {}, {"usb_camera_present_fn": lambda: True}, "camera USB PTP device"))

        vroot, v = make_fixture(td / "n_mnt", "candidate_with_temp")
        neg_cases.append(("not a mountpoint (injected ismount False)", "n_mnt", v, vroot, {}, {"ismount_fn": lambda s: False}, "is not an active mountpoint"))

        for label, dkey, target, vr, kw_flags, kw_over, reason in neg_cases:
            real_v = (td / dkey).resolve() / "Volumes/CARD_A"
            kw = dict(base_kwargs)
            kw.update(kw_over)
            rc, out = call_run("clean-candidate", str(target), kw_flags.get("camera_off_confirmed", True),
                               vols_root=vr, **kw)
            intact = (real_v / "FW_TEMP.DAT").exists() and M.sha256_file(real_v / "FPUPDATE.DAT") == M.CAND_SHA
            check(f"refuses for exact reason (card untouched): {label}", rc == 2 and reason in out and intact, f"rc={rc} out={out!r}")

        # 4b. real os.path.ismount default (not injected) refuses non-mount temp dir
        vroot, vr = make_fixture(td / "n_realmnt", "candidate_with_temp")
        rc, out = call_run("clean-candidate", str(vr), True, usb_camera_present_fn=nousb, vols_root=vroot)
        check("real default os.path.ismount refuses non-mounted temp directory for mountpoint reason",
              rc == 2 and "is not an active mountpoint" in out and (vr / "FW_TEMP.DAT").exists(), f"rc={rc} {out}")

        # 5. card-content refusals (exit 3) BEFORE any deletion
        vroot, v = make_fixture(td / "r_sha", "cand_wrong_sha")
        (v / "FW_TEMP.DAT").write_bytes(b"must survive")
        rc, out = call_run("clean-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check("clean-candidate refuses wrong root FPUPDATE.DAT hash before deleting FW_TEMP",
              rc == 3 and "not exact candidate" in out and (v / "FW_TEMP.DAT").exists(), f"rc={rc} {out}")

        vroot, v = make_fixture(td / "r_sym", "symlink_temp")
        rc, out = call_run("clean-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check("refuses symlink FW_TEMP.DAT for symlink reason and leaves candidate intact",
              rc == 3 and "non-regular/symlink" in out and os.path.lexists(v / "FW_TEMP.DAT") and M.sha256_file(v / "FPUPDATE.DAT") == M.CAND_SHA, f"rc={rc} {out}")

        vroot, v = make_fixture(td / "r_dir", "dir_sidecar")
        rc, out = call_run("clean-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check("refuses directory ._FW_TEMP.DAT before deleting earlier FW_TEMP.DAT (all targets pre-validated)",
              rc == 3 and "non-regular/symlink" in out and (v / "FW_TEMP.DAT").exists() and (v / "._FW_TEMP.DAT").is_dir(), f"rc={rc} {out}")

        # 6. MUTANT A: wrong pinned stock source SHA -> must refuse BEFORE deleting candidate from card
        vroot, v = make_fixture(td / "m_stock", "candidate_with_temp")
        orig_ssha = M.STOCK_SHA
        try:
            M.STOCK_SHA = "0" * 64
            rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **base_kwargs)
        finally:
            M.STOCK_SHA = orig_ssha
        check("MUTANT A wrong stock source hash: refuses before deleting card candidate (rc=3)",
              rc == 3 and "stock source file failed SHA/size" in out and M.sha256_file(v / "FPUPDATE.DAT") == M.CAND_SHA and (v / "FW_TEMP.DAT").exists(), f"rc={rc} {out}")

        # 7. MUTANT B: corrupt copied bytes -> post-copy SHA check fails, never reaches preflight or eject
        vroot, v = make_fixture(td / "m_copy", "candidate_with_temp")
        def bad_copy(src, dst):
            M.copy_file_data_only(src, dst)
            with open(dst, "r+b") as fh:
                fh.seek(-1, os.SEEK_END)
                b = fh.read(1)
                fh.seek(-1, os.SEEK_END)
                fh.write(bytes([b[0] ^ 1]))
        pf_called = []
        kw = dict(base_kwargs)
        kw["copy_fn"] = bad_copy
        kw["preflight_fn"] = lambda *a: (pf_called.append(1) or (0, "SUMMARY: 8 PASS, 0 FAIL"))
        rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **kw)
        check("MUTANT B torn/corrupt card copy caught by post-copy SHA check, preflight & eject never called",
              rc == 3 and "failed SHA/size verification" in out and not pf_called, f"rc={rc} {out}")

        # 7b. T-501: OS-materialized AppleDouble ._FPUPDATE.DAT cleaned; non-AppleDouble fails closed (rc=4)
        vroot, v = make_fixture(td / "t501_ad", "candidate_with_temp")
        def copy_with_ad(src, dst):
            M.copy_file_data_only(src, dst)
            (Path(dst).parent / "._FPUPDATE.DAT").write_bytes(M.APPLEDOUBLE_MAGIC + b"\x00\x02\x00\x00" + b"\x00" * 64)
        kw = dict(base_kwargs)
        kw["copy_fn"] = copy_with_ad
        rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **kw)
        check("T-501 genuine AppleDouble ._FPUPDATE.DAT created during copy is cleaned and passes (rc=0)",
              rc == 0 and not os.path.lexists(v / "._FPUPDATE.DAT") and "removed OS-materialized AppleDouble" in out, f"rc={rc}\n{out[-400:]}")

        vroot, v = make_fixture(td / "t501_non_ad", "candidate_with_temp")
        def copy_with_non_ad(src, dst):
            M.copy_file_data_only(src, dst)
            (Path(dst).parent / "._FPUPDATE.DAT").write_bytes(b"NOT_APPLEDOUBLE_DATA")
        kw = dict(base_kwargs)
        kw["copy_fn"] = copy_with_non_ad
        rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **kw)
        check("T-501 non-AppleDouble ._FPUPDATE.DAT is NOT auto-deleted and fails closed (rc=4)",
              rc == 4 and "POST-CHECK FAIL: ._FPUPDATE.DAT still exists" in out and os.path.lexists(v / "._FPUPDATE.DAT"), f"rc={rc}\n{out[-400:]}")

        # 8. nested FPUPDATE*.bak -> real preflight 8 PASS fails -> rc=4, eject never called
        vroot, v = make_fixture(td / "n_fpu", "stock_with_extras")
        (v / "DCIM" / "FPUPDATE.DAT.bak").write_bytes(b"junk")
        rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **base_kwargs)
        check("nested FPUPDATE*.bak makes real preflight fail -> script rc=4 (eject not run)",
              rc == 4 and "did not pass 8 PASS" in out, f"rc={rc} {out[-300:]}")

    print(f"SUMMARY: {PASS} PASS, {FAIL} FAIL")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
