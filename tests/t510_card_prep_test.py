#!/usr/bin/env python3
"""Offline tests for scripts/images/t510_card_prep.py & scripts/patches/t510_session_preflight.py.

Never touches real /Volumes, real SD cards, camera USB, or repo files.
Every negative test captures stdout and asserts the SPECIFIC refusal reason string,
so it cannot pass by tripping an earlier unrelated guard (mutant-gate discipline).

Run:
  PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B tests/t510_card_prep_test.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("t510_card_prep", REPO / "scripts/images/t510_card_prep.py")
assert SPEC is not None and SPEC.loader is not None
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)

XATTR_BIN = "/usr/bin/xattr"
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


def call_run(*args, **kwargs) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = M.run(*args, **kwargs)
    return rc, buf.getvalue()


def list_xattrs(path: Path) -> list[str]:
    proc = subprocess.run([XATTR_BIN, str(path)], capture_output=True, text=True, check=True)
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def make_fixture(root: Path, kind: str = "candidate_with_temp") -> tuple[Path, Path]:
    vols = root / "Volumes"
    vols.mkdir(parents=True, exist_ok=True)
    vol = vols / "CARD_A"
    vol.mkdir()
    (vol / "EnablePTPAP.txt").write_bytes(b"1\n")
    (vol / "DCIM" / "100_FUJI").mkdir(parents=True)
    (vol / "DCIM" / "100_FUJI" / "DSCF0001.JPG").write_bytes(b"\xff\xd8\xff\xd9")

    if kind in ("candidate_with_temp", "cand_wrong_sha", "symlink_temp", "dir_sidecar"):
        os.link(M.CAND_SRC, vol / "FPUPDATE.DAT")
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
        (vol / "FW_TEMP.DAT").write_bytes(b"staging copy")
        (vol / "._FW_TEMP.DAT").write_bytes(b"appledouble temp")
        (vol / "._FPUPDATE.DAT").write_bytes(b"appledouble fp")
    elif kind == "empty_card_no_fp":
        pass
    else:
        raise ValueError(f"unknown fixture kind: {kind}")

    return vols.resolve(), vol.resolve()


def never_called(*a, **k):
    raise AssertionError("eject_fn must NOT be called on failure")


def main() -> int:
    ismnt = lambda s: True
    nousb = lambda: False
    base_kwargs = dict(ismount_fn=ismnt, usb_camera_present_fn=nousb, eject_fn=never_called)

    with tempfile.TemporaryDirectory() as td_raw:
        td = Path(td_raw).resolve()

        # 1. load-candidate happy path (swapping stock -> Stage-1 signed candidate)
        vroot, vol_lc = make_fixture(td / "lc1", "stock_with_extras")
        rc, out = call_run("load-candidate", str(vol_lc), True, do_eject=False, vols_root=vroot, **base_kwargs)
        check(
            "load-candidate PASS swapping stock -> signed Stage-1 candidate (10 PASS, 0 FAIL)",
            rc == 0
            and "CARD_PREP PASS: mode=load-candidate" in out
            and "SUMMARY: 10 PASS, 0 FAIL" in out
            and M.sha256_file(vol_lc / "FPUPDATE.DAT") == M.CAND_SHA
            and all(not os.path.lexists(vol_lc / n) for n in M.SIDECARS_AND_TEMP)
            and (vol_lc / "EnablePTPAP.txt").read_bytes() == b"1\n"
            and (vol_lc / "DCIM/100_FUJI/DSCF0001.JPG").is_file(),
            f"rc={rc}\n{out[-600:]}",
        )

        # 2. load-candidate --eject when root FPUPDATE.DAT is initially absent
        vroot, vol_lc2 = make_fixture(td / "lc2", "empty_card_no_fp")
        unmounted_lc = {"v": False}

        def eject_lc(v: str) -> tuple[int, str]:
            unmounted_lc["v"] = True
            return 0, f"Ejected {v}"

        rc, out = call_run(
            "load-candidate",
            str(vol_lc2),
            True,
            do_eject=True,
            ismount_fn=lambda s: not unmounted_lc["v"],
            usb_camera_present_fn=nousb,
            eject_fn=eject_lc,
            vols_root=vroot,
        )
        check(
            "load-candidate --eject PASS from card with no initial FPUPDATE.DAT",
            rc == 0
            and unmounted_lc["v"]
            and "EJECT OK:" in out
            and M.sha256_file(vol_lc2 / "FPUPDATE.DAT") == M.CAND_SHA,
            f"rc={rc}\n{out[-500:]}",
        )

        # 3. clean-candidate happy path (no --eject and with --eject)
        vroot, vol_cc = make_fixture(td / "cc1", "candidate_with_temp")
        fp_ino_before = (vol_cc / "FPUPDATE.DAT").stat().st_ino
        rc, out = call_run("clean-candidate", str(vol_cc), True, do_eject=False, vols_root=vroot, **base_kwargs)
        check(
            "clean-candidate PASS on fixture with FW_TEMP + ._FPUPDATE.DAT (10 PASS, 0 FAIL)",
            rc == 0
            and "CARD_PREP PASS: mode=clean-candidate" in out
            and "SUMMARY: 10 PASS, 0 FAIL" in out
            and (vol_cc / "FPUPDATE.DAT").stat().st_ino == fp_ino_before
            and M.sha256_file(vol_cc / "FPUPDATE.DAT") == M.CAND_SHA
            and all(not os.path.lexists(vol_cc / n) for n in M.SIDECARS_AND_TEMP),
            f"rc={rc}\n{out[-500:]}",
        )

        vroot, vol_cc2 = make_fixture(td / "cc2", "candidate_with_temp")
        unmounted_cc = {"v": False}
        rc, out = call_run(
            "clean-candidate",
            str(vol_cc2),
            True,
            do_eject=True,
            ismount_fn=lambda s: not unmounted_cc["v"],
            usb_camera_present_fn=nousb,
            eject_fn=lambda v: (unmounted_cc.__setitem__("v", True), (0, "Ejected"))[1],
            vols_root=vroot,
        )
        check("clean-candidate --eject PASS", rc == 0 and unmounted_cc["v"] and "EJECT OK:" in out, f"rc={rc}")

        # 4. reload-stock happy path (9 PASS, 0 FAIL, with and without --eject)
        vroot, vol_rs = make_fixture(td / "rs1", "candidate_with_temp")
        (vol_rs / "._FW_TEMP.DAT").write_bytes(b"temp sidecar")
        rc, out = call_run("reload-stock", str(vol_rs), True, do_eject=False, vols_root=vroot, **base_kwargs)
        check(
            "reload-stock PASS with real stock copy and real --expect stock (9 PASS, 0 FAIL)",
            rc == 0
            and "SUMMARY: 9 PASS, 0 FAIL" in out
            and M.sha256_file(vol_rs / "FPUPDATE.DAT") == M.STOCK_SHA
            and all(not os.path.lexists(vol_rs / n) for n in M.SIDECARS_AND_TEMP)
            and (vol_rs / "EnablePTPAP.txt").read_bytes() == b"1\n"
            and (vol_rs / "DCIM/100_FUJI/DSCF0001.JPG").is_file(),
            f"rc={rc}\n{out[-600:]}",
        )

        vroot, vol_rs2 = make_fixture(td / "rs2", "candidate_with_temp")
        unmounted_rs = {"v": False}
        rc, out = call_run(
            "reload-stock",
            str(vol_rs2),
            True,
            do_eject=True,
            ismount_fn=lambda s: not unmounted_rs["v"],
            usb_camera_present_fn=nousb,
            eject_fn=lambda v: (unmounted_rs.__setitem__("v", True), (0, "Ejected"))[1],
            vols_root=vroot,
        )
        check(
            "reload-stock --eject PASS once unmounted",
            rc == 0 and unmounted_rs["v"] and M.sha256_file(vol_rs2 / "FPUPDATE.DAT") == M.STOCK_SHA,
            f"rc={rc}",
        )

        # 5. Real macOS xattr non-propagation check (/usr/bin/xattr)
        xdir = td / "xattr_probe"
        xdir.mkdir()
        xsrc = xdir / "src.bin"
        xblob = (b"T510-XATTR-TEST-" * 65536) + b"TAIL510"
        xsrc.write_bytes(xblob)
        subprocess.run(
            [XATTR_BIN, "-w", "com.apple.quarantine", "0081;00000000;T510Test;00000000-0000-0000-0000-000000000000", str(xsrc)],
            check=True,
        )
        subprocess.run([XATTR_BIN, "-w", "user.t510test", "val510", str(xsrc)], check=True)
        src_attrs = list_xattrs(xsrc)

        xdst_shutil = xdir / "dst_shutil.bin"
        shutil.copyfile(xsrc, xdst_shutil)
        shutil_attrs = list_xattrs(xdst_shutil)

        xdst_data = xdir / "dst_data.bin"
        M.copy_file_data_only(xsrc, xdst_data)
        data_attrs = list_xattrs(xdst_data)

        check(
            "xattr positive control: shutil.copyfile propagates com.apple.quarantine",
            "com.apple.quarantine" in src_attrs and "com.apple.quarantine" in shutil_attrs,
            f"shutil_attrs={shutil_attrs}",
        )
        check(
            "xattr non-propagation: copy_file_data_only strips com.apple.quarantine & user.t510test",
            "com.apple.quarantine" not in data_attrs
            and "user.t510test" not in data_attrs
            and M.sha256_file(xdst_data) == M.sha256_file(xsrc),
            f"data_attrs={data_attrs}",
        )
        forbidden_x = {"com.apple.quarantine", "com.apple.metadata:kMDItemWhereFroms", "com.apple.metadata:kMDItemDownloadedDate"}
        check(
            "real copied candidate & stock FPUPDATE.DAT carry zero download/quarantine xattrs",
            not forbidden_x.intersection(list_xattrs(vol_lc / "FPUPDATE.DAT"))
            and not forbidden_x.intersection(list_xattrs(vol_rs / "FPUPDATE.DAT")),
            f"lc={list_xattrs(vol_lc / 'FPUPDATE.DAT')} rs={list_xattrs(vol_rs / 'FPUPDATE.DAT')}",
        )

        # 6. Precondition refusals (rc=2, card untouched)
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
            rc, out = call_run("load-candidate", str(target), kw_flags.get("camera_off_confirmed", True), vols_root=vr, **kw)
            intact = (real_v / "FW_TEMP.DAT").exists() and M.sha256_file(real_v / "FPUPDATE.DAT") == M.CAND_SHA
            check(f"refuses for exact reason (card untouched): {label}", rc == 2 and reason in out and intact, f"rc={rc} out={out!r}")

        vroot, vr = make_fixture(td / "n_realmnt", "candidate_with_temp")
        rc, out = call_run("clean-candidate", str(vr), True, usb_camera_present_fn=nousb, vols_root=vroot)
        check(
            "real default os.path.ismount refuses non-mounted temp directory",
            rc == 2 and "is not an active mountpoint" in out and (vr / "FW_TEMP.DAT").exists(),
            f"rc={rc} {out}",
        )

        # 7. Card-content / structural refusals (rc=3) BEFORE any deletion
        vroot, v = make_fixture(td / "r_sha", "cand_wrong_sha")
        (v / "FW_TEMP.DAT").write_bytes(b"must survive")
        rc, out = call_run("clean-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check(
            "clean-candidate refuses wrong root FPUPDATE.DAT hash before deleting FW_TEMP",
            rc == 3 and "not exact candidate" in out and (v / "FW_TEMP.DAT").exists(),
            f"rc={rc} {out}",
        )

        vroot, v = make_fixture(td / "r_sym", "symlink_temp")
        rc, out = call_run("clean-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check(
            "refuses symlink FW_TEMP.DAT and leaves candidate intact",
            rc == 3 and "non-regular/symlink" in out and os.path.lexists(v / "FW_TEMP.DAT") and M.sha256_file(v / "FPUPDATE.DAT") == M.CAND_SHA,
            f"rc={rc} {out}",
        )

        vroot, v = make_fixture(td / "r_dir", "dir_sidecar")
        rc, out = call_run("load-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check(
            "load-candidate refuses directory ._FW_TEMP.DAT before deleting FPUPDATE.DAT/FW_TEMP.DAT",
            rc == 3 and "non-regular/symlink" in out and (v / "FW_TEMP.DAT").exists() and (v / "._FW_TEMP.DAT").is_dir() and M.sha256_file(v / "FPUPDATE.DAT") == M.CAND_SHA,
            f"rc={rc} {out}",
        )

        # 8. load-candidate specific pre-delete refusals: nested FPUPDATE*, missing DCIM/100_FUJI, empty DCIM/100_FUJI, missing EnablePTPAP.txt, *.brn
        vroot, v = make_fixture(td / "lc_nest", "stock_with_extras")
        (v / "DCIM" / "FPUPDATE.DAT.bak").write_bytes(b"nested")
        rc, out = call_run("load-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check(
            "load-candidate refuses nested FPUPDATE* BEFORE touching stock FPUPDATE.DAT or FW_TEMP.DAT",
            rc == 3 and "nested or extra FPUPDATE*" in out and M.sha256_file(v / "FPUPDATE.DAT") == M.STOCK_SHA and (v / "FW_TEMP.DAT").exists(),
            f"rc={rc} {out}",
        )

        vroot, v = make_fixture(td / "lc_brn", "stock_with_extras")
        (v / "DCIM" / "TEST.BRN").write_bytes(b"bad")
        rc, out = call_run("load-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check(
            "load-candidate refuses *.brn BEFORE touching stock FPUPDATE.DAT",
            rc == 3 and "forbidden *.brn" in out and M.sha256_file(v / "FPUPDATE.DAT") == M.STOCK_SHA,
            f"rc={rc} {out}",
        )

        vroot, v = make_fixture(td / "lc_nodcim", "stock_with_extras")
        (v / "DCIM" / "100_FUJI" / "DSCF0001.JPG").unlink()
        (v / "DCIM" / "100_FUJI").rmdir()
        rc, out = call_run("load-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check(
            "load-candidate refuses missing DCIM/100_FUJI BEFORE touching stock FPUPDATE.DAT",
            rc == 3 and "DCIM/100_FUJI non-symlink directory missing" in out and M.sha256_file(v / "FPUPDATE.DAT") == M.STOCK_SHA,
            f"rc={rc} {out}",
        )

        vroot, v = make_fixture(td / "lc_empty_fuji", "stock_with_extras")
        (v / "DCIM" / "100_FUJI" / "DSCF0001.JPG").unlink()
        (v / "DCIM" / "OTHER").mkdir()
        (v / "DCIM" / "OTHER" / "DSCF0002.JPG").write_bytes(b"\xff\xd8\xff\xd9")
        rc, out = call_run("load-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check(
            "load-candidate refuses empty DCIM/100_FUJI even if JPG exists elsewhere",
            rc == 3 and "DCIM/100_FUJI contains no .jpg file" in out and M.sha256_file(v / "FPUPDATE.DAT") == M.STOCK_SHA,
            f"rc={rc} {out}",
        )

        vroot, v = make_fixture(td / "lc_noenable", "stock_with_extras")
        (v / "EnablePTPAP.txt").unlink()
        rc, out = call_run("load-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        check(
            "load-candidate refuses missing EnablePTPAP.txt BEFORE touching stock FPUPDATE.DAT",
            rc == 3 and "EnablePTPAP.txt missing" in out and M.sha256_file(v / "FPUPDATE.DAT") == M.STOCK_SHA,
            f"rc={rc} {out}",
        )

        # 9. Source & copy mutants
        vroot, v = make_fixture(td / "m_cand", "stock_with_extras")
        orig_csha = M.CAND_SHA
        try:
            M.CAND_SHA = "0" * 64
            rc, out = call_run("load-candidate", str(v), True, vols_root=vroot, **base_kwargs)
        finally:
            M.CAND_SHA = orig_csha
        check(
            "MUTANT wrong candidate source hash: refuses before deleting card stock (rc=3)",
            rc == 3 and "candidate source file failed SHA/size" in out and M.sha256_file(v / "FPUPDATE.DAT") == M.STOCK_SHA,
            f"rc={rc} {out}",
        )

        vroot, v = make_fixture(td / "m_stock", "candidate_with_temp")
        orig_ssha = M.STOCK_SHA
        try:
            M.STOCK_SHA = "0" * 64
            rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **base_kwargs)
        finally:
            M.STOCK_SHA = orig_ssha
        check(
            "MUTANT wrong stock source hash: refuses before deleting card candidate (rc=3)",
            rc == 3 and "stock source file failed SHA/size" in out and M.sha256_file(v / "FPUPDATE.DAT") == M.CAND_SHA,
            f"rc={rc} {out}",
        )

        vroot, v = make_fixture(td / "m_copy", "candidate_with_temp")

        def bad_copy(src: Path, dst: Path) -> None:
            M.copy_file_data_only(src, dst)
            with open(dst, "r+b") as fh:
                fh.seek(-1, os.SEEK_END)
                b = fh.read(1)
                fh.seek(-1, os.SEEK_END)
                fh.write(bytes([b[0] ^ 1]))

        pf_called = []
        kw = dict(base_kwargs)
        kw["copy_fn"] = bad_copy
        kw["preflight_fn"] = lambda *a: (pf_called.append(1) or (0, "SUMMARY: 9 PASS, 0 FAIL"))
        rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **kw)
        check(
            "MUTANT torn/corrupt card copy caught by post-copy SHA check, preflight & eject never called",
            rc == 3 and "failed SHA/size verification" in out and not pf_called,
            f"rc={rc} {out}",
        )

        # 10. AppleDouble 00051607 cleanup vs non-AppleDouble / oversized / symlink refusal
        vroot, v = make_fixture(td / "ad_ok", "stock_with_extras")

        def copy_with_ad(src: Path, dst: Path) -> None:
            M.copy_file_data_only(src, dst)
            (Path(dst).parent / "._FPUPDATE.DAT").write_bytes(M.APPLEDOUBLE_MAGIC + b"\x00" * 65532)

        kw = dict(base_kwargs)
        kw["copy_fn"] = copy_with_ad
        rc, out = call_run("load-candidate", str(v), True, vols_root=vroot, **kw)
        check(
            "AppleDouble ._FPUPDATE.DAT (00051607, 64 KiB boundary) cleaned in load-candidate (rc=0)",
            rc == 0 and not os.path.lexists(v / "._FPUPDATE.DAT") and "removed OS-materialized AppleDouble" in out,
            f"rc={rc}\n{out[-400:]}",
        )

        for label, blob in [
            ("oversized-65537", M.APPLEDOUBLE_MAGIC + b"\x00" * (65537 - 4)),
            ("bad-magic", b"NOT_APPLEDOUBLE_DATA"),
            ("empty-0b", b""),
        ]:
            vroot, v = make_fixture(td / f"ad_bad_{label}", "candidate_with_temp")

            def _mk_bad_ad(b_data: bytes):
                def _fn(src: Path, dst: Path) -> None:
                    M.copy_file_data_only(src, dst)
                    (Path(dst).parent / "._FPUPDATE.DAT").write_bytes(b_data)
                return _fn

            kw = dict(base_kwargs)
            kw["copy_fn"] = _mk_bad_ad(blob)
            rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **kw)
            check(
                f"non-AppleDouble/oversized ._FPUPDATE.DAT ({label}) NOT auto-deleted and fails closed (rc=4)",
                rc == 4 and "POST-CHECK FAIL: ._FPUPDATE.DAT still exists" in out and os.path.lexists(v / "._FPUPDATE.DAT"),
                f"rc={rc}",
            )

        vroot, v = make_fixture(td / "ad_sym", "candidate_with_temp")
        victim = td / "outside_victim.bin"
        victim.write_bytes(M.APPLEDOUBLE_MAGIC + b"KEEP")

        def copy_with_sym_ad(src: Path, dst: Path) -> None:
            M.copy_file_data_only(src, dst)
            os.symlink(victim, Path(dst).parent / "._FPUPDATE.DAT")

        kw = dict(base_kwargs)
        kw["copy_fn"] = copy_with_sym_ad
        rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **kw)
        check(
            "symlink ._FPUPDATE.DAT created during copy -> refused rc=3, outside target untouched",
            rc == 3 and "non-regular/symlink sidecar" in out and victim.read_bytes() == M.APPLEDOUBLE_MAGIC + b"KEEP",
            f"rc={rc}",
        )

        # 11. nested FPUPDATE*.bak in reload-stock -> refused pre-delete rc=3 (nothing deleted, eject not run)
        vroot, v = make_fixture(td / "rs_nest", "candidate_with_temp")
        (v / "DCIM" / "FPUPDATE.DAT.bak").write_bytes(b"junk")
        rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **base_kwargs)
        check(
            "nested FPUPDATE*.bak refused pre-delete in reload-stock -> rc=3 (FPUPDATE.DAT untouched)",
            rc == 3 and "nested or extra FPUPDATE*" in out and M.sha256_file(v / "FPUPDATE.DAT") == M.CAND_SHA,
            f"rc={rc} {out[-300:]}",
        )

        # 11b. N3 regression: captured DSCF0027.RAW + DSCF0027.JPG + FW_TEMP.DAT survive reload-stock & pass --expect stock
        vroot, v = make_fixture(td / "rs_raw_survive", "candidate_with_temp")
        raw_payload = b"\x12\x34\x56" * 64
        (v / "DCIM" / "100_FUJI" / "DSCF0027.RAW").write_bytes(raw_payload)
        (v / "DCIM" / "100_FUJI" / "DSCF0027.JPG").write_bytes(b"\xff\xd8\xff\xd9")
        rc, out = call_run("reload-stock", str(v), True, vols_root=vroot, **base_kwargs)
        check(
            "N3: DCIM/100_FUJI/DSCF0027.RAW + .JPG survive reload-stock & pass --expect stock (9 PASS)",
            rc == 0
            and "SUMMARY: 9 PASS, 0 FAIL" in out
            and (v / "DCIM" / "100_FUJI" / "DSCF0027.RAW").read_bytes() == raw_payload
            and (v / "DCIM" / "100_FUJI" / "DSCF0027.JPG").is_file()
            and not os.path.lexists(v / "FW_TEMP.DAT"),
            f"rc={rc} {out[-300:]}",
        )

    # 12. Run t510_session_preflight.py default mode and --self-test via subprocess
    p_def = subprocess.run(
        [sys.executable, "-B", str(REPO / "scripts/patches/t510_session_preflight.py")],
        cwd=str(REPO),
        capture_output=True,
        text=True,
    )
    check(
        "t510_session_preflight.py default mode exits 0 with 0 FAIL",
        p_def.returncode == 0 and "SUMMARY: 29 PASS, 0 FAIL" in p_def.stdout,
        f"rc={p_def.returncode}\n{p_def.stdout[-400:]}",
    )

    p_st = subprocess.run(
        [sys.executable, "-B", str(REPO / "scripts/patches/t510_session_preflight.py"), "--self-test"],
        cwd=str(REPO),
        capture_output=True,
        text=True,
    )
    check(
        "t510_session_preflight.py --self-test exits 0 with 0 failures",
        p_st.returncode == 0 and "SELF-TEST SUMMARY: PASS (0 failures)" in p_st.stdout,
        f"rc={p_st.returncode}\n{p_st.stdout[-400:]}",
    )

    print(f"SUMMARY: {PASS} PASS, {FAIL} FAIL")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
