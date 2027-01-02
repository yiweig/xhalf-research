#!/usr/bin/env python3
"""T-510 (Linear XHF-768) Stage-1 single-shot .RAW+.JPG sitting — READ-ONLY host pre-flight.

Opens NO USB device, sends NOTHING to any camera, writes NOTHING to any card
or repo file. Modes:

  python3 -B scripts/patches/t510_session_preflight.py
      Verify every full-length SHA-256 pin of the T-510 Stage-1 sitting plan
      (signed/unsigned Stage-1 candidates, genuine stock, wrapper 10-pin dict,
      wrapper itself, transitive runtime files, T-493 guard/smoke, flash_gate,
      and T-507 raw12_to_dng.py) and AST-verify SESSION_APPROVED=False /
      GO_REQUIRED unchanged in t443_session_driver.py plus pins/real_run call
      shape in t443_live_wrapper.py (without importing or executing either).

  python3 -B scripts/patches/t510_session_preflight.py --card /Volumes/<CARD> --expect candidate|stock
      Full-filesystem walk of the mounted card (sees non-media files that PTP
      GetObjectHandles format-filtering can hide):
        - zero OS walk errors (fail-closed)
        - zero *.brn (case-insensitive) files or directories anywhere
        - zero firmware* (case-insensitive) files or directories anywhere
        - zero FW_TEMP.DAT / ._FW_TEMP.DAT / ._FPUPDATE.DAT at card root
        - exactly ONE FPUPDATE* file on the whole volume, at root /FPUPDATE.DAT,
          whose size == 165,795,434 B and SHA-256 == expected candidate or stock
        - non-empty root /EnablePTPAP.txt
        - at least one .jpg (case-insensitive) file on the volume
        - when --expect candidate: DCIM/100_FUJI exists as a directory with >= 1 .jpg
          (ensures steady-state DCF wFileNum + 1 pairing on first live RAW shot)

  python3 -B scripts/patches/t510_session_preflight.py --self-test
      Builds temporary fixture directories ONLY inside tempfile.TemporaryDirectory
      (never touches a real card or build/) and proves every refusal rule bites.

Exit 0 iff ALL checks PASS; exit 1 on any FAIL (fail-closed).
"""
from __future__ import annotations

import ast
import hashlib
import os
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True

REPO = Path("/Users/yiweigao/Code/scratch/xhalf-research")

SIGNED_CANDIDATE_SHA = "239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0"
UNSIGNED_CANDIDATE_SHA = "2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2"
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
IMAGE_SIZE = 165795434

ROOT_FORBIDDEN_NAMES = ("FW_TEMP.DAT", "._FW_TEMP.DAT", "._FPUPDATE.DAT")

PINS: dict[str, str] = {
    "build/images/t506-raw-stage1-signed.dat": SIGNED_CANDIDATE_SHA,
    "build/images/T-469-raw-stage1-t506-candidate.dat": UNSIGNED_CANDIDATE_SHA,
    "firmware/original/2.00/FPUPDATE.DAT": STOCK_SHA,
    "scripts/patches/t443_live_wrapper.py": "93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85",
    "build/payloads/t443_slice.bin": "03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629",
    "build/payloads/t443_verify.bin": "7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada",
    "scripts/patches/t443_session_driver.py": "b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8",
    "scripts/patches/t437_session_driver.py": "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152",
    "build/payloads/t422_read_code.bin": "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2",
    "build/payloads/t424_sweep_code.bin": "468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f",
    "scripts/patches/t433_candidate_build.py": "606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd",
    "build/images/t433-resigned-stock.dat": "866dbd8d6282f62ffb2de8c33daf83035d96583f5b307ca48d6d6d30da021d92",
    "tools/h12/sidc-payload.py": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "owner_pub.pem": "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
    # Transitive runtime files read by T-443 real_run outside wrapper.pins:
    "tools/h12/sidc-write.py": "136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c",
    "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem": "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22",
    "research/captures/l1-map-complete.json": "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae",
    "build/payloads/t424_example_hdr.bin": "71ebc24a89ee16abf53b12d8a3f694fb3adb488d64a001f599c2e2adcc5d2b12",
    "build/payloads/t424_example_der.bin": "1bdfab9a657d2ef25ff540bef938b0fb78808ee5f95b611df832f4f589d570b8",
    "build/payloads/t424_example_b64.bin": "21c53cc2da50ff3fb1421a608026d76b71a286006dde0f28e8a965eadff42bdf",
    "scripts/images/flash_gate.py": "57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0",
    # T-493 USB exclusivity guard & PTP smoke + T-507 offline RAW->DNG converter:
    "scripts/patches/t489_usb_exclusivity_guard.py": "1376573ba814dd8c2d671447aeba2caa57f90011e153a4a1b3cddca8d35f0811",
    "scripts/patches/t489_ptp_smoke.py": "a4ff8fc0c15dfc2642a6d56db0eefed18a90d46b7b1ead65a21385bfe5a57ff3",
    "scripts/firmware-format/raw12_to_dng.py": "9909797d8b87d1fd4352f9254c5d96999151379061a07cdcb417622fba061e3f",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_driver_constants(driver_path: Path) -> list[tuple[str, bool, str]]:
    src = driver_path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    vals = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id in ("SESSION_APPROVED", "GO_REQUIRED"):
                    vals[t.id] = ast.literal_eval(node.value)
    return [
        (
            "driver SESSION_APPROVED is False (AST, not imported)",
            vals.get("SESSION_APPROVED") is False,
            repr(vals.get("SESSION_APPROVED")),
        ),
        (
            "driver GO_REQUIRED unchanged",
            vals.get("GO_REQUIRED") == "OWNER-GO-T443-DRYRUN",
            repr(vals.get("GO_REQUIRED")),
        ),
    ]


def check_wrapper_ast(wrapper_path: Path) -> list[tuple[str, bool, str]]:
    src = wrapper_path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    wpins = None
    has_session_approved_true = False
    calls_real_run = False
    has_cli_run_flag = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "pins" for t in node.targets
        ):
            wpins = ast.literal_eval(node.value)
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "SESSION_APPROVED" for t in node.targets
        ):
            has_session_approved_true = True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "real_run":
                calls_real_run = True
        if isinstance(node, ast.Constant) and node.value == "--run":
            has_cli_run_flag = True

    ok_pins = (
        isinstance(wpins, dict)
        and len(wpins) == 10
        and all(PINS.get(k) == v for k, v in wpins.items())
    )
    ok_call = calls_real_run and not has_session_approved_true and not has_cli_run_flag
    return [
        (
            "wrapper embedded pins dict (10 files) matches plan pins verbatim",
            ok_pins,
            f"{len(wpins) if isinstance(wpins, dict) else None} entries",
        ),
        (
            "wrapper AST invokes D.real_run without SESSION_APPROVED override or --run",
            ok_call,
            f"calls_real_run={calls_real_run} override={has_session_approved_true} cli_run={has_cli_run_flag}",
        ),
    ]


def check_pins(repo: Path = REPO) -> list[tuple[str, bool, str]]:
    results = []
    for rel, want in PINS.items():
        p = repo / rel
        if not p.is_file():
            results.append((f"pin {rel}", False, "MISSING"))
            continue
        got = sha256_file(p)
        size = p.stat().st_size
        ok = got == want
        if rel.endswith(".dat"):
            ok = ok and size == IMAGE_SIZE
        results.append((f"pin {rel} ({size} B)", ok, got))
    results.extend(check_driver_constants(repo / "scripts/patches/t443_session_driver.py"))
    pem_size = (repo / "owner_pub.pem").stat().st_size
    results.append(("owner_pub.pem length == 451 B", pem_size == 451, str(pem_size)))
    results.extend(check_wrapper_ast(repo / "scripts/patches/t443_live_wrapper.py"))
    return results


def check_card(card_root: Path, expect: str) -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    if not card_root.is_dir():
        return [("card root exists and is a directory", False, str(card_root))]
    if expect not in ("candidate", "stock"):
        return [("expect mode valid (candidate|stock)", False, expect)]
    want_img_sha = SIGNED_CANDIDATE_SHA if expect == "candidate" else STOCK_SHA

    brn_hits: list[str] = []
    fw_hits: list[str] = []
    fpu_hits: list[Path] = []
    jpg_count = 0
    walk_errors: list[str] = []

    def onerr(err: OSError) -> None:
        walk_errors.append(repr(err))

    for dirpath, dirnames, filenames in os.walk(card_root, onerror=onerr, followlinks=False):
        for d in dirnames:
            low = d.lower()
            rel = str((Path(dirpath) / d).relative_to(card_root))
            if low.endswith(".brn"):
                brn_hits.append(rel + "/ (dir)")
            if low.startswith("firmware"):
                fw_hits.append(rel + "/ (dir)")
        for fn in filenames:
            low = fn.lower()
            full = Path(dirpath) / fn
            rel = str(full.relative_to(card_root))
            if low.endswith(".brn"):
                brn_hits.append(rel)
            if low.startswith("firmware"):
                fw_hits.append(rel)
            if low.startswith("fpupdate"):
                fpu_hits.append(full)
            if low.endswith(".jpg"):
                jpg_count += 1

    results.append((
        "card full-walk had zero OS walk errors (fail-closed)",
        not walk_errors,
        f"{len(walk_errors)} errors {walk_errors[:2]}",
    ))
    results.append((
        "zero *.brn files/dirs anywhere on full filesystem walk (case-insensitive)",
        not brn_hits,
        f"{len(brn_hits)} hits {brn_hits[:5]}",
    ))
    results.append((
        "zero firmware* files/dirs anywhere on full filesystem walk (case-insensitive)",
        not fw_hits,
        f"{len(fw_hits)} hits {fw_hits[:5]}",
    ))

    root_forbidden_present = [
        name for name in ROOT_FORBIDDEN_NAMES if os.path.lexists(card_root / name)
    ]
    results.append((
        "zero FW_TEMP.DAT / ._FW_TEMP.DAT / ._FPUPDATE.DAT at card root",
        not root_forbidden_present,
        f"present={root_forbidden_present}",
    ))

    results.append((
        "exactly one FPUPDATE* file on entire card, at root /FPUPDATE.DAT",
        len(fpu_hits) == 1 and fpu_hits[0].parent == card_root and fpu_hits[0].name == "FPUPDATE.DAT",
        str([str(p.relative_to(card_root)) for p in fpu_hits]),
    ))

    root_fp = card_root / "FPUPDATE.DAT"
    if root_fp.is_file() and not root_fp.is_symlink():
        got = sha256_file(root_fp)
        sz = root_fp.stat().st_size
        results.append((f"card root FPUPDATE.DAT SHA-256 == exact {expect} hash", got == want_img_sha, got))
        results.append(("card root FPUPDATE.DAT size == 165,795,434 B", sz == IMAGE_SIZE, str(sz)))
    else:
        results.append((f"card root FPUPDATE.DAT SHA-256 == exact {expect} hash", False, "missing or symlink"))
        results.append(("card root FPUPDATE.DAT size == 165,795,434 B", False, "missing or symlink"))

    en = card_root / "EnablePTPAP.txt"
    if en.is_file() and not en.is_symlink():
        n = en.stat().st_size
        results.append((
            "card root EnablePTPAP.txt exists, regular, non-empty",
            n > 0,
            f"{n} B sha256={sha256_file(en)}",
        ))
    else:
        results.append(("card root EnablePTPAP.txt exists, regular, non-empty", False, "missing or symlink"))

    results.append((
        "at least one .jpg present on card (real_run rc=1 guard needs a JPG handle)",
        jpg_count >= 1,
        f"{jpg_count} .jpg files",
    ))

    if expect == "candidate":
        fuji_dir = card_root / "DCIM" / "100_FUJI"
        fuji_jpgs: list[str] = []
        if fuji_dir.is_dir() and not fuji_dir.is_symlink():
            for entry in fuji_dir.iterdir():
                if entry.is_file() and not entry.is_symlink() and entry.name.lower().endswith(".jpg"):
                    fuji_jpgs.append(entry.name)
        results.append((
            "DCIM/100_FUJI exists as non-symlink directory with >= 1 .jpg (steady-state DCF pairing)",
            fuji_dir.is_dir() and not fuji_dir.is_symlink() and len(fuji_jpgs) >= 1,
            f"dir={fuji_dir.is_dir() and not fuji_dir.is_symlink()} jpgs={len(fuji_jpgs)}",
        ))

    return results


def _emit(results: list[tuple[str, bool, str]]) -> int:
    n_pass = sum(1 for _, ok, _ in results if ok)
    n_fail = sum(1 for _, ok, _ in results if not ok)
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")
    print(f"SUMMARY: {n_pass} PASS, {n_fail} FAIL")
    return 0 if n_fail == 0 else 1


def self_test() -> int:
    fails = 0
    with tempfile.TemporaryDirectory() as td:
        base = Path(td) / "card"
        (base / "DCIM" / "100_FUJI").mkdir(parents=True)
        (base / "DCIM" / "100_FUJI" / "DSCF0001.JPG").write_bytes(b"\xff\xd8fake\xff\xd9")
        (base / "EnablePTPAP.txt").write_bytes(b"1\n")
        (base / "FPUPDATE.DAT").write_bytes(b"not the real image")

        def structural_ok(name_sub: str, expect: str = "candidate") -> bool:
            matches = [ok for n, ok, _ in check_card(base, expect) if name_sub in n]
            if len(matches) != 1:
                raise AssertionError(f"expected 1 check matching {name_sub!r}, got {len(matches)}")
            return matches[0]

        clean_checks = [
            "card full-walk had zero OS walk errors",
            "zero *.brn files/dirs anywhere",
            "zero firmware* files/dirs anywhere",
            "zero FW_TEMP.DAT / ._FW_TEMP.DAT / ._FPUPDATE.DAT",
            "exactly one FPUPDATE* file",
            "card root EnablePTPAP.txt exists",
            "at least one .jpg present",
            "DCIM/100_FUJI exists",
        ]
        for label in clean_checks:
            if structural_ok(label):
                print(f"PASS  self-test clean fixture passes structural: {label}")
            else:
                print(f"FAIL  self-test clean fixture fails structural: {label}")
                fails += 1

        # Verify expected check counts (10 candidate, 9 stock)
        n_cand = len(check_card(base, "candidate"))
        n_stock = len(check_card(base, "stock"))
        if n_cand == 10 and n_stock == 9:
            print(f"PASS  self-test check counts exact (candidate={n_cand}, stock={n_stock})")
        else:
            print(f"FAIL  self-test check counts unexpected (candidate={n_cand}, stock={n_stock})")
            fails += 1

        # Wrong hash must fail the hash check
        if not structural_ok("card root FPUPDATE.DAT SHA-256"):
            print("PASS  self-test wrong-hash FPUPDATE.DAT fails SHA check")
        else:
            print("FAIL  self-test wrong-hash FPUPDATE.DAT passed SHA check")
            fails += 1

        mutants = [
            ("uppercase .BRN nested", base / "DCIM" / "HIDDEN.BRN", "file", "zero *.brn"),
            ("firmware* name", base / "FIRMWARE.BAK", "file", "zero firmware*"),
            ("firmware* dir", base / "FirmwareTools", "dir", "zero firmware*"),
            (".brn dir", base / "DCIM" / "x.brn", "dir", "zero *.brn"),
            ("root FW_TEMP.DAT", base / "FW_TEMP.DAT", "file", "zero FW_TEMP.DAT"),
            ("root ._FW_TEMP.DAT", base / "._FW_TEMP.DAT", "file", "zero FW_TEMP.DAT"),
            ("root ._FPUPDATE.DAT", base / "._FPUPDATE.DAT", "file", "zero FW_TEMP.DAT"),
            ("nested fpupdate.dat.bak", base / "DCIM" / "FPUPDATE.DAT.bak", "file", "exactly one FPUPDATE*"),
            ("extra fpupdate_old.dat", base / "fpupdate_old.dat", "file", "exactly one FPUPDATE*"),
            ("empty EnablePTPAP.txt", base / "EnablePTPAP.txt", "empty", "EnablePTPAP.txt"),
        ]
        for label, target, kind, key in mutants:
            if kind == "file":
                target.write_bytes(b"x")
            elif kind == "dir":
                target.mkdir()
            elif kind == "empty":
                target.write_bytes(b"")
            if not structural_ok(key):
                print(f"PASS  self-test mutant refused: {label} -> fails '{key}'")
            else:
                print(f"FAIL  self-test mutant NOT caught: {label}")
                fails += 1
            if kind == "dir":
                target.rmdir()
            elif kind == "empty":
                target.write_bytes(b"1\n")
            else:
                target.unlink()

        # Missing DCIM/100_FUJI JPG on --expect candidate must fail even if another JPG exists elsewhere
        (base / "DCIM" / "OTHER").mkdir()
        (base / "DCIM" / "OTHER" / "DSCF0002.JPG").write_bytes(b"\xff\xd8other\xff\xd9")
        (base / "DCIM" / "100_FUJI" / "DSCF0001.JPG").unlink()
        if structural_ok("at least one .jpg present") and not structural_ok("DCIM/100_FUJI exists"):
            print("PASS  self-test empty DCIM/100_FUJI refused on --expect candidate")
        else:
            print("FAIL  self-test empty DCIM/100_FUJI not caught on --expect candidate")
            fails += 1

        (base / "DCIM" / "100_FUJI").rmdir()
        if not structural_ok("DCIM/100_FUJI exists"):
            print("PASS  self-test missing DCIM/100_FUJI dir refused on --expect candidate")
        else:
            print("FAIL  self-test missing DCIM/100_FUJI dir not caught")
            fails += 1

        (base / "DCIM" / "OTHER" / "DSCF0002.JPG").unlink()
        if not structural_ok("at least one .jpg present"):
            print("PASS  self-test missing JPEG refused (jpg check fails)")
        else:
            print("FAIL  self-test missing JPEG not caught")
            fails += 1

    pin_res = check_pins(REPO)
    if all(ok for _, ok, _ in pin_res):
        print(f"PASS  self-test live repo pins all match ({len(pin_res)} checks)")
    else:
        bad = [n for n, ok, _ in pin_res if not ok]
        print(f"FAIL  self-test live repo pins mismatch: {bad}")
        fails += 1

    print(f"SELF-TEST SUMMARY: {'PASS' if fails == 0 else 'FAIL'} ({fails} failures)")
    return 0 if fails == 0 else 1


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return self_test()
    if "--card" in argv:
        i = argv.index("--card")
        try:
            card = Path(argv[i + 1])
            j = argv.index("--expect")
            expect = argv[j + 1]
        except (IndexError, ValueError):
            print("usage: --card /Volumes/<CARD> --expect candidate|stock")
            return 2
        return _emit(check_card(card, expect))
    return _emit(check_pins(REPO))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
