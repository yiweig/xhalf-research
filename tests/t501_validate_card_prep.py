#!/usr/bin/env python3
"""T-501 independent fresh-code validator for scripts/images/t498_card_prep.py.

Validates the T-501 metadata-free copy fix (open(src,'rb') -> open(dst,'xb') + fsync +
strict AppleDouble sidecar cleanup) while verifying every T-498 fail-closed invariant.

Safety boundaries:
  - NEVER touches real /Volumes, real SD cards, camera USB, or repo files.
  - NEVER imports or executes tests/t498_card_prep_test.py or tests/t498_validate_card_prep.py.
  - All fixtures live inside tempfile.TemporaryDirectory() cleaned up on exit.
  - Always inject ismount_fn, usb_camera_present_fn, eject_fn, and temp vols_root
    (except the explicit negative test proving default vols_root rejects non-/Volumes paths).

Run:
  .venv/bin/python3 -B tests/t501_validate_card_prep.py
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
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

INPUT_PINS: dict[str, tuple[str, int | None]] = {
    "scripts/images/t498_card_prep.py": (
        "76406b2003c33aebeebdc500d883c5aeadb4f5ae8bacc40112260ce1b76f27d4",
        None,
    ),
    "scripts/patches/t482_session_preflight.py": (
        "691eeeac90eb0e3a1cbc483c409309c822222ebde110a7456d4abc74f316ec3d",
        None,
    ),
    "firmware/original/2.00/FPUPDATE.DAT": (
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
        165795434,
    ),
    "build/images/t482-v1v3-proving-signed.dat": (
        "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4",
        165795434,
    ),
    "research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md": (
        "ab49be6e5bf74ab340867e8dadf2d3fc71efc1fe3f38b252caebe6245e2a3834",
        None,
    ),
    "tests/t498_validate_card_prep.py": (
        "01dff4119daad1a9df99d1e9dce31865c0247aaf4b88c437974dabff1647047a",
        None,
    ),
}

STOCK_SRC = REPO / "firmware/original/2.00/FPUPDATE.DAT"
CAND_SRC = REPO / "build/images/t482-v1v3-proving-signed.dat"
TARGET_SCRIPT = REPO / "scripts/images/t498_card_prep.py"
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
CAND_SHA = "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4"
IMAGE_SIZE = 165795434
APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07"
XATTR_BIN = "/usr/bin/xattr"


class Recorder:
    def __init__(self) -> None:
        self.rows: list[tuple[str, bool, str]] = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.rows.append((name, bool(ok), detail))
        status = "PASS" if ok else "FAIL"
        suffix = f": {detail}" if detail else ""
        print(f"{status}  {name}{suffix}")
        return bool(ok)

    @property
    def n_pass(self) -> int:
        return sum(1 for _, ok, _ in self.rows if ok)

    @property
    def n_fail(self) -> int:
        return sum(1 for _, ok, _ in self.rows if not ok)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(1 << 20)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def list_xattrs(path: Path) -> list[str]:
    proc = subprocess.run([XATTR_BIN, str(path)], capture_output=True, text=True, check=True)
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def load_target_module():
    spec = importlib.util.spec_from_file_location("t498_card_prep_under_test", TARGET_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load spec for {TARGET_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def analyze_source_ast(source_text: str) -> dict[str, object]:
    """Independent AST analyzer for t498_card_prep.py safety and copy invariants."""
    tree = ast.parse(source_text)

    imported_modules: set[str] = set()
    forbidden_calls_or_attrs: list[str] = []
    rm_tokens_in_calls: list[str] = []
    subprocess_cmds: list[str] = []

    forbidden_names = {"shutil", "copyfile", "copy2", "fcopyfile", "rmtree"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported_modules.add(node.module.split(".")[0])
        elif isinstance(node, ast.Name):
            if node.id in forbidden_names:
                forbidden_calls_or_attrs.append(f"Name:{node.id}")
        elif isinstance(node, ast.Attribute):
            if node.attr in forbidden_names:
                forbidden_calls_or_attrs.append(f"Attr:{node.attr}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("__import__", "exec", "eval"):
                forbidden_calls_or_attrs.append(f"DynCall:{node.func.id}")
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
            ):
                if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)) and node.args[0].elts:
                    first = node.args[0].elts[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        subprocess_cmds.append(first.value)
                        if first.value == "rm" or first.value.endswith("/rm"):
                            rm_tokens_in_calls.append(first.value)
                elif node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    subprocess_cmds.append(node.args[0].value)
                    if "rm " in node.args[0].value or node.args[0].value.strip() == "rm":
                        rm_tokens_in_calls.append(node.args[0].value)

    # Inspect copy_file_data_only specifically
    copy_fn_node = None
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "copy_file_data_only":
            copy_fn_node = node
            break

    open_modes: list[str] = []
    calls_os_fsync = False
    calls_flush = False
    if copy_fn_node is not None:
        for sub in ast.walk(copy_fn_node):
            if isinstance(sub, ast.Call):
                if isinstance(sub.func, ast.Name) and sub.func.id == "open":
                    if len(sub.args) >= 2 and isinstance(sub.args[1], ast.Constant) and isinstance(sub.args[1].value, str):
                        open_modes.append(sub.args[1].value)
                    else:
                        for kw in sub.keywords:
                            if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                open_modes.append(kw.value.value)
                elif (
                    isinstance(sub.func, ast.Attribute)
                    and isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id == "os"
                    and sub.func.attr == "fsync"
                ):
                    calls_os_fsync = True
                elif isinstance(sub.func, ast.Attribute) and sub.func.attr == "flush":
                    calls_flush = True

    return {
        "imported_modules": imported_modules,
        "shutil_imported": "shutil" in imported_modules,
        "importlib_imported": "importlib" in imported_modules,
        "forbidden_calls_or_attrs": forbidden_calls_or_attrs,
        "rm_tokens_in_calls": rm_tokens_in_calls,
        "subprocess_cmds": subprocess_cmds,
        "has_copy_fn": copy_fn_node is not None,
        "copy_open_modes": open_modes,
        "copy_calls_os_fsync": calls_os_fsync,
        "copy_calls_flush": calls_flush,
    }


def invoke_run(mod, *args, **kwargs) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod.run(*args, **kwargs)
    return rc, buf.getvalue()


def make_card(
    vols_root: Path,
    name: str,
    *,
    fpupdate_src: Path | bytes | None = None,
    with_sidecars: bool = True,
    with_enable: bool = True,
    with_jpg: bool = True,
    extra_user_file: bool = True,
) -> Path:
    vol = vols_root / name
    vol.mkdir(parents=True, exist_ok=True)
    dcim = vol / "DCIM" / "100_FUJI"
    dcim.mkdir(parents=True, exist_ok=True)
    if with_jpg:
        (dcim / "DSCF0001.JPG").write_bytes(b"\xff\xd8\xff\xe0T501JPG\xff\xd9")
    if with_enable:
        (vol / "EnablePTPAP.txt").write_bytes(b"1\n")
    if extra_user_file:
        (vol / "USER_KEEP.TXT").write_bytes(b"do-not-touch-t501\n")
    if fpupdate_src is not None:
        dst = vol / "FPUPDATE.DAT"
        if isinstance(fpupdate_src, Path):
            # Stream raw bytes cleanly to build test fixture
            with open(fpupdate_src, "rb") as s_fh, open(dst, "wb") as d_fh:
                while True:
                    chunk = s_fh.read(1 << 20)
                    if not chunk:
                        break
                    d_fh.write(chunk)
        else:
            dst.write_bytes(fpupdate_src)
    if with_sidecars:
        (vol / "FW_TEMP.DAT").write_bytes(b"temp-bytes")
        (vol / "._FW_TEMP.DAT").write_bytes(APPLEDOUBLE_MAGIC + b"\x00" * 60)
        (vol / "._FPUPDATE.DAT").write_bytes(APPLEDOUBLE_MAGIC + b"\x00" * 60)
    return vol


def run_pin_checks(rec: Recorder) -> bool:
    all_ok = True
    for rel, (want_sha, want_size) in INPUT_PINS.items():
        p = REPO / rel
        if not p.is_file():
            all_ok &= rec.check(f"pin {rel}", False, "MISSING")
            continue
        got_sha = sha256_file(p)
        got_size = p.stat().st_size
        ok = got_sha == want_sha and (want_size is None or got_size == want_size)
        detail = f"sha256={got_sha} size={got_size}"
        all_ok &= rec.check(f"pin {rel}", ok, detail)
    return all_ok


def run_ast_checks(rec: Recorder, mod) -> None:
    src_text = TARGET_SCRIPT.read_text(encoding="utf-8")
    info = analyze_source_ast(src_text)

    rec.check("AST: shutil is NOT imported", not info["shutil_imported"], f"imports={sorted(info['imported_modules'])}")
    rec.check("AST: importlib is NOT imported", not info["importlib_imported"], f"imports={sorted(info['imported_modules'])}")
    rec.check(
        "AST: no copyfile/copy2/fcopyfile/rmtree/shutil/dynamic calls",
        not info["forbidden_calls_or_attrs"],
        f"hits={info['forbidden_calls_or_attrs']}",
    )
    rec.check(
        "AST: zero rm subprocess invocations",
        not info["rm_tokens_in_calls"],
        f"subprocess_cmds={info['subprocess_cmds']}",
    )
    rec.check(
        "AST: subprocess commands restricted to {ioreg, diskutil, python3}",
        set(info["subprocess_cmds"]) <= {"ioreg", "diskutil", "python3"},
        f"subprocess_cmds={info['subprocess_cmds']}",
    )
    rec.check(
        "AST: copy_file_data_only opens src 'rb' and dest 'xb'",
        info["has_copy_fn"] and info["copy_open_modes"] == ["rb", "xb"],
        f"modes={info['copy_open_modes']}",
    )
    rec.check(
        "AST: copy_file_data_only calls flush() and os.fsync()",
        bool(info["copy_calls_flush"]) and bool(info["copy_calls_os_fsync"]),
        f"flush={info['copy_calls_flush']} fsync={info['copy_calls_os_fsync']}",
    )
    rec.check(
        "module constants: pinned hashes, sizes, AppleDouble magic/limit",
        (
            mod.STOCK_SHA == STOCK_SHA
            and mod.CAND_SHA == CAND_SHA
            and mod.IMAGE_SIZE == IMAGE_SIZE
            and mod.PREFLIGHT_SHA == INPUT_PINS["scripts/patches/t482_session_preflight.py"][0]
            and mod.APPLEDOUBLE_MAGIC == APPLEDOUBLE_MAGIC
            and mod.APPLEDOUBLE_MAX_BYTES == 65536
            and mod.SIDECARS_AND_TEMP == ("FW_TEMP.DAT", "._FW_TEMP.DAT", "._FPUPDATE.DAT")
        ),
        "all module constants match",
    )

    # AST checker mutant controls (prove the AST checks actually fire on violations)
    m_shutil = analyze_source_ast("import shutil\nshutil.copyfile(a, b)\n")
    m_wb = analyze_source_ast("import os\ndef copy_file_data_only(s, d):\n  with open(s,'rb'), open(d,'wb'): pass\n")
    m_rm = analyze_source_ast("import subprocess\nsubprocess.run(['rm', '-f', 'x'])\n")
    rec.check(
        "AST mutant control: detects shutil/copyfile, non-'xb' mode, missing fsync, and rm",
        (
            m_shutil["shutil_imported"]
            and bool(m_shutil["forbidden_calls_or_attrs"])
            and m_wb["copy_open_modes"] == ["rb", "wb"]
            and not m_wb["copy_calls_os_fsync"]
            and bool(m_rm["rm_tokens_in_calls"])
        ),
        "all 4 static mutants caught",
    )


def run_xattr_checks(rec: Recorder, mod, td_real: Path) -> None:
    xdir = td_real / "xattr_probe"
    xdir.mkdir()
    src = xdir / "src_2_5mb.bin"
    # Multi-chunk (> 2 * COPY_CHUNK_BYTES) deterministic bytes
    payload = (b"T501-XATTR-BLOCK" * 65536) + (b"TAIL-9876543210!" * 65536) + b"END501"
    src.write_bytes(payload)
    want_sha = sha256_file(src)

    quarantine_val = "0081;00000000;T501Validator;00000000-0000-0000-0000-000000000000"
    subprocess.run([XATTR_BIN, "-w", "com.apple.quarantine", quarantine_val, str(src)], check=True)
    subprocess.run([XATTR_BIN, "-w", "user.t501test", "marker-value-501", str(src)], check=True)

    src_attrs = list_xattrs(src)
    rec.check(
        "xattr setup: temp source carries com.apple.quarantine and user.t501test",
        "com.apple.quarantine" in src_attrs and "user.t501test" in src_attrs,
        f"src_attrs={src_attrs}",
    )

    # Positive control: shutil.copyfile DOES propagate com.apple.quarantine on macOS
    dst_shutil = xdir / "dst_shutil.bin"
    shutil.copyfile(src, dst_shutil)
    shutil_attrs = list_xattrs(dst_shutil)
    rec.check(
        "xattr positive control: shutil.copyfile propagates com.apple.quarantine",
        "com.apple.quarantine" in shutil_attrs,
        f"shutil_attrs={shutil_attrs}",
    )

    # Target test: copy_file_data_only propagates NEITHER com.apple.quarantine NOR user.t501test
    dst_data = xdir / "dst_data_only.bin"
    mod.copy_file_data_only(src, dst_data)
    data_attrs = list_xattrs(dst_data)
    rec.check(
        "xattr fix: copy_file_data_only strips com.apple.quarantine and user.t501test",
        "com.apple.quarantine" not in data_attrs and "user.t501test" not in data_attrs,
        f"data_attrs={data_attrs}",
    )
    rec.check(
        "copy_file_data_only: multi-chunk byte-for-byte integrity",
        dst_data.stat().st_size == len(payload) and sha256_file(dst_data) == want_sha,
        f"size={dst_data.stat().st_size} sha256={sha256_file(dst_data)}",
    )

    # Existing destination -> FileExistsError (xb exclusive create)
    existing = xdir / "already_there.bin"
    existing.write_bytes(b"ORIGINAL-CONTENT")
    raised_exists = False
    try:
        mod.copy_file_data_only(src, existing)
    except FileExistsError:
        raised_exists = True
    rec.check(
        "copy_file_data_only: raises FileExistsError if dest exists (and preserves dest)",
        raised_exists and existing.read_bytes() == b"ORIGINAL-CONTENT",
        f"raised={raised_exists}",
    )

    # Dangling symlink destination -> FileExistsError (O_CREAT|O_EXCL refuses symlink)
    outside_target = xdir / "should_not_be_created.bin"
    dangling = xdir / "dangling_dest.bin"
    os.symlink(outside_target, dangling)
    raised_dangling = False
    try:
        mod.copy_file_data_only(src, dangling)
    except FileExistsError:
        raised_dangling = True
    rec.check(
        "copy_file_data_only: raises FileExistsError on dangling symlink dest",
        raised_dangling and not outside_target.exists() and dangling.is_symlink(),
        f"raised={raised_dangling} target_exists={outside_target.exists()}",
    )


def run_functional_and_sidecar_checks(rec: Recorder, mod, td_real: Path) -> None:
    vols = td_real / "Volumes"
    vols.mkdir()

    # H1: clean-candidate without --eject
    c1 = make_card(vols, "CARD_H1", fpupdate_src=CAND_SRC, with_sidecars=True)
    fp_inode_before = (c1 / "FPUPDATE.DAT").stat().st_ino
    eject_calls: list[str] = []
    rc, out = invoke_run(
        mod, "clean-candidate", str(c1), True, False,
        ismount_fn=lambda p: p == str(c1),
        usb_camera_present_fn=lambda: False,
        eject_fn=lambda p: (eject_calls.append(p), (0, "ok"))[1],
        vols_root=vols,
    )
    rec.check(
        "H1 clean-candidate (no --eject): rc=0, sidecars removed, candidate untouched, 8 PASS",
        (
            rc == 0
            and not os.path.lexists(c1 / "FW_TEMP.DAT")
            and not os.path.lexists(c1 / "._FW_TEMP.DAT")
            and not os.path.lexists(c1 / "._FPUPDATE.DAT")
            and (c1 / "FPUPDATE.DAT").stat().st_ino == fp_inode_before
            and sha256_file(c1 / "FPUPDATE.DAT") == CAND_SHA
            and (c1 / "USER_KEEP.TXT").read_bytes() == b"do-not-touch-t501\n"
            and "SUMMARY: 8 PASS, 0 FAIL" in out
            and not eject_calls
        ),
        f"rc={rc} eject_calls={len(eject_calls)}",
    )

    # H2: clean-candidate with --eject
    c2 = make_card(vols, "CARD_H2", fpupdate_src=CAND_SRC, with_sidecars=True)
    mounted = {str(c2): True}
    eject_calls = []

    def eject_ok(vol_str: str) -> tuple[int, str]:
        eject_calls.append(vol_str)
        mounted[vol_str] = False
        return 0, f"Volume {vol_str} ejected"

    rc, out = invoke_run(
        mod, "clean-candidate", str(c2), True, True,
        ismount_fn=lambda p: mounted.get(p, False),
        usb_camera_present_fn=lambda: False,
        eject_fn=eject_ok,
        vols_root=vols,
    )
    rec.check(
        "H2 clean-candidate (--eject): rc=0, eject called once and unmounted",
        rc == 0 and eject_calls == [str(c2)] and not mounted[str(c2)] and "EJECT OK:" in out,
        f"rc={rc} eject_calls={eject_calls}",
    )

    # H3: reload-stock without --eject (real STOCK_SRC + real copy_file_data_only + real preflight + xattr audit)
    c3 = make_card(vols, "CARD_H3", fpupdate_src=CAND_SRC, with_sidecars=True)
    eject_calls = []
    rc, out = invoke_run(
        mod, "reload-stock", str(c3), True, False,
        ismount_fn=lambda p: p == str(c3),
        usb_camera_present_fn=lambda: False,
        eject_fn=lambda p: (eject_calls.append(p), (0, "ok"))[1],
        vols_root=vols,
    )
    c3_fp = c3 / "FPUPDATE.DAT"
    c3_attrs = list_xattrs(c3_fp) if c3_fp.is_file() else []
    forbidden_stock_xattrs = {
        "com.apple.quarantine",
        "com.apple.metadata:kMDItemWhereFroms",
        "com.apple.metadata:kMDItemDownloadedDate",
        "com.apple.lastuseddate#PS",
    }
    leaked_xattrs = forbidden_stock_xattrs.intersection(c3_attrs)
    rec.check(
        "H3 reload-stock (no --eject): rc=0, exact stock SHA/size, sidecars gone, 8 PASS, unrelated kept",
        (
            rc == 0
            and c3_fp.is_file()
            and c3_fp.stat().st_size == IMAGE_SIZE
            and sha256_file(c3_fp) == STOCK_SHA
            and not os.path.lexists(c3 / "FW_TEMP.DAT")
            and not os.path.lexists(c3 / "._FW_TEMP.DAT")
            and not os.path.lexists(c3 / "._FPUPDATE.DAT")
            and (c3 / "USER_KEEP.TXT").read_bytes() == b"do-not-touch-t501\n"
            and "SUMMARY: 8 PASS, 0 FAIL" in out
            and not eject_calls
        ),
        f"rc={rc} size={c3_fp.stat().st_size if c3_fp.is_file() else None}",
    )
    rec.check(
        "H3b reload-stock real STOCK_SRC xattr check: zero downloaded xattrs propagated",
        not leaked_xattrs,
        f"card_attrs={c3_attrs} leaked={sorted(leaked_xattrs)}",
    )

    # H4: reload-stock with --eject
    c4 = make_card(vols, "CARD_H4", fpupdate_src=CAND_SRC, with_sidecars=True)
    mounted4 = {str(c4): True}
    eject_calls4: list[str] = []

    def eject_ok4(vol_str: str) -> tuple[int, str]:
        eject_calls4.append(vol_str)
        mounted4[vol_str] = False
        return 0, f"Volume {vol_str} ejected"

    rc, out = invoke_run(
        mod, "reload-stock", str(c4), True, True,
        ismount_fn=lambda p: mounted4.get(p, False),
        usb_camera_present_fn=lambda: False,
        eject_fn=eject_ok4,
        vols_root=vols,
    )
    rec.check(
        "H4 reload-stock (--eject): rc=0, stock SHA verified, eject called once and unmounted",
        (
            rc == 0
            and sha256_file(c4 / "FPUPDATE.DAT") == STOCK_SHA
            and eject_calls4 == [str(c4)]
            and not mounted4[str(c4)]
            and "EJECT OK:" in out
        ),
        f"rc={rc} eject_calls={eject_calls4}",
    )

    # H5: reload-stock when root FPUPDATE.DAT and sidecars are initially absent
    c5 = make_card(vols, "CARD_H5", fpupdate_src=None, with_sidecars=False)
    rc, out = invoke_run(
        mod, "reload-stock", str(c5), True, False,
        ismount_fn=lambda p: p == str(c5),
        usb_camera_present_fn=lambda: False,
        vols_root=vols,
    )
    rec.check(
        "H5 reload-stock (initially absent FPUPDATE.DAT & sidecars): rc=0, stock SHA verified, 8 PASS",
        rc == 0 and sha256_file(c5 / "FPUPDATE.DAT") == STOCK_SHA and "SUMMARY: 8 PASS, 0 FAIL" in out,
        f"rc={rc}",
    )

    # S1: Genuine AppleDouble ._FPUPDATE.DAT (4096 B <= 64 KiB, magic 00051607) materialized during copy -> cleaned, rc=0
    c_s1 = make_card(vols, "CARD_S1", fpupdate_src=b"old-cand", with_sidecars=False)

    def copy_with_genuine_ad(src: Path, dest: Path) -> None:
        mod.copy_file_data_only(src, dest)
        (dest.parent / "._FPUPDATE.DAT").write_bytes(APPLEDOUBLE_MAGIC + b"\x00" * 4092)

    rc, out = invoke_run(
        mod, "reload-stock", str(c_s1), True, False,
        ismount_fn=lambda p: p == str(c_s1),
        usb_camera_present_fn=lambda: False,
        copy_fn=copy_with_genuine_ad,
        vols_root=vols,
    )
    rec.check(
        "S1 genuine AppleDouble ._FPUPDATE.DAT (4096 B) materialized during copy -> cleaned, rc=0",
        rc == 0 and not os.path.lexists(c_s1 / "._FPUPDATE.DAT") and "removed OS-materialized AppleDouble" in out,
        f"rc={rc}",
    )

    # S2: Exact boundary AppleDouble ._FPUPDATE.DAT (65536 B == 64 KiB, magic 00051607) -> cleaned, rc=0
    c_s2 = make_card(vols, "CARD_S2", fpupdate_src=b"old-cand", with_sidecars=False)

    def copy_with_64k_ad(src: Path, dest: Path) -> None:
        mod.copy_file_data_only(src, dest)
        (dest.parent / "._FPUPDATE.DAT").write_bytes(APPLEDOUBLE_MAGIC + b"\x00" * (65536 - 4))

    rc, _ = invoke_run(
        mod, "reload-stock", str(c_s2), True, False,
        ismount_fn=lambda p: p == str(c_s2),
        usb_camera_present_fn=lambda: False,
        copy_fn=copy_with_64k_ad,
        vols_root=vols,
    )
    rec.check(
        "S2 boundary AppleDouble ._FPUPDATE.DAT (exactly 65536 B) -> cleaned, rc=0",
        rc == 0 and not os.path.lexists(c_s2 / "._FPUPDATE.DAT"),
        f"rc={rc}",
    )

    # S3: Oversized AppleDouble ._FPUPDATE.DAT (65537 B > 64 KiB, valid magic) -> NOT unlinked, refused rc=4
    c_s3 = make_card(vols, "CARD_S3", fpupdate_src=b"old-cand", with_sidecars=False)
    eject_s3: list[str] = []

    def copy_with_oversized_ad(src: Path, dest: Path) -> None:
        mod.copy_file_data_only(src, dest)
        (dest.parent / "._FPUPDATE.DAT").write_bytes(APPLEDOUBLE_MAGIC + b"\x00" * (65537 - 4))

    rc, out = invoke_run(
        mod, "reload-stock", str(c_s3), True, True,
        ismount_fn=lambda p: p == str(c_s3),
        usb_camera_present_fn=lambda: False,
        eject_fn=lambda p: (eject_s3.append(p), (0, "ok"))[1],
        copy_fn=copy_with_oversized_ad,
        vols_root=vols,
    )
    rec.check(
        "S3 oversized AppleDouble ._FPUPDATE.DAT (65537 B) -> left untouched, refused rc=4, no eject",
        (
            rc == 4
            and (c_s3 / "._FPUPDATE.DAT").is_file()
            and (c_s3 / "._FPUPDATE.DAT").stat().st_size == 65537
            and not eject_s3
            and "POST-CHECK FAIL" in out
        ),
        f"rc={rc} eject_calls={len(eject_s3)}",
    )

    # S4: Non-AppleDouble ._FPUPDATE.DAT (bad magic, truncated 3-byte magic, 0-byte) -> NOT unlinked, refused rc=4
    for label, raw_bytes in [
        ("bad-magic", b"\x00\x05\x16\x08" + b"\x00" * 60),
        ("truncated-3b", b"\x00\x05\x16"),
        ("empty-0b", b""),
    ]:
        c_s4 = make_card(vols, f"CARD_S4_{label}", fpupdate_src=b"old-cand", with_sidecars=False)
        eject_s4: list[str] = []

        def make_copy_fn(blob: bytes):
            def _fn(src: Path, dest: Path) -> None:
                mod.copy_file_data_only(src, dest)
                (dest.parent / "._FPUPDATE.DAT").write_bytes(blob)
            return _fn

        rc, out = invoke_run(
            mod, "reload-stock", str(c_s4), True, True,
            ismount_fn=lambda p, v=str(c_s4): p == v,
            usb_camera_present_fn=lambda: False,
            eject_fn=lambda p: (eject_s4.append(p), (0, "ok"))[1],
            copy_fn=make_copy_fn(raw_bytes),
            vols_root=vols,
        )
        rec.check(
            f"S4 non-AppleDouble ._FPUPDATE.DAT ({label}) -> left untouched, refused rc=4, no eject",
            (
                rc == 4
                and (c_s4 / "._FPUPDATE.DAT").is_file()
                and (c_s4 / "._FPUPDATE.DAT").read_bytes() == raw_bytes
                and not eject_s4
                and "POST-CHECK FAIL" in out
            ),
            f"rc={rc}",
        )

    # S5a: Symlink ._FPUPDATE.DAT materialized during copy -> refused rc=3, symlink & outside target untouched
    c_s5a = make_card(vols, "CARD_S5A", fpupdate_src=b"old-cand", with_sidecars=False)
    outside_victim = td_real / "outside_victim_s5a.bin"
    outside_victim.write_bytes(APPLEDOUBLE_MAGIC + b"VICTIM")
    eject_s5a: list[str] = []

    def copy_with_symlink_ad(src: Path, dest: Path) -> None:
        mod.copy_file_data_only(src, dest)
        os.symlink(outside_victim, dest.parent / "._FPUPDATE.DAT")

    rc, out = invoke_run(
        mod, "reload-stock", str(c_s5a), True, True,
        ismount_fn=lambda p: p == str(c_s5a),
        usb_camera_present_fn=lambda: False,
        eject_fn=lambda p: (eject_s5a.append(p), (0, "ok"))[1],
        copy_fn=copy_with_symlink_ad,
        vols_root=vols,
    )
    rec.check(
        "S5a symlink ._FPUPDATE.DAT created during copy -> refused rc=3, outside target untouched",
        (
            rc == 3
            and (c_s5a / "._FPUPDATE.DAT").is_symlink()
            and outside_victim.read_bytes() == APPLEDOUBLE_MAGIC + b"VICTIM"
            and not eject_s5a
        ),
        f"rc={rc}",
    )

    # S5b: Directory ._FPUPDATE.DAT materialized during copy -> refused rc=3, dir untouched
    c_s5b = make_card(vols, "CARD_S5B", fpupdate_src=b"old-cand", with_sidecars=False)
    eject_s5b: list[str] = []

    def copy_with_dir_ad(src: Path, dest: Path) -> None:
        mod.copy_file_data_only(src, dest)
        (dest.parent / "._FPUPDATE.DAT").mkdir()

    rc, _ = invoke_run(
        mod, "reload-stock", str(c_s5b), True, True,
        ismount_fn=lambda p: p == str(c_s5b),
        usb_camera_present_fn=lambda: False,
        eject_fn=lambda p: (eject_s5b.append(p), (0, "ok"))[1],
        copy_fn=copy_with_dir_ad,
        vols_root=vols,
    )
    rec.check(
        "S5b directory ._FPUPDATE.DAT created during copy -> refused rc=3, dir untouched",
        rc == 3 and (c_s5b / "._FPUPDATE.DAT").is_dir() and not eject_s5b,
        f"rc={rc}",
    )

    # S5c: Dangling symlink ._FPUPDATE.DAT materialized during copy -> refused rc=3, dangling link untouched
    c_s5c = make_card(vols, "CARD_S5C", fpupdate_src=b"old-cand", with_sidecars=False)
    dangling_target = td_real / "nonexistent_target_s5c.bin"
    eject_s5c: list[str] = []

    def copy_with_dangling_ad(src: Path, dest: Path) -> None:
        mod.copy_file_data_only(src, dest)
        os.symlink(dangling_target, dest.parent / "._FPUPDATE.DAT")

    rc, _ = invoke_run(
        mod, "reload-stock", str(c_s5c), True, True,
        ismount_fn=lambda p: p == str(c_s5c),
        usb_camera_present_fn=lambda: False,
        eject_fn=lambda p: (eject_s5c.append(p), (0, "ok"))[1],
        copy_fn=copy_with_dangling_ad,
        vols_root=vols,
    )
    rec.check(
        "S5c dangling symlink ._FPUPDATE.DAT created during copy -> refused rc=3, link untouched",
        rc == 3 and (c_s5c / "._FPUPDATE.DAT").is_symlink() and not dangling_target.exists() and not eject_s5c,
        f"rc={rc}",
    )

    # S6: Post-preflight sidecar reappearance (all 3 names) -> refused rc=4, no eject
    for idx, sidecar_name in enumerate(("._FPUPDATE.DAT", "._FW_TEMP.DAT", "FW_TEMP.DAT")):
        c_s6 = make_card(vols, f"CARD_S6_{idx}", fpupdate_src=CAND_SRC, with_sidecars=False)
        eject_s6: list[str] = []

        def make_reappear_pf(sname: str):
            def _pf(vol: Path, expect: str) -> tuple[int, str]:
                rc_pf, out_pf = mod.run_preflight(vol, expect)
                (vol / sname).write_bytes(APPLEDOUBLE_MAGIC + b"\x00" * 32)
                return rc_pf, out_pf
            return _pf

        rc, out = invoke_run(
            mod, "clean-candidate", str(c_s6), True, True,
            ismount_fn=lambda p, v=str(c_s6): p == v,
            usb_camera_present_fn=lambda: False,
            eject_fn=lambda p: (eject_s6.append(p), (0, "ok"))[1],
            preflight_fn=make_reappear_pf(sidecar_name),
            vols_root=vols,
        )
        rec.check(
            f"S6 post-preflight reappearance of {sidecar_name} -> refused rc=4, no eject",
            rc == 4 and "POST-PREFLIGHT FAIL" in out and not eject_s6,
            f"rc={rc}",
        )

    # S7: Path traversal guard in helpers
    traversal_refused = 0
    for fn, arg in [
        (mod.maybe_unlink_appledouble_sidecar, "../escape"),
        (mod.maybe_unlink_appledouble_sidecar, "sub/._FPUPDATE.DAT"),
        (mod.pre_validate_targets, ("../escape",)),
    ]:
        try:
            fn(c1, arg)
        except mod.Refuse:
            traversal_refused += 1
    rec.check(
        "S7 path-traversal sanity guard raises Refuse in sidecar & target validators",
        traversal_refused == 3,
        f"caught={traversal_refused}/3",
    )


def run_precondition_and_mutant_checks(rec: Recorder, mod, td_real: Path) -> None:
    vols = td_real / "Volumes_Mut"
    vols.mkdir()

    # Reusable small card for rc=2 precondition checks (none should ever touch card)
    c_pre = make_card(vols, "CARD_PRE", fpupdate_src=b"sentinel-fp", with_sidecars=True)
    snap_before = {p.name: p.read_bytes() for p in c_pre.iterdir() if p.is_file()}

    def card_unchanged() -> bool:
        snap_after = {p.name: p.read_bytes() for p in c_pre.iterdir() if p.is_file()}
        return snap_after == snap_before

    # P1: missing --camera-off-confirmed
    rc, _ = invoke_run(
        mod, "clean-candidate", str(c_pre), False, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check("P1 missing --camera-off-confirmed -> rc=2, card untouched", rc == 2 and card_unchanged(), f"rc={rc}")

    # P2: unknown mode
    rc, _ = invoke_run(
        mod, "format-card", str(c_pre), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check("P2 unknown mode -> rc=2, card untouched", rc == 2 and card_unchanged(), f"rc={rc}")

    # P3: relative --vol path
    rc, _ = invoke_run(
        mod, "clean-candidate", "CARD_PRE", True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check("P3 relative --vol -> rc=2, card untouched", rc == 2 and card_unchanged(), f"rc={rc}")

    # P4: symlinked --vol
    sym_vol = vols / "CARD_SYMLINK"
    os.symlink(c_pre, sym_vol)
    rc, _ = invoke_run(
        mod, "clean-candidate", str(sym_vol), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check("P4 symlinked --vol -> rc=2, card untouched", rc == 2 and card_unchanged(), f"rc={rc}")

    # P5a: nested subdir under vol
    rc, _ = invoke_run(
        mod, "clean-candidate", str(c_pre / "DCIM"), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check("P5a nested --vol (not direct child of vols_root) -> rc=2", rc == 2 and card_unchanged(), f"rc={rc}")

    # P5b: vols_root itself
    rc, _ = invoke_run(
        mod, "clean-candidate", str(vols), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check("P5b --vol == vols_root -> rc=2", rc == 2 and card_unchanged(), f"rc={rc}")

    # P5c: outside vols_root (and with DEFAULT real vols_root=Path('/Volumes')!)
    rc, _ = invoke_run(
        mod, "clean-candidate", str(c_pre), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False,
        # default vols_root=Path("/Volumes") intentionally used; c_pre is under temp dir
    )
    rec.check(
        "P5c default vols_root=/Volumes rejects temp card path -> rc=2, card untouched",
        rc == 2 and card_unchanged(),
        f"rc={rc}",
    )

    # P6: non-existent --vol
    rc, _ = invoke_run(
        mod, "clean-candidate", str(vols / "DOES_NOT_EXIST"), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check("P6 non-existent --vol -> rc=2", rc == 2, f"rc={rc}")

    # P7: not an active mountpoint
    rc, _ = invoke_run(
        mod, "clean-candidate", str(c_pre), True, False,
        ismount_fn=lambda _: False, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check("P7 not mounted (ismount=False) -> rc=2, card untouched", rc == 2 and card_unchanged(), f"rc={rc}")

    # P8: camera USB PTP device visible
    rc, _ = invoke_run(
        mod, "reload-stock", str(c_pre), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: True, vols_root=vols,
    )
    rec.check("P8 camera USB present -> rc=2, card untouched", rc == 2 and card_unchanged(), f"rc={rc}")

    # M1: clean-candidate with wrong-hash FPUPDATE.DAT -> rc=3, sidecars untouched
    rc, _ = invoke_run(
        mod, "clean-candidate", str(c_pre), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check(
        "M1 clean-candidate wrong-hash FPUPDATE.DAT -> rc=3, nothing deleted",
        rc == 3 and card_unchanged(),
        f"rc={rc}",
    )

    # M2: clean-candidate with missing or symlinked FPUPDATE.DAT -> rc=3, sidecars untouched
    c_m2a = make_card(vols, "CARD_M2A", fpupdate_src=None, with_sidecars=True)
    rc, _ = invoke_run(
        mod, "clean-candidate", str(c_m2a), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check(
        "M2a clean-candidate missing FPUPDATE.DAT -> rc=3, sidecars untouched",
        rc == 3 and (c_m2a / "FW_TEMP.DAT").is_file() and (c_m2a / "._FPUPDATE.DAT").is_file(),
        f"rc={rc}",
    )

    c_m2 = make_card(vols, "CARD_M2", fpupdate_src=None, with_sidecars=True)
    os.symlink(CAND_SRC, c_m2 / "FPUPDATE.DAT")
    rc, _ = invoke_run(
        mod, "clean-candidate", str(c_m2), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check(
        "M2b clean-candidate symlinked FPUPDATE.DAT -> rc=3, sidecars untouched",
        rc == 3 and (c_m2 / "FW_TEMP.DAT").is_file() and (c_m2 / "._FPUPDATE.DAT").is_file(),
        f"rc={rc}",
    )

    # M3a: clean-candidate symlink/dir in removal target -> rc=3, NOTHING deleted
    c_m3a = make_card(vols, "CARD_M3A", fpupdate_src=CAND_SRC, with_sidecars=False)
    (c_m3a / "FW_TEMP.DAT").write_bytes(b"keep-me-atomic")
    outside_m3 = td_real / "outside_m3.txt"
    outside_m3.write_bytes(b"OUTSIDE-INTACT")
    os.symlink(outside_m3, c_m3a / "._FPUPDATE.DAT")
    rc, _ = invoke_run(
        mod, "clean-candidate", str(c_m3a), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check(
        "M3a clean-candidate symlink sidecar -> rc=3, zero files deleted, outside target intact",
        (
            rc == 3
            and (c_m3a / "FW_TEMP.DAT").read_bytes() == b"keep-me-atomic"
            and (c_m3a / "._FPUPDATE.DAT").is_symlink()
            and outside_m3.read_bytes() == b"OUTSIDE-INTACT"
        ),
        f"rc={rc}",
    )

    # M3b: reload-stock directory in removal target -> rc=3, NOTHING deleted (not even FPUPDATE.DAT!)
    c_m3b = make_card(vols, "CARD_M3B", fpupdate_src=b"orig-fp-m3b", with_sidecars=False)
    (c_m3b / "FW_TEMP.DAT").write_bytes(b"orig-temp-m3b")
    (c_m3b / "._FW_TEMP.DAT").mkdir()
    rc, _ = invoke_run(
        mod, "reload-stock", str(c_m3b), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check(
        "M3b reload-stock directory sidecar -> rc=3, FPUPDATE.DAT and FW_TEMP.DAT untouched",
        (
            rc == 3
            and (c_m3b / "FPUPDATE.DAT").read_bytes() == b"orig-fp-m3b"
            and (c_m3b / "FW_TEMP.DAT").read_bytes() == b"orig-temp-m3b"
            and (c_m3b / "._FW_TEMP.DAT").is_dir()
        ),
        f"rc={rc}",
    )

    # M3c: reload-stock symlink FPUPDATE.DAT -> rc=3, NOTHING deleted
    c_m3c = make_card(vols, "CARD_M3C", fpupdate_src=None, with_sidecars=True)
    os.symlink(outside_m3, c_m3c / "FPUPDATE.DAT")
    rc, _ = invoke_run(
        mod, "reload-stock", str(c_m3c), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
    )
    rec.check(
        "M3c reload-stock symlink FPUPDATE.DAT -> rc=3, sidecars & outside target untouched",
        (
            rc == 3
            and (c_m3c / "FPUPDATE.DAT").is_symlink()
            and (c_m3c / "FW_TEMP.DAT").is_file()
            and outside_m3.read_bytes() == b"OUTSIDE-INTACT"
        ),
        f"rc={rc}",
    )

    # M4: Pre-delete stock source hash gate mutant -> rc=3 BEFORE touching card
    c_m4 = make_card(vols, "CARD_M4", fpupdate_src=b"must-survive-m4", with_sidecars=True)
    bad_stock = td_real / "bad_stock.dat"
    bad_stock.write_bytes(b"corrupted-stock-image")
    orig_stock_src = mod.STOCK_SRC
    try:
        mod.STOCK_SRC = bad_stock
        rc, out = invoke_run(
            mod, "reload-stock", str(c_m4), True, False,
            ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
        )
    finally:
        mod.STOCK_SRC = orig_stock_src
    rec.check(
        "M4 pre-delete stock source SHA gate -> rc=3, card FPUPDATE.DAT & sidecars untouched",
        (
            rc == 3
            and (c_m4 / "FPUPDATE.DAT").read_bytes() == b"must-survive-m4"
            and (c_m4 / "FW_TEMP.DAT").is_file()
            and (c_m4 / "._FPUPDATE.DAT").is_file()
            and "pinned stock source file failed SHA/size check" in out
        ),
        f"rc={rc}",
    )

    # M5a: Torn copy (truncated bytes) -> refused rc=3 by post-copy SHA/size gate, no eject
    c_m5a = make_card(vols, "CARD_M5A", fpupdate_src=b"old", with_sidecars=False)
    eject_m5: list[str] = []

    def torn_copy(src: Path, dest: Path) -> None:
        with open(src, "rb") as s_fh, open(dest, "xb") as d_fh:
            d_fh.write(s_fh.read(4096))

    rc, out = invoke_run(
        mod, "reload-stock", str(c_m5a), True, True,
        ismount_fn=lambda _: True,
        usb_camera_present_fn=lambda: False,
        eject_fn=lambda p: (eject_m5.append(p), (0, "ok"))[1],
        copy_fn=torn_copy,
        vols_root=vols,
    )
    rec.check(
        "M5a torn/truncated copy in reload-stock -> refused rc=3, no eject",
        rc == 3 and "failed SHA/size verification" in out and not eject_m5,
        f"rc={rc}",
    )

    # M5b: Exact-size 1-byte-corrupted copy -> refused rc=3 by post-copy SHA gate, no eject
    c_m5b = make_card(vols, "CARD_M5B", fpupdate_src=b"old", with_sidecars=False)

    def bitflip_copy(src: Path, dest: Path) -> None:
        mod.copy_file_data_only(src, dest)
        with open(dest, "r+b") as fh:
            fh.seek(0)
            b0 = fh.read(1)
            fh.seek(0)
            fh.write(bytes([b0[0] ^ 0xFF]))

    rc, out = invoke_run(
        mod, "reload-stock", str(c_m5b), True, True,
        ismount_fn=lambda _: True,
        usb_camera_present_fn=lambda: False,
        eject_fn=lambda p: (eject_m5.append(p), (0, "ok"))[1],
        copy_fn=bitflip_copy,
        vols_root=vols,
    )
    rec.check(
        "M5b exact-size 1-byte-flipped copy in reload-stock -> refused rc=3, no eject",
        rc == 3 and "failed SHA/size verification" in out and not eject_m5,
        f"rc={rc}",
    )

    # M6: Nested FPUPDATE* mutants (both clean-candidate and reload-stock) -> refused rc=4, never auto-deleted, no eject
    for mode_name, start_img in [("clean-candidate", CAND_SRC), ("reload-stock", CAND_SRC)]:
        c_m6 = make_card(vols, f"CARD_M6_{mode_name}", fpupdate_src=start_img, with_sidecars=False)
        nested_fp = c_m6 / "DCIM" / "FPUPDATE.DAT.bak"
        nested_fp.write_bytes(b"nested-fpupdate-sentinel")
        eject_m6: list[str] = []
        rc, out = invoke_run(
            mod, mode_name, str(c_m6), True, True,
            ismount_fn=lambda _, v=str(c_m6): True,
            usb_camera_present_fn=lambda: False,
            eject_fn=lambda p: (eject_m6.append(p), (0, "ok"))[1],
            vols_root=vols,
        )
        rec.check(
            f"M6 nested FPUPDATE* ({mode_name}) -> refused rc=4 by preflight, nested file untouched, no eject",
            (
                rc == 4
                and nested_fp.read_bytes() == b"nested-fpupdate-sentinel"
                and not eject_m6
                and "SUMMARY: 7 PASS, 1 FAIL" in out
            ),
            f"rc={rc}",
        )

    # M7: Standing .brn, firmware*, missing EnablePTPAP.txt, and missing .jpg mutants -> refused rc=4, no eject
    for label, rel_bad in [("nested-brn", "DCIM/DANGER.BRN"), ("root-firmware", "firmware_test.bin")]:
        c_m7 = make_card(vols, f"CARD_M7_{label}", fpupdate_src=CAND_SRC, with_sidecars=False)
        bad_file = c_m7 / rel_bad
        bad_file.write_bytes(b"forbidden")
        eject_m7: list[str] = []
        rc, out = invoke_run(
            mod, "clean-candidate", str(c_m7), True, True,
            ismount_fn=lambda _: True,
            usb_camera_present_fn=lambda: False,
            eject_fn=lambda p: (eject_m7.append(p), (0, "ok"))[1],
            vols_root=vols,
        )
        rec.check(
            f"M7 standing guard mutant ({label}) -> refused rc=4 by preflight, untouched, no eject",
            rc == 4 and bad_file.read_bytes() == b"forbidden" and not eject_m7 and "SUMMARY: 7 PASS, 1 FAIL" in out,
            f"rc={rc}",
        )

    c_m7c = make_card(vols, "CARD_M7_no_enable", fpupdate_src=CAND_SRC, with_sidecars=False, with_enable=False)
    eject_m7c: list[str] = []
    rc, out = invoke_run(
        mod, "clean-candidate", str(c_m7c), True, True,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False,
        eject_fn=lambda p: (eject_m7c.append(p), (0, "ok"))[1],
        vols_root=vols,
    )
    rec.check(
        "M7c missing EnablePTPAP.txt -> refused rc=4 by preflight, no eject",
        rc == 4 and not eject_m7c and "SUMMARY: 7 PASS, 1 FAIL" in out,
        f"rc={rc}",
    )

    c_m7d = make_card(vols, "CARD_M7_no_jpg", fpupdate_src=CAND_SRC, with_sidecars=False, with_jpg=False)
    eject_m7d: list[str] = []
    rc, out = invoke_run(
        mod, "clean-candidate", str(c_m7d), True, True,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False,
        eject_fn=lambda p: (eject_m7d.append(p), (0, "ok"))[1],
        vols_root=vols,
    )
    rec.check(
        "M7d missing .jpg -> refused rc=4 by preflight, no eject",
        rc == 4 and not eject_m7d and "SUMMARY: 7 PASS, 1 FAIL" in out,
        f"rc={rc}",
    )

    # M8: Preflight script SHA mismatch mutant -> refused rc=4 without running tampered script
    c_m8 = make_card(vols, "CARD_M8", fpupdate_src=CAND_SRC, with_sidecars=False)
    marker_m8 = td_real / "tampered_pf_ran.marker"
    tampered_pf = td_real / "tampered_preflight.py"
    tampered_pf.write_text(
        f"from pathlib import Path\nPath({str(marker_m8)!r}).write_text('RAN')\nprint('SUMMARY: 8 PASS, 0 FAIL')\n",
        encoding="utf-8",
    )
    orig_pf = mod.PREFLIGHT
    try:
        mod.PREFLIGHT = tampered_pf
        rc, out = invoke_run(
            mod, "clean-candidate", str(c_m8), True, False,
            ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False, vols_root=vols,
        )
    finally:
        mod.PREFLIGHT = orig_pf
    rec.check(
        "M8 tampered preflight script SHA gate -> refused rc=4, tampered script never executed",
        rc == 4 and not marker_m8.exists() and "preflight script SHA mismatch" in out,
        f"rc={rc} marker_exists={marker_m8.exists()}",
    )

    # M9: Preflight rc/summary mismatch mutants -> refused rc=4
    c_m9 = make_card(vols, "CARD_M9", fpupdate_src=CAND_SRC, with_sidecars=False)
    rc_a, _ = invoke_run(
        mod, "clean-candidate", str(c_m9), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False,
        preflight_fn=lambda v, e: (0, "SUMMARY: 7 PASS, 1 FAIL\n"),
        vols_root=vols,
    )
    rc_b, _ = invoke_run(
        mod, "clean-candidate", str(c_m9), True, False,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False,
        preflight_fn=lambda v, e: (1, "SUMMARY: 8 PASS, 0 FAIL\n"),
        vols_root=vols,
    )
    rec.check(
        "M9 preflight exit-code / SUMMARY line cross-check -> both refused rc=4",
        rc_a == 4 and rc_b == 4,
        f"rc_a={rc_a} rc_b={rc_b}",
    )

    # M10: Eject failure mutants (rc != 0 or volume stays mounted) -> refused rc=5
    c_m10 = make_card(vols, "CARD_M10", fpupdate_src=CAND_SRC, with_sidecars=False)
    rc_e1, _ = invoke_run(
        mod, "clean-candidate", str(c_m10), True, True,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False,
        eject_fn=lambda _: (1, "diskutil eject failed: busy"),
        vols_root=vols,
    )
    rc_e2, _ = invoke_run(
        mod, "clean-candidate", str(c_m10), True, True,
        ismount_fn=lambda _: True, usb_camera_present_fn=lambda: False,
        eject_fn=lambda _: (0, "claimed ok but still mounted"),
        vols_root=vols,
    )
    rec.check(
        "M10 eject failure (non-zero rc or still mounted) -> both refused rc=5",
        rc_e1 == 5 and rc_e2 == 5,
        f"rc_e1={rc_e1} rc_e2={rc_e2}",
    )

    # M11: CLI main() refuses missing --camera-off-confirmed with rc=2 without touching /Volumes
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc_cli = mod.main(["--mode", "clean-candidate", "--vol", str(c_pre)])
    rec.check("M11 CLI main() missing --camera-off-confirmed -> rc=2", rc_cli == 2, f"rc={rc_cli}")


def main() -> int:
    rec = Recorder()
    print("=== T-501 Independent Fresh-Code Validation ===")
    if not run_pin_checks(rec):
        print(f"FINAL: FAIL ({rec.n_pass} PASS, {rec.n_fail} FAIL) — aborted on input pin mismatch")
        return 1

    mod = load_target_module()
    run_ast_checks(rec, mod)

    with tempfile.TemporaryDirectory(prefix="t501_val_") as td:
        td_real = Path(os.path.realpath(td))
        run_xattr_checks(rec, mod, td_real)
        run_functional_and_sidecar_checks(rec, mod, td_real)
        run_precondition_and_mutant_checks(rec, mod, td_real)

    # Post-run input pin recheck: prove zero repo/firmware/frozen files were modified
    recheck_ok = all(sha256_file(REPO / rel) == sha for rel, (sha, _) in INPUT_PINS.items())
    rec.check("post-run immutability: all 6 pinned input files unchanged", recheck_ok)

    verdict = "PASS" if rec.n_fail == 0 else "FAIL"
    print(f"FINAL: {verdict} ({rec.n_pass} PASS, {rec.n_fail} FAIL, total={len(rec.rows)})")
    return 0 if rec.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
