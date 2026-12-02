#!/usr/bin/env python3
"""T-276 — the USB (SIDC/pima) standard-op handler for 0x1008/0x1009/0x100A,
the per-request AllocNode/FreeNode counts, and the 0x1027-readable pool state.

Static, read-only, offline.  No device, no USB, no firmware write, no
extraction, nothing executed.  The tool amendment (tools/h12/sidc-payload.py)
is checked by tests/t276-usb-getobject-stub.py, not here.

Reproduction
------------
    python3 -I scripts/disassembly/t276_usb_getobject.py            # full report
    python3 -I scripts/disassembly/t276_usb_getobject.py --check    # failures + count

Exit codes: 0 = all checks pass; 1 = a self-check failed; 2 = slice hash/size
or xhalf/dependency problem (fail closed, nothing analysed).

Evidence model
--------------
VA = 0x40000000 + file_offset (PROVISIONAL, inherited).  Every quoted word is
read little-endian and asserted; every branch target is recomputed as
va + 8 + imm (BLX(imm) would need the H<<1 term; no BLX(imm) is load-bearing
here).  Every LDR-literal is resolved through its own imm12/U fields.  Ranges
are end-exclusive.  The VFS object (0x40E4E8A0), the pools and the 0x1027
window are BSS: runtime state, never read as image bytes.
"""
from __future__ import annotations

import difflib
import hashlib
import os
import subprocess
import sys
import tempfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

import xhalf  # noqa: E402

try:  # second decoder; the canonical python3 has it, the repo .venv does not
    import capstone  # noqa: E402
except ImportError:  # pragma: no cover
    capstone = None

# --- provenance ------------------------------------------------------------
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464

VFS = 0x40E4E8A0
REC_BASE = 0x40E4DF02                 # the 0x1027 window base (T-216)
WIN_HI = 0x40E5DF12                   # end-exclusive
ALLOC_NODE = 0x4005C5F4
FREE_NODE = 0x4005C490
FS_OPEN = 0x40033664
FS_CLOSE = 0x40033454
POSIX_OPEN = 0x4002ED9C
POSIX_CLOSE = 0x4002F49C
VFS_OPEN = 0x4001019C
VFS_CLOSE = 0x40010294
WRAPPED_OPEN = 0x401B8D08
WRAPPED_CLOSE = 0x401B8DE8
SIDC_DISPATCH = 0x402E778C
SIDC_CMD = 0x402E5034
SIDC_INIT = 0x402E6544
REG_SERVICE = 0x405E6868

HANDLERS = {
    0x1007: 0x402E93BC,               # GetObjectHandles (probe step 1)
    0x1008: 0x402E9A38,               # GetObjectInfo
    0x1009: 0x402EAE10,               # GetObject (guarded open; data-send state)
    0x100A: 0x402EA1D0,               # GetThumb
}
VENDOR_READ = 0x402EA6F4              # the 0x9602/0x9812 arm (open+read+close)
OPEN_HELPER = 0x402EAB4C              # the 0x1009 open helper
HANDLER_EXTENT = {
    0x1007: (0x402E93BC, 0x402E9854),
    0x1008: (0x402E9A38, 0x402EA120),
    0x1009: (0x402EAE10, 0x402EAF80),
    0x100A: (0x402EA1D0, 0x402EA670),
    0x9602: (VENDOR_READ, 0x402EAABC),
}

CHECKS = 0
FAILS: list[str] = []


def check(cond: bool, label: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILS.append(label)


def eq(got, want, label: str) -> None:
    check(got == want, f"{label}: got {got!r}, want {want!r}")


def _slice():
    s = xhalf.get_slice("app")
    s.verify()
    eq(s.size, APP_SIZE, "slice size")
    return s


APP = _slice()


def W(va: int) -> int:
    return APP.read_u32(APP.va_to_off(va))


def w_at(buf: bytes, va: int) -> int:
    off = APP.va_to_off(va)
    return int.from_bytes(buf[off:off + 4], "little")


def word(va: int, want: int, label: str) -> None:
    got = W(va)
    check(got == want, f"{label}: W({va:#010x}) = {got:#010x}, want {want:#010x}")


def bt(va: int, want: int, label: str) -> None:
    w = W(va)
    check((w & 0x0E000000) == 0x0A000000, f"{label}: {va:#010x} is not B/BL ({w:#010x})")
    got = xhalf.branch_target(w, va)
    check(got == want, f"{label}: {va:#010x} -> {got:#010x}, want {want:#010x}")


def ldr_lit(w: int):
    """(imm12, U) for an A32 LDR-literal, else None."""
    if (w & 0x0C000000) != 0x04000000:
        return None
    if w & 0x02000000:                  # bit25 I=0 (immediate offset)
        return None
    if (w & 0x01000000) == 0:           # bit24 P=1
        return None
    if (w & 0x00600000) != 0:           # bit22 B=0, bit21 W=0
        return None
    if (w & 0x00100000) == 0:           # bit20 L=1
        return None
    if ((w >> 16) & 0xF) != 0xF:        # Rn = PC
        return None
    return w & 0xFFF, bool(w & 0x00800000)


def lit_val(va: int, want: int, label: str, buf: bytes | None = None) -> None:
    w = w_at(buf, va) if buf is not None else W(va)
    f = ldr_lit(w)
    check(f is not None, f"{label}: {va:#010x} is not an LDR-literal ({w:#010x})")
    if f is None:
        return
    imm, up = f
    pool = va + 8 + (imm if up else -imm)
    got = w_at(buf, pool) if buf is not None else W(pool)
    check(got == want,
          f"{label}: pool {pool:#010x} = {got:#010x}, want {want:#010x}")


def mov_imm(w: int, rd: int | None = None):
    """A32 MOV-immediate value (Rd optional), else None."""
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    if rd is not None and ((w >> 12) & 0xF) != rd:
        return None
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8


def movw_imm(w: int, rd: int | None = None):
    if (w & 0x0FF00000) != 0x03000000:
        return None
    if rd is not None and ((w >> 12) & 0xF) != rd:
        return None
    return ((w >> 16) & 0xF) << 12 | (w & 0xFFF)


def branch_sites(target: int, lo: int = 0x40000000, hi: int = 0x40000000 + APP_SIZE):
    """Direct B/BL sites to `target` in [lo, hi), as (site, kind)."""
    out = []
    buf = APP.read(APP.va_to_off(lo), hi - lo)
    for i in range(0, len(buf), 4):
        w = int.from_bytes(buf[i:i + 4], "little")
        if (w & 0x0E000000) != 0x0A000000:
            continue
        va = lo + i
        if xhalf.branch_target(w, va) == target:
            out.append((va, "BL" if (w & 0x01000000) else "B"))
    return out


def call_through_literal(lo: int, hi: int, target: int):
    """blx/bx sites in [lo,hi) whose register was last loaded with `target`."""
    out = []
    regs: dict[str, int] = {}
    buf = APP.read(APP.va_to_off(lo), hi - lo)
    for i in range(0, len(buf), 4):
        w = int.from_bytes(buf[i:i + 4], "little")
        va = lo + i
        f = ldr_lit(w)
        if f is not None:
            imm, up = f
            rd = (w >> 12) & 0xF
            pool = va + 8 + (imm if up else -imm)
            if 0x40000000 <= pool < 0x40000000 + APP_SIZE:
                regs[f"r{rd}"] = W(pool)
            continue
        if (w & 0x0FFFFFF0) == 0x012FFF30:   # blx Rm
            rm = w & 0xF
            if regs.get(f"r{rm}") == target:
                out.append(va)
        elif (w & 0x0FFFFFF0) == 0x012FFF10:  # bx Rm
            rm = w & 0xF
            if regs.get(f"r{rm}") == target:
                out.append(va)
    return out


def back_edges_over(lo: int, hi: int, site: int):
    """B/BL sites after `site` whose target is <= `site` (loop containment)."""
    out = []
    buf = APP.read(APP.va_to_off(lo), hi - lo)
    for i in range(0, len(buf), 4):
        w = int.from_bytes(buf[i:i + 4], "little")
        va = lo + i
        if (w & 0x0E000000) != 0x0A000000 or va <= site:
            continue
        t = xhalf.branch_target(w, va)
        if t <= site:
            out.append((va, t))
    return out


def strays(want: int, lo: int, hi: int):
    return sum(1 for va in range(lo, hi, 4) if W(va) == want)



# ===========================================================================
# T-276 tool amendment (EDIT-POLICY FALLBACK staging).
#
# tools/h12/sidc-payload.py is not writable from this session, so the ONE new
# read-only probe mode is shipped as an exact unified diff.  The code block is
# scripts/disassembly/t276_probe_block.txt; `--emit-patch` prints `git apply`-
# ready text and `--verify-copy DIR` writes a patched copy and re-runs all 16
# standing pins against it (the working tool is never touched).
TOOL_RELPATH = "tools/h12/sidc-payload.py"
T276_BLOCK = os.path.join(HERE, "t276_probe_block.txt")
PROBE_ARG = (
    '    ap.add_argument("--getobject-probe", action="store_true",\n'
    '                    help="T-276 read-only probe: four 0x1027 Send block reads, '
    'GetObjectHandles, one GetObject (data discarded), re-read; no window write")\n'
)
PROBE_DISPATCH = """    if args.getobject_probe:
        if (args.plan or args.check_image or args.merged or args.readout or args.memread
                or args.memread_b or args.memread_l1 or args.memread_c
                or args.memread_l1s or args.restore):
            print("REFUSING: --getobject-probe is a standalone mode")
            return 2
        if args.run:
            if not args.i_understand_this_is_owner_gated:
                print("REFUSING: --run requires --i-understand-this-is-owner-gated")
                return 2
            return run_getobject_probe_live()
        return plan_getobject_probe()
"""
PINS = [
    ("--plan", "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300"),
    ("--plan --merged", "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a"),
    ("--plan --readout", "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074"),
    ("--plan --memread", "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408"),
    ("--plan --memread-b", "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199"),
    ("--plan --memread-l1", "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab"),
    ("--plan --memread-c --src 0x3f000b34 --len 0x160",
     "160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c"),
    ("--plan --memread-c --src 0x3f000000 --len 0x160",
     "e86394dee44cc24780b22d74fd96874ef5bec7459c42079be8e0a99aceab298b"),
    ("--check-image", "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157"),
    ("--check-image --memread", "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7"),
    ("--check-image --memread-b", "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629"),
    ("--check-image --memread-l1", "066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a"),
    ("--check-image --memread-c --src 0x3f000b34 --len 0x160",
     "4f234fc2558e17372b5b91b2eaa78b330f9212ceee4982f5d361d4fbbbed8e19"),
    ("--plan --memread-l1s --resume 0",
     "9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f"),
    ("--plan --memread-l1s --resume 1024",
     "a9544ae376f564fec9a961caa1f5fe6f82f01e675b3d89a22cf6ccce2252b8fa"),
    ("--check-image --memread-l1s",
     "ab7eeb118608530f9ea55c7c6ff74bb7d500de4bbf4407a1f7fb06be9308eed8"),
]


def _read_tool(repo=REPO):
    with open(os.path.join(repo, TOOL_RELPATH), "r", encoding="utf-8") as fh:
        return fh.read()


def _probe_block():
    with open(T276_BLOCK, "r", encoding="utf-8") as fh:
        return fh.read()


def build_patched(text: str) -> str:
    if "def plan_getobject_probe() -> int:" in text:
        return text
    a1 = ('    ap.add_argument("--i-understand-this-is-owner-gated", action="store_true",\n'
          '                    help="required with --run/--restore: Phase B needs explicit owner approval")\n')
    a2 = "    args = ap.parse_args()\n"
    a3 = "def _load_writer():\n"
    for a in (a1, a2, a3):
        if text.count(a) != 1:
            raise SystemExit(f"patch anchor not unique ({a.splitlines()[0]!r})")
    text = text.replace(a1, a1 + PROBE_ARG, 1)
    text = text.replace(a2, a2 + PROBE_DISPATCH, 1)
    text = text.replace(a3, _probe_block() + a3, 1)
    return text


def emit_patch() -> int:
    orig = _read_tool().splitlines(True)
    patched = build_patched("".join(orig)).splitlines(True)
    sys.stdout.write("".join(difflib.unified_diff(
        orig, patched, fromfile="a/" + TOOL_RELPATH, tofile="b/" + TOOL_RELPATH, n=3)))
    return 0


def verify_copy(out_dir: str) -> int:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "sidc-payload.py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(build_patched(_read_tool()))
    print(f"# patched copy {path}")
    fails = 0
    for args, want in PINS:
        proc = subprocess.run([sys.executable, "-I", path] + args.split(), capture_output=True)
        got = hashlib.sha256(proc.stdout).hexdigest()
        ok = got == want
        fails += 0 if ok else 1
        print(f"{'PASS' if ok else 'FAIL'}  {got}  {args}")
    proc = subprocess.run([sys.executable, "-I", path, "--getobject-probe"], capture_output=True)
    print(f"# --getobject-probe (new mode) sha256 {hashlib.sha256(proc.stdout).hexdigest()}")
    proc = subprocess.run([sys.executable, "-I", path, "--getobject-probe", "--run"],
                          capture_output=True)
    gate_ok = proc.returncode == 2 and b"REFUSING" in proc.stdout
    print(f"{'PASS' if gate_ok else 'FAIL'}  owner-gate refusal (rc {proc.returncode})")
    fails += 0 if gate_ok else 1
    print(f"{'PASS' if fails == 0 else 'FAIL'}: {len(PINS) + 1 - fails}/{len(PINS) + 1} pins")
    return 0 if fails == 0 else 1


if "--emit-patch" in sys.argv:
    sys.exit(emit_patch())
if "--verify-copy" in sys.argv:
    _i = sys.argv.index("--verify-copy")
    sys.exit(verify_copy(sys.argv[_i + 1] if _i + 1 < len(sys.argv) else tempfile.mkdtemp()))

# ===========================================================================
print("# T-276 — USB SIDC/pima standard-op handler and the k=1 AllocNode count")
print(f"# slice {APP.path}  {APP.size} B  sha256 {APP.sha256}")
print(f"# VA = 0x40000000 + file_offset (PROVISIONAL); window "
      f"[{REC_BASE:#010x}, {WIN_HI:#010x})")

# --- A. The SIDC dispatcher 0x402E778C -------------------------------------
print("\n## A. SIDC command dispatcher and the 0x1008/0x1009/0x100A arms")
word(0x402E778C, 0xE92D45F0, "dispatcher prologue push {r4,r5,r6,r7,r8,sl,lr}")
word(0x402E7794, 0xE1A04000, "dispatcher r4 = r0")
lit_val(0x402E779C, 0x4136B650, "dispatcher pima context literal")
word(0x402E77B4, 0xE58086C4, "ctx+0x6C4 = arg4")
word(0x402E77B8, 0xE58056C8, "ctx+0x6C8 = arg5")
word(0x402E77BC, 0xE5801020, "ctx+0x20 = r1")
word(0x402E77C0, 0xE58076CC, "ctx+0x6CC = r2")
word(0x402E77C4, 0xE58036D0, "ctx+0x6D0 = r3")
bt(0x402E7800, 0x402E75E8, "dispatcher table-A lookup (+0x3C)")
bt(0x402E785C, 0x402E7744, "dispatcher table-B alias lookup")
word(0x402E786C, 0x16FF4070, "uxthne r4,r0 (alias substitution)")
lit_val(0x402E7888, 0x402ED66C, "dispatcher support predicate 0x402ED66C")

# The opcode switch arms (compact binary search; the exact words).
word(0x402E7978, 0xE301300A, "movw r3,#0x100A")
word(0x402E797C, 0xE1540003, "cmp r4,r3")
bt(0x402E7980, 0x402E7B00, "0x100A -> arm")
word(0x402E7988, 0xE3013008, "movw r3,#0x1008")
bt(0x402E7990, 0x402E7AF8, "0x1008 -> arm")
word(0x402E7994, 0xE2833001, "add r3,r3,#1 (0x1009)")
bt(0x402E79A0, 0x402E7B10, "0x1009 -> arm")

# Each arm loads the handler address from its own literal and bl branches.
lit_val(0x402E7AF8, HANDLERS[0x1008], "0x1008 handler literal")
word(0x402E7AFC, 0xEA00007D, "0x1008 arm b 0x402E7CF8")
lit_val(0x402E7B00, HANDLERS[0x100A], "0x100A handler literal")
lit_val(0x402E7B14, HANDLERS[0x1009], "0x1009 handler literal")
word(0x402E7B18, 0xE12FFF33, "0x1009 arm blx r3")
word(0x402E7CF8, 0xE12FFF33, "common arm blx r3")
eq(W(0x402E7E1C), HANDLERS[0x1008], "pool 0x402E7E1C = 0x1008 handler")
eq(W(0x402E7E20), HANDLERS[0x100A], "pool 0x402E7E20 = 0x100A handler")
eq(W(0x402E7E24), VENDOR_READ, "pool 0x402E7E24 = the 0x9602/0x9812 handler")
eq(sorted(HANDLERS.values()), sorted({0x402E93BC, 0x402E9A38, 0x402EAE10, 0x402EA1D0}),
   "handler address set")

# The dispatcher is entered from the SIDC command handler (0x402E5034).
lit_val(0x402E52D8, SIDC_DISPATCH, "SIDC command handler -> dispatcher literal")
word(0x402E52FC, 0xE12FFF3C, "SIDC command handler blx ip (dispatcher call)")
word(0x402E52BC, 0xE1DD04B6, "ldrh r0,[sp,#0x46] (opcode)")
word(0x402E5290, 0xE3A0200C, "mov r2,#0xC (command block header)")

# The SIDC command handler is registered as a callback by FUN_402E6544.
word(0x402E64FC, 0xE3013EA0, "movw r3,#0x1EA0")
word(0x402E6500, 0xE58D3000, "str r3,[sp] (size/arg)")
word(0x402E650C, 0xE3A0100F, "mov r1,#0xF")
lit_val(0x402E6510, SIDC_CMD, "registration callback literal")
lit_val(0x402E6514, 0x4000C420, "registration primitive literal")
word(0x402E6518, 0xE12FFF3C, "registration blx")
# The module's own identity strings (literal-pool attributions).
for va, s in ((0x40B4AC73, b"PtpEvtSem"),
              (0x40B4AC7D, b"ptpHandlerMutex"),
              (0x40B4AC9A, b"sidc/pima_sidc.c"),
              (0x40B4ACD7, b"Not a command block"),
              (0x40B4ACEB, b"CmdHandle Err - %x"),
              (0x40B4ADD6, b"sidc/pima.c"),
              (0x40B4AE16, b"Un-handled"),
              (0x40B4AFE0, b"sidc/pima_operation.c")):
    raw = APP.read(APP.va_to_off(va), len(s) + 1)
    check(raw.startswith(s), f"string {va:#010x} == {s!r}")

# --- B. Handler open/close sites and loop containment ----------------------
print("\n## B. Each handler's open and close sites")
OPEN_FLAGS = {0x1008: 0, 0x100A: 0}


def nearest_mov(va: int, rd: int, window: int = 8):
    for j in range(1, window + 1):
        v = mov_imm(W(va - 4 * j), rd)
        if v is not None:
            return v
    return None


for op in (0x1008, 0x100A):
    lo, hi = HANDLER_EXTENT[op]
    opens = call_through_literal(lo, hi, WRAPPED_OPEN)
    closes = call_through_literal(lo, hi, WRAPPED_CLOSE)
    eq(len(opens), 1, f"0x{op:04x}: exactly one wrapped-open call site ({opens})")
    check(len(closes) >= 1, f"0x{op:04x}: at least one wrapped-close site ({closes})")
    if opens:
        check(not back_edges_over(lo, hi, opens[0]),
              f"0x{op:04x}: the open site {opens[0]:#010x} is not inside a loop")
        eq(nearest_mov(opens[0], 1), OPEN_FLAGS[op], f"0x{op:04x}: open flags r1")
    print(f"#   0x{op:04x} handler {HANDLERS[op]:#010x}: open {['%08X' % a for a in opens]} "
          f"close {['%08X' % a for a in closes]}")

# 0x1009: the arm is a data-send state machine; its one open is in 0x402EAB4C,
# guarded by [obj+0x11C] & 4.  The 0x402EA6F4 function is the 0x9602/0x9812 arm.
lo, hi = HANDLER_EXTENT[0x1009]
helper_calls = [va for va, _ in branch_sites(OPEN_HELPER, lo, hi)]
eq(helper_calls, [0x402EAE90], "0x1009: exactly one call to the open helper 0x402EAB4C")
word(0x402EAE74, 0xE5D4311C, "0x1009: ldrb r3,[r4,#0x11C] (object flag)")
word(0x402EAE78, 0xE2033004, "0x1009: and r3,r3,#4 (the prepared-buffer bit)")
word(0x402EAE80, 0xE3530000, "0x1009: cmp r3,#0")
word(0x402EAE84, 0x1A000006, "0x1009: bne the data-send branch (open skipped)")
open_here = call_through_literal(OPEN_HELPER, 0x402EACEC, WRAPPED_OPEN)
eq(open_here, [0x402EAC00], "0x402EAB4C: exactly one wrapped-open site")
eq(nearest_mov(0x402EAC00, 1), 0, "0x402EAB4C: open flags 0")
check(not back_edges_over(OPEN_HELPER, 0x402EACEC, 0x402EAC00),
      "0x402EAB4C: the open site is not inside a loop")
# The matching close: post-op hook 0x402EAFB8 -> 0x402EADB4 -> 0x401B8DE8.
bt(0x402EB034, 0x402EADB4, "0x402EAFB8: bl the close helper 0x402EADB4")
close_here = call_through_literal(0x402EADB4, 0x402EAE10, WRAPPED_CLOSE)
eq(close_here, [0x402EADE4], "0x402EADB4: one wrapped-close site")
# The 0x9602/0x9812 vendor-read arm (a positive control for a whole-file read).
bt(0x402E79C0, 0x402E7B08, "0x9602 -> its arm")
lit_val(0x402E7B08, VENDOR_READ, "0x9602 arm handler literal")
check(VENDOR_READ != HANDLERS[0x1009], "0x402EA6F4 is NOT the 0x1009 handler")
v_opens = call_through_literal(*HANDLER_EXTENT[0x9602], WRAPPED_OPEN)
eq(v_opens, [0x402EA7C4], "0x402EA6F4: one open site (vendor read)")
v_close = call_through_literal(*HANDLER_EXTENT[0x9602], WRAPPED_CLOSE)
eq(v_close, [0x402EA93C], "0x402EA6F4: one close site (vendor read)")
print(f"#   0x1009 handler {HANDLERS[0x1009]:#010x}: open helper at 0x402EAE90 -> "
      f"{OPEN_HELPER:#010x} (open 0x402EABFC, close 0x402EADB4/0x402EADE4)")

# --- C. The open chain to AllocNode(k=1) -----------------------------------
print("\n## C. open -> vfs_open_like -> posix_open -> FsOpenFile_S -> AllocNode(k=1)")
word(WRAPPED_OPEN, 0xE92D41F0, "wrapped open prologue")
lit_val(WRAPPED_OPEN + 0x14, 0x401DEF04, "wrapped open lock literal")
lit_val(WRAPPED_OPEN + 0x20, 0x4018D230, "wrapped open acquire literal")
lit_val(WRAPPED_OPEN + 0x38, VFS_OPEN, "wrapped open -> vfs_open_like literal")
word(WRAPPED_OPEN + 0x3C, 0xE12FFF33, "wrapped open blx vfs_open_like")
bt(0x4001023C, POSIX_OPEN, "vfs_open_like bl posix_open")
word(0x4001023C - 0x0, 0xEB007AD6, "vfs_open_like bl word")
word(0x4001019C, 0xE3510010, "vfs_open_like prologue cmp r1,#0x10")
word(POSIX_OPEN, 0xE92D4070, "posix_open prologue")
word(0x4002EE2C, 0xE5923264, "posix_open ldr r3,[r2,#0x264] (mount record)")
word(0x4002EE38, 0xE5933038, "posix_open ldr r3,[r3,#0x38] (FS open entry)")
word(0x4002EE5C, 0xE5920260, "posix_open ldr r0,[r2,#0x260] (FS instance)")
word(0x4002EE60, 0xE59D1000, "posix_open ldr r1,[sp] (path)")
word(0x4002EE64, 0xE1A02006, "posix_open mov r2,r6 (flags)")
word(0x4002EE68, 0xE12FFF33, "posix_open blx r3 (descriptor dispatch)")
eq(W(0x40D64F9C + 0x38), 0x4005A428, "FAT descriptor +0x38 open entry")
eq(W(0x40D65040 + 0x38), 0x4005ECD0, "exFAT descriptor +0x38 open entry")
bt(0x4005A498, FS_OPEN, "FAT open -> FsOpenFile_S")
bt(0x4005ED40, FS_OPEN, "exFAT open -> FsOpenFile_S")
word(FS_OPEN, 0xE92D40F7, "FsOpenFile_S prologue")
bt(0x400336CC, 0x400320B4, "FsOpenFile_S -> PathWalk")
word(0x400336D4, 0x03E00088, "PathWalk failure -> -0x88")
bt(0x400336F4, 0x4005C8E8, "FsOpenFile_S -> FileDentry2FileID (straight line)")
word(0x4005C8E8, 0xE3500000, "FileDentry2FileID prologue cmp r0,#0")
word(0x4005C904, 0xE3A01001, "FileDentry2FileID mov r1,#1 (k=1)")
bt(0x4005C908, ALLOC_NODE, "FileDentry2FileID bl AllocNode(rec,1)")
word(ALLOC_NODE, 0xE92D40F8, "AllocNode prologue")
lit_val(0x4005C61C, VFS, "AllocNode VFS literal (first)")
lit_val(0x4005C6A8, VFS, "AllocNode VFS literal (slot base)")
word(0x4005C6AC, 0xE0822286, "AllocNode add r2,r2,r6,lsl #5")
word(0x4005C6D8, 0xE592388C, "AllocNode ldr r3,[r2,#0x88C] (the hook slot)")
word(0x4005C6E0, 0x0A00000A, "AllocNode beq success if slot==0")
word(0x4005C6E4, 0xE1A00005, "AllocNode mov r0,r5 (rec)")
word(0x4005C6E8, 0xE1A01004, "AllocNode mov r1,r4 (node)")
word(0x4005C6EC, 0xE12FFF33, "AllocNode blx r3 (the hook)")
eq(((VFS + 0x20) + 0x88C) & 0xFFFFFFFF, 0x40E4F14C, "k=1 hook VA = VFS+0x20+0x88C")
eq(0x40E4F14C == VFS + 0x8AC, True, "0x40E4F14C is also VFS+0x8AC (record 0)")

# AllocNode's direct-caller census and the k each caller passes (T-224 rule).
ALLOC_SITES = branch_sites(ALLOC_NODE)
eq(len(ALLOC_SITES), 6, "AllocNode direct-caller count")
alloc_k = {}
for va, kind in ALLOC_SITES:
    val = None
    for j in range(1, 17):
        v = mov_imm(W(va - 4 * j), 1)
        if v is not None:
            val = v
            break
    alloc_k[va] = val
eq(alloc_k, {0x40031DB4: 0, 0x40031F44: 0, 0x40032C10: 0,
             0x4005C908: 1, 0x40064AB4: 0, 0x4007C9E4: 0},
   "AllocNode caller k map (k=1 only at FileDentry2FileID)")
print(f"#   AllocNode callers {['%08X(k=%s)' % (v, alloc_k[v]) for v, _ in ALLOC_SITES]}")

# The post-op hook that reaches the 0x1009 close: 0x402E7490(0x1009) -> 0x402EAFB8.
word(0x402E74A4, 0xE3013009, "post-op hook: movw r3,#0x1009")
bt(0x402E74AC, 0x402E74D8, "post-op hook: 0x1009 -> its arm")
lit_val(0x402E74D8, 0x402EAFB8, "post-op hook: 0x1009 arm -> 0x402EAFB8")

# The 0x1007 GetObjectHandles arm must not open a file (safe while armed).
eq(call_through_literal(*HANDLER_EXTENT[0x1007], WRAPPED_OPEN), [],
   "0x1007 GetObjectHandles: no wrapped-open site")

# --- D. The close chain to FreeNode(k=1) -----------------------------------
print("\n## D. close -> vfs_close_like -> posix_close -> FsCloseFile_S -> FreeNode(rec,1,node)")
word(WRAPPED_CLOSE, 0xE3500000, "wrapped close prologue cmp r0,#0")
word(WRAPPED_CLOSE + 0x10, 0xE59F302C, "wrapped close literal load")
lit_val(WRAPPED_CLOSE + 0x10, VFS_CLOSE, "wrapped close -> vfs_close_like literal")
word(WRAPPED_CLOSE + 0x14, 0xE12FFF33, "wrapped close blx vfs_close_like")
bt(0x40010298, POSIX_CLOSE, "vfs_close_like bl posix_close")
word(POSIX_CLOSE, 0xE92D4037, "posix_close prologue")
word(0x4002F4F8, 0xE5923264, "posix_close ldr r3,[r2,#0x264]")
word(0x4002F504, 0xE5933048, "posix_close ldr r3,[r3,#0x48] (FS close entry)")
word(0x4002F520, 0xE5920260, "posix_close ldr r0,[r2,#0x260]")
word(0x4002F528, 0xE12FFF33, "posix_close blx r3")
eq(W(0x40D64F9C + 0x48), 0x4005AD00, "FAT descriptor +0x48 close entry")
eq(W(0x40D65040 + 0x48), 0x4005F554, "exFAT descriptor +0x48 close entry")
bt(0x4005AD08, FS_CLOSE, "FAT close -> FsCloseFile_S(0x40033454)")
bt(0x4005F55C, FS_CLOSE, "exFAT close -> FsCloseFile_S(0x40033454)")
word(FS_CLOSE, 0xE92D4070, "FsCloseFile_S prologue")
word(0x400334A4, 0xE5D13071, "FsCloseFile_S ldrb r3,[node+0x71]")
word(0x400334D4, 0xE5953014, "FsCloseFile_S ldr r3,[r5+0x14] (dentry)")
word(0x400334D8, 0xE5D32088, "FsCloseFile_S ldrb r2,[node+0x88] (refcount)")
word(0x40033518, 0xE3A01001, "FsCloseFile_S mov r1,#1 (k=1)")
bt(0x40033520, FREE_NODE, "FsCloseFile_S bl FreeNode(rec,1,node)")
eq(mov_imm(W(0x40033518), 1), 1, "close FreeNode k == 1")
word(FREE_NODE, 0xE92D45F8, "FreeNode prologue")
word(0x4005C510, 0xE0877286, "FreeNode add r7,r7,r6,lsl #5 (slot k)")
word(0x4005C514, 0xE5973890, "FreeNode ldr r3,[r7,#0x890] (per-k worker slot)")
word(0x4005C528, 0xE12FFF33, "FreeNode blx r3 (the per-k worker)")
word(0x4005C5A8, 0xE596387C, "FreeNode ldr r3,[r6,#0x87C] (free head)")
word(0x4005C5AC, 0xE5843000, "FreeNode str r3,[r4] (node->next = free head)")
word(0x4005C5B0, 0xE586487C, "FreeNode str r4,[r6,#0x87C] (free head = node)")
eq(((VFS + 0x20) + 0x890) & 0xFFFFFFFF, 0x40E4F150, "k=1 FreeNode worker slot VA")

# --- E. Pool geometry: the install-time values behind the 0x1027 window -----
print("\n## E. Slot-0 / slot-1 pool geometry installed by FUN_4005BC7C")
INIT = 0x4005BC7C
word(INIT, 0xE92D45F8, "initializer prologue")
lit_val(0x4005BE04, VFS, "initializer r4 = VFS")
lit_val(0x4005BE18, 0x40E4F158, "slot0 pool base literal")
word(0x4005BE20, 0xE5843878, "slot0 +0x878 = pool base")
word(0x4005BE24, 0xE3A03E2A, "slot0 stride mov r3,#0x2A0")
word(0x4005BE28, 0xE5843884, "slot0 +0x884 = stride")
word(0x4005BE2C, 0xE3A03078, "slot0 capacity mov r3,#0x78")
word(0x4005BE30, 0xE5843888, "slot0 +0x888 = capacity")
lit_val(0x4005BE34, 0x4005B8E4, "slot0 AllocNode hook literal")
word(0x4005BE3C, 0xE584388C, "slot0 +0x88C = 0x4005B8E4")
lit_val(0x4005BE40, 0x4005B90C, "slot0 +0x890 worker literal")
word(0x4005BE48, 0xE5843890, "slot0 +0x890 = 0x4005B90C")
lit_val(0x4005BE4C, 0x4005B72C, "slot0 finder literal")
word(0x4005BE54, 0xE5843894, "slot0 +0x894 = 0x4005B72C")
lit_val(0x4005BE5C, 0x40E62C58, "slot1 pool base literal")
word(0x4005BE64, 0xE5843898, "slot1 +0x898 = pool base")
word(0x4005BE68, 0xE3A03018, "slot1 stride mov r3,#0x18")
word(0x4005BE6C, 0xE58438A4, "slot1 +0x8A4 = stride")
word(0x4005BE70, 0xE3A0303C, "slot1 capacity mov r3,#0x3C")
word(0x4005BE74, 0xE58438A8, "slot1 +0x8A8 = capacity")
lit_val(0x4005BE78, 0x4005B8C4, "slot1 AllocNode hook literal (the installed worker)")
word(0x4005BE84, 0xE58438AC, "slot1 +0x8AC = 0x4005B8C4")
word(0x4005BE88, 0xE58458B0, "slot1 +0x8B0 = 0 (no FreeNode worker)")
word(0x4005BE8C, 0xE58458B4, "slot1 +0x8B4 = 0 (no finder)")
word(INIT, 0xE92D45F8, "initializer re-read")

# The free-list builder proves how stride/capacity are consumed.
word(0x4005B6D0, 0xE59F3050, "builder ldr r3,=VFS")
word(0x4005B6D8, 0xE0832280, "builder add r2,r3,r0,lsl #5")
word(0x4005B6DC, 0xE5923878, "builder ldr r3,[r2,#0x878] (pool base)")
word(0x4005B6E0, 0xE5920888, "builder ldr r0,[r2,#0x888] (capacity)")
word(0x4005B6E4, 0xE592C884, "builder ldr ip,[r2,#0x884] (stride)")
word(0x4005B6E8, 0xE582387C, "builder free_head = pool base")
word(0x4005B6FC, 0xE081400C, "builder node = prev + stride")
word(0x4005B700, 0xE5814000, "builder node->next = next")
word(0x4005B70C, 0xE1520000, "builder loop cmp i, capacity-1")
word(0x4005B718, 0xE3A02000, "builder last node next = 0")

# The zero-length worker difference (slot 1 memsets 0x18; slot 0 memsets 0x9D).
word(0x4005B8C4, 0xE92D4010, "slot1 worker prologue")
word(0x4005B8D0, 0xE3A02018, "slot1 worker mov r2,#0x18")
word(0x4005B8E4, 0xE92D4010, "slot0 worker prologue")
word(0x4005B8F0, 0xE3A0209D, "slot0 worker mov r2,#0x9D")
word(0x4005B90C, 0xE92D4038, "slot0 +0x890 worker prologue")

# --- F. Window arithmetic and what 0x1027 Send can read ---------------------
print("\n## F. The four control blocks in the 0x1027 window")
eq(REC_BASE, 0x40E4DF02, "window base")
eq(WIN_HI, 0x40E5DF12, "window end (exclusive)")
def off(va): return va - REC_BASE
for va, want_off, label in (
        (VFS + 0x87C, 0x121A, "slot0 free head"),
        (VFS + 0x880, 0x121E, "slot0 in-use head"),
        (VFS + 0x884, 0x1222, "slot0 stride"),
        (VFS + 0x888, 0x1226, "slot0 capacity"),
        (VFS + 0x88C, 0x122A, "slot0 AllocNode hook"),
        (VFS + 0x890, 0x122E, "slot0 FreeNode worker"),
        (VFS + 0x894, 0x1232, "slot0 finder"),
        (VFS + 0x898, 0x1236, "slot1 pool base field"),
        (VFS + 0x89C, 0x123A, "slot1 free head"),
        (VFS + 0x8A0, 0x123E, "slot1 in-use head"),
        (VFS + 0x8A4, 0x1242, "slot1 stride"),
        (VFS + 0x8A8, 0x1246, "slot1 capacity"),
        (VFS + 0x8AC, 0x124A, "slot1 AllocNode hook"),
        (VFS + 0x8B0, 0x124E, "slot1 FreeNode worker (0)"),
        (VFS + 0x8B4, 0x1252, "slot1 finder (0)"),
        (VFS + 0x878, 0x1216, "slot0 pool base field")):
    eq(off(va), want_off, f"{label} window offset")
    check(va + 4 <= WIN_HI, f"{label} inside the window")
print("#   block 0x121A = [k0 free, k0 in-use, k0 stride 0x2A0, k0 capacity 0x78]")
print("#   block 0x122A = [k0 hook, k0 +0x890, k0 finder, k1 pool base 0x40E62C58]")
print("#   block 0x123A = [k1 free, k1 in-use, k1 stride 0x18, k1 capacity 0x3C]")
print("#   block 0x124A = [k1 hook 0x4005B8C4, 0, 0, a DYNAMIC pool field (measured 0x40E4F3F8 = K0_BASE+0x2A0, unpinned)]")  # T-279 live fix v2

K0_BASE, K1_BASE = 0x40E4F158, 0x40E62C58
K0_END, K1_END = K1_BASE, K1_BASE + 0x3C * 0x18
eq(K0_BASE + 0x78 * 0x2A0, K0_END, "k0 pool [base, base+120*0x2A0) meets k1 base")
eq(K1_BASE + 0x3C * 0x18, K1_END, "k1 pool [base, base+60*0x18)")
check(K1_BASE > WIN_HI, "the k1 pool base is ABOVE the 0x1027 window end")
check(K0_BASE >= REC_BASE and K0_BASE < WIN_HI, "the k0 pool base is inside the window")
# The last k0 node whose 16-byte block is readable.
readable = [i for i in range(0x78) if K0_BASE + i * 0x2A0 + 16 <= WIN_HI]
eq(len(readable), 91, "k0 nodes with a readable 16-byte block (0..90)")
check(all(K0_BASE + i * 0x2A0 < WIN_HI for i in readable), "readable k0 node starts")
check(K1_BASE + 0 * 0x18 > WIN_HI, "every k1 node is unreadable by 0x1027 Send")
print(f"#   k0 readable: {len(readable)} nodes; k1 readable: 0 nodes")
print(f"#   k1 pool [{K1_BASE:#010x}, {K1_END:#010x}); window end {WIN_HI:#010x}")

# --- G. FreeNode callers and their k ---------------------------------------
print("\n## G. FreeNode(rec,k,node) census and the per-call k")
FREE_SITES = branch_sites(FREE_NODE)
eq(len(FREE_SITES), 16, "FreeNode direct-caller count")
free_map = {}
for va, kind in FREE_SITES:
    val = None
    for j in range(1, 17):
        v = mov_imm(W(va - 4 * j), 1)
        if v is not None:
            val = v
            break
    free_map[va] = val
close_k1 = {va for va, k in free_map.items() if k == 1}
eq(close_k1, {0x40033520, 0x40033D48, 0x400354EC, 0x4005D27C},
   "the k=1 FreeNode sites")
check(0x40033520 in close_k1, "FsCloseFile_S's site is k=1")
eq(free_map.get(0x40032DD4), 0, "FAT mount FreeNode k=0")
eq(free_map.get(0x4007CB38), 0, "exFAT mount FreeNode k=0")
# The dentry-scan free: the k is forced to 0 by the guard before the call.
word(0x40064F1C, 0xE5D91088, "scan ldrb r1,[sb,#0x88]")
word(0x40064F24, 0xE3510000, "scan cmp r1,#0")
word(0x40064F2C, 0x1A00000A, "scan bne skip the free (so r1 == 0 at the call)")
word(0x40064F30, 0xE1A00007, "scan mov r0,r7 (rec)")
word(0x40064F34, 0xE1A02009, "scan mov r2,sb (node)")
bt(0x40064F38, FREE_NODE, "scan bl FreeNode(rec,k=0,node)")
word(0x40064F3C, 0xE3500001, "scan cmp r0,#1 (the ==1 caller)")
print(f"#   sites {['%08X(k=%s)' % (v, free_map[v]) for v, _ in FREE_SITES]}")

# --- H. The 0x405E6868 service census: no 0x1008/0x1009/0x100A registration --
print("\n## H. SIDC/pima service census (25 BL) and its registered opcodes")
REG_SITES = branch_sites(REG_SERVICE)
eq(len(REG_SITES), 25, "BL 0x405E6868 site count")
codes, reg_ops = [], []
for va, kind in REG_SITES:
    code = None
    for j in range(1, 41):
        w = W(va - 4 * j)
        v = movw_imm(w, 0) if movw_imm(w, 0) is not None else mov_imm(w, 0)
        if v is not None:
            code = v
            break
    codes.append(code)
    if code == 0x100:
        op = None
        for j in range(1, 41):
            v = movw_imm(W(va - 4 * j), 1)
            if v is not None:
                op = v
                break
        reg_ops.append(op)
eq(sorted(set(c for c in codes if c is not None)),
   [0x100, 0x101, 0x203, 0x206, 0x208, 0x209, 0x20C, 0x20E, 0x20F],
   "service codes seen")
eq(sorted(o for o in reg_ops if o is not None), list(range(0x1021, 0x1028)),
   "code-0x100 registrations are exactly the seven vendor ops 0x1021..0x1027")
for op in (0x1008, 0x1009, 0x100A):
    check(op not in reg_ops, f"0x{op:04x} is NOT registered through 0x405E6868")
print(f"#   codes {codes}")
print(f"#   registered ops {['0x%04x' % o for o in reg_ops if o is not None]}")

# --- I. Mutation sensitivity (in-memory copies; the firmware is never touched)
print("\n## I. Mutation sensitivity of the load-bearing detectors")
BLOB = APP.read(0, APP_SIZE)


def mut(blob: bytes, va: int, new: int) -> bytes:
    b = bytearray(blob)
    o = APP.va_to_off(va)
    b[o:o + 4] = int(new).to_bytes(4, "little")
    return bytes(b)


def det_handler(b):            # 0x1009 handler literal
    return w_at(b, 0x402E7E28)


def det_slot(b):               # AllocNode's imm12
    return w_at(b, 0x4005C6D8) & 0xFFF


def det_stride(b):             # slot1 stride immediate
    return mov_imm(w_at(b, 0x4005BE68), 3)


def det_close_k(b):            # FsCloseFile_S's mov r1,#imm
    return mov_imm(w_at(b, 0x40033518), 1)


eq(det_handler(BLOB), HANDLERS[0x1009], "control: handler detector")
eq(det_slot(BLOB), 0x88C, "control: slot detector")
eq(det_stride(BLOB), 0x18, "control: geometry detector")
eq(det_close_k(BLOB), 1, "control: close-k detector")

m1 = mut(BLOB, 0x402E7E28, HANDLERS[0x100A])
check(det_handler(m1) != HANDLERS[0x1009], "M1 handler literal -> 0x100A is detected")
m2 = mut(BLOB, 0x4005C6D8, 0xE5923890)
check(det_slot(m2) != 0x88C, "M2 slot imm 0x88C -> 0x890 is detected")
m3 = mut(BLOB, 0x4005BE68, 0xE3A03E2A)
check(det_stride(m3) != 0x18, "M3 slot1 stride 0x18 -> 0x2A0 is detected")
m4 = mut(BLOB, 0x40033518, 0xE3A01000)
check(det_close_k(m4) != 1, "M4 close k 1 -> 0 is detected")
neg = mut(BLOB, 0x40004064, 0xE1A00000)
check(det_handler(neg) == HANDLERS[0x1009] and det_slot(neg) == 0x88C
      and det_stride(neg) == 0x18 and det_close_k(neg) == 1,
      "negative control: an unrelated word does not move any detector")

# --- J. Capstone cross-check of the pinned branch targets -------------------
print("\n## J. Independent decoder cross-check")
if capstone is None:
    print("#   capstone unavailable: skipped (not a failure; the canonical python3 has it)")
    check(True, "capstone availability recorded")
else:
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    for site, want in ((0x402E7980, 0x402E7B00), (0x402E7990, 0x402E7AF8),
                       (0x402E79A0, 0x402E7B10), (0x402E52FC, None),
                       (0x4005C908, ALLOC_NODE), (0x40033520, FREE_NODE),
                       (0x400336F4, 0x4005C8E8), (0x40064F38, FREE_NODE)):
        if want is None:
            continue
        raw = W(site).to_bytes(4, "little")
        ins = next(md.disasm(raw, site), None)
        ok = ins is not None and ins.mnemonic.startswith("b") and ins.mnemonic not in ("bic", "blx", "bx")
        got = None
        if ok:
            try:
                got = int(ins.op_str.lstrip("#"), 16)
            except ValueError:
                ok = False
        check(ok and got == want,
              f"capstone {site:#010x}: {getattr(ins, 'mnemonic', None)} {getattr(ins, 'op_str', None)} "
              f"-> {got}, want {want:#010x}")
    # A16/A32 word-order control: the AllocNode slot load.
    raw = W(0x4005C6D8).to_bytes(4, "little")
    ins = next(md.disasm(raw, 0x4005C6D8), None)
    check(ins is not None and ins.mnemonic == "ldr" and "#0x88c" in ins.op_str,
          "capstone cross-check of AllocNode ldr r3,[r2,#0x88c]")

# --- summary ---------------------------------------------------------------
print()
if FAILS:
    print(f"FAIL: {len(FAILS)} of {CHECKS} checks failed")
    for f in FAILS:
        print(f"  - {f}")
    sys.exit(1)
print(f"PASS: {CHECKS} checks, 0 FAIL")
sys.exit(0)
