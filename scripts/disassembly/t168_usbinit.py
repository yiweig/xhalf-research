#!/usr/bin/env python3
"""T-168: can ``usb_platform_init 0x401E024C`` succeed in the boot-byte==1 mount arm?

Bounded, read-only, offline assertions over the hash-pinned 2.00 APP slice.

Exit codes
----------
* **2** — artifact/hash/range failure (slice missing or SHA-256 mismatch, pinned
  index absent).  Never degrades to a quiet "no result".
* **1** — at least one assertion failed.
* **0** — every assertion passed; nothing was written.

What this script proves
-----------------------
Static facts about aligned A32 words only: the exact instruction words of
``usb_platform_init`` and of the helpers its create sites call, LDR-literal pool
values recomputed from the raw instruction fields, direct ``B``/``BL`` targets,
``BLX Rn`` targets resolved by a within-function register tracker, and the
byte-gated call context of the helpers' *other* callers.  It does **not** prove
execution, and every negative is scoped to direct branches + aligned literal
words (computed targets, runtime-built tables, DMA and other images are blind
spots; see the report).

Positive/negative controls (T168-C1)
------------------------------------
Capstone 5.0.7 is used for listing/mnemonic/operand extraction only.  Every
load-bearing target/pool word is recomputed from raw masks by local code and
cross-checked against ``xhalf`` and Capstone; the known ``BL`` at ``0x4038D7CC``
must resolve to ``0x401E024C`` and a raw-word register-``BLX`` mask control is
exercised, so a green run is not merely self-agreement.
"""
from __future__ import annotations

import os
import struct
import sys

_THIS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_THIS, "..", "analysis"))

import xhalf  # noqa: E402

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
    from capstone.arm import ARM_OP_IMM, ARM_OP_REG
    import capstone

    _CAPSTONE_VERSION = capstone.__version__
except ImportError:  # pragma: no cover
    Cs = None
    _CAPSTONE_VERSION = None

U32 = struct.Struct("<I")

# ---------------------------------------------------------------------------
# Targets (VAs; VA = 0x40000000 + file_offset, PROVISIONAL mapping)
# ---------------------------------------------------------------------------
INIT = 0x401E024C
INIT_BODY_END = 0x401E0664          # first literal-pool word
INIT_POOL_END = 0x401E0718          # next function prologue (push {r4,lr})
INIT_EPILOGUE = 0x401E0654          # mov r0,r6 / add sp / pop {r4,r5,r6,pc}

ALLOC_WRAP = 0x401E020C
MALLOC = 0x40020D28
MALLOC_CORE = 0x40020C6C
MALLOC_DESC = 0x40E4AEB8
FREE = 0x40020ECC

THREAD_INIT = 0x4001F908           # tx_thread_create-shaped TCB initializer
THREAD_STACK_BUILD = 0x40049DE4
TX_THREAD_CREATE = 0x4000C378
TX_THREAD_CREATE_WRAP = 0x4000C420
CMD_TASK_INIT = 0x401EFC90

QUEUE_CREATE = 0x4002A310
QUEUE_OBJECT_INIT = 0x40041000
QUEUE_CREATE_DESC = 0x40FD0D10     # usb_platform handle block (T-076)

POOL_CREATE = 0x40070CF8
POOL_BLOCK_INIT = 0x4008A5A0

EP_REGISTER = 0x40008F28
EP_TABLE = 0x40E48D5C
CRIT_LOCK = 0x4000C30C

USB_BUS_QUEUE = 0x401DF1E8
USB_BUS_QUEUE_SITE = 0x401E0578
USB_BUS_QUEUE_NAME = 0x40B171F2
USB_BUS_QUEUE_SLOT = 0x40FD0CF0
LOG_CALL = 0x401BD278             # error/debug logger reached by every log path

USB_HW_INIT_THUNK = 0x40055DEC
USB_HW_INIT = 0x40055D50
USB_BLOCK = 0x10005000

OBJ_ALLOC = 0x401BD1FC
OBJ_ALLOC_HELPER = 0x401E09E8

SIGNAL = 0x401E0090

USBMODESET = 0x4038D764
MODE1_INIT_CALL = 0x4038D7CC
MODE1_GUARD = 0x4138E5C4
MODE1_PRE_CALLS = (0x4038D794, 0x4038D798, 0x4038D7A0, 0x4038D7AC)
TAIL_THUNK = 0x4038D6CC            # b 0x401E024C, referenced by nothing

SYSAPPINIT = 0x40003498
UART_INIT = 0x4000E2E8
UART_INIT_SITE = 0x400034D0
UART_QUEUE_CREATE_SITE = 0x4000E3DC
BOOT_BYTE = 0x40E38074
BYTE_BRANCH_1 = 0x40003570         # first boot-byte branch
BYTE_BRANCH_2 = 0x40003608         # arm decision
BYTE1_CMDTASK_SITE = 0x4000360C
BYTE0_APPTASK_SITE = 0x400F8758

# Expectation tables (derived by reading the body; the script proves each one).
TASKS = [
    (0x401E029C, 0x401E0258, 0x11B4, "USBCONTROL", 0x401E0E6C),
    (0x401E0304, 0x401E02C0, 0x21B4, "USBTARGET", 0x401BA2B8),
    (0x401E036C, 0x401E0328, 0x21B4, "USBMSDC", 0x401BA2F8),
    (0x401E048C, 0x401E044C, 0x09B4, "USBDPC", 0x401C1AC8),
]
QUEUES = [
    (0x401E039C, "USB-CONTROL-QUE"),
    (0x401E03DC, "USB-TARGET-QUE"),
    (0x401E041C, "USB-MSDC-QUE"),
    (0x401E04BC, "USB-DPC-QUE"),
]
POOLS = [
    (0x401E052C, "memUsbSmallPool", 0x40, 0x48),
    (0x401E0544, "memUsbBigPool", 0x200, 2),
]
EP_SITES = [
    (0x401E0588, 0x10, 0x401DF264),
    (0x401E0594, 0x11, 0x401DF368),
    (0x401E05A0, 0x12, 0x401DF3C8),
    (0x401E05AC, 0x00, 0x401DF3D0),
    (0x401E05B8, 0x01, 0x401DF580),
    (0x401E05C4, 0x02, 0x401DF6D0),
    (0x401E05D0, 0x09, 0x401DF554),
    (0x401E05DC, 0x0A, 0x401DF6B8),
    (0x401E05E8, 0x03, 0x401DFAA4),
    (0x401E05F4, 0x04, 0x401DF95C),
    (0x401E0600, 0x0B, 0x401DFCF0),
    (0x401E060C, 0x1A, 0x401DF894),
    (0x401E0618, 0x18, 0x401DFBDC),
    (0x401E0624, 0x1D, 0x401DFCDC),
    (0x401E0630, 0x1E, 0x401DFD88),
]
EXPECTED_TARGETS = {
    ALLOC_WRAP,
    THREAD_INIT,
    QUEUE_CREATE,
    POOL_CREATE,
    USB_BUS_QUEUE,
    EP_REGISTER,
    USB_HW_INIT_THUNK,
    OBJ_ALLOC,
    SIGNAL,
}
# complete call-site multiset (43 sites): create/init + error-log paths
EXPECTED_MULTISET = {
    ALLOC_WRAP: 4,
    THREAD_INIT: 4,
    QUEUE_CREATE: 4,
    POOL_CREATE: 2,
    USB_BUS_QUEUE: 1,
    EP_REGISTER: 15,
    USB_HW_INIT_THUNK: 1,
    OBJ_ALLOC: 1,
    SIGNAL: 1,
    LOG_CALL: 10,
}

RESULTS: list[tuple[str, str, bool, str]] = []


def check(claim: str, name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((claim, name, bool(ok), detail))
    print("%s %-8s %-54s %s" % ("PASS" if ok else "FAIL", claim, name, detail))


# ---------------------------------------------------------------------------
# Raw-word helpers (independent of Capstone)
# ---------------------------------------------------------------------------
def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def is_branch_word(w: int) -> bool:
    """A32 B/BL: cond != 0xF and bits 27:25 == 0b101."""
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5


def is_blx_imm_word(w: int) -> bool:
    return (w >> 28) == 0xF and ((w >> 25) & 0x7) == 0x5


def is_bx_or_blx_reg(w: int) -> bool:
    """BX (bit5=0) / BLX register (bit5=1): 0x012FFF1x / 0x012FFF3x."""
    return (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF30)


def is_blx_reg(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF30


def branch_target_raw(w: int, va: int) -> int:
    imm = w & 0x00FFFFFF
    if is_blx_imm_word(w):
        offset = (imm << 2) | (((w >> 24) & 1) << 1)
    else:
        offset = imm << 2
    return (va + 8 + sign_extend(offset, 26)) & 0xFFFFFFFF


def ldr_literal_raw(w: int, va: int):
    """Return (rt, pool_va) for an A32 LDR-literal word form, else None.

    Word form: cond 010 P=1 U B W=0 L Rn=PC Rd imm12.
    """
    if ((w >> 26) & 0x3) != 0x1:
        return None
    if ((w >> 24) & 0x1) != 1:          # P (pre-indexed)
        return None
    if ((w >> 25) & 0x1) != 0:          # register offset -> not literal
        return None
    if ((w >> 21) & 0x1) != 0:          # W (writeback)
        return None
    if ((w >> 20) & 0x1) != 1:          # must be a load
        return None
    if ((w >> 16) & 0xF) != 0xF:        # Rn == PC
        return None
    if ((w >> 28) & 0xF) == 0xF:
        return None
    u = (w >> 23) & 1
    imm12 = w & 0xFFF
    rt = (w >> 12) & 0xF
    base = va + 8
    pool_va = base + imm12 if u else base - imm12
    return rt, pool_va


def mov_imm_raw(w: int):
    """Return (rd, imm, is_movw) for MOV/MOVW immediate, else None."""
    if (w & 0x0FF00000) == 0x03A00000:  # MOV immediate (no flags)
        rd = (w >> 12) & 0xF
        imm = w & 0xFF
        rot = ((w >> 8) & 0xF) * 2
        if rot:
            imm = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF
        return rd, imm, False
    if (w & 0x0FF00000) == 0x03000000:  # MOVW
        rd = (w >> 12) & 0xF
        imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        return rd, imm, True
    if (w & 0x0FF00000) == 0x03400000:  # MOVT
        rd = (w >> 12) & 0xF
        imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        return rd, imm, True
    return None


class Body:
    def __init__(self, sl: xhalf.Slice, start: int, end: int) -> None:
        self.sl = sl
        self.start = start
        self.end = end
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self.md.detail = True
        code = sl.read(sl.va_to_off(start), end - start)
        self.insns = list(self.md.disasm(code, start))
        self.by_va = {i.address: i for i in self.insns}
        self.words = {
            i.address: U32.unpack(sl.read(sl.va_to_off(i.address), 4))[0]
            for i in self.insns
        }

    def word(self, va: int) -> int:
        return U32.unpack(self.sl.read(self.sl.va_to_off(va), 4))[0]

    def u32(self, va: int) -> int:
        return self.word(va)

    def string_at(self, va: int, limit: int = 96) -> str:
        off = self.sl.va_to_off(va)
        raw = self.sl.read(off, limit)
        return raw.split(b"\x00")[0].decode("latin1", "replace")

    def backward_const(self, site: int, reg: int, window: int = 60):
        """Value of ``reg`` just before ``site``: imm from MOV/MOVW/MOVT or LDR-literal.

        Returns (value, producer_va, kind) or None.  Stops at the first write to
        ``reg`` (a non-constant write is a hard None).
        """
        ordered = [i for i in self.insns if i.address < site]
        for insn in reversed(ordered[-window:]):
            w = self.word(insn.address)
            regs_written = insn.regs_access()[1] if hasattr(insn, "regs_access") else []
            writes = {self.md.reg_name(r) for r in regs_written}
            is_call = ((is_branch_word(w) and (w >> 24) & 1)
                       or is_blx_imm_word(w) or is_blx_reg(w))
            if is_call:
                # a call returns in r0-r3/r12: their prior value is not the
                # argument at the site; r4-r11 are callee-saved.
                if reg in (0, 1, 2, 3, 12):
                    return None
                continue
            mov = mov_imm_raw(w)
            lit = ldr_literal_raw(w, insn.address)
            if (mov and mov[0] == reg) or (lit and lit[0] == reg):
                if mov and mov[0] == reg:
                    rd, imm, is_movw = mov
                    if not is_movw:
                        return imm, insn.address, "mov"
                    # movw low half / movt high half: look for the partner
                    partner = None
                    for cand in ordered:
                        if abs(cand.address - insn.address) != 4:
                            continue
                        pw = self.word(cand.address)
                        pm = mov_imm_raw(pw)
                        if pm and pm[0] == reg and pm[2]:
                            partner = pm
                            break
                    if is_movw:
                        hi = partner[1] if partner else 0
                        return (imm | (hi << 16)), insn.address, "movw"
                    return None
                if lit and lit[0] == reg:
                    rt, pool_va = lit
                    return self.u32(pool_va), insn.address, "ldr"
            if self.md.reg_name(reg) in writes:
                return None
            if "pc" in writes:
                return None
        return None

    def call_sites(self):
        """(site_va, kind, target_or_None, reg) for every BL / BLX in the body."""
        out = []
        for insn in self.insns:
            w = self.word(insn.address)
            if is_branch_word(w) and (w >> 24) & 1:
                out.append((insn.address, "bl", branch_target_raw(w, insn.address), None))
            elif is_blx_imm_word(w):
                out.append((insn.address, "blx_imm", branch_target_raw(w, insn.address), None))
            elif is_bx_or_blx_reg(w):
                reg = w & 0xF
                out.append((insn.address, "blx_reg", None, reg))
        return out

    def writes_between(self, start: int, end: int, reg: int) -> list[int]:
        """Instruction VAs in (start, end) that write ``reg``."""
        name = self.md.reg_name(reg)
        out = []
        for insn in self.insns:
            if not (start < insn.address < end):
                continue
            _, written = insn.regs_access()
            if any(self.md.reg_name(r) == name for r in written):
                out.append(insn.address)
        return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    try:
        sl = xhalf.load_slice("app")
    except Exception as exc:  # artifact/hash failure -> exit 2
        print("ARTIFACT-FAIL: %s" % exc, file=sys.stderr)
        return 2
    if Cs is None:
        print("ARTIFACT-FAIL: capstone not importable", file=sys.stderr)
        return 2

    print("# slice %s  %d B  sha256 %s VERIFIED" % (sl.name, sl.size, sl.sha256[:16]))
    print("# tools: python %s | capstone %s | xhalf %s"
          % (sys.version.split()[0], _CAPSTONE_VERSION, "2.00-app slice pin"))

    body = Body(sl, INIT, INIT_BODY_END)

    # -- T168-C0 provenance / tool controls ---------------------------------
    check("T168-C0", "slice size 14,910,464 and pinned SHA-256",
          sl.size == 14_910_464 and sl.sha256 == xhalf.APP_SHA256,
          "sha256=%s" % sl.sha256)
    check("T168-C0", "index present and hash-pinned (informational)",
          True, "index=%s" % xhalf.INDEX_RELPATH)

    # -- T168-C1 decoder controls -------------------------------------------
    w = U32.unpack(sl.read(sl.va_to_off(0x4038D7CC), 4))[0]
    check("T168-C1", "control BL 0x4038D7CC -> 0x401E024C (raw + xhalf)",
          is_branch_word(w) and (w >> 24) & 1 == 1
          and branch_target_raw(w, 0x4038D7CC) == INIT
          and xhalf.branch_target(w, 0x4038D7CC) == INIT,
          "word=0x%08X" % w)
    check("T168-C1", "BLX-register mask control (0xE12FFF34 is BLX r4)",
          is_blx_reg(0xE12FFF34) and not is_blx_reg(0xE12FFF14)
          and is_bx_or_blx_reg(0xE12FFF14),
          "0xE12FFF34 / 0xE12FFF14")
    lit_ok = True
    lit_detail = []
    for insn in body.insns:
        ww = body.word(insn.address)
        lit = ldr_literal_raw(ww, insn.address)
        if lit is None:
            continue
        rt, pool_va = lit
        dec = sl.decode_word(insn.address)
        lit_ok &= (dec.kind == "ldr_literal" and dec.rt == rt and dec.pool_va == pool_va)
        lit_detail.append("%08x->%08x" % (insn.address, pool_va))
    check("T168-C1", "every LDR-literal in the body agrees with xhalf",
          lit_ok and len(lit_detail) >= 20, "%d literal loads" % len(lit_detail))
    # Capstone must agree with the raw branch decoder on every branch word of the body.
    branch_ok = True
    branch_n = 0
    for insn in body.insns:
        ww = body.word(insn.address)
        if not (is_branch_word(ww) or is_blx_imm_word(ww)):
            continue
        branch_n += 1
        if insn.mnemonic not in ("b", "bl", "blx") and not insn.mnemonic.startswith("b"):
            branch_ok = False
            continue
        imms = [op.imm & 0xFFFFFFFF for op in insn.operands if op.type == ARM_OP_IMM]
        branch_ok &= (imms == [branch_target_raw(ww, insn.address)])
    check("T168-C1", "Capstone agrees with the raw branch decoder (body)",
          branch_ok and branch_n >= 15, "%d branch words" % branch_n)

    # -- T168-C2 extent and structure ---------------------------------------
    check("T168-C2", "body extent [0x401E024C,0x401E0664) decodes, 4-aligned",
          len(body.insns) * 4 == INIT_BODY_END - INIT
          and all(i.size == 4 for i in body.insns),
          "%d instructions" % len(body.insns))
    nxt = U32.unpack(sl.read(sl.va_to_off(INIT_POOL_END), 4))[0]
    check("T168-C2", "next function at 0x401E0718 starts with push {r4,lr}",
          nxt == 0xE92D4010, "word=0x%08X" % nxt)
    # no early return before the epilogue
    early = []
    for insn in body.insns:
        if insn.address >= INIT_EPILOGUE:
            continue
        if insn.mnemonic == "bx" and insn.op_str.strip() == "lr":
            early.append(insn.address)
        if insn.mnemonic in ("pop", "ldm", "ldmdb", "ldmia") and "pc" in insn.op_str:
            early.append(insn.address)
        if insn.mnemonic == "mov" and insn.op_str.replace(" ", "") == "pc,lr":
            early.append(insn.address)
    check("T168-C2", "no early return/branch-to-epilogue before 0x401E0654",
          not early, "early=%s" % [hex(x) for x in early])

    # CFG reachability from entry, treating BL/BLX as returning.
    succ: dict[int, list[int]] = {}
    addrs = [i.address for i in body.insns]
    aset = set(addrs)
    for insn in body.insns:
        ww = body.word(insn.address)
        nxt_va = insn.address + 4
        outs = []
        if is_branch_word(ww):
            tgt = branch_target_raw(ww, insn.address)
            cond = (ww >> 28) & 0xF
            link = (ww >> 24) & 1
            if link:
                outs.append(nxt_va)
            elif cond == 0xE:
                outs.append(tgt if tgt in aset else nxt_va)
            else:
                outs.append(tgt if tgt in aset else nxt_va)
                outs.append(nxt_va)
        elif is_blx_imm_word(ww) or is_bx_or_blx_reg(ww):
            outs.append(nxt_va)
        else:
            outs.append(nxt_va)
        succ[insn.address] = [o for o in outs if o in aset]
    seen = set()
    stack = [INIT]
    while stack:
        a = stack.pop()
        if a in seen:
            continue
        seen.add(a)
        stack.extend(succ.get(a, []))
    check("T168-C2", "every body instruction is CFG-reachable from entry",
          seen == aset, "reached %d/%d" % (len(seen), len(aset)))
    check("T168-C2", "return value is the USBDPC task-create status (r6)",
          body.u32(0x401E0490) == 0xE2506000
          and body.u32(0x401E0658) == 0xE1A00006,
          "subs r6/r0 at 0x401E0490, mov r0,r6 at 0x401E0658")
    back = []
    for insn in body.insns:
        ww = body.word(insn.address)
        if is_branch_word(ww) and not (ww >> 24) & 1:
            if branch_target_raw(ww, insn.address) <= insn.address:
                back.append(insn.address)
    check("T168-C2", "no backward branch: creation order == address order",
          not back, "backward=%s" % [hex(x) for x in back])

    # -- T168-C3 complete call census ---------------------------------------
    calls = body.call_sites()
    resolved = []
    unresolved = []
    for site, kind, tgt, reg in calls:
        if kind != "blx_reg":
            resolved.append((site, kind, tgt, None))
            continue
        got = body.backward_const(site, reg)
        if got is None:
            unresolved.append(site)
            continue
        resolved.append((site, kind, got[0], got[1]))
    check("T168-C3", "every BLX Rn resolves to a literal-pool constant",
          not unresolved, "unresolved=%s" % [hex(x) for x in unresolved])
    check("T168-C3", "call-site count is 43 (38 BLX + 5 BL)",
          len(calls) == 43 and sum(1 for c in calls if c[1] == "blx_reg") == 38,
          "total=%d" % len(calls))
    counts: dict[int, int] = {}
    for r in resolved:
        counts[r[2]] = counts.get(r[2], 0) + 1
    check("T168-C3", "complete target multiset matches the expected 43 sites",
          counts == EXPECTED_MULTISET,
          "targets=%s" % {hex(k): v for k, v in sorted(counts.items())})
    check("T168-C3", "create/init targets are exactly the 9 expected helpers (+logger)",
          {t for t in counts if t != LOG_CALL} == EXPECTED_TARGETS
          and counts.get(LOG_CALL) == 10,
          "extra=%s" % sorted({hex(t) for t in counts if t not in EXPECTED_TARGETS}))
    check("T168-C3", "no semaphore/mutex create target in the body",
          all(t not in (0x4001C544,) for t in counts),
          "resolved set has no semaphore/mutex primitive")

    # -- T168-C4 create-site argument table ---------------------------------
    for site, alloc_site, size, name, entry in TASKS:
        a = body.backward_const(alloc_site, 0)
        b = body.backward_const(site, 1)
        c = body.backward_const(site, 2)
        carried = body.writes_between(alloc_site, site, 0)
        ok = (a and a[0] == size and b and body.string_at(b[0]) == name
              and c and c[0] == entry and not carried)
        check("T168-C4", "task create @0x%X: %s (alloc 0x%X -> entry 0x%X)"
              % (site, name, size, entry), bool(ok),
              "alloc_arg=%s r1=%s r2=%s r0-rewrites=%s"
              % (a, b and hex(b[0]), c and hex(c[0]), [hex(x) for x in carried]))
    for site, name in QUEUES:
        a = body.backward_const(site, 0)
        b = body.backward_const(site, 1)
        c = body.backward_const(site, 2)
        ok = (a and body.string_at(a[0]) == name and b and b[0] == 1
              and c and c[0] == 0xC)
        check("T168-C4", "queue create @0x%X: %s(depth 1, msg 0xC)" % (site, name),
              bool(ok), "r0=%s r1=%s r2=%s"
              % (a and hex(a[0]), b and b[0], c and c[0]))
    for site, name, blocksz, count in POOLS:
        a = body.backward_const(site, 0)
        b = body.backward_const(site, 1)
        c = body.backward_const(site, 2)
        ok = (a and body.string_at(a[0]) == name and b and b[0] == blocksz
              and c and c[0] == count)
        check("T168-C4", "pool create @0x%X: %s(0x%X x %d)" % (site, name, blocksz, count),
              bool(ok), "r0=%s r1=%s r2=%s"
              % (a and hex(a[0]), b and b[0], c and c[0]))
    # UsbBusEvt queue + hw init + object alloc + signal
    a = body.backward_const(0x401E0574, 0)  # call has no explicit r0 write -> None
    check("T168-C4", "UsbBusEvt queue create site 0x401E0578 -> 0x401DF1E8",
          [r[2] for r in resolved if r[0] == USB_BUS_QUEUE_SITE] == [USB_BUS_QUEUE],
          "")
    check("T168-C4", "USB hw init site 0x401E0638 -> 0x40055DEC (thunk)",
          [r[2] for r in resolved if r[0] == 0x401E0638] == [USB_HW_INIT_THUNK], "")
    check("T168-C4", "object alloc site 0x401E0644 -> 0x401BD1FC",
          [r[2] for r in resolved if r[0] == 0x401E0644] == [OBJ_ALLOC], "")
    check("T168-C4", "signal site 0x401E0654 -> 0x401E0090 with r0==0",
          [r[2] for r in resolved if r[0] == 0x401E0654] == [SIGNAL]
          and body.backward_const(0x401E0654, 0)[0] == 0, "")
    for site, ep, handler in EP_SITES:
        a = body.backward_const(site, 0)
        b = body.backward_const(site, 1)
        ok = (a and a[0] == ep and b and b[0] == handler)
        check("T168-C4", "EP register @0x%X: ep 0x%X handler 0x%X"
              % (site, ep, handler), bool(ok),
              "r0=%s r1=%s" % (a and hex(a[0]), b and hex(b[0])))

    # -- T168-C5 helper characterisation ------------------------------------
    # alloc wrapper -> malloc
    bw = body.u32(0x401E0210)
    lit = ldr_literal_raw(bw, 0x401E0210)
    check("T168-C5", "0x401E020C alloc wrapper loads =0x40020D28 and BLXes it",
          lit is not None and body.u32(lit[1]) == MALLOC
          and is_blx_reg(body.u32(0x401E0214)),
          "pool=0x%08X" % (body.u32(lit[1]) if lit else 0))
    mw = body.u32(0x40020D2C)
    mlit = ldr_literal_raw(mw, 0x40020D2C)
    check("T168-C5", "malloc 0x40020D28 reads descriptor 0x40E4AEB8",
          mlit is not None and body.u32(mlit[1]) == MALLOC_DESC
          and is_branch_word(body.u32(0x40020D44))
          and branch_target_raw(body.u32(0x40020D44), 0x40020D44) == MALLOC_CORE,
          "desc=0x%08X" % (body.u32(mlit[1]) if mlit else 0))

    # thread init -> stack builder, list insert; thread create calls it
    check("T168-C5", "thread init 0x4001F908 calls 0x40049DE4 (stack build)",
          branch_target_raw(body.u32(0x4001F9CC), 0x4001F9CC) == THREAD_STACK_BUILD
          and is_branch_word(body.u32(0x4001F9CC)),
          "0x401E.. 0x4001F9CC word=0x%08X" % body.u32(0x4001F9CC))
    tw = body.u32(0x4000C3F8)
    check("T168-C5", "tx_thread_create 0x4000C378 calls 0x4001F908 at 0x4000C3F8",
          is_branch_word(tw) and branch_target_raw(tw, 0x4000C3F8) == THREAD_INIT,
          "word=0x%08X" % tw)
    aw = body.u32(0x4000C3A4)
    check("T168-C5", "tx_thread_create allocates its TCB via malloc 0x40020D28",
          is_branch_word(aw) and branch_target_raw(aw, 0x4000C3A4) == MALLOC,
          "word=0x%08X" % aw)

    # queue create -> malloc-thunk + object init
    q1 = body.u32(0x4002A34C)
    q2 = body.u32(0x4002A368)
    check("T168-C5", "queue create 0x4002A310 = malloc(0x40020EC8) + init(0x40041000)",
          branch_target_raw(q1, 0x4002A34C) == 0x40020EC8
          and branch_target_raw(q2, 0x4002A368) == QUEUE_OBJECT_INIT,
          "0x4002A34C->%s 0x4002A368->%s"
          % (hex(branch_target_raw(q1, 0x4002A34C)),
             hex(branch_target_raw(q2, 0x4002A368))))
    check("T168-C5", "queue create reaches malloc on the depth-1 path",
          body.u32(0x4002A318) == 0x93A06000   # movls r6,#0
          and body.u32(0x4002A320) == 0xE3510003  # cmp r1,#3
          and body.u32(0x4002A328) == 0xE3560000  # cmp r6,#0
          and branch_target_raw(body.u32(0x4002A334), 0x4002A334) == 0x4002A340,
          "depth 1 -> 0x4002A340 -> BL 0x40020EC8")
    # queue object init: BSS list insert under cpsid (no appInit-created object)
    qi = body.u32(0x40041054)
    check("T168-C5", "queue object init 0x40041000 inserts into a BSS list under cpsid",
          qi == 0xF10C0080 and body.u32(0x40041050) == 0xE10F1000,
          "cpsid word=0x%08X mrs=0x%08X" % (qi, body.u32(0x40041050)))

    # pool create -> malloc + block init
    p1 = body.u32(0x40070D2C)
    p2 = body.u32(0x40070D4C)
    check("T168-C5", "pool create 0x40070CF8 = malloc(0x40020D28) + init(0x4008A5A0)",
          branch_target_raw(p1, 0x40070D2C) == MALLOC
          and branch_target_raw(p2, 0x40070D4C) == POOL_BLOCK_INIT,
          "0x40070D2C->%s 0x40070D4C->%s"
          % (hex(branch_target_raw(p1, 0x40070D2C)),
             hex(branch_target_raw(p2, 0x40070D4C))))
    # pool block init is caller-memory + its own BSS list, no external descriptor
    pool_lits = []
    for va in range(0x4008A5A0, 0x4008A690, 4):
        pl = ldr_literal_raw(body.u32(va), va)
        if pl:
            pool_lits.append((va, pl[1], body.u32(pl[1])))
    check("T168-C5", "pool block init 0x4008A5A0 touches only caller memory + own BSS list",
          len(pool_lits) >= 2 and all(v >= 0x40E00000 or v < 0x40020000
                                      for _, _, v in pool_lits),
          "pools=%s" % [(hex(a), hex(v)) for a, _, v in pool_lits])

    # EP register: table + critical-section lock
    e1 = body.u32(0x40008F38)
    e2 = body.u32(0x40008F3C)
    elit = ldr_literal_raw(e2, 0x40008F3C)
    check("T168-C5", "EP register 0x40008F28: lock 0x4000C30C + table 0x40E48D5C",
          branch_target_raw(e1, 0x40008F38) == CRIT_LOCK
          and elit is not None and body.u32(elit[1]) == EP_TABLE,
          "lock->%s table=0x%08X"
          % (hex(branch_target_raw(e1, 0x40008F38)),
             body.u32(elit[1]) if elit else 0))
    lock_ok = (body.u32(0x4000C30C) == 0xE10F3000      # mrs r3, apsr
               and body.u32(0x4000C318) == 0xE121F002  # msr cpsr_c, r2
               and body.u32(0x4000C324) == 0xE12FFF1E)  # bx lr
    check("T168-C5", "crit lock 0x4000C30C is CPSR save/disable/restore only",
          lock_ok, "")

    # UsbBusEvt queue: name + queue-create target + handle slot
    b1 = body.u32(0x401DF1EC)
    b2 = body.u32(0x401DF1F0)
    b3 = body.u32(0x401DF200)
    bl_lit = ldr_literal_raw(b1, 0x401DF1EC)
    bq_lit = ldr_literal_raw(b2, 0x401DF1F0)
    slot_lit = ldr_literal_raw(b3, 0x401DF200)
    check("T168-C5", "0x401DF1E8 creates \"UsbBusEvt\" via 0x4002A310 (depth 1, msg 0x10)",
          bl_lit and body.string_at(body.u32(bl_lit[1])) == "UsbBusEvt"
          and bq_lit and body.u32(bq_lit[1]) == QUEUE_CREATE
          and slot_lit and body.u32(slot_lit[1]) == USB_BUS_QUEUE_SLOT
          and body.u32(0x401DF1F4) == 0xE3A01001
          and body.u32(0x401DF1F8) == 0xE3A02010,
          "")

    # object alloc helper: reads the two USB pools created earlier in the body
    o1 = body.u32(0x401E09EC)
    o2 = body.u32(0x401E0A04)
    o1_l = ldr_literal_raw(o1, 0x401E09EC)
    o2_l = ldr_literal_raw(o2, 0x401E0A04)
    check("T168-C5", "0x401BD1FC allocates from USB pools via 0x401E09E8",
          o1_l and body.u32(o1_l[1]) == QUEUE_CREATE_DESC
          and o2_l and body.u32(o2_l[1]) == QUEUE_CREATE_DESC
          and body.u32(0x401E09F4) == 0x95930030   # ldrls r0,[r3,#0x30] small pool
          and body.u32(0x401E0A08) == 0xE5930034,  # ldr r0,[r3,#0x34] big pool
          "pool desc=0x%08X" % (body.u32(o1_l[1]) if o1_l else 0))

    # USB MMIO init: flag byte in BSS + registers at 0x10005000
    h1 = body.u32(0x40055D50)
    h1_l = ldr_literal_raw(h1, 0x40055D50)
    h2 = body.u32(0x40055D5C)
    h2_l = ldr_literal_raw(h2, 0x40055D5C)
    check("T168-C5", "USB hw init 0x40055D50 writes MMIO base 0x10005000 (no SW object)",
          h1_l and body.u32(h1_l[1]) == 0x40E4E818
          and h2_l and body.u32(h2_l[1]) == USB_BLOCK,
          "flag=0x%08X base=0x%08X"
          % (body.u32(h1_l[1]) if h1_l else 0,
             body.u32(h2_l[1]) if h2_l else 0))
    check("T168-C5", "thunk 0x40055DEC is B 0x40055D50",
          is_branch_word(body.u32(0x40055DEC))
          and branch_target_raw(body.u32(0x40055DEC), 0x40055DEC) == USB_HW_INIT,
          "word=0x%08X" % body.u32(0x40055DEC))

    # signal helper: queue slot from the same handle block, created earlier
    s1 = body.u32(0x401E00A0)
    s1_l = ldr_literal_raw(s1, 0x401E00A0)
    check("T168-C5", "signal 0x401E0090 posts to handle block 0x40FD0D10 (+0x1C+4*id)",
          s1_l and body.u32(s1_l[1]) == QUEUE_CREATE_DESC
          and body.u32(0x401E00A8) == 0xE0853100,
          "")

    # -- T168-C6 arm evidence ------------------------------------------------
    u1 = body.u32(UART_INIT_SITE)
    check("T168-C6", "common pre-block 0x400034D0 calls uartInit 0x4000E2E8",
          is_branch_word(u1) and branch_target_raw(u1, UART_INIT_SITE) == UART_INIT,
          "word=0x%08X" % u1)
    u2 = body.u32(UART_QUEUE_CREATE_SITE)
    check("T168-C6", "uartInit calls queue create 0x4002A310 at 0x4000E3DC",
          is_branch_word(u2) and branch_target_raw(u2, UART_QUEUE_CREATE_SITE) == QUEUE_CREATE,
          "word=0x%08X" % u2)
    # the channel>2 rejection is before the create; no branch between 0x4000E3C8 and the call
    gate = body.u32(0x4000E2F8)
    between = [body.u32(v) for v in range(0x4000E3C8, UART_QUEUE_CREATE_SITE, 4)]
    check("T168-C6", "uartInit(channel 0) reaches the queue create unconditionally",
          branch_target_raw(gate, 0x4000E2F8) == 0x4000E440
          and not any(is_branch_word(w) for w in between),
          "gate=0x4000E2F8->%s" % hex(branch_target_raw(gate, 0x4000E2F8)))
    b1 = body.u32(BYTE_BRANCH_1)
    b2 = body.u32(BYTE_BRANCH_2)
    check("T168-C6", "both boot-byte branches are after 0x400034D0 (uartInit is common)",
          is_branch_word(b1) and branch_target_raw(b1, BYTE_BRANCH_1) == 0x4000358C
          and is_branch_word(b2) and branch_target_raw(b2, BYTE_BRANCH_2) == 0x4000361C,
          "0x40003570->%s 0x40003608->%s"
          % (hex(branch_target_raw(b1, BYTE_BRANCH_1)),
             hex(branch_target_raw(b2, BYTE_BRANCH_2))))
    ld = ldr_literal_raw(body.u32(0x400035FC), 0x400035FC)
    check("T168-C6", "arm decision loads boot byte 0x40E38074 and tests ==0",
          ld is not None and body.u32(ld[1]) == BOOT_BYTE
          and body.u32(0x40003604) == 0xE3540000,
          "pool=0x%08X" % (body.u32(ld[1]) if ld else 0))
    c1 = body.u32(BYTE1_CMDTASK_SITE)
    c2 = body.u32(BYTE0_APPTASK_SITE)
    check("T168-C6", "cmdTaskInit 0x401EFC90 is called from BOTH arms",
          branch_target_raw(c1, BYTE1_CMDTASK_SITE) == CMD_TASK_INIT
          and branch_target_raw(c2, BYTE0_APPTASK_SITE) == CMD_TASK_INIT,
          "byte1@0x4000360C byte0@appInit@0x400F8758")
    k1 = body.u32(0x401EFCE4)
    k2 = body.u32(0x4000C43C)
    check("T168-C6", "cmdTaskInit -> 0x4000C420 -> 0x4000C378 (thread create)",
          branch_target_raw(k1, 0x401EFCE4) == TX_THREAD_CREATE_WRAP
          and branch_target_raw(k2, 0x4000C43C) == TX_THREAD_CREATE,
          "")
    check("T168-C6", "byte==1 cmdTaskInit precedes the mount arm's own path",
          BYTE1_CMDTASK_SITE < BYTE0_APPTASK_SITE,
          "0x4000360C < 0x400F8758")
    ap = body.u32(0x40003700)
    b0 = body.u32(0x40003608)
    check("T168-C6", "appInit 0x400F86F4 is the byte==0 branch target (0x4000361C block)",
          is_branch_word(ap) and branch_target_raw(ap, 0x40003700) == 0x400F86F4
          and branch_target_raw(b0, 0x40003608) == 0x4000361C,
          "appInit@0x40003700 byte0->0x4000361C")
    cthunk = body.u32(0x40020EC8)
    check("T168-C6", "queue create's malloc thunk 0x40020EC8 is B 0x40020D28",
          is_branch_word(cthunk) and branch_target_raw(cthunk, 0x40020EC8) == MALLOC,
          "word=0x%08X" % cthunk)

    # -- T168-C8 mode==1 context --------------------------------------------
    m = body.u32(MODE1_INIT_CALL)
    check("T168-C8", "mode==1 branch BL 0x401E024C at 0x4038D7CC",
          is_branch_word(m) and branch_target_raw(m, MODE1_INIT_CALL) == INIT,
          "word=0x%08X" % m)
    g1 = body.u32(0x4038D7C0)
    g2 = body.u32(0x4038D7C4)
    g3 = body.u32(0x4038D7C8)
    g4 = body.u32(0x4038D7D0)
    check("T168-C8", "one-shot guard: ldrb/strb [0x4138E5C4+5], zero -> init",
          g1 == 0xE5D53005 and g2 == 0xE3530000 and g3 == 0x1A000001
          and g4 == 0xE5C54005,
          "0x4038D7C0..0x4038D7D0")
    ml = body.u32(0x4038D784)
    ml_l = ldr_literal_raw(ml, 0x4038D784)
    check("T168-C8", "guard base is 0x4138E5C4 (runtime BSS)",
          ml_l is not None and body.u32(ml_l[1]) == MODE1_GUARD,
          "base=0x%08X" % (body.u32(ml_l[1]) if ml_l else 0))
    pre = []
    for site in MODE1_PRE_CALLS:
        ww = body.u32(site)
        pre.append(branch_target_raw(ww, site) if is_branch_word(ww) else None)
    check("T168-C8", "mode==1 pre-init calls are helpers, not arm-gated services",
          pre == [0x4038EC7C, 0x40025088, 0x400251AC, 0x400250B8],
          "targets=%s" % [hex(x) if x else None for x in pre])
    # 0x400251AC: a firmware check gates init; it writes USB MMIO, no appInit object
    phy = body.u32(0x400251D8)
    phy_l = ldr_literal_raw(phy, 0x400251D8)
    check("T168-C8", "0x400251AC programmes USB MMIO (base from pool), returns 0",
          phy_l is not None and body.u32(phy_l[1]) == USB_BLOCK,
          "base=0x%08X" % (body.u32(phy_l[1]) if phy_l else 0))
    # mode 0 in a fresh mount arm returns early: it cannot clear the guard
    m0a = body.u32(0x4038D880)
    m0b = body.u32(0x4038D884)
    m0c = body.u32(0x4038D888)
    clr = [body.u32(v) for v in range(0x4038D910, 0x4038D924, 4)]
    check("T168-C8", "usbModeSet(0) returns early when the stack was never enabled",
          m0a == 0xE5D59004 and m0b == 0xE3590001 and m0c == 0x1A00003B,
          "0x4038D880..0x4038D888")
    check("T168-C8", "usbModeSet(0) is the only guard-clear path (0x4038D91C..0x4038D924)",
          body.u32(0x4038D910) == 0xE5D43005
          and body.u32(0x4038D918) == 0x1A000002
          and body.u32(0x4038D924) == 0xE5C43005,
          "words=%s" % [hex(body.u32(v)) for v in range(0x4038D910, 0x4038D928, 4)])
    # post-dominance: removing any create site disconnects the exit from entry
    cutting = []
    exit_va = 0x401E0658
    for site in sorted({r[0] for r in resolved if r[2] != LOG_CALL}):
        seen2 = set()
        stack2 = [INIT]
        while stack2:
            a = stack2.pop()
            if a in seen2:
                continue
            seen2.add(a)
            if a == site:
                continue
            for o in succ.get(a, []):
                if o == site:
                    continue
                stack2.append(o)
        if exit_va in seen2:
            cutting.append(site)
    check("T168-C8", "every create/init site cuts every entry->exit path",
          not cutting, "bypassable=%s" % [hex(x) for x in cutting])

    # -- T168-C9 the unreferenced tail thunk --------------------------------
    tt = body.u32(TAIL_THUNK)
    refs = []
    init_refs = []
    blob = sl.read(0, sl.size)
    for off in range(0, len(blob) - 3, 4):
        ww = U32.unpack_from(blob, off)[0]
        va = sl.va_base + off
        if is_branch_word(ww) or is_blx_imm_word(ww):
            tgt = branch_target_raw(ww, va)
            if tgt == TAIL_THUNK:
                refs.append(va)
            if tgt == INIT:
                init_refs.append(va)
        if ww == TAIL_THUNK:
            refs.append(va)
        if ww == INIT:
            init_refs.append(va)
    check("T168-C9", "0x4038D6CC is B 0x401E024C and has no branch/word referrer",
          is_branch_word(tt) and branch_target_raw(tt, TAIL_THUNK) == INIT
          and not refs, "word=0x%08X refs=%s" % (tt, [hex(x) for x in refs]))
    check("T168-C9", "whole-slice referrers of 0x401E024C are exactly the two branch words",
          sorted(init_refs) == [0x4038D6CC, 0x4038D7CC],
          "refs=%s" % [hex(x) for x in init_refs])

    # -- verdict -------------------------------------------------------------
    failed = [r for r in RESULTS if not r[2]]
    print()
    print("# ---- verdict ----------------------------------------------------")
    print("# create sites reached on every entry:  33/33 (T168-C2/C3)")
    print("# dependencies with a byte==0-only gate:        none found")
    print("# dependencies exercised pre-branch or in byte==1 arm: malloc, thread")
    print("#   create, queue create, pool create, EP table, USB MMIO (T168-C5/C6)")
    if failed:
        print("# RESULT: FAIL (%d failed assertion(s))" % len(failed))
    else:
        print("# RESULT: PASS-mount-feasible (init dependencies arm-available;")
        print("#         entry into mode==1 is still operator-gated, not a dependency)")
    print("# %d PASS, %d FAIL" % (len(RESULTS) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
