#!/usr/bin/env python3
"""T-159 — APP debug-shell command-table census (mechanical enumeration + triage).

Question
--------
What is the true shape and membership of the ThreadX debug-shell command table
behind the dispatcher at 0x4067880C (installed at [0x412C702C]), and which of its
entries reach a USB-personality / boot-primitive / updater-entry primitive?

Method
------
1.  Fail closed on the approved APP slice hash (``xhalf.load_slice('app')``,
    SHA-256 80350bd2...).  Nothing is written; only ``os.pread`` reads occur.
2.  Re-derive the dispatcher arithmetic from its raw words (stride 12, name at
    ``sl+0``, help at ``sl+4``, handler at ``sl+8``, ``sl`` initial 0x40E17AC4,
    handler base 0x40E17AC0, bound 0x88) and assert the exact instruction and
    pool words.  The table is then read mechanically: 136 slots.
3.  For every populated handler, run a *bounded* recursive ARM disassembly
    (Capstone 5.0.7 + an independent branch-arithmetic re-implementation for
    the assertions): follow conditional/unconditional B, BL/BLX(imm), and
    ``ldr pc,[pc, ...]`` jump tables; stop at ``bx lr`` / ``pop {...,pc}`` /
    ``ldm sp!,{...,pc}``.  Collect direct callees and literal-pool strings.
4.  Compute a depth-3 transitive callee closure per handler from the cached
    per-function walks and test membership in the *named* primitive set below.
    "Not in the closure" is scoped: it excludes computed/registered targets.
5.  Separately decode every ``BL 0x4038D6D0`` site in the whole image and its
    immediate ``r0`` argument, so "which handler selects USB mode 4" does not
    depend on the closure heuristic.

What this script does NOT prove
-------------------------------
Runtime reachability, USB enumeration, or that any handler body executes.  The
address mapping VA = 0x40000000 + slice_offset is inherited (PROVISIONAL).
Call edges are direct BL/BLX(imm) only; computed targets are blind spots.

Exit codes: 0 all assertions passed; 1 assertion failure; 2 artifact/hash error.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

try:
    from capstone import (
        CS_ARCH_ARM,
        CS_GRP_CALL,
        CS_GRP_JUMP,
        CS_GRP_RET,
        CS_MODE_ARM,
        CS_OP_IMM,
        CS_OP_MEM,
        CS_OP_REG,
        Cs,
    )
    from capstone.arm import ARM_CC_AL, ARM_CC_INVALID, ARM_REG_PC
except ImportError:  # pragma: no cover
    print("FATAL: capstone is required (pip install capstone)", file=sys.stderr)
    raise SystemExit(2)

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "analysis"))
import xhalf  # noqa: E402

# ---------------------------------------------------------------------------
# Constants (evidence below is asserted word-by-word)
# ---------------------------------------------------------------------------
BASE = 0x40000000
DISPATCHER = 0x4067880C
TABLE_SLOTS = 136                     # cmp r8,#0x88
SLOT_STRIDE = 12                      # add sl,sl,#0xc / mov r2,#0xc ; mla
SLOT0 = 0x40E17AC4                    # first {name,help,handler} record
HANDLER_BASE = 0x40E17AC0             # mla base; handler = +0xC
POOL_SL = 0x4067963C                  # ldr sl,[pc,#0xe0c] at 0x40678828
POOL_HBASE = 0x40679640               # ldr r3,[pc,#0xde0] at 0x40678858

WIFI_SLOT = 115
WIFI_NAME_PTR = 0x40CE5600
WIFI_HELP_PTR = 0x40CE5605
WIFI_HANDLER = 0x4067D380
WIFI_ROW_ADDR = 0x40E18028
SENTINEL_SLOT = 135
EMPTY_STR = 0x40CDFED6

# Named primitives from prior validated work (cited in the report).
PRIMITIVES = {
    0x4038D6D0: "usb_mode_setter (map[mode] -> USBTARGET index)",
    0x4038D764: "usb_start_stop",
    0x401B9FCC: "usbtarget_index_setter",
    0x401BA32C: "usbtarget_target_flag",
    0x401E1280: "mode4_state_machine (slot 0)",
    0x401E19C4: "state3_op_dispatch",
    0x401E1F40: "state6_boot_body",
    0x401EB1EC: "stub_executor (DMA copy + icache + blx)",
    0x401ED070: "static_boot_stub",
    0x401EFD50: "do_cmd (re-enters shell parser)",
    0x401EFACC: "shell_parser",
    0x401251B4: "power_off (SP5K_POWER_OFF)",
    0x40158FFC: "focus_ring_isr_dispatch",
    0x4015CA94: "sp5kResourceFileLoad",
    0x40125284: "cold_flag_getter (FgUsbMode&0xF==8 ? 0 : 1)",
    0x40125E4C: "colddata_write (A:/RO_RES/COLDDATA.BIN)",
    0x40522140: "reboot_mode_store",
    0x40159668: "reboot_tail",
    0x405C88C4: "mode4_sticky_setter",
}

# Globals that carry boot/personality state.
G_SHELL_DISPATCH = 0x412C702C
G_USBTARGET = 0x40FC7B78
G_USBSTATE = 0x40E65950
G_CALIBDATA = 0x40E4DF02
OFF_FG_USBMODE = 0x6A
OFF_BOOTTYPE = 0x68

FAILS: list[str] = []
CHECKS = 0


def check(cond: bool, label: str, detail: str = "") -> bool:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILS.append(label + ((" :: " + detail) if detail else ""))
    return bool(cond)


def eq(actual, expected, label: str) -> bool:
    return check(actual == expected, label, "got %r expected %r" % (actual, expected))


# ---------------------------------------------------------------------------
# Independent A32 helpers (not xhalf) for assertion purposes
# ---------------------------------------------------------------------------
def is_branch_word(w: int) -> bool:
    return (w >> 28) != 0xF and ((w >> 25) & 0x7) == 0x5


def is_blx_word(w: int) -> bool:
    return (w >> 28) == 0xF and ((w >> 25) & 0x7) == 0x5


def branch_target(w: int, va: int) -> int:
    """Independent B/BL/BLX(imm) target: PC = va+8, imm26 = imm24<<2 (|H<<1)."""
    if is_blx_word(w):
        imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
    elif is_branch_word(w):
        imm26 = (w & 0xFFFFFF) << 2
    else:
        raise ValueError("not a branch word: 0x%08X" % w)
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return (va + 8 + imm26) & 0xFFFFFFFF


def mov_r0_imm(w: int) -> int | None:
    """MOV r0,#imm8 (data-processing immediate form) -> imm, else None."""
    if (w & 0xFFFFF000) == 0xE3A00000:
        return w & 0xFF
    return None


# ---------------------------------------------------------------------------
# Slice access
# ---------------------------------------------------------------------------
class App:
    def __init__(self) -> None:
        try:
            self.s = xhalf.load_slice("app")
        except xhalf.ArtifactError as exc:
            print("FATAL (fail-closed): %s" % exc, file=sys.stderr)
            raise SystemExit(2)
        self.b = self.s.read(0, self.s.size)
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self.md.detail = True

    def u32(self, va: int) -> int:
        off = va - BASE
        if off < 0 or off + 4 > len(self.b):
            raise xhalf.SliceBoundsError("VA 0x%08X outside slice" % va)
        return struct.unpack_from("<I", self.b, off)[0]

    def cstr(self, va: int, limit: int = 96, min_len: int = 2) -> str:
        off = va - BASE
        if off < 0 or off >= len(self.b):
            return ""
        end = off
        while end < len(self.b) and end - off < limit and self.b[end] not in (0,):
            end += 1
        raw = self.b[off:end]
        if len(raw) < min_len or not all(0x20 <= c <= 0x7E for c in raw):
            return ""
        return raw.decode("ascii")


# ---------------------------------------------------------------------------
# Bounded recursive disassembly
# ---------------------------------------------------------------------------
class Walker:
    """Per-function ARM traversal with jump-table resolution.

    Deliberately conservative: it only *follows* control flow, never executes,
    and the caches are per-process.  A function that falls through into data is
    bounded by ``max_insns`` and the visited set, so no unbounded wander.
    """

    def __init__(self, app: App, max_insns: int = 3000) -> None:
        self.app = app
        self.max_insns = max_insns
        self.cache: dict[int, tuple[list[int], list[int], list[str]]] = {}

    def _decode(self, va: int):
        off = va - BASE
        if off < 0 or off + 4 > len(self.app.b) or va & 3:
            return None
        ins = list(self.app.md.disasm(self.app.b[off:off + 4], va))
        return ins[0] if ins else None

    def func(self, entry: int):
        hit = self.cache.get(entry)
        if hit is not None:
            return hit
        seen: set[int] = set()
        work = [entry]
        callees: set[int] = set()
        strings: set[str] = set()
        while work:
            a = work.pop()
            while True:
                if a in seen or len(seen) >= self.max_insns:
                    break
                ins = self._decode(a)
                if ins is None:
                    break
                seen.add(a)
                mn, ops = ins.mnemonic, ins.op_str
                grp = ins.groups
                # Capture literal-pool strings.
                if (
                    mn.startswith("ldr")
                    and len(ins.operands) > 1
                    and ins.operands[1].type == CS_OP_MEM
                    and ins.operands[1].mem.base == ARM_REG_PC
                    and ins.operands[1].mem.index == 0
                ):
                    pool = a + 8 + ins.operands[1].mem.disp
                    try:
                        v = self.app.u32(pool)
                    except xhalf.SliceBoundsError:
                        v = 0
                    st = self.app.cstr(v)
                    if st:
                        strings.add(st)
                # PC write through a literal / jump table.
                if (
                    mn.startswith("ldr")
                    and ins.operands
                    and ins.operands[0].type == CS_OP_REG
                    and ins.operands[0].reg == ARM_REG_PC
                    and len(ins.operands) > 1
                    and ins.operands[1].type == CS_OP_MEM
                    and ins.operands[1].mem.base == ARM_REG_PC
                ):
                    mem = ins.operands[1].mem
                    if mem.index and not (mem.index in (0,)):
                        base = a + 8 + mem.disp
                        for k in range(64):
                            try:
                                t = self.app.u32(base + 4 * k)
                            except xhalf.SliceBoundsError:
                                break
                            if BASE <= t < BASE + self.app.s.size:
                                work.append(t)
                            else:
                                break
                    else:
                        try:
                            t = self.app.u32(a + 8 + mem.disp)
                        except xhalf.SliceBoundsError:
                            t = 0
                        if BASE <= t < BASE + self.app.s.size:
                            work.append(t)
                    break
                if CS_GRP_CALL in grp:
                    for op in ins.operands:
                        if op.type == CS_OP_IMM:
                            callees.add(op.imm)
                    a = ins.address + ins.size
                    continue
                if CS_GRP_JUMP in grp:
                    cond = ins.cc
                    target = None
                    for op in ins.operands:
                        if op.type == CS_OP_IMM:
                            target = op.imm
                    if target is not None and BASE <= target < BASE + self.app.s.size:
                        work.append(target)
                    if cond in (ARM_CC_AL, ARM_CC_INVALID):
                        break
                    a = ins.address + ins.size
                    continue
                if CS_GRP_RET in grp or mn == "bx":
                    break
                if mn in ("pop", "ldm") and "pc" in ops:
                    break
                if mn in ("mov", "add", "sub") and ops.startswith("pc,"):
                    break
                a = ins.address + ins.size
        out = (sorted(seen), sorted(callees), sorted(strings))
        self.cache[entry] = out
        return out

    def closure(self, entry: int, depth: int = 3, cap: int = 400):
        seen = {entry}
        frontier = [(entry, 0)]
        edges: list[tuple[int, int]] = []
        while frontier:
            va, d = frontier.pop(0)
            if d >= depth or len(seen) > cap:
                continue
            _, callees, _ = self.func(va)
            for c in callees:
                edges.append((va, c))
                if c not in seen:
                    seen.add(c)
                    frontier.append((c, d + 1))
        return seen, edges


# ---------------------------------------------------------------------------
# Domain helpers
# ---------------------------------------------------------------------------
def bl_sites(app: App, target: int) -> list[int]:
    out = []
    n = len(app.b) & ~3
    for i in range(0, n, 4):
        w = struct.unpack_from("<I", app.b, i)[0]
        if not is_branch_word(w):
            continue
        if branch_target(w, BASE + i) == target:
            out.append(BASE + i)
    return out


def arg_before(app: App, site: int, lookback: int = 6) -> int | None:
    """Immediate r0 argument for a BL at ``site`` (mov r0,#imm or ldr r0,=imm)."""
    for k in range(1, lookback + 1):
        w = app.u32(site - 4 * k)
        imm = mov_r0_imm(w)
        if imm is not None:
            return imm
        if (w & 0xFFFFF000) == 0xE59F0000:  # ldr r0,[pc,#imm]
            disp = w & 0xFFF
            pool = site - 4 * k + 8 + (disp if (w >> 23) & 1 else -disp)
            try:
                return app.u32(pool)
            except xhalf.SliceBoundsError:
                return None
    return None


CLASSIFY = [
    ("usb_loader_arm", 0x4038D6D0),
    ("usb_start_stop", 0x4038D764),
    ("usbtarget_idx", 0x401B9FCC),
    ("boot_state6", 0x401E1F40),
    ("stub_executor", 0x401EB1EC),
    ("static_boot_stub", 0x401ED070),
    ("do_cmd", 0x401EFD50),
    ("resource_file_load", 0x4015CA94),
    ("file_write_0x40125E4C", 0x40125E4C),
    ("power_off", 0x401251B4),
    ("reboot_mode", 0x40522140),
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--inventory", action="store_true", help="print the full 136-row table")
    ap.add_argument("--quiet", action="store_true", help="summary only")
    args = ap.parse_args()

    app = App()

    # ------------------------------------------------------------------
    # T159-C0 provenance
    # ------------------------------------------------------------------
    eq(app.s.size, 14_910_464, "C0 slice size")
    eq(app.s.sha256, xhalf.APP_SHA256, "C0 slice sha256")

    # ------------------------------------------------------------------
    # T159-C1 dispatcher geometry, word by word
    # ------------------------------------------------------------------
    words = {
        0x40678828: 0xE59FAE0C,   # ldr sl,[pc,#0xe0c]
        0x4067883C: 0xE59A1000,   # ldr r1,[sl]
        0x4067884C: 0xE59A3008,   # ldr r3,[sl,#8]
        0x40678858: 0xE59F3DE0,   # ldr r3,[pc,#0xde0]
        0x4067885C: 0xE3A0200C,   # mov r2,#0xc
        0x40678860: 0xE0283892,   # mla r8,r2,r8,r3
        0x40678870: 0xE598300C,   # ldr r3,[r8,#0xc]
        0x40678880: 0xE12FFF33,   # blx r3
        0x4067888C: 0xE3580088,   # cmp r8,#0x88
        0x40678890: 0xE28AA00C,   # add sl,sl,#0xc
    }
    for va, w in words.items():
        eq(app.u32(va), w, "C1 dispatcher word 0x%08X" % va)
    eq(app.u32(POOL_SL), SLOT0, "C1 pool sl = 0x40E17AC4")
    eq(app.u32(POOL_HBASE), HANDLER_BASE, "C1 pool handler base = 0x40E17AC0")

    # ------------------------------------------------------------------
    # T159-C2 decode controls (independent vs xhalf)
    # ------------------------------------------------------------------
    eq(is_branch_word(0xE1A00000), False, "C2 control: mov r0,r0 is not a branch")
    site = 0x4067D384  # bl 0x4067D30C inside the wifi handler
    w = app.u32(site)
    eq(branch_target(w, site), 0x4067D30C, "C2 control: BL 0x4067D384 -> 0x4067D30C")
    eq(xhalf.branch_target(w, site), branch_target(w, site), "C2 control: xhalf agrees on BL")
    blx_site = 0x405C88C0
    w = app.u32(blx_site)
    eq(is_blx_word(w), True, "C2 control: 0x405C88C0 is BLX(imm)")
    eq(branch_target(w, blx_site), 0x405C88CE, "C2 control: BLX target incl. H<<1")

    # ------------------------------------------------------------------
    # T159-C3 mechanical table enumeration
    # ------------------------------------------------------------------
    rows = []
    for i in range(TABLE_SLOTS):
        name_p = app.u32(SLOT0 + SLOT_STRIDE * i)
        help_p = app.u32(SLOT0 + SLOT_STRIDE * i + 4)
        handler = app.u32(SLOT0 + SLOT_STRIDE * i + 8)
        rows.append((i, SLOT0 + SLOT_STRIDE * i, name_p, help_p, handler,
                     app.cstr(name_p, min_len=1), app.cstr(help_p, min_len=1)))

    populated = [r for r in rows if r[6] and r[4] != 0]
    eq(len(rows), 136, "C3 slot count 136")
    eq(len(populated), 135, "C3 populated rows 135 (incl. 3 no-op stubs)")
    sentinel = rows[SENTINEL_SLOT]
    eq(sentinel[2], EMPTY_STR, "C3 slot 135 name is the empty string")
    eq(sentinel[4], 0, "C3 slot 135 handler is 0 (loop still checks [sl+8]!=0)")
    # every populated row: handler inside the slice, 4-byte aligned
    bad = [r for r in populated if not (BASE <= r[4] < BASE + app.s.size) or r[4] & 3]
    eq(bad, [], "C3 all populated handlers are aligned in-slice addresses")

    wifi = rows[WIFI_SLOT]
    eq(wifi[1], WIFI_ROW_ADDR, "C3 wifi row address 0x40E18028")
    eq((wifi[2], wifi[3], wifi[4]), (WIFI_NAME_PTR, WIFI_HELP_PTR, WIFI_HANDLER),
       "C3 wifi row = {name,help,handler}")
    eq(wifi[5], "wifi", "C3 wifi name")
    eq(wifi[6], "Deb_WiFiTest", "C3 wifi help")

    # Duplicate names resolve to the first slot (strcmp loop, no unlink).
    names = {}
    for r in populated:
        names.setdefault(r[5], []).append(r[0])
    dups = {k: v for k, v in names.items() if len(v) > 1}
    eq(sorted(dups.get("mtr", [])), [25, 32], "C3 duplicate 'mtr' slots 25/32")
    eq(sorted(dups.get("test_Halation", [])), [7, 18], "C3 duplicate 'test_Halation' slots 7/18")

    # ------------------------------------------------------------------
    # T159-C4 bounded disassembly: no-op stub count and coverage
    # ------------------------------------------------------------------
    walker = Walker(app)
    noop, empty_body = [], []
    per_handler = {}
    for r in populated:
        idx, _, _, _, handler, name, _ = r
        seen, callees, strings = walker.func(handler)
        per_handler[idx] = (seen, callees, strings)
        if len(seen) == 1 and app.u32(handler) == 0xE12FFF1E:
            noop.append((idx, name, handler))
        if not seen:
            empty_body.append((idx, name, handler))
    eq(empty_body, [], "C4 every populated handler yields at least one instruction")
    # The 19-entry stub block 0x4066C160..0x4066C1A8 is 19 consecutive bx lr.
    eq(len(noop), 19, "C4 exactly 19 handlers are single `bx lr` stubs")
    eq(sorted(n[2] for n in noop), [0x4066C160 + 4 * k for k in range(19)],
       "C4 stub handlers occupy 0x4066C160..0x4066C1AC")

    # A no-op row is a real command name with no behaviour in this image.
    stub_names = sorted(n[1] for n in noop)
    for want in ("bt", "iperf", "ping", "mfi"):
        check(want in stub_names, "C4 stub name present: %s" % want)

    # ------------------------------------------------------------------
    # T159-C5 closure triage against the named primitive set
    # ------------------------------------------------------------------
    flagged = {}
    colddata_path = "A:\\RO_RES\\COLDDATA.BIN"
    for idx, (seen, callees, strings) in per_handler.items():
        cl, _edges = walker.closure(rows[idx][4], depth=3, cap=400)
        hits = [label for label, addr in CLASSIFY if addr in cl]
        allstr = set()
        for fn_va in cl:
            allstr.update(walker.func(fn_va)[2])
        if colddata_path in allstr:
            hits.append("COLDDATA_path")
        if hits:
            flagged[idx] = hits
    # Assert the decidable ones (not merely "found something").
    eq("usb_loader_arm" in flagged.get(111, []), True, "C5 sys (111) reaches usb_mode_setter")
    eq("usb_start_stop" in flagged.get(111, []), True, "C5 sys reaches usb_start_stop")
    eq("resource_file_load" in flagged.get(111, []), True, "C5 sys reaches sp5kResourceFileLoad")
    eq("usb_loader_arm" in flagged.get(123, []), True, "C5 DPC (123) reaches usb_mode_setter")
    eq("usb_loader_arm" in flagged.get(124, []), True, "C5 clbt (124) reaches usb_mode_setter")
    eq("do_cmd" not in flagged.get(111, []), True, "C5 sys does not call do_cmd")
    # vqlsc's do_cmd is a fixed-string injection (verified in t159_compose.py).
    eq("do_cmd" in flagged.get(60, []), True, "C5 vqlsc (60) reaches do_cmd")

    # ------------------------------------------------------------------
    # T159-C6 USB mode-setter argument census (whole image)
    # ------------------------------------------------------------------
    mode_sites = bl_sites(app, 0x4038D6D0)
    mode_args = {}
    for s in mode_sites:
        mode_args[s] = arg_before(app, s)
    hist = {}
    for v in mode_args.values():
        hist[v] = hist.get(v, 0) + 1
    eq(len(mode_sites), 31, "C6 31 direct B/BL sites to sp5kUsbModeSet")
    eq(hist.get(4), 13, "C6 thirteen sites pass mode 4")
    tail = [s for s in mode_sites if not ((app.u32(s) >> 24) & 1)]
    eq(tail, [0x4031D57C], "C6 exactly one tail `b` site (computed mode)")
    # Which shell handler owns a mode-4 site? Exactly one: sys slot 111.
    handler_of = {}
    for r in populated:
        handler_of[r[4]] = (r[0], r[5])
    sys_sites = [s for s in mode_sites if 0x40673548 <= s < 0x40673D20]
    eq(sys_sites, [0x406737A4], "C6 the only shell-region mode site is sys/0x406737A4")
    eq(mode_args.get(0x406737A4), 4, "C6 sys case 4 passes mode 4")
    clbt_sites = [s for s in mode_sites if 0x40522BA8 <= s < 0x40523F00]
    check(0x405235B8 in clbt_sites, "C6 clbt passes mode 2 at 0x405235B8")
    check(0x40523654 in clbt_sites, "C6 clbt passes mode 4 at 0x40523654")

    # ------------------------------------------------------------------
    # T159-C7 the mode->index map and the sys case-4 block
    # ------------------------------------------------------------------
    eq(app.u32(0x4038D6DC), 0xE59F1070, "C7 usb_mode_setter loads the map literal")
    eq(app.u32(0x4038D754), 0x40B74837, "C7 map literal = 0x40B74837")
    mapbytes = bytes(app.b[0xB74837:0xB74837 + 7])
    eq(mapbytes, bytes([0xFF, 0x03, 0x01, 0x02, 0x00, 0x01, 0x04]), "C7 map bytes")
    eq(mapbytes[4], 0x00, "C7 map[4] == 0 (USBTARGET index 0)")
    eq(app.u32(0x4038D738), 0xEBF8B223, "C7 bl 0x401B9FCC after index lookup")

    # sys jump table
    eq(app.u32(0x40673568), 0x979FF103, "C7 sys: ldrls pc,[pc,r3,lsl#2]")
    sys_tbl = 0x40673570
    eq(app.u32(sys_tbl + 4 * 4), 0x40673780, "C7 sys case 4 -> 0x40673780")
    eq(app.u32(0x406737A0), 0xE3A00004, "C7 sys case 4: mov r0,#4")
    eq(app.u32(0x406737A4), 0xEBF467C9, "C7 sys case 4: bl 0x4038D6D0")
    eq(app.u32(0x406737A8), 0xE3A00001, "C7 sys case 4: mov r0,#1")
    eq(app.u32(0x406737AC), 0xEBF467EC, "C7 sys case 4: bl 0x4038D764")
    eq(app.u32(0x40673794), 0xE59F15CC, "C7 sys case 4 loads USBTEST.TXT literal")
    eq(app.u32(0x40673D68), 0x40CDFCCD, "C7 USBTEST.TXT pointer")

    # ------------------------------------------------------------------
    # T159-C8 persistent cold-data writers (FgUsbMode / boottype)
    # ------------------------------------------------------------------
    eq(app.u32(0x40673C98), 0xE59F4188, "C8 sys case 36 loads CalibData base")
    eq(app.u32(0x40673E28), G_CALIBDATA, "C8 sys case 36 base = 0x40E4DF02")
    eq(app.u32(0x40673CDC), 0xE1C516BA, "C8 sys case 37: strh [CalibData+0x6A]")
    eq(app.u32(0x40673CF8), 0xEBEAC853, "C8 sys case 37: bl 0x40125E4C (file write)")
    eq(app.u32(0x40522F9C), 0xE59F1BA4, "C8 clbt boottype block")
    eq(app.u32(0x40523010), 0xE1C436B8, "C8 clbt boottype: strh [CalibData+0x68]")
    eq(app.u32(0x4052309C), 0xE1C436BA, "C8 clbt usbmode: strh [CalibData+0x6A]")
    eq(app.u32(0x4051D524), 0xE1C536BA, "C8 DPC: strh [CalibData+0x6A]")
    eq(app.u32(0x4051D538), 0xEBF02243, "C8 DPC: bl 0x40125E4C (file write)")
    eq(app.u32(0x405230A0), 0xE3A02B01, "C8 clbt usbmode: mov r2,#0x400 (write len)")
    eq(app.u32(0x40125288), 0xE1D306BA, "C8 cold_flag_getter reads [CalibData+0x6A]")

    # ------------------------------------------------------------------
    # T159-C9 scoped negatives
    # ------------------------------------------------------------------
    # (a) no direct branch from any handler body to the state-6 / stub family
    forbidden = (0x401E1F40, 0x401EB1EC, 0x401ED070, 0x401E1280)
    direct = []
    for idx, (seen, _c, _s) in per_handler.items():
        for va in seen:
            try:
                w = app.u32(va)
            except xhalf.SliceBoundsError:
                continue
            if not is_branch_word(w):
                continue
            if branch_target(w, va) in forbidden:
                direct.append((idx, va, branch_target(w, va)))
    eq(direct, [], "C9 no handler body branches to the state-6/stub family")

    # (b) the string 'json' does not occur in the slice (T-141 control)
    eq(app.b.lower().count(b"json"), 0, "C9 'json' absent from the APP slice")
    eq(app.b.lower().count(b"usbeth"), 0, "C9 'usbeth' absent from the APP slice")

    # (c) no handler name/help/string spells the UPD boot-file verb
    tokens = {r[5] for r in populated} | {r[6] for r in populated}
    for bad in ("updater", "firmware", "upgrade", "recovery", "boot "):
        check(not any(bad in t.lower() for t in tokens),
              "C9 no shell row name/help contains %r" % bad)

    # ------------------------------------------------------------------
    # Output
    # ------------------------------------------------------------------
    if not args.quiet:
        print("# T-159 APP debug-shell command-table census")
        print("# slice app %d B sha256 %s VERIFIED" % (app.s.size, app.s.sha256))
        print("# dispatcher 0x%08X  slot0 0x%08X stride %d slots %d"
              % (DISPATCHER, SLOT0, SLOT_STRIDE, TABLE_SLOTS))
        print("# VA = 0x40000000 + slice_offset (PROVISIONAL); ranges end-exclusive")
        if args.inventory:
            print("idx\trow\tname\thelp\thandler\tclass")
            for r in rows:
                idx, row, _np, _hp, handler, name, helptext = r
                if handler == 0:
                    cls = "sentinel"
                elif handler in (n[2] for n in noop):
                    cls = "noop"
                else:
                    cls = ",".join(flagged.get(idx, [])) or "-"
                print("%d\t0x%08X\t%s\t%s\t0x%08X\t%s"
                      % (idx, row, name, helptext, handler, cls))
        print("")
        print("# primitive-relevant entries (depth-3 direct-call closure):")
        for idx in sorted(flagged):
            print("#   %3d %-20s 0x%08X  %s"
                  % (idx, rows[idx][5], rows[idx][4], ", ".join(flagged[idx])))
        print("")
        print("# USB mode-setter argument histogram: %s" % sorted(hist.items(),
                                                                 key=lambda kv: (kv[0] is None, kv[0])))
        print("# mode-4 sites: %s" % [hex(s) for s, v in mode_args.items() if v == 4])
        print("# share-sentinel-total %d" % CHECKS)

    print("")
    if FAILS:
        print("FAIL %d / %d checks" % (len(FAILS), CHECKS))
        for f in FAILS:
            print("  - " + f)
        return 1
    print("PASS %d checks, 0 failures" % CHECKS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
