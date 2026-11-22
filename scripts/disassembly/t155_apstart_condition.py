#!/usr/bin/env python3
"""T-155 — the AP-start creation condition.

Question: the ``bl 0x40583C74`` at ``0x404DD7A0`` inside the ``0xFC0000xx``
message switch at ``0x404DB500`` — is it reached unconditionally at cold boot,
or only on a mode-selection / runtime message (and if so, which)?

This script re-derives every mechanical claim in
``research/disassembly/T-155-apstart-condition.md`` from the hash-pinned APP
slice.  It is read-only, deterministic and fails closed on a slice hash or size
mismatch.  It proves only what its assertions cover; interpretation (roles,
the verdict) lives in the report.

Sections
--------
C0  provenance, tool versions, decoder controls
C1  the call word at 0x404DD7A0 and the creator it targets
C2  whole-image census: who can branch to / point at the creator, its entry,
    ``TurnOn WifiAp`` and the installer
C3  the compare-chain switch at 0x404DB500: message id -> case target
C4  the 0xFC000090 case body: arg test, state gates, the path to the call
C5  reachability exclusivity + dominators of the call block
C6  the 0xFC000090 producer census (raw dwords, literal sites, payload)
C7  sender classification (BT opcode 0xE60F path vs flag-gated UI senders)
C8  the boot path to the dispatcher and the absence of a producer there

Run:  python3 scripts/disassembly/t155_apstart_condition.py [-v]
Exit: 0 all assertions pass; 1 an assertion failed; 2 artifact/provenance error.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "analysis"))

import xhalf  # noqa: E402  (path is set above)

try:
    import capstone
except ImportError:  # pragma: no cover - the repo's tooling assumes capstone
    raise SystemExit("capstone is required (pip install capstone)")

# ---------------------------------------------------------------------------
# Provenance constants
# ---------------------------------------------------------------------------

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464  # 0xE38400
CONTAINER_BASE = 0x8FE3D20  # APP slice offset inside 2.00/FPUPDATE.DAT
CONTAINER_SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

VA_BASE = xhalf.VA_BASE  # PROVISIONAL 0x40000000

# Key VAs used by this task (all end-exclusive when used as ranges).
VA_DISPATCH_ENTRY = 0x404DB500
VA_DISPATCH_SWITCH_END = 0x404DB71C
VA_CASE_ENTRY = 0x404DD1A8          # MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP case
VA_CASE_END = 0x404DD7A8            # first byte of the next case
VA_CALL = 0x404DD7A0                # bl 0x40583C74
VA_CALL_BLOCK = 0x404DD794          # block head containing the call
VA_CREATOR = 0x40583C74             # tx_thread_create wrapper
VA_THREAD_ENTRY = 0x40583E9C        # NetLib_WifiAp_TurnOn_Thrd
VA_TURNON = 0x40583B40              # TurnOn WifiAp
VA_INSTALLER = 0x404CA3E8           # PTP/IP bring-up helper (T-144)
VA_POST = 0x4006F330                # event post (push r0..r3; enqueue)
VA_DEQUEUE = 0x4006F34C             # event dequeue
VA_PUMP = 0x40402574                # dequeue + dispatch one UI message
VA_UI_DISPATCH = 0x40400D50         # MSG_UI_* dispatcher
VA_APPDISPATCH_TAIL = 0x404024AC    # 0xFC00xxxx -> FUN_404db500
VA_APPMAIN_BODY = 0x400DEC84        # App_Main code (module log "App_Main")
VA_APPMAIN_LOOP = 0x400DEFD0        # bl VA_PUMP; b .-4
VA_APPMAIN_END = 0x400DEFD8
VA_HOST_THREAD_ENTRY = 0x400DFD78   # entry passed with name "host"

MSG_LAUNCH_AP = 0xFC000090
FLAG_PENDING_LAUNCH = 0x413CB569
ARG_LAUNCH_REQUEST = 0x413CB56C
STRUCT_BASE = 0x413CB558

CASE_BODY_LO = VA_CASE_ENTRY
CASE_BODY_HI = VA_CASE_END

# All decoded ranges of FUN_404db500 that this script walks linearly.
# The index records three body ranges but enumerates only the entry range; the
# second range's exact head is not published, so [0x404DC800, ...) is the
# conservative start used for the code-source classification below.
FUN_RANGES = [
    (0x404DB500, 0x404DC4CC),   # entry range: dispatch + early cases
    (0x404DC800, 0x404DE9E4),   # later case bodies incl. our 0xFC000090 body
]

# Blocks that must dominate the call block for the gate chain to hold.
REQUIRED_DOMINATORS = [
    (0x404DD1A8, "MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP case entry"),
    (0x404DD1C4, "first state gate group"),
    (0x404DD228, "DSC capture/store gate group"),
    (0x404DD2BC, "remaining DSC-busy gate"),
    (0x404DD30C, "0x40583B30 'already active' check"),
    (0x404DD320, "0x404B3898 check"),
    (0x404DD34C, "0x40E65950+0x1008 == 0x2000 gate"),
    (0x404DD364, "0x40E06630 gate"),
    (0x404DD398, "halfword == 0x1010 gate"),
    (0x404DD3EC, "arg == 0xff test"),
    (0x404DD4C8, "main (non-0xff) path"),
    (0x404DD5CC, "final state block"),
]

CONDS = {
    "beq", "bne", "bcs", "bcc", "bmi", "bpl", "bvs", "bvc",
    "bhi", "bls", "bge", "blt", "bgt", "ble",
}


# ---------------------------------------------------------------------------
# Assertion harness
# ---------------------------------------------------------------------------


class Harness:
    def __init__(self, verbose: bool) -> None:
        self.verbose = verbose
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def check(self, name: str, cond: bool, detail: str = "") -> bool:
        if cond:
            self.passed += 1
            if self.verbose:
                print(f"PASS {name}" + (f"  [{detail}]" if detail else ""))
        else:
            self.failed += 1
            self.failures.append(name)
            print(f"FAIL {name}" + (f"  [{detail}]" if detail else ""))
        return cond

    def eq(self, name: str, got, want) -> bool:
        return self.check(name, got == want, f"got {got!r} want {want!r}")

    def section(self, title: str) -> None:
        print(f"\n== {title}")


# ---------------------------------------------------------------------------
# Decode helpers (all reads go through the verified Slice)
# ---------------------------------------------------------------------------


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def branch_target_manual(word: int, va: int) -> int:
    """Independent B/BL target arithmetic (no xhalf call)."""
    if ((word >> 28) & 0xF) == 0xF:
        raise ValueError("not A32 B/BL")
    if ((word >> 25) & 0x7) != 0x5:
        raise ValueError("not A32 B/BL")
    imm26 = (word & 0xFFFFFF) << 2
    return (va + 8 + sign_extend(imm26, 26)) & 0xFFFFFFFF


def main() -> int:
    verbose = "-v" in sys.argv[1:] or "--verbose" in sys.argv[1:]
    h = Harness(verbose)

    # ------------------------------------------------------------------
    # C0 — provenance / tools / decoder controls
    # ------------------------------------------------------------------
    h.section("C0 provenance, tools, decoder controls")
    print(f"python {sys.version.split()[0]}")
    print(f"capstone {capstone.__version__}")

    try:
        s = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print(f"BLOCKED: {exc}")
        return 2

    h.eq("C0.1 slice size", s.size, APP_SIZE)
    h.eq("C0.2 slice sha256", s.sha256, APP_SHA256)
    print(f"slice {s.path}")
    print(f"slice sha256 {s.sha256}  size {s.size} (0x{s.size:X})")

    md = capstone.Cs(
        capstone.CS_ARCH_ARM,
        capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN,
    )
    md.detail = False

    def word(va: int) -> int:
        return s.read_u32(s.va_to_off(va))

    def ins(va: int):
        g = list(md.disasm(s.read(s.va_to_off(va), 4), va))
        return g[0] if g else None

    def tgt(i) -> int | None:
        try:
            return int(i.op_str.replace("#", ""), 16)
        except (ValueError, AttributeError):
            return None

    def ldr_pool_value(i) -> int | None:
        """Value at the literal-pool slot of an ``ldr Rt,[pc,#imm]``."""
        if i is None or i.mnemonic != "ldr" or "[pc" not in i.op_str:
            return None
        m = re.search(r"\[pc, #(-?0x[0-9a-f]+)\]", i.op_str)
        if not m:
            return None
        pool = i.address + 8 + int(m.group(1), 16)
        if not (VA_BASE <= pool < VA_BASE + s.size):
            return None
        return word(pool)

    # Decoder controls: known-good and known-bad.
    w_call = word(0x404DD7A0)
    h.eq("C0.3 call word", w_call, 0xEB029933)
    d = s.decode_word(0x404DD7A0)
    h.eq("C0.4 xhalf kind", d.kind, "bl")
    h.eq("C0.5 xhalf target", d.target, VA_CREATOR)
    h.eq("C0.6 manual target", branch_target_manual(w_call, 0x404DD7A0), VA_CREATOR)
    h.eq(
        "C0.7 PC-relative arithmetic",
        0x404DD7A8 + ((0x029933 << 2)),
        VA_CREATOR,
    )
    try:
        branch_target_manual(0xE1A00000, 0x404DD7A0)
        h.check("C0.8 negative control (mov is not a branch)", False)
    except ValueError:
        h.check("C0.8 negative control (mov is not a branch)", True)

    # Entry prologue and control: 0x404DB500 is an A32 function entry.
    e = ins(VA_DISPATCH_ENTRY)
    h.eq("C0.9 dispatcher entry word", word(VA_DISPATCH_ENTRY), 0xE92D4FF0)
    h.check(
        "C0.10 entry decodes as push",
        e is not None and e.mnemonic == "push" and "lr" in e.op_str,
        e.op_str if e else "no decode",
    )

    # The case body must decode contiguously as A32 (no gaps / no data run).
    n_bad = 0
    for pc in range(CASE_BODY_LO, CASE_BODY_HI, 4):
        if ins(pc) is None:
            n_bad += 1
    h.eq("C0.11 case-body invalid words", n_bad, 0)
    h.eq(
        "C0.12 case-body word count",
        (CASE_BODY_HI - CASE_BODY_LO) // 4,
        384,
    )

    # ------------------------------------------------------------------
    # C1 — the creator and what it does
    # ------------------------------------------------------------------
    h.section("C1 the call target 0x40583C74")
    body = [ins(pc) for pc in range(VA_CREATOR, VA_CREATOR + 0x5C, 4)]
    h.check(
        "C1.1 creator contains tx_thread_create 0x40041138",
        any(i.mnemonic == "bl" and tgt(i) == 0x40041138 for i in body),
    )
    h.check(
        "C1.2 creator loads thread name ThrdWifiApPwrOn",
        any(
            i.mnemonic == "ldr" and ldr_pool_value(i) == 0x40BDBA3C
            for i in body
        ),
    )
    entry_refs = s.literal_refs(VA_THREAD_ENTRY)
    h.eq("C1.3 thread-entry literal refs", [r["va"] for r in entry_refs], [0x40583CB8])

    # Thread entry -> TurnOn WifiAp, with the mode argument.
    te = [ins(pc) for pc in range(VA_THREAD_ENTRY, VA_THREAD_ENTRY + 0x60, 4)]
    h.check(
        "C1.4 thread entry calls TurnOn WifiAp",
        any(i.mnemonic == "bl" and tgt(i) == VA_TURNON for i in te),
    )
    h.check(
        "C1.5 thread entry truncates the mode arg (uxtb) before the call",
        any(i.mnemonic == "uxtb" and i.op_str.startswith("r0, r4") for i in te),
    )

    # TurnOn WifiAp calls the installer unconditionally on its main path.
    tw = [ins(pc) for pc in range(VA_TURNON, VA_TURNON + 0xC0, 4)]
    h.check(
        "C1.6 TurnOn WifiAp calls the installer",
        any(i.mnemonic == "bl" and tgt(i) == VA_INSTALLER for i in tw),
    )

    # ------------------------------------------------------------------
    # C2 — whole-image census of direct edges into the creation path
    # ------------------------------------------------------------------
    h.section("C2 creator / entry / installer caller census")
    blob = s._blob()  # cached read-only copy after verification
    words = [int.from_bytes(blob[i : i + 4], "little") for i in range(0, len(blob) - 3, 4)]

    def branch_sites_to(target: int) -> list[int]:
        out = []
        for n, w in enumerate(words):
            if (w >> 28) == 0xF:
                continue
            if ((w >> 25) & 0x7) != 0x5:
                continue
            va = VA_BASE + n * 4
            if branch_target_manual(w, va) == target:
                out.append(va)
        return out

    def raw_dword_sites(value: int) -> list[int]:
        return [VA_BASE + n * 4 for n, w in enumerate(words) if w == value]

    h.eq("C2.1 branches to creator", branch_sites_to(VA_CREATOR), [VA_CALL])
    h.eq("C2.2 literal refs to creator", [r["va"] for r in s.literal_refs(VA_CREATOR)], [])
    h.eq("C2.3 raw dwords equal creator", raw_dword_sites(VA_CREATOR), [])
    h.eq("C2.4 branches to TurnOn WifiAp", branch_sites_to(VA_TURNON), [0x40583EBC, 0x40671F34])
    h.eq("C2.5 literal refs to TurnOn WifiAp", [r["va"] for r in s.literal_refs(VA_TURNON)], [])
    h.eq("C2.6 raw dwords equal TurnOn WifiAp", raw_dword_sites(VA_TURNON), [])
    h.eq("C2.7 branches to installer", branch_sites_to(VA_INSTALLER), [0x40583B94])
    h.eq("C2.8 literal refs to installer", [r["va"] for r in s.literal_refs(VA_INSTALLER)], [])
    h.eq("C2.9 raw dwords equal installer", raw_dword_sites(VA_INSTALLER), [])
    h.eq("C2.10 branches to thread entry", branch_sites_to(VA_THREAD_ENTRY), [])

    # ------------------------------------------------------------------
    # C3 — the compare-chain switch: message id -> case target
    # ------------------------------------------------------------------
    h.section("C3 switch at 0x404DB500")

    def walk_switch() -> dict[int, int]:
        """Symbolically evaluate the r2/r0 compare chain in the dispatch range."""
        cases: dict[int, int] = {}
        work = [(0x404DB504, None, None, False)]  # pc, r2, cmp value, pending-eq
        seen = set()
        while work:
            pc, r2, cv, pend = work.pop()
            if (pc, r2, cv, pend) in seen:
                continue
            if not (VA_DISPATCH_ENTRY <= pc < VA_DISPATCH_SWITCH_END):
                continue
            seen.add((pc, r2, cv, pend))
            while VA_DISPATCH_ENTRY <= pc < VA_DISPATCH_SWITCH_END:
                i = ins(pc)
                if i is None:
                    pc += 4
                    continue
                mn, op = i.mnemonic, i.op_str
                if mn == "ldr" and op.startswith("r2, [pc"):
                    m = re.search(r"\[pc, #(-?0x[0-9a-f]+)\]", op)
                    r2 = word(pc + 8 + int(m.group(1), 16))
                    cv = None
                elif mn == "movw" and op.startswith("r2"):
                    r2 = int(op.split("#")[1], 16)
                    cv = None
                elif mn == "movt" and op.startswith("r2"):
                    r2 = ((r2 or 0) & 0xFFFF) | (int(op.split("#")[1], 16) << 16)
                    cv = None
                elif mn in ("sub", "add") and op.startswith("r2, r2"):
                    imm = int(op.split("#")[1], 16)
                    assert r2 is not None, f"r2 unknown at 0x{pc:X}"
                    r2 = (r2 - imm if mn == "sub" else r2 + imm) & 0xFFFFFFFF
                    cv = None
                elif mn == "cmp" and op.startswith("r0"):
                    operand = op[3:].strip()
                    if operand == "r2":
                        cv = r2
                    elif operand.startswith("#"):
                        cv = int(operand[1:], 16)
                    else:
                        cv = None
                    pend = False
                elif mn == "beq":
                    h.check(
                        f"C3.node 0x{pc:X} has a known compare value",
                        cv is not None,
                    )
                    if cv is not None:
                        cases[cv] = tgt(i)
                elif mn in ("bhi", "blo"):
                    t = tgt(i)
                    if t is not None and VA_DISPATCH_ENTRY <= t < VA_DISPATCH_SWITCH_END:
                        work.append((t, r2, cv, False))
                    pend = False
                elif mn == "bne":
                    pend = tgt(i) == 0x404DE990 and cv is not None
                elif mn == "b":
                    t = tgt(i)
                    if pend and cv is not None:
                        cases[cv] = t
                    pend = False
                    break
                pc += 4
        return cases

    cases = walk_switch()
    h.eq("C3.1 case count", len(cases), 35)
    h.eq("C3.2 0xFC000090 -> case entry", cases.get(MSG_LAUNCH_AP), VA_CASE_ENTRY)
    h.eq("C3.3 0xFC000100 -> next case", cases.get(0xFC000100), 0x404DD7A8)
    h.eq("C3.4 0xFC000110 -> browse-mode case", cases.get(0xFC000110), 0x404DDF30)
    h.eq("C3.5 0xFC000111 -> neighbor case", cases.get(0xFC000111), 0x404DE064)
    h.eq("C3.6 0xFC000001 -> first case", cases.get(0xFC000001), 0x404DB71C)
    # The map must be injective (no id aliases another id's case).
    h.eq("C3.7 distinct case targets", len(set(cases.values())), len(cases))

    # The only branch into the 0xFC000090 case entry comes from the switch.
    h.eq("C3.8 branches to case entry", branch_sites_to(VA_CASE_ENTRY), [0x404DB5FC])
    # And that branch is the equality leaf for MSG_LAUNCH_AP:
    d5fc = s.decode_word(0x404DB5FC)
    h.eq("C3.9 case-entry branch kind", d5fc.kind, "b")
    h.eq("C3.10 case-entry branch target", d5fc.target, VA_CASE_ENTRY)

    # The case entry logs the enum name.
    first = ins(VA_CASE_ENTRY)
    h.check(
        "C3.11 case entry loads a string",
        first is not None and first.mnemonic == "ldr" and first.op_str.startswith("r0"),
    )
    str_va = word(VA_CASE_ENTRY + 8 - 0xB74)  # ldr r0,[pc,#-0xb74]
    h.eq("C3.12 case log string VA", str_va, 0x40BBAF20)
    text = s.read(s.va_to_off(str_va), 80).split(b"\0")[0].decode("latin1")
    h.check(
        "C3.13 case log names MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP",
        "MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP" in text,
        repr(text),
    )

    # ------------------------------------------------------------------
    # C4 — the case body: arg test and state gates
    # ------------------------------------------------------------------
    h.section("C4 case body and the creation path")

    # arg test: r4 in {3,5} or 0xff -> body; else abort tail.
    h.eq("C4.1 cmp r4,#5", word(0x404DD1B0), 0xE3540005)
    h.eq("C4.2 cmpne r4,#3", word(0x404DD1B4), 0x13540003)
    h.eq("C4.3 beq body", word(0x404DD1B8), 0x0A000001)
    h.eq("C4.4 body target", branch_target_manual(word(0x404DD1B8), 0x404DD1B8), 0x404DD1C4)
    h.eq("C4.5 cmp r4,#0xff", word(0x404DD1BC), 0xE35400FF)
    h.eq("C4.6 bne abort", word(0x404DD1C0), 0x1A00005E)
    h.eq("C4.7 abort tail", branch_target_manual(word(0x404DD1C0), 0x404DD1C0), 0x404DD340)

    # 0xff sub-path vs main path.
    h.eq("C4.8 cmp r4,#0xff at 0x404DD3EC", word(0x404DD3EC), 0xE35400FF)
    h.eq("C4.9 bne main path", branch_target_manual(word(0x404DD3F0), 0x404DD3F0), 0x404DD4C8)

    # r4 is never written on the path from the main path to the call.
    writes_r4 = []
    for pc in range(0x404DD4C8, VA_CALL_BLOCK, 4):
        i = ins(pc)
        if i is None:
            continue
        if i.mnemonic.startswith(("str", "ldr")) and i.op_str.startswith("r4,"):
            writes_r4.append(pc)
        elif i.mnemonic in ("mov", "movw", "movt", "add", "sub", "and", "orr") and i.op_str.startswith("r4,"):
            writes_r4.append(pc)
    h.eq("C4.10 r4 writes on the creation path", writes_r4, [])
    h.eq("C4.11 arg forwarded to creator", word(0x404DD79C), 0xE1A00004)  # mov r0,r4

    # ------------------------------------------------------------------
    # C5 — reachability exclusivity + dominators
    # ------------------------------------------------------------------
    h.section("C5 reachability and dominators")

    # External branch sources into the case-body address range.  Some are real
    # cross-case tail branches (shared tail block at 0x404DD5BC/5C0/5C4) and one
    # is a data-region coincidence; only sources inside a decoded FUN_404db500
    # range are treated as code.
    body_targets = set(range(CASE_BODY_LO, CASE_BODY_HI, 4))
    external = []
    for n, w in enumerate(words):
        if (w >> 28) == 0xF or ((w >> 25) & 0x7) != 0x5:
            continue
        va = VA_BASE + n * 4
        t = branch_target_manual(w, va)
        if t in body_targets and not (CASE_BODY_LO <= va < CASE_BODY_HI):
            external.append((va, t))

    def in_fun_code(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in FUN_RANGES)

    code_external = [(va, t) for va, t in external if in_fun_code(va)]
    data_external = [(va, t) for va, t in external if not in_fun_code(va)]
    h.eq("C5.1 code external branches into case body",
         [va for va, _ in code_external],
         [0x404DB5FC, 0x404DBC04, 0x404DCBF0, 0x404DCD58, 0x404DCDEC])
    h.eq("C5.1b data-region coincidence", [va for va, _ in data_external], [0x40AAA1AC])

    # No data pointer to any block head in the case body.
    for head in (VA_CASE_ENTRY, 0x404DD1C4, 0x404DD4C8, 0x404DD5CC, VA_CALL_BLOCK, VA_CALL):
        h.eq(f"C5.2 raw dword 0x{head:X}", raw_dword_sites(head), [])

    # No indirect control transfer in the decoded ranges.
    indirect = []
    for lo, hi in FUN_RANGES:
        for i in md.disasm(s.read(s.va_to_off(lo), hi - lo), lo):
            if i.mnemonic == "ldr" and i.op_str.startswith("pc"):
                indirect.append((i.address, "ldr pc", i.op_str))
            elif i.mnemonic.startswith("ldm") and "pc" in i.op_str:
                indirect.append((i.address, "ldm pc", i.op_str))
            elif i.mnemonic in ("bx", "blx") and not i.op_str.startswith("#"):
                indirect.append((i.address, i.mnemonic, i.op_str))
            elif i.mnemonic == "mov" and i.op_str.startswith("pc"):
                indirect.append((i.address, "mov pc", i.op_str))
    h.eq("C5.3 indirect transfers in decoded ranges", indirect, [])

    # Basic-block CFG over the case body, then dominators of the call block.
    heads = {CASE_BODY_LO}
    for pc in range(CASE_BODY_LO, CASE_BODY_HI, 4):
        i = ins(pc)
        if i is None:
            continue
        mn = i.mnemonic
        if mn in CONDS:
            t = tgt(i)
            if t is not None and CASE_BODY_LO <= t < CASE_BODY_HI:
                heads.add(t)
            heads.add(pc + 4)
        elif mn == "b":
            t = tgt(i)
            if t is not None and CASE_BODY_LO <= t < CASE_BODY_HI:
                heads.add(t)
        elif mn == "bx" or (mn in ("pop", "ldm") and "pc" in i.op_str):
            heads.add(pc + 4)

    blocks: dict[int, list] = {}
    for head in sorted(heads):
        seq, pc = [], head
        while CASE_BODY_LO <= pc < CASE_BODY_HI:
            i = ins(pc)
            if i is None:
                break
            seq.append(i)
            mn = i.mnemonic
            if mn == "b" or mn == "bx" or (mn in ("pop", "ldm") and "pc" in i.op_str):
                break
            if mn in CONDS:
                break
            pc += 4
        blocks[head] = seq

    succ: dict[int, list[int]] = {}
    for head, seq in blocks.items():
        last = seq[-1]
        mn = last.mnemonic
        if mn == "b":
            out = [tgt(last)]
        elif mn == "bx" or (mn in ("pop", "ldm") and "pc" in last.op_str):
            out = []
        elif mn in CONDS:
            out = [tgt(last), last.address + 4]
        else:
            out = [last.address + 4]
        succ[head] = [t for t in out if t in blocks]

    h.check("C5.4 block count", len(blocks) == 82, str(len(blocks)))
    call_block = next(
        (head for head, seq in blocks.items() if any(i.address == VA_CALL for i in seq)),
        None,
    )
    h.eq("C5.5 call block head", call_block, VA_CALL_BLOCK)
    h.check(
        "C5.6 call block range",
        call_block is not None
        and blocks[call_block][0].address == VA_CALL_BLOCK
        and blocks[call_block][-1].address + 4 == VA_CASE_END,
    )

    allb = set(blocks)
    dom = {b: set(allb) for b in allb}
    dom[CASE_BODY_LO] = {CASE_BODY_LO}
    changed = True
    while changed:
        changed = False
        for b in allb:
            if b == CASE_BODY_LO:
                continue
            preds = [p for p in allb if b in succ[p]]
            new = {b}
            if preds:
                inter = set(allb)
                for p in preds:
                    inter &= dom[p]
                new |= inter
            if new != dom[b]:
                dom[b] = new
                changed = True

    for va, label in REQUIRED_DOMINATORS:
        h.check(f"C5.7 dominator 0x{va:X} ({label})", va in dom[call_block])
    h.check(
        "C5.8 call block reachable from case entry",
        call_block is not None,
    )

    # Forward reachability: only the switch edge reaches the call; the shared
    # tail block used by four other cases exits to 0x404DE5C0 and cannot.
    reach = {b: set() for b in allb}
    changed = True
    while changed:
        changed = False
        for b in allb:
            out = set()
            for nxt in succ[b]:
                out |= reach[nxt] | {nxt}
            if out != reach[b]:
                reach[b] = out
                changed = True
    call_reachers = {b for b in allb if call_block in reach[b]} | {call_block}
    h.check("C5.9 case entry reaches the call", call_block in reach[CASE_BODY_LO])
    h.eq(
        "C5.10 shared-tail external targets",
        sorted({t for va, t in code_external if va != 0x404DB5FC}),
        [0x404DD5BC, 0x404DD5C0, 0x404DD5C4],
    )
    for va, t in code_external:
        h.check(
            f"C5.11 external source 0x{va:X} reaches the call only via the switch"
            if va == 0x404DB5FC
            else f"C5.11 external source 0x{va:X} cannot reach the call",
            (t in call_reachers) == (va == 0x404DB5FC),
        )
    h.check(
        "C5.12 shared tail exits to the posting continuation",
        word(0x404DD5C8) == 0xEA0003FC  # b 0x404de5c0
        and branch_target_manual(word(0x404DD5C8), 0x404DD5C8) == 0x404DE5C0,
    )

    # ------------------------------------------------------------------
    # C6 — producer census for 0xFC000090
    # ------------------------------------------------------------------
    h.section("C6 producer census")

    # Raw dword census: exactly 7 in the image.
    raw_msg = raw_dword_sites(MSG_LAUNCH_AP)
    h.eq("C6.1 raw dword count", len(raw_msg), 7)
    h.eq(
        "C6.2 raw dword sites",
        raw_msg,
        [0x4021AC18, 0x4041DD64, 0x40424070, 0x404BC60C, 0x404CE814, 0x404DC6B8, 0x40566000],
    )

    # No movw/movt construction of the value or its base anywhere.
    def is_mov(w: int):
        if (w >> 28) == 0xF or ((w >> 24) & 0xF) != 0x3:
            return None
        op = (w >> 20) & 0xF
        if op not in (0, 4):
            return None
        return ("movw" if op == 0 else "movt", (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF))

    built = []
    for n in range(len(words) - 1):
        m = is_mov(words[n])
        m2 = is_mov(words[n + 1])
        if not m or not m2 or m[1] != m2[1] or m[0] == m2[0]:
            continue
        val = (m[2] | (m2[2] << 16)) if m[0] == "movw" else (m2[2] | (m[2] << 16))
        if val in (MSG_LAUNCH_AP, 0xFC000000):
            built.append((VA_BASE + n * 4, val))
    h.eq("C6.3 movw/movt constructions", built, [])

    # Every literal site must be an ldr into r0 with the pool value.
    sender_sites, repost_sites = [], []
    for ref in s.literal_refs(MSG_LAUNCH_AP):
        site = ref["va"]
        i = ins(site)
        h.check(
            f"C6.4 site 0x{site:X} is ldr r0,=0xFC000090",
            i is not None
            and i.mnemonic == "ldr"
            and i.op_str.startswith("r0")
            and word(ref["pool_va"]) == MSG_LAUNCH_AP,
        )
        calls = []
        for pc in range(site, site + 0x20, 4):
            j = ins(pc)
            if j is not None and j.mnemonic == "bl":
                calls.append(tgt(j))
        if VA_POST in calls:
            sender_sites.append(site)
        elif any(
            ins(pc) is not None and ins(pc).mnemonic == "b" and tgt(ins(pc)) == 0x404DE5C0
            for pc in range(site, site + 0x20, 4)
        ):
            repost_sites.append(site)
        else:
            h.check(f"C6.5 site 0x{site:X} classified", False, str(calls))

    h.eq("C6.6 external post sites", len(sender_sites), 6)
    h.eq("C6.7 self-repost sites", repost_sites, [0x404DD5B8])
    h.check(
        "C6.8 self-repost lies inside the 0xFC000090 case body",
        CASE_BODY_LO <= repost_sites[0] < CASE_BODY_HI,
    )
    h.eq("C6.9 self-repost continuation posts the message",
        0x404DE5C0,
        branch_target_manual(word(0x404DD5C8), 0x404DD5C8))
    h.eq("C6.10 continuation is bl 0x4006F330",
        s.decode_word(0x404DE5C0).kind, "bl")
    h.eq("C6.10b continuation target",
        s.decode_word(0x404DE5C0).target, 0x4006F330)
    print("sender sites:", ", ".join(f"0x{v:X}" for v in sorted(sender_sites)))

    # ------------------------------------------------------------------
    # C7 — sender classification
    # ------------------------------------------------------------------
    h.section("C7 sender classification")

    def lit_in_window(window: range, value: int) -> int | None:
        for pc in window:
            i = ins(pc)
            if i is None or i.mnemonic != "ldr" or "[pc" not in i.op_str:
                continue
            m = re.search(r"\[pc, #(-?0x[0-9a-f]+)\]", i.op_str)
            if not m:
                continue
            pool = pc + 8 + int(m.group(1), 16)
            if word(pool) == value:
                return pc
        return None

    flag_gated, bt_sender = [], []
    for site in sorted(sender_sites):
        window = range(site - 0x40, site, 4)
        if lit_in_window(window, FLAG_PENDING_LAUNCH) is not None:
            flag_gated.append(site)
            h.check(
                f"C7.1 0x{site:X} passes 0x413CB56C as the message arg",
                lit_in_window(window, ARG_LAUNCH_REQUEST) is not None,
            )
            # The guard byte is read then tested against zero (sometimes via a
            # zero register rather than an immediate).
            moved_zero = any(
                ins(pc) is not None
                and ins(pc).mnemonic == "mov"
                and ins(pc).op_str.startswith("r5, #0")
                for pc in window
            )
            tested = any(
                ins(pc) is not None
                and ins(pc).mnemonic == "cmp"
                and (
                    ins(pc).op_str.startswith("r3, #0")
                    or (ins(pc).op_str.startswith("r3, r5") and moved_zero)
                )
                for pc in window
            )
            h.check(f"C7.2 0x{site:X} tests the flag byte against zero", tested)
        else:
            bt_sender.append(site)

    h.eq("C7.3 flag-gated UI senders", sorted(flag_gated),
         [0x4021AA04, 0x4041DF28, 0x40424FD8, 0x404BC514, 0x40565F84])
    h.eq("C7.4 gate-free (BT) sender", bt_sender, [0x404CE7EC])
    h.eq("C7.5 BT sender post site", bt_sender[0] + 8, 0x404CE7F4)

    # BT sender: function reads a 16-bit request and posts on 3 / 5 / 0xff.
    bt = [ins(pc) for pc in range(0x404CE7B4, 0x404CE7FC, 4)]
    bt_words = [i.op_str for i in bt if i is not None]
    h.check(
        "C7.6 BT sender reads u16 request",
        any(w.startswith("r1, [r4]") for w in bt_words),
    )
    h.eq("C7.7 BT sender cmp #3", [w for w in bt_words if w == "r1, #3"], ["r1, #3"])
    h.check(
        "C7.8 BT sender cmpne #5",
        any(w == "r1, #5" for w in bt_words),
    )
    h.eq("C7.9 BT sender cmp #0xff", [w for w in bt_words if w == "r1, #0xff"], ["r1, #0xff"])

    # The BT sender is called from the 0xE60F dispatch leaf.
    h.eq("C7.10 branches to BT sender", branch_sites_to(0x404CE7B4), [0x405B7CC4])
    h.eq("C7.11 0x404CE7F4 is inside the BT sender", 0x404CE7B4 + 0x40, 0x404CE7F4)
    h.eq("C7.12 opcode constant 0xE60F", word(0x405B78AC), 0xE30E360F)  # movw r3,#0xe60f
    h.eq("C7.13 cmp r4,r3 for 0xE60F", word(0x405B78B0), 0xE1540003)
    h.eq("C7.14 branch to 0xE60F handler", branch_target_manual(word(0x405B78B8), 0x405B78B8), 0x405B7CC0)

    # Flag-writer negative (scoped): no store to 0x413CB569 was found.
    flag_refs = s.literal_refs(FLAG_PENDING_LAUNCH)
    h.eq("C7.15 flag literal refs", sorted(r["va"] for r in flag_refs),
         sorted([0x4021A9D8, 0x4041DEFC, 0x40424FB0, 0x404BC4D8, 0x40565F5C,
                 0x4056B624, 0x4056B770]))

    def base_reg(i) -> str | None:
        if i is None or not i.mnemonic.startswith(("ldr", "str")) or "[" not in i.op_str:
            return None
        inner = i.op_str.split("[", 1)[1]
        return inner.split(",", 1)[0].split("]")[0].strip()

    # (a) at each flag reference the loaded register is only ever a load base.
    bad_refs = []
    for ref in flag_refs:
        rt = base_reg(ins(ref["va"]))
        for pc in range(ref["va"], ref["va"] + 0x10, 4):
            j = ins(pc)
            if j is not None and j.mnemonic.startswith("str") and base_reg(j) == rt:
                bad_refs.append((pc, j.mnemonic, j.op_str))
    h.eq("C7.16 stores through the flag base at refs", bad_refs, [])

    # (b) stores to +0x10 / +0x11 / +0x14 through the 8 known struct-base refs.
    struct_refs = sorted(r["va"] for r in s.literal_refs(STRUCT_BASE))
    h.eq("C7.17 struct-base ref count", len(struct_refs), 8)
    bad_struct = []
    for ref in struct_refs:
        rt = base_reg(ins(ref))
        for pc in range(ref, ref + 0x100, 4):
            j = ins(pc)
            if j is None or not j.mnemonic.startswith("str") or base_reg(j) != rt:
                continue
            m = re.search(r"#(0x[0-9a-f]+|\d+)\]", j.op_str)
            off = int(m.group(1), 0) if m else 0
            if off in (0x10, 0x11, 0x14):
                bad_struct.append((pc, j.mnemonic, j.op_str))
    h.eq("C7.18 stores covering the flag/launch-request fields", bad_struct, [])

    # (c) whole-image strb [r,#0x11] whose base came from 0x413cb558.
    hits_11 = []
    for n, w in enumerate(words):
        if (w >> 28) == 0xF or ((w >> 25) & 0x7) != 0x2:
            continue
        P, U, B, W, L = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
        if not (P and B and not L and not W):
            continue
        if (w & 0xFFF) != 0x11:
            continue
        va = VA_BASE + n * 4
        j = ins(va)
        rt = base_reg(j)
        for pc in range(va - 0x40, va, 4):
            k = ins(pc)
            if k is None or k.mnemonic != "ldr" or base_reg(k) != rt:
                continue
            if ldr_pool_value(k) == STRUCT_BASE:
                hits_11.append(va)
                break
    h.eq("C7.19 struct-base strb [r,#0x11] sites", hits_11, [])

    # ------------------------------------------------------------------
    # C8 — boot path to the dispatcher and the absence of a producer there
    # ------------------------------------------------------------------
    h.section("C8 boot path")

    h.eq("C8.1 App_Main loop calls the pump", word(VA_APPMAIN_LOOP), 0xEB0C8D67)  # bl 0x40402574
    h.eq("C8.2 App_Main loop back-edge", word(VA_APPMAIN_LOOP + 4), 0xEAFFFFFD)
    h.eq("C8.3 loop back-edge target",
         branch_target_manual(word(VA_APPMAIN_LOOP + 4), VA_APPMAIN_LOOP + 4), VA_APPMAIN_LOOP)
    h.eq("C8.4 pump calls the UI dispatcher", word(0x404025F8), 0xEBFFF9D4)
    h.eq("C8.5 UI dispatcher target",
         branch_target_manual(word(0x404025F8), 0x404025F8), VA_UI_DISPATCH)
    h.eq("C8.6 0xFC00xxxx test", word(0x404024B4), 0xE356033F)  # cmp r6,#0xfc000000
    h.eq("C8.7 sub-dispatcher call", word(0x404024C4), 0xEB03640D)  # bl 0x404db500
    h.eq("C8.8 sub-dispatcher target",
         branch_target_manual(word(0x404024C4), 0x404024C4), VA_DISPATCH_ENTRY)

    # The App_Main body contains no producer of the launch message and no read
    # of the pending-launch flag / launch-request word.
    appmain = s.read(s.va_to_off(VA_APPMAIN_BODY), VA_APPMAIN_END - VA_APPMAIN_BODY)
    h.eq("C8.9 0xFC000090 dwords in App_Main",
         appmain.count(MSG_LAUNCH_AP.to_bytes(4, "little")), 0)
    for value in (FLAG_PENDING_LAUNCH, ARG_LAUNCH_REQUEST):
        n = sum(
            1
            for r in s.literal_refs(value)
            if VA_APPMAIN_BODY <= r["va"] < VA_APPMAIN_END
        )
        h.eq(f"C8.10 literal refs to 0x{value:X} in App_Main", n, 0)

    # None of the six senders is in the boot ranges.
    boot_ranges = [(VA_APPMAIN_BODY, VA_APPMAIN_END), (VA_PUMP, 0x4040260C)]
    h.eq("C8.11 senders in boot ranges", [
        v for v in sender_sites if any(lo <= v < hi for lo, hi in boot_ranges)
    ], [])

    # "host" thread creation: entry literal and create call (PROVISIONAL boot).
    h.eq("C8.12 host-thread entry literal",
         word(0x400DFE80), VA_HOST_THREAD_ENTRY)
    i = ins(0x400DFE64)
    h.check("C8.13 host-thread create call",
            i is not None and i.mnemonic == "bl" and tgt(i) == 0x4000C420,
            i.op_str if i else "no decode")
    h.eq("C8.14 host-thread name VA", word(0x400DFE84), 0x40B11533)
    h.check("C8.15 host-thread name 'host'",
            s.read(s.va_to_off(0x40B11533), 8).split(b"\0")[0] == b"host")

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    print(f"\n{'=' * 60}")
    print(f"{h.passed} PASS, {h.failed} FAIL")
    if h.failed:
        print("failed:", ", ".join(h.failures))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
