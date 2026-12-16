#!/usr/bin/env python3
"""T-438 (XHF-682) -- decoder-only test: the run-5/run-6 wedge execution diff.

READ-ONLY.  Deterministic.  Hash-gated (fail closed).  Decodes only; it never
executes any payload and never touches a camera, a firmware image, or the
network.

What this script establishes, from the raw ARMv7 encodings (own field decoder
cross-checked against capstone 5.0.7 and the repo A32 branch/literal decoders
in scripts/analysis/xhalf.py):

  * complete instruction decodes of run-5 P1, run-5 P2, run-6 S1, the verify
    payload, and the C' mode-4 / continuation images;
  * every CP15 maintenance op named from its raw field tuple (opc1, L, CRn,
    CRm, opc2), with the owner's structural gate that FAILS the frozen P1/P2
    payloads (ICIALLUIS c7,c1,0 where ISB c7,c5,4 was required) and PASSES the
    T-437 S1 rebuild and the C' image;
  * THE DIFF: the post-restore-STR instruction lists of P2 and S1 vs what P1
    executed after its own remap STR and after its write;
  * the Q2 log/driver op reconstruction (driver line numbers + log sequences),
    showing that the run-6 timeout traceback is the armed payload pop
    (run_round line 507 -> warm_pop line 782 -> cmd_data(0x1008)), with the
    round-exit RESTORE+VERIFY at line 531 the second (finally) timeout;
  * the Q3 C'-vs-S1 contrast, including the C' restore-then-maintenance tail
    that executed nine times cleanly on the UNUSED L1[0] entry;
  * the C' images are extracted from the pinned tool source (MR4_IMAGE_WORDS
    sha 2f583e99..., MR4C_IMAGE_WORDS sha 76a9fef7...), cross-checked against
    scripts/disassembly/t289_cprime_image.py, with the live zero-pop tail
    patch (word 98/99 -> 0x4005B8C4) proven to be the only difference.

Exit codes: 0 all checks pass (including "frozen payloads FAIL the gate");
1 a check failed; 2 an input hash mismatch / missing dependency.
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BASE = 0x40E4EF10               # CODE_VA / layout-B entry
PA = 0x7CF34000                 # the R40 PAGE hit (both boots)
IDX = (PA >> 20) & 0xFFF        # 0x7cf
L1_BASE = 0x3F004000
SLOT = L1_BASE + 4 * IDX        # 0x3F005F3C
STOCK = (IDX << 20) | 0x1D406   # 0x7CF1D406 (held map word, l1-map-complete)
REMAP = STOCK ^ 0x8000          # 0x7CF15406
REQ_MAGIC = 0x53573433
ZP_WORKER = 0x4005B8C4
TAIL_LITERAL = 0x4005B90C

# ----------------------------------------------------------------------------
# Pins (every input used below; all verified before any decoding)
# ----------------------------------------------------------------------------
PIN_PAYLOADS = {
    "P1": dict(path="build/payloads/t433_swap_p1.bin", size=472,
               sha="60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
               pool=0x1b8),
    "P2": dict(path="build/payloads/t433_swap_p2.bin", size=472,
               sha="66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4",
               pool=0x1b4),
    "S1": dict(path="build/payloads/t437_slice.bin", size=468,
               sha="0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0",
               pool=0x1b8),
    "VERIFY": dict(path="build/payloads/t437_verify.bin", size=316,
                   sha="1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda",
                   pool=0x11c),
}
PIN_FILES = [
    ("run-5 driver", "scripts/patches/t433_session_driver.py",
     "13f423f03d4e51d8c9e9d53ebe1b3cbb7afcfa8ffd55fad4838f7cbf3323dac1"),
    ("run-6 driver", "scripts/patches/t437_session_driver.py",
     "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152"),
    ("run-5 log", "research/sessions/logs/t433-session-2026-12-16-r5.log",
     "493426c8a479b99a7a6412f09383b3e0503a3c50028b3ddf8cdd477cafe80e1f"),
    ("run-6 log", "research/sessions/logs/t437-session-2026-12-16.log",
     "daafd89a08620bcb57f61a02b70d99b35ac69e14e66d2638104dea427fc679fe"),
    ("tool source (C' image constants)", "tools/h12/sidc-payload.py",
     "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"),
    ("T-289 C' builder", "scripts/disassembly/t289_cprime_image.py",
     "4f78e3ce14b2a69db637b5524cc401567bc3c0640c3130dad4b54270fee3fe4b"),
    ("C' round-1 log", "research/captures/cprime-round1-2026-12-02.log",
     "158f6b7f0a746537f511b3437a1ae1bdea9d6eaa4eccd4107825da545ab63ab9"),
    ("C' continuation log", "research/captures/cprime-continuation-2026-12-02.log",
     "b83263f9af931d44a8556d6a6ce7e0e78b2a2a443255d2833be2da88ccc11175"),
    ("C' service-region log", "research/captures/cprime-service-region-2026-12-02.log",
     "ee0001226a978c75ef936eb84924cbbb8cf0f85ecfc3979bcd9c3af14092d7f6"),
    ("C' continuation capture", "research/captures/cprime-continuation-capture-2026-12-02.txt",
     "013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a"),
    ("held L1 map", "research/captures/l1-map-complete.json",
     "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"),
]
C_PRIME_SHA = "2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337"
C_PRIME_M4C_SHA = "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72"

CHECKS = 0
FAILS: list[str] = []


def ck(cond: bool, label: str, detail: str = "") -> bool:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILS.append(label)
        print(f"FAIL {label}" + (f" [{detail}]" if detail else ""))
    return bool(cond)


def must(cond: bool, msg: str) -> None:
    if not cond:
        print(f"FAIL (decoder inconsistency) {msg}")
        sys.exit(1)


def sha256_file(rel: str) -> str:
    with open(os.path.join(REPO, rel), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def read_bytes(rel: str) -> bytes:
    with open(os.path.join(REPO, rel), "rb") as fh:
        return fh.read()


def read_text(rel: str) -> list[str]:
    with open(os.path.join(REPO, rel), "r", encoding="utf-8") as fh:
        return fh.read().splitlines()


# ----------------------------------------------------------------------------
# Input gate
# ----------------------------------------------------------------------------
def gate_inputs() -> None:
    print("== INPUT HASH GATE ==")
    for name, meta in PIN_PAYLOADS.items():
        data = read_bytes(meta["path"])
        got = hashlib.sha256(data).hexdigest()
        must(len(data) == meta["size"] and got == meta["sha"],
             f"{name} {meta['path']} size/hash mismatch (got {len(data)} {got})")
        print(f"PASS {name:6s} {meta['path']} {len(data)} B {got}")
    for name, rel, want in PIN_FILES:
        got = sha256_file(rel)
        must(got == want, f"{name} {rel} sha {got} != pinned {want}")
        print(f"PASS {name:30s} {rel} {got}")


# ----------------------------------------------------------------------------
# Raw ARMv7 A32 decoders (own) + second-decoder cross-checks (capstone, xhalf)
# ----------------------------------------------------------------------------
_CONDS = {0: "eq", 1: "ne", 2: "hs", 3: "lo", 4: "mi", 5: "pl", 6: "vs", 7: "vc",
          8: "hi", 9: "ls", 10: "ge", 11: "lt", 12: "gt", 13: "le", 14: "", 15: "nv"}

# CP15 name table keyed by (L, CRn, CRm, opc2) with opc1 == 0 asserted.
# L=0 MCR, L=1 MRC; the ARM discriminator is bit 20 (not bit 4).
CP15_NAMES = {
    (0, 7, 11, 1): "DCCMVAU",     # MCR p15,0,Rt,c7,c11,1  clean by MVA to PoU
    (0, 7, 10, 4): "DSB_CP15",    # MCR p15,0,Rt,c7,c10,4  DSB (CP15 encoding)
    (0, 8, 7, 1): "TLBIMVA",      # MCR p15,0,Rt,c8,c7,1   TLB invalidate by MVA/ASID
    (0, 7, 5, 4): "ISB_CP15",     # MCR p15,0,Rt,c7,c5,4   ISB (CP15 encoding)
    (0, 7, 1, 0): "ICIALLUIS",    # MCR p15,0,Rt,c7,c1,0   invalidate all I-caches to PoU, IS
    (0, 7, 14, 1): "DCCIMVAC",    # MCR p15,0,Rt,c7,c14,1  clean+invalidate by MVA to PoC
    (1, 2, 0, 0): "MRC_TTBR0",    # MRC p15,0,Rt,c2,c0,0   TTBR0
    (1, 2, 0, 2): "MRC_TTBCR",    # MRC p15,0,Rt,c2,c0,2   TTBCR
    (1, 3, 0, 0): "MRC_DACR",     # MRC p15,0,Rt,c3,c0,0   DACR
}
MAINT_MCR = {"DCCMVAU", "DSB_CP15", "TLBIMVA", "ISB_CP15", "ICIALLUIS", "DCCIMVAC"}
MAINT_NORM = {"DSB_CP15": "DSB", "ISB_CP15": "ISB",
              "DSB_SY": "DSB", "ISB_SY": "ISB"}


def _s24(x: int) -> int:
    return x - 0x1000000 if (x & 0x800000) else x


def cp15_fields(w: int):
    if ((w >> 24) & 0xF) != 0xE:
        return None
    if ((w >> 8) & 0xF) != 0xF:
        return None
    if (w & 0x10) == 0:
        return None
    cond = (w >> 28) & 0xF
    if cond == 0xF:
        return None
    return dict(opc1=(w >> 21) & 7, L=(w >> 20) & 1, CRn=(w >> 16) & 0xF,
                Rt=(w >> 12) & 0xF, opc2=(w >> 5) & 7, CRm=w & 0xF, cond=cond)


def cp15_name(f) -> tuple[str, bool]:
    key = (f["L"], f["CRn"], f["CRm"], f["opc2"])
    if f["opc1"] == 0 and key in CP15_NAMES:
        return CP15_NAMES[key], True
    return f"UNKNOWN_CP15(opc1={f['opc1']},L={f['L']},CRn={f['CRn']},CRm={f['CRm']},opc2={f['opc2']})", False


def barrier_fields(w: int):
    """DSB/DMB/ISB hint encodings: top 24 bits F57FF0, op in bits 7:4, option 3:0."""
    if (w & 0xFFFFFF00) != 0xF57FF000:
        return None
    op = (w >> 4) & 0xF
    option = w & 0xF
    names = {4: "DSB", 5: "DMB", 6: "ISB"}
    if op not in names:
        return None
    suf = "SY" if option == 0xF else f"{option:#x}"
    return dict(op=names[op], option=option, name=f"{names[op]}_{suf}")


def branch_fields(w: int, va: int):
    cond = (w >> 28) & 0xF
    if cond == 0xF or ((w >> 25) & 7) != 5:
        return None
    link = (w >> 24) & 1
    target = (va + 8 + (_s24(w & 0xFFFFFF) << 2)) & 0xFFFFFFFF
    mnem = ("bl" if link else "b") + _CONDS[cond]
    return dict(cond=cond, link=link, target=target, mnem=mnem)


def ldr_literal_fields(w: int, va: int):
    cond = (w >> 28) & 0xF
    if cond == 0xF:
        return None
    # single data transfer, immediate offset: bits 27:25 == 010, P=1, W=0, L=1, B=0, Rn=15
    if ((w >> 25) & 7) != 2 or ((w >> 24) & 1) != 1:
        return None
    if ((w >> 21) & 1) != 0 or ((w >> 20) & 1) != 1 or ((w >> 22) & 1) != 0:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    U = (w >> 23) & 1
    imm = w & 0xFFF
    ea = (va + 8 + (imm if U else -imm)) & 0xFFFFFFFF
    return dict(rt=(w >> 12) & 0xF, ea=ea)


def mrs_cpsr(w: int):
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if (w & 0x0FBF0FFF) == 0x010F0000:
        return dict(rd=(w >> 12) & 0xF)
    return None


def msr_cpsr_reg(w: int):
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if (w & 0x0FB0FFF0) == 0x0120F000:
        mask = (w >> 16) & 0xF
        return dict(mask=mask, rm=w & 0xF,
                    fields=("f" if mask & 8 else "") + ("c" if mask & 1 else ""))
    return None


def bx_fields(w: int):
    if ((w >> 28) & 0xF) != 0xF and (w & 0x0FFFFFF0) == 0x012FFF10:
        return dict(rm=w & 0xF)
    return None


_XHALF = None
try:
    sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
    import xhalf as _XHALF  # noqa: E402
except Exception:  # pragma: no cover
    _XHALF = None

_MD = None


def get_md():
    global _MD
    if _MD is None:
        try:
            import capstone
        except Exception as exc:  # pragma: no cover
            print(f"FAIL missing dependency: capstone ({exc})")
            sys.exit(2)
        _MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    return _MD


def decode_image(name: str, blob: bytes, base: int, pool_start: int) -> dict:
    """Decode code [0, pool_start) word by word; own decoders for the
    load-bearing classes, capstone for the full listing + 2nd decode."""
    md = get_md()
    code_n = pool_start // 4
    must(len(blob) >= pool_start, f"{name}: blob shorter than pool_start")
    must(pool_start % 4 == 0 and len(blob) % 4 == 0, f"{name}: not word aligned")
    insns = {i.address: i for i in md.disasm(blob[:pool_start], base)}
    must(set(insns) == set(range(base, base + pool_start, 4)),
         f"{name}: capstone did not cover every code word")

    code = []
    by_off = {}
    for idx in range(code_n):
        off = 4 * idx
        va = base + off
        w = struct.unpack_from("<I", blob, off)[0]
        ci = insns[va]
        rec = dict(off=off, va=va, word=w, cap_mnem=ci.mnemonic, cap_op=ci.op_str)
        must(ci.mnemonic not in ("udf", ".word", "undefined"),
             f"{name}: undecodable code word {w:#010x} @{off:#x}")

        bf = branch_fields(w, va)
        lf = ldr_literal_fields(w, va)
        cpf = cp15_fields(w)
        bar = barrier_fields(w)
        mrs = mrs_cpsr(w)
        msr = msr_cpsr_reg(w)
        bx = bx_fields(w)

        classes = sum(x is not None for x in (bf, lf, cpf, bar, mrs, msr, bx))
        must(classes <= 1, f"{name}: ambiguous class @{off:#x} word {w:#010x} "
                           f"(bf={bf is not None} lf={lf is not None} cpf={cpf is not None} "
                           f"bar={bar is not None} mrs={mrs is not None} msr={msr is not None} bx={bx is not None})")

        if bf:
            rec["branch"] = bf
            must(ci.mnemonic == bf["mnem"], f"{name} @{off:#x}: capstone {ci.mnemonic} != {bf['mnem']}")
            mt = re.search(r"#(0x[0-9a-f]+)", ci.op_str)
            must(mt and int(mt.group(1), 16) == bf["target"],
                 f"{name} @{off:#x}: capstone target {ci.op_str} != {bf['target']:#x}")
            if _XHALF is not None:
                must(_XHALF.branch_target(w, va) == bf["target"],
                     f"{name} @{off:#x}: xhalf target disagrees")
        elif lf:
            rec["ldr_lit"] = dict(lf)
            ea = lf["ea"]
            must(base + pool_start <= ea < base + len(blob),
                 f"{name} @{off:#x}: literal EA {ea:#x} outside pool")
            val = struct.unpack_from("<I", blob, ea - base)[0]
            rec["ldr_lit"]["pool_off"] = ea - base
            rec["ldr_lit"]["value"] = val
            if _XHALF is not None:
                xf = _XHALF._ldr_literal_fields(w, va)
                must(xf is not None and xf == (lf["rt"], ea),
                     f"{name} @{off:#x}: xhalf ldr-literal disagrees")
            must(ci.mnemonic == "ldr" and "[pc" in ci.op_str,
                 f"{name} @{off:#x}: capstone {ci.mnemonic} {ci.op_str} is not ldr-pc")
        elif cpf:
            nm, known = cp15_name(cpf)
            must(known, f"{name} @{off:#x}: unknown CP15 tuple {cpf}")
            rec["cp15"] = dict(cpf, name=nm)
            want_m = "mrc" if cpf["L"] else "mcr"
            must(ci.mnemonic == want_m, f"{name} @{off:#x}: capstone {ci.mnemonic} != {want_m}")
            mc = re.fullmatch(r"p15, #(\d+), r(\d+), c(\d+), c(\d+), #(\d+)", ci.op_str)
            must(mc is not None, f"{name} @{off:#x}: cannot parse capstone CP15 '{ci.op_str}'")
            cap_tuple = (int(mc.group(1)), int(mc.group(2)), int(mc.group(3)),
                         int(mc.group(4)), int(mc.group(5)))
            own_tuple = (cpf["opc1"], cpf["Rt"], cpf["CRn"], cpf["CRm"], cpf["opc2"])
            must(cap_tuple == own_tuple,
                 f"{name} @{off:#x}: capstone CP15 {cap_tuple} != own {own_tuple}")
        elif bar:
            rec["barrier"] = dict(bar)
            want_m = bar["op"].lower()
            must(ci.mnemonic == want_m, f"{name} @{off:#x}: capstone {ci.mnemonic} != {want_m}")
            if bar["option"] == 0xF:
                must(ci.op_str == "sy", f"{name} @{off:#x}: capstone barrier option '{ci.op_str}'")
        elif mrs:
            rec["mrs_cpsr"] = dict(mrs)
            must(ci.mnemonic == "mrs" and ("cpsr" in ci.op_str or "apsr" in ci.op_str),
                 f"{name} @{off:#x}: capstone mrs '{ci.op_str}'")
        elif msr:
            rec["msr_cpsr"] = dict(msr)
            must(ci.mnemonic == "msr" and ("cpsr" in ci.op_str or "apsr" in ci.op_str),
                 f"{name} @{off:#x}: capstone msr '{ci.op_str}'")
        elif bx:
            rec["bx"] = dict(bx)
            must(ci.mnemonic == "bx", f"{name} @{off:#x}: capstone bx '{ci.mnemonic}'")
        code.append(rec)
        by_off[off] = rec

    # audit: every branch target in-image; no BL anywhere in these payloads
    for rec in code:
        if "branch" in rec:
            off = rec["branch"]["target"] - base
            must(0 <= off < pool_start and off % 4 == 0,
                 f"{name}: branch @{rec['off']:#x} target {rec['branch']['target']:#x} leaves code")
        if rec.get("branch", {}).get("link") == 1:
            raise AssertionError(f"{name}: BL @{rec['off']:#x}")
    pool = []
    for off in range(pool_start, len(blob), 4):
        pool.append((off, struct.unpack_from("<I", blob, off)[0]))
    return dict(name=name, blob=blob, base=base, pool_start=pool_start,
                code=code, by_off=by_off, pool=pool)


def dump_decoded(dec: dict) -> None:
    print(f"\n--- decode {dec['name']} ({len(dec['blob'])} B, entry {dec['base']:#010x}, "
          f"code [0,{dec['pool_start']:#x}), pool [{dec['pool_start']:#x},{len(dec['blob']):#x})) ---")
    for r in dec["code"]:
        note = ""
        if "cp15" in r:
            f = r["cp15"]
            note = (f"  ; CP15 opc1={f['opc1']} L={f['L']} CRn={f['CRn']} Rt={f['Rt']} "
                    f"CRm={f['CRm']} opc2={f['opc2']} = {f['name']}")
        elif "barrier" in r:
            note = f"  ; barrier {r['barrier']['name']} (option {r['barrier']['option']:#x})"
        elif "ldr_lit" in r:
            note = f"  ; literal @{r['ldr_lit']['pool_off']:#x} = {r['ldr_lit']['value']:#010x}"
        print(f"{r['off']:#05x} {r['va']:#010x} {r['word']:08x}  {r['cap_mnem']:7s} {r['cap_op']}{note}")
    print("pool: " + " ".join(f"@{o:#x}={w:08x}" for o, w in dec["pool"]))


def maint_tokens(dec: dict):
    toks = []
    for r in dec["code"]:
        if "cp15" in r:
            n = r["cp15"]["name"]
            if n in MAINT_MCR:
                toks.append((r["off"], MAINT_NORM.get(n, n)))
        elif "barrier" in r:
            n = r["barrier"]["name"]
            if n in MAINT_NORM:
                toks.append((r["off"], MAINT_NORM[n]))
    return toks


def maint_conformance(dec: dict):
    """The owner's structural rule: every maintenance sequence must end in
    DSB -> ISB (no ICIALLUIS-as-ISB anywhere)."""
    toks = maint_tokens(dec)
    names = [n for _, n in toks]
    issues = []
    for off, n in toks:
        if n == "ICIALLUIS":
            issues.append((off, "ICIALLUIS present where ISB required"))
    for pat in (("DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"),
                ("DCCIMVAC", "DSB", "ISB")):
        for i, n in enumerate(names):
            if n == pat[0]:
                seg = tuple(names[i:i + len(pat)])
                if seg != pat:
                    issues.append((toks[i][0], f"{n} sequence {seg} != required {pat}"))
    return (len(issues) == 0), toks, issues


# ----------------------------------------------------------------------------
# Q1 -- key offsets, CP15 census, the diff
# ----------------------------------------------------------------------------
def expect(image: str, dec: dict, off: int, word: int,
           cap_mnem: str | None = None, cap_op: str | None = None) -> dict:
    r = dec["by_off"].get(off)
    ck(r is not None and r["word"] == word,
       f"{image} @{off:#x} word == {word:#010x}",
       f"got {r['word']:#010x}" if r else "missing")
    if r and cap_mnem is not None:
        ok = r["cap_mnem"] == cap_mnem and (cap_op is None or r["cap_op"] == cap_op)
        ck(ok, f"{image} @{off:#x} decode '{cap_mnem} {cap_op or ''}'".strip(),
           f"got '{r['cap_mnem']} {r['cap_op']}'")
    return r


def code_sequence(dec: dict, offsets: list[int]) -> list[str]:
    out = []
    for o in offsets:
        r = dec["by_off"][o]
        out.append(f"{o:#05x} {r['va']:#010x} {r['word']:08x}  {r['cap_mnem']} {r['cap_op']}")
    return out


def reg_addr_loads(dec: dict):
    """All ldr rX,[rY] (no offset) except the REQ-base [r0] read -- the
    slot-memory reads in these payloads."""
    return [(r["off"], r["cap_op"]) for r in dec["code"]
            if r["cap_mnem"] == "ldr" and re.fullmatch(r"r\d+, \[r\d+\]", r["cap_op"])
            and r["cap_op"] != "r1, [r0]"]


def q1_decodes(dec: dict) -> None:
    P1, P2, S1, VER = dec["P1"], dec["P2"], dec["S1"], dec["VERIFY"]

    print("\n== Q1 KEY WORD + DECODE ASSERTIONS ==")
    # --- P1 ---
    expect("P1", P1, 0x0dc, 0xe59c2038, "ldr", "r2, [ip, #0x38]")      # MVA load
    expect("P1", P1, 0x0e0, 0xe59f10e4, "ldr", "r1, [pc, #0xe4]")      # literal 0x00015406
    expect("P1", P1, 0x0e4, 0xe1822001, "orr", "r2, r2, r1")           # remap value MVA|0x15406
    expect("P1", P1, 0x0e8, 0xe59c1030, "ldr", "r1, [ip, #0x30]")      # slot
    expect("P1", P1, 0x0ec, 0xe5812000, "str", "r2, [r1]")             # REMAP STR (live slot, RW)
    expect("P1", P1, 0x0f0, 0xe59c2038, "ldr", "r2, [ip, #0x38]")
    expect("P1", P1, 0x0f4, 0xe59c3030, "ldr", "r3, [ip, #0x30]")
    expect("P1", P1, 0x0f8, 0xee073f3b, "mcr", "p15, #0, r3, c7, c11, #1")
    expect("P1", P1, 0x0fc, 0xee073f9a, "mcr", "p15, #0, r3, c7, c10, #4")
    expect("P1", P1, 0x100, 0xee082f37, "mcr", "p15, #0, r2, c8, c7, #1")
    expect("P1", P1, 0x104, 0xee072f9a, "mcr", "p15, #0, r2, c7, c10, #4")
    expect("P1", P1, 0x108, 0xee072f11, "mcr", "p15, #0, r2, c7, c1, #0")   # ICIALLUIS!
    expect("P1", P1, 0x0c4, 0xe59c2030, "ldr", "r2, [ip, #0x30]")
    expect("P1", P1, 0x0c8, 0xe5922000, "ldr", "r2, [r2]")            # slot read pre-remap
    expect("P1", P1, 0x16c, 0xee071f3e, "mcr", "p15, #0, r1, c7, c14, #1")  # DCCIMVAC loop
    expect("P1", P1, 0x17c, 0xee071f9a, "mcr", "p15, #0, r1, c7, c10, #4")
    expect("P1", P1, 0x180, 0xee071f11, "mcr", "p15, #0, r1, c7, c1, #0")   # ICIALLUIS (clean tail)
    expect("P1", P1, 0x188, 0xe58c3024, "str", "r3, [ip, #0x24]")
    expect("P1", P1, 0x1a0, 0xe129f003, "msr", "cpsr_fc, r3")
    expect("P1", P1, 0x1b4, 0xe59ff018, "ldr", "pc, [pc, #0x18]")
    # --- P2 ---
    expect("P2", P2, 0x060, 0xe5902004, "ldr", "r2, [r0, #4]")
    expect("P2", P2, 0x064, 0xe1a02a22, "lsr", "r2, r2, #0x14")
    expect("P2", P2, 0x07c, 0xe1c12002, "bic", "r2, r1, r2")
    expect("P2", P2, 0x080, 0xe58c2038, "str", "r2, [ip, #0x38]")     # MVA = page base
    expect("P2", P2, 0x098, 0xe59c1030, "ldr", "r1, [ip, #0x30]")
    expect("P2", P2, 0x09c, 0xe5911000, "ldr", "r1, [r1]")            # live-remap check read
    expect("P2", P2, 0x120, 0xe59c1030, "ldr", "r1, [ip, #0x30]")
    expect("P2", P2, 0x124, 0xe5902008, "ldr", "r2, [r0, #8]")        # stock word from REQ+8
    expect("P2", P2, 0x128, 0xe5812000, "str", "r2, [r1]")            # RESTORE STR (live slot, RO)
    expect("P2", P2, 0x12c, 0xe59c2038, "ldr", "r2, [ip, #0x38]")
    expect("P2", P2, 0x130, 0xe59c3030, "ldr", "r3, [ip, #0x30]")
    expect("P2", P2, 0x134, 0xee073f3b, "mcr", "p15, #0, r3, c7, c11, #1")
    expect("P2", P2, 0x138, 0xee073f9a, "mcr", "p15, #0, r3, c7, c10, #4")
    expect("P2", P2, 0x13c, 0xee082f37, "mcr", "p15, #0, r2, c8, c7, #1")
    expect("P2", P2, 0x140, 0xee072f9a, "mcr", "p15, #0, r2, c7, c10, #4")
    expect("P2", P2, 0x144, 0xee072f11, "mcr", "p15, #0, r2, c7, c1, #0")  # ICIALLUIS (frozen defect)
    expect("P2", P2, 0x148, 0xe59c303c, "ldr", "r3, [ip, #0x3c]")     # verdict word
    expect("P2", P2, 0x160, 0xe59c1030, "ldr", "r1, [ip, #0x30]")
    expect("P2", P2, 0x164, 0xe5912000, "ldr", "r2, [r1]")            # post-restore verify read
    expect("P2", P2, 0x168, 0xe5901008, "ldr", "r1, [r0, #8]")
    expect("P2", P2, 0x16c, 0xe1520001, "cmp", "r2, r1")
    expect("P2", P2, 0x170, 0x1a000005, "bne", "#0x40e4f09c")
    expect("P2", P2, 0x174, 0xe3a03001, "mov", "r3, #1")
    expect("P2", P2, 0x178, 0xe58c3024, "str", "r3, [ip, #0x24]")
    expect("P2", P2, 0x194, 0xe59c3028, "ldr", "r3, [ip, #0x28]")
    expect("P2", P2, 0x198, 0xe129f003, "msr", "cpsr_fc, r3")
    expect("P2", P2, 0x1a4, 0xe59ff028, "ldr", "pc, [pc, #0x28]")
    expect("P2", P2, 0x1b0, 0xe59ff01c, "ldr", "pc, [pc, #0x1c]")
    # --- S1 ---
    expect("S1", S1, 0x09c, 0xe1a02a21, "lsr", "r2, r1, #0x14")
    expect("S1", S1, 0x0a0, 0xe1a03a02, "lsl", "r3, r2, #0x14")
    expect("S1", S1, 0x0a4, 0xe58c3038, "str", "r3, [ip, #0x38]")     # MVA = section base
    expect("S1", S1, 0x0cc, 0xe59c2030, "ldr", "r2, [ip, #0x30]")
    expect("S1", S1, 0x0d0, 0xe5922000, "ldr", "r2, [r2]")            # gate slot read
    expect("S1", S1, 0x0e4, 0xe59c3030, "ldr", "r3, [ip, #0x30]")
    expect("S1", S1, 0x0e8, 0xe59c2038, "ldr", "r2, [ip, #0x38]")
    expect("S1", S1, 0x0ec, 0xe59f10d8, "ldr", "r1, [pc, #0xd8]")
    expect("S1", S1, 0x0f0, 0xe1821001, "orr", "r1, r2, r1")
    expect("S1", S1, 0x0f4, 0xe5831000, "str", "r1, [r3]")            # REMAP STR (live slot, RW)
    expect("S1", S1, 0x0f8, 0xe28fe000, "add", "lr, pc, #0")          # adr lr, after_maint1
    expect("S1", S1, 0x0fc, 0xea00001e, "b", "#0x40e4f08c")
    expect("S1", S1, 0x134, 0xee071f3e, "mcr", "p15, #0, r1, c7, c14, #1")
    expect("S1", S1, 0x144, 0xee071f9a, "mcr", "p15, #0, r1, c7, c10, #4")
    expect("S1", S1, 0x148, 0xee071f95, "mcr", "p15, #0, r1, c7, c5, #4")  # ISB (CP15)
    expect("S1", S1, 0x14c, 0xe59c3030, "ldr", "r3, [ip, #0x30]")
    expect("S1", S1, 0x150, 0xe59c2038, "ldr", "r2, [ip, #0x38]")
    expect("S1", S1, 0x154, 0xe5901008, "ldr", "r1, [r0, #8]")        # stock word from REQ+8
    expect("S1", S1, 0x158, 0xe5831000, "str", "r1, [r3]")            # RESTORE STR (live slot, RO)
    expect("S1", S1, 0x15c, 0xe28fe000, "add", "lr, pc, #0")          # adr lr, after_maint2
    expect("S1", S1, 0x160, 0xea000005, "b", "#0x40e4f08c")
    expect("S1", S1, 0x164, 0xe5932000, "ldr", "r2, [r3]")            # post-restore verify read
    expect("S1", S1, 0x168, 0xe5901008, "ldr", "r1, [r0, #8]")
    expect("S1", S1, 0x16c, 0xe1520001, "cmp", "r2, r1")
    expect("S1", S1, 0x170, 0x1a000009, "bne", "#0x40e4f0ac")
    expect("S1", S1, 0x174, 0xe3a03001, "mov", "r3, #1")
    expect("S1", S1, 0x178, 0xea000008, "b", "#0x40e4f0b0")
    expect("S1", S1, 0x17c, 0xee073f3b, "mcr", "p15, #0, r3, c7, c11, #1")
    expect("S1", S1, 0x180, 0xee073f9a, "mcr", "p15, #0, r3, c7, c10, #4")
    expect("S1", S1, 0x184, 0xee082f37, "mcr", "p15, #0, r2, c8, c7, #1")
    expect("S1", S1, 0x188, 0xee072f9a, "mcr", "p15, #0, r2, c7, c10, #4")
    expect("S1", S1, 0x18c, 0xee072f95, "mcr", "p15, #0, r2, c7, c5, #4")  # ISB (CP15)
    expect("S1", S1, 0x190, 0xe12fff1e, "bx", "lr")
    expect("S1", S1, 0x1a0, 0xe58c3024, "str", "r3, [ip, #0x24]")
    expect("S1", S1, 0x1a4, 0xe59c3028, "ldr", "r3, [ip, #0x28]")
    expect("S1", S1, 0x1a8, 0xe129f003, "msr", "cpsr_fc, r3")
    expect("S1", S1, 0x1b4, 0xe59ff014, "ldr", "pc, [pc, #0x14]")
    # --- Verify: zero CP15, zero stores, never remaps ---
    ck(not any("cp15" in r for r in VER["code"]), "VERIFY payload has zero CP15 accesses")
    ck(all(r["cap_op"].startswith("r") and "[ip" in r["cap_op"]
           for r in VER["code"] if r["cap_mnem"] in ("str", "strb")),
       "VERIFY stores are all to [ip, ...] (OUT) only: zero L1/slot/span stores")
    # --- literal values ---
    for nm, off, want in (
            ("P1", 0x1c8, 0x3F004000), ("P1", 0x1cc, 0x00015406), ("P1", 0x1d4, 0x4005B8C4),
            ("P2", 0x1c4, 0x3F004000), ("P2", 0x1c8, 0x00015406), ("P2", 0x1d4, 0x4005B8C4),
            ("S1", 0x1c8, 0x3F004000), ("S1", 0x1cc, 0x00015406), ("S1", 0x1d0, 0x4005B8C4)):
        val = dict(dec[nm]["pool"])[off]
        ck(val == want, f"{nm} pool @{off:#x} == {want:#010x}", f"got {val:#010x}")
    ck(all(0x00015406 in [v for _, v in dec[n]["pool"]] for n in ("P1", "P2", "S1")),
       "P1/P2/S1 pool contains the remap OR literal 0x00015406")
    ck(SLOT == 0x3F005F3C and STOCK == 0x7CF1D406 and REMAP == 0x7CF15406
       and (REMAP ^ STOCK) == 0x8000,
       "derived constants: slot 0x3f005f3c, stock 0x7cf1d406, remap 0x7cf15406, xor 0x8000")
    # held L1 map confirms the stock word 0x7cf1d406; drivers put it at REQ+8
    import json
    held = json.loads(read_bytes("research/captures/l1-map-complete.json").decode())
    ck(held.get("0x7cf") == STOCK, "held L1 map 0x7cf == 0x7cf1d406", f"got {held.get('0x7cf')}")
    for drv in ("scripts/patches/t433_session_driver.py", "scripts/patches/t437_session_driver.py"):
        txt = "\n".join(read_text(drv))
        ck('struct.pack_into("<I", req, 8, l1_word_for(pa))' in txt,
           f"{drv}: REQ+8 = l1_word_for(pa) (stock word)")
    ck(P2["by_off"][0x104]["ldr_lit"]["value"] == 0x40E4EAC8
       and P2["by_off"][0x114]["ldr_lit"]["value"] == 0x40E4EAC8,
       "P2 reloads r0 = REQ 0x40E4EAC8 on both the success and F0 branches")
    ck(S1["by_off"][0x034]["ldr_lit"]["value"] == 0x40E4EAC8,
       "S1 r0 = REQ 0x40E4EAC8 (single load at 0x034)")
    ck(P1["by_off"][0x034]["ldr_lit"]["value"] == 0x40E4EAC8,
       "P1 r0 = REQ 0x40E4EAC8 (single load at 0x034)")


def q1_cp15_census(dec: dict) -> None:
    print("\n== CP15 CENSUS (own raw fields + capstone cross-check) ==")
    for nm in ("P1", "P2", "S1", "VERIFY", "C_M4", "C_M4C"):
        d = dec[nm]
        words = [r for r in d["code"] if "cp15" in r]
        print(f"{nm}: {len(words)} CP15 word(s)")
        for r in words:
            f = r["cp15"]
            print(f"  @{r['off']:#05x} {r['va']:#010x} {r['word']:08x} "
                  f"{'MRC' if f['L'] else 'MCR'} p15,{f['opc1']},r{f['Rt']},c{f['CRn']},c{f['CRm']},{f['opc2']} "
                  f"= {f['name']}  [capstone: {r['cap_mnem']} {r['cap_op']}]")
    for nm, off, want_name, want_word in (
            ("P1", 0x108, "ICIALLUIS", 0xEE072F11),
            ("P1", 0x180, "ICIALLUIS", 0xEE071F11),
            ("P2", 0x144, "ICIALLUIS", 0xEE072F11),
            ("S1", 0x18c, "ISB_CP15", 0xEE072F95),
            ("S1", 0x148, "ISB_CP15", 0xEE071F95)):
        r = dec[nm]["by_off"][off]
        ck(r["word"] == want_word and r["cp15"]["name"] == want_name,
           f"{nm} @{off:#x} = {want_word:#010x} = {want_name}",
           f"got {r['word']:#x} {r['cp15']['name']}")

    print("\n== OWNER'S STRUCTURAL GATE (maintenance conformance) ==")
    expect_fail = {"P1", "P2"}
    for nm in ("P1", "P2", "S1", "VERIFY", "C_M4", "C_M4C"):
        ok, toks, issues = maint_conformance(dec[nm])
        print(f"{nm}: {'PASS' if ok else 'FAIL'}  tokens={[(hex(o), n) for o, n in toks]}")
        for o, msg in issues:
            print(f"   issue @{o:#x}: {msg}")
        if nm in expect_fail:
            ck(not ok, f"gate MUST FAIL frozen {nm} (ICIALLUIS-as-ISB; owner rule)")
            ck(any("ICIALLUIS" in m for _, m in issues), f"frozen {nm} failure names ICIALLUIS")
        else:
            ck(ok, f"gate MUST PASS {nm}")
    expected = {
        "P1": [(0x0f8, "DCCMVAU"), (0x0fc, "DSB"), (0x100, "TLBIMVA"), (0x104, "DSB"),
               (0x108, "ICIALLUIS"), (0x16c, "DCCIMVAC"), (0x17c, "DSB"), (0x180, "ICIALLUIS")],
        "P2": [(0x134, "DCCMVAU"), (0x138, "DSB"), (0x13c, "TLBIMVA"), (0x140, "DSB"),
               (0x144, "ICIALLUIS")],
        "S1": [(0x134, "DCCIMVAC"), (0x144, "DSB"), (0x148, "ISB"), (0x17c, "DCCMVAU"),
               (0x180, "DSB"), (0x184, "TLBIMVA"), (0x188, "DSB"), (0x18c, "ISB")],
        "VERIFY": [],
        "C_M4": [(0x0d8, "DCCMVAU"), (0x0dc, "DSB"), (0x0e4, "TLBIMVA"), (0x0e8, "DSB"),
                 (0x0ec, "ISB"), (0x140, "DCCMVAU"), (0x144, "DSB"), (0x14c, "TLBIMVA"),
                 (0x150, "DSB"), (0x154, "ISB")],
        "C_M4C": [(0x0d8, "DCCMVAU"), (0x0dc, "DSB"), (0x0e4, "TLBIMVA"), (0x0e8, "DSB"),
                  (0x0ec, "ISB"), (0x144, "DCCMVAU"), (0x148, "DSB"), (0x150, "TLBIMVA"),
                  (0x154, "DSB"), (0x158, "ISB")],
    }
    for nm, want in expected.items():
        got = maint_tokens(dec[nm])
        ck(got == want, f"{nm} maintenance token sequence exact",
           f"got {[(hex(o), n) for o, n in got]}")
    print("HISTORICAL DEFECT (reproduced): frozen P1 @0x108 and @0x180, P2 @0x144 carry "
          "EE07?F11 = MCR p15,0,Rt,c7,c1,0 = ICIALLUIS where the design requires ISB "
          "MCR p15,0,Rt,c7,c5,4 (word EE07?F95; present in S1 @0x18c).")


def q1_diff(dec: dict) -> None:
    P1, P2, S1 = dec["P1"], dec["P2"], dec["S1"]

    print("\n== Q1 THE DIFF: post-restore STR vs P1 ==")
    ck(P1["by_off"][0x0ec]["cap_mnem"] == "str"
       and P1["by_off"][0x0ec]["cap_op"] == "r2, [r1]",
       "P1 has one live-slot STR: the remap at 0x0ec (str r2,[r1])")
    ck(P2["by_off"][0x128]["cap_mnem"] == "str"
       and P2["by_off"][0x128]["cap_op"] == "r2, [r1]",
       "P2 restore STR at 0x128 (str r2,[r1])")
    ck(S1["by_off"][0x0f4]["cap_op"] == "r1, [r3]"
       and S1["by_off"][0x158]["cap_op"] == "r1, [r3]",
       "S1 has two live-slot STRs: remap 0x0f4 and restore 0x158 (both str r1,[r3])")

    p1_restore_src = [r["off"] for r in P1["code"]
                      if r["cap_mnem"] == "ldr" and r["cap_op"] == "r1, [r0, #8]"
                      and any(q["cap_mnem"] == "str" and q["cap_op"] == "r2, [r1]"
                              and 0 < q["off"] - r["off"] <= 16 for q in P1["code"])]
    ck(p1_restore_src == [],
       "P1 contains no restore-source sequence (slot STR sourced from REQ+8)")
    ck(P2["by_off"][0x124]["cap_op"] == "r2, [r0, #8]"
       and P2["by_off"][0x128]["cap_op"] == "r2, [r1]",
       "P2 restore value source is [r0,#8] (REQ+8 = stock word; r0 = REQ 0x40E4EAC8)")
    ck(S1["by_off"][0x154]["cap_op"] == "r1, [r0, #8]"
       and S1["by_off"][0x158]["cap_op"] == "r1, [r3]",
       "S1 restore value source is [r0,#8] (REQ+8 = stock word; r0 = REQ 0x40E4EAC8)")

    ck(P1["by_off"][0x0e0]["ldr_lit"]["value"] == 0x00015406
       and P1["by_off"][0x0e4]["cap_op"] == "r2, r2, r1",
       "P1 remap STR value = MVA | 0x15406 (0x7cf15406, RW)")
    ck(S1["by_off"][0x0ec]["ldr_lit"]["value"] == 0x00015406
       and S1["by_off"][0x0f0]["cap_op"] == "r1, r2, r1",
       "S1 remap STR value = MVA | 0x15406 (0x7cf15406, RW)")

    ck(P1["by_off"][0x090]["word"] == 0xE1A03A02
       and P1["by_off"][0x094]["cap_op"] == "r3, [ip, #0x38]",
       "P1 MVA = idx<<20 (LSL #20 at 0x090) stored OUT+0x38")
    ck(P2["by_off"][0x07c]["word"] == 0xE1C12002
       and P2["by_off"][0x080]["cap_op"] == "r2, [ip, #0x38]",
       "P2 MVA = PA & ~0xFFF (BIC at 0x07c) stored OUT+0x38")
    ck(S1["by_off"][0x0a0]["word"] == 0xE1A03A02
       and S1["by_off"][0x0a4]["cap_op"] == "r3, [ip, #0x38]",
       "S1 MVA = idx<<20 (LSL #20 at 0x0a0) stored OUT+0x38")
    ck((IDX << 20) == 0x7CF00000 and (PA & ~0xFFF) == 0x7CF34000,
       "computed operands: P1/S1 TLBIMVA MVA 0x7cf00000; P2 TLBIMVA MVA 0x7cf34000")

    p2_after = [0x12c + 4 * i for i in range(0, (0x154 - 0x12c) // 4)] + \
               [0x160 + 4 * i for i in range(0, (0x180 - 0x160) // 4)] + \
               [0x194 + 4 * i for i in range(0, (0x1a8 - 0x194) // 4)]
    s1_after = [0x15c, 0x160] + [0x17c, 0x180, 0x184, 0x188, 0x18c, 0x190] + \
               [0x164, 0x168, 0x16c, 0x170, 0x174, 0x178] + \
               [0x1a0, 0x1a4, 0x1a8, 0x1ac, 0x1b0, 0x1b4]
    p1_after_remap = [0x0f0 + 4 * i for i in range(0, (0x10c - 0x0f0) // 4)]
    p1_after_write = [0x140 + 4 * i for i in range(0, (0x190 - 0x140) // 4)] + \
                     [0x19c, 0x1a0, 0x1a4, 0x1ac, 0x1b0, 0x1b4]

    print("\nP2 AFTER RESTORE STR @0x128 (success path 0x12c..0x150, 0x160..0x17c, 0x194..0x1a4):")
    for ln in code_sequence(P2, p2_after):
        print("  " + ln)
    print("P2 F0 branch 0x154..0x15c / F1 branch 0x18c..0x190:")
    for ln in code_sequence(P2, [0x154, 0x158, 0x15c, 0x18c, 0x190]):
        print("  " + ln)
    print("\nS1 AFTER RESTORE STR @0x158 (0x15c/0x160 -> maint 0x17c..0x190 -> 0x164..0x178 -> 0x1a0..0x1b4):")
    for ln in code_sequence(S1, s1_after):
        print("  " + ln)
    print("S1 F1 branch 0x19c:")
    for ln in code_sequence(S1, [0x19c]):
        print("  " + ln)
    print("\nP1 AFTER REMAP STR @0x0ec (0x0f0..0x108):")
    for ln in code_sequence(P1, p1_after_remap):
        print("  " + ln)
    print("P1 AFTER ITS 451-B WRITE (0x140..0x18c clean/status, 0x19c..0x1b4 exit):")
    for ln in code_sequence(P1, p1_after_write):
        print("  " + ln)

    p1_toks = [n for o, n in maint_tokens(P1) if 0x0f0 <= o < 0x10c]
    p2_toks = [n for o, n in maint_tokens(P2) if 0x12c <= o < 0x148]
    s1_toks = [n for o, n in maint_tokens(S1) if o in (0x17c, 0x180, 0x184, 0x188, 0x18c)]
    ck(p1_toks == ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ICIALLUIS"],
       "P1 post-remap maintenance = [DCCMVAU, DSB, TLBIMVA, DSB, ICIALLUIS]", str(p1_toks))
    ck(p2_toks == ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ICIALLUIS"],
       "P2 post-restore maintenance = same 5 classes as P1 post-remap", str(p2_toks))
    ck(s1_toks == ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"],
       "S1 post-restore maintenance = [DCCMVAU, DSB, TLBIMVA, DSB, ISB]", str(s1_toks))
    ck(p2_toks == p1_toks,
       "P2's post-restore maintenance op CLASSES are IDENTICAL to P1's post-remap head "
       "(only the TLBIMVA operand differs: page base vs section base)")
    ck(s1_toks[:4] == p1_toks[:4] and p1_toks[4] == "ICIALLUIS" and s1_toks[4] == "ISB",
       "S1 differs from P1 at the final maintenance op (ISB c7,c5,4 vs ICIALLUIS c7,c1,0)")

    r1 = reg_addr_loads(P1)
    r2 = reg_addr_loads(P2)
    r3 = reg_addr_loads(S1)
    ck([o for o, _ in r1] == [0x0c8],
       "P1 slot-memory read list == [0x0c8] (pre-remap only)", str(r1))
    ck([o for o, _ in r2] == [0x09c, 0x164],
       "P2 slot-memory read list == [0x09c pre, 0x164 post]", str(r2))
    ck([o for o, _ in r3] == [0x0d0, 0x164],
       "S1 slot-memory read list == [0x0d0 pre, 0x164 post]", str(r3))
    ck(P2["by_off"][0x164]["cap_op"] == "r2, [r1]",
       "P2 post-restore read-back: 0x160 ldr r1,[ip,#0x30]; 0x164 ldr r2,[r1]")
    ck(P2["by_off"][0x16c]["cap_op"] == "r2, r1"
       and P2["by_off"][0x170]["cap_op"] == "#0x40e4f09c"
       and P1["by_off"][0x170]["cap_mnem"] != "bne",
       "P2 post-maintenance compare/bne (0x16c/0x170) has no P1 counterpart")
    ck(P2["by_off"][0x148]["cap_op"] == "r3, [ip, #0x3c]",
       "P2 loads its verdict word at 0x148 (no S1/P1 counterpart in the tail)")
    ck(S1["by_off"][0x0f8]["cap_op"] == "lr, pc, #0"
       and S1["by_off"][0x190]["cap_op"] == "lr",
       "S1 enters maint via adr lr (0x0f8/0x15c) + b + bx lr; P1/P2 maintain inline")

    print("\nDIFF SUMMARY (what P2/S1 execute after the restore STR that P1 never did):")
    for line in [
        "1. STR the stock RO word (REQ+8 = 0x7cf1d406, AP[2] set) into the LIVE L1[slot] 0x3F005F3C.",
        "   P1's only live-slot STR writes the RW remap word 0x7cf15406 (dir RO->RW). P2/S1 write RW->RO.",
        "2. Run the maintenance quintet AGAIN on the restored entry.",
        "   P1 ran the same five op CLASSES after its remap STR (P2's classes are identical; P2 MVA=0x7cf34000).",
        "   S1's last op is ISB (MCR c7,c5,4); P1/P2 end in ICIALLUIS (MCR c7,c1,0).",
        "3. Read back L1[slot] post-maintenance (P2 0x160..0x170; S1 0x164..0x170).",
        "   P1 has NO slot read after its post-remap maintenance (its only slot read is 0x0c8, pre-remap).",
        "4. P2 only: load the verdict word [ip,#0x3c] (0x148), branch to the verify path.",
        "5. All three then do status store + CPSR restore + reload r0/r1 + ldr pc -> 0x4005B8C4.",
        "   In P1 the entry stays RW; in P2/S1 the entry is RO again when the payload returns.",
        "   No post-restore payload instruction addresses section 0x7cf; accesses are OUT/REQ (0x40E) and slot (0x3F0).",
    ]:
        print("  " + line)


# ----------------------------------------------------------------------------
# Q2 -- log/driver op reconstruction
# ----------------------------------------------------------------------------
def _line_has(path: str, lineno: int, needle: str, label: str) -> str:
    lines = read_text(path)
    ck(1 <= lineno <= len(lines) and needle in lines[lineno - 1],
       f"{label}: {path}:{lineno} contains {needle!r}",
       f"got {lines[lineno - 1]!r}" if 1 <= lineno <= len(lines) else "out of range")
    return lines[lineno - 1] if 1 <= lineno <= len(lines) else ""


def q2_logs() -> None:
    print("\n== Q2 OP RECONSTRUCTION (logs + pinned drivers) ==")
    drv5 = "scripts/patches/t433_session_driver.py"
    drv6 = "scripts/patches/t437_session_driver.py"
    log5 = "research/sessions/logs/t433-session-2026-12-16-r5.log"
    log6 = "research/sessions/logs/t437-session-2026-12-16.log"

    _line_has(drv5, 376, "if not warm_pop(io, chosen):", "t433 driver warm-up pop")
    _line_has(drv5, 380, "if not warm_pop(io, chosen):", "t433 driver gadget pop")
    _line_has(drv5, 406, "arm(mod, link, io, guarded_at, CODE_VA, ZP_WORKER)", "t433 driver arm CODE_VA")
    _line_has(drv5, 408, "if not warm_pop(io, chosen):", "t433 driver payload pop")
    _line_has(drv5, 412, "status_words = rd(link, OUT_OFF + 0x20)", "t433 driver status read")
    _line_has(drv5, 432, "ok = restore_and_verify(mod, io, print_fn)", "t433 driver finally restore")
    _line_has(drv5, 683, "code_, _, _ = io.cmd_data(0x1008, [chosen])", "t433 driver warm_pop body")
    _line_has(drv5, 1111, "rec, _ = run_round(link, io, mod, guarded_at, chosen, code_image,",
              "t433 driver leg_swap run_round")
    _line_has(drv5, 1313, "swap = leg_swap(mod, io, link, guarded_at, chosen, pas, owner_pem, stock_pem, print_fn)",
              "t433 driver real_run leg_swap")
    _line_has(drv6, 505, "arm(mod, link, io, guarded_at, CODE_VA, ZP_WORKER)", "t437 driver arm CODE_VA")
    _line_has(drv6, 507, "if not warm_pop(io, chosen):", "t437 driver payload pop")
    _line_has(drv6, 511, "status_words = rd(link, OUT_OFF + 0x20)", "t437 driver status read")
    _line_has(drv6, 531, "ok = restore_and_verify(mod, io, print_fn)", "t437 driver finally restore")
    _line_has(drv6, 782, "code_, _, _ = io.cmd_data(0x1008, [chosen])", "t437 driver warm_pop body")
    _line_has(drv6, 1221, "rec, _ = run_round(link, io, mod, guarded_at, chosen, code_image,",
              "t437 driver leg_swap run_round")
    _line_has(drv6, 1450, "swap = leg_swap(mod, io, link, guarded_at, chosen, pas, owner_pem, stock_pem, print_fn)",
              "t437 driver real_run leg_swap")
    ck(406 < 408 < 412 and 432 > 408,
       "t433 driver ordering: arm(406) < pop(408) < status(412); finally(432)")
    ck(505 < 507 < 511 and 531 > 507,
       "t437 driver ordering: arm(505) < pop(507) < status(511); finally(531)")

    # --- run-5 log ---
    l5 = read_text(log5)
    try:
        i5 = l5.index("leg SWAP")
    except ValueError:
        i5 = -1
    ck(i5 >= 0, "run-5 log has 'leg SWAP'")
    tail5 = l5[i5 + 1:] if i5 >= 0 else []
    ev5 = []
    for ln in tail5:
        if ln.startswith("Traceback"):
            break
        if ln.strip():
            ev5.append(ln)
    ck(ev5.count("RESTORE+VERIFY: PASS") == 7,
       "run-5 SWAP leg: 7 RESTORE+VERIFY PASS (2 pre-arm read rounds x2 = 4 + P1 mid + P1 finally + P2 mid)",
       f"got {ev5.count('RESTORE+VERIFY: PASS')}")
    ck(sum(1 for x in ev5 if x.startswith("pre-arm 0x7cf34000:")) == 1
       and any(x == "pre-arm 0x7cf34000: {'slot_vs_held': True, 'span_vs_stock': True, 'span_len': True} -> PASS"
               for x in ev5),
       "run-5 pre-arm 0x7cf34000 PASS (slot + span verified)")
    ck(sum(1 for x in ev5 if x.startswith("RESTORE+VERIFY: ERROR")) == 1,
       "run-5 SWAP leg has exactly one RESTORE+VERIFY: ERROR")
    ck(any("HOOK RESTORE FAILED on round exit" in x for x in ev5),
       "run-5 SWAP leg has HOOK RESTORE FAILED on round exit")
    j5 = "\n".join(l5)
    ck("SWAP R40-P1 FAILED" not in j5,
       "run-5 log has NO 'SWAP R40-P1 FAILED' (so P1 returned status OK and leg_swap continued to P2)")
    ck("line 408, in run_round" in j5 and "line 683, in warm_pop" in j5
       and "t433_session_driver.py" in j5 and "line 1111, in leg_swap" in j5
       and "line 1313, in real_run" in j5,
       "run-5 traceback frames: line 1313 real_run -> 1111 leg_swap -> 408 run_round -> 683 warm_pop")
    ck(l5[-1].strip().endswith("Operation timed out"),
       "run-5 log ends in the USB timeout")
    p1_hits5 = [k for k, x in enumerate(l5) if x.startswith("pre-arm 0x7cf34000:")]
    p1_pass = p1_hits5[0] if p1_hits5 else -1
    after5 = l5[p1_pass + 1:] if p1_pass >= 0 else []
    guards_after5 = [k for k, x in enumerate(after5) if x.startswith("BRN GUARD: PASS")]
    ck(len(guards_after5) == 2,
       "run-5 after pre-arm: exactly two round guards (P1 then P2) before the timeout",
       f"got {len(guards_after5)}")
    if len(guards_after5) == 2:
        p1_block = after5[guards_after5[0]:guards_after5[1]]
        p2_block = after5[guards_after5[1]:]
        ck(p1_block.count("RESTORE+VERIFY: PASS") == 2,
           "run-5 P1 round block has its mid restore + finally restore PASS (completed)",
           f"got {p1_block.count('RESTORE+VERIFY: PASS')}")
        ck(p2_block.count("RESTORE+VERIFY: PASS") == 1
           and sum(1 for x in p2_block if x.startswith("RESTORE+VERIFY: ERROR")) == 1,
           "run-5 P2 round block has 1 PASS (mid) then ERROR (finally after the pop timeout)")

    # --- run-6 log ---
    l6 = read_text(log6)
    try:
        i6 = l6.index("leg SWAP")
    except ValueError:
        i6 = -1
    ck(i6 >= 0, "run-6 log has 'leg SWAP'")
    ev6 = []
    for ln in (l6[i6 + 1:] if i6 >= 0 else []):
        if ln.startswith("Traceback"):
            break
        if ln.strip():
            ev6.append(ln)
    ck(ev6.count("RESTORE+VERIFY: PASS") == 5,
       "run-6 SWAP leg: 5 RESTORE+VERIFY PASS (2 pre-arm read rounds x2 + S1 mid)",
       f"got {ev6.count('RESTORE+VERIFY: PASS')}")
    ck(any(x == "pre-arm 0x7cf34000: {'slot_vs_held': True, 'span_vs_stock': True, 'span_len': True} -> PASS"
           for x in ev6),
       "run-6 pre-arm 0x7cf34000 PASS (slot + span verified)")
    ck(sum(1 for x in ev6 if x.startswith("RESTORE+VERIFY: ERROR")) == 1,
       "run-6 SWAP leg has exactly one RESTORE+VERIFY: ERROR")
    ck(any("HOOK RESTORE FAILED on round exit" in x for x in ev6),
       "run-6 SWAP leg has HOOK RESTORE FAILED on round exit")
    j6 = "\n".join(l6)
    ck("SWAP R40-S1 FAILED" not in j6,
       "run-6 log has NO 'SWAP R40-S1 FAILED'")
    ck("line 507, in run_round" in j6 and "line 782, in warm_pop" in j6
       and "t437_session_driver.py" in j6 and "line 1221, in leg_swap" in j6
       and "line 1450, in real_run" in j6,
       "run-6 traceback frames: line 1450 real_run -> 1221 leg_swap -> 507 run_round -> 782 warm_pop")
    ck("line 531, in run_round" not in j6,
       "run-6 traceback does NOT name the finally restore line 531 (the original raise is line 507)")
    ck(l6[-1].strip().endswith("Operation timed out"),
       "run-6 log ends in the USB timeout")
    p1_hits6 = [k for k, x in enumerate(l6) if x.startswith("pre-arm 0x7cf34000:")]
    pre6 = p1_hits6[0] if p1_hits6 else -1
    after6 = l6[pre6 + 1:] if pre6 >= 0 else []
    guards_after6 = [k for k, x in enumerate(after6) if x.startswith("BRN GUARD: PASS")]
    ck(len(guards_after6) == 1,
       "run-6 after pre-arm: exactly one round guard (S1; no second round started)",
       f"got {len(guards_after6)}")
    if len(guards_after6) == 1:
        s1_block = after6[guards_after6[0]:]
        ck(s1_block.count("RESTORE+VERIFY: PASS") == 1
           and sum(1 for x in s1_block if x.startswith("RESTORE+VERIFY: ERROR")) == 1,
           "run-6 S1 round block has 1 PASS (mid) then ERROR (finally after the pop timeout)")

    print("RUN-5 R40-P1 (COMPLETED; logged lines 422-437):")
    for s in [
        "  pre-arm: 2 read rounds (guard + read payload warm/gadget/payload pops + restores) -> PASS line 432",
        "  round guard -> 20 x 0x1008 + 0x1007 (log 433)",
        "  wr_data_exact INST(P1 472B) + HDR(REQ 32B) + PLACE(pem1 336B) + OUT+0x40(pem2 116B), readbacks",
        "  warm_pop 0x1008 #1 (slot = worker) -> arm MERGED_GADGET 0x40002740 (0x124A read/write/readback)",
        "  warm_pop 0x1008 #2 (gadget) -> restore_and_verify 0x124A PASS (log 434-435) = mid restore",
        "  rewrite HDR/PLACE/OUT+0x40 + HDR read -> seed OUT+0x20 (0x5A5A0000,0xA5C3C3A5,0,0)",
        "  arm CODE_VA 0x40E4EF10 (0x124A read/write/readback, driver line 406)",
        "  warm_pop 0x1008 #3 = PAYLOAD POP (line 408): payload runs (counter seed+1 acts; +2 no-op), reply 0x2001",
        "  status read OUT+0x20 (line 412): payload_status 1, counter != seed (record OK; no FAILED line)",
        "  finally restore_and_verify 0x124A PASS (line 432; log 436-437) -> leg_swap continues to P2",
        "  => P1 ran to completion: status 1, live slot left REMAPPED (no restore STR in P1).",
    ]:
        print(s)
    print("RUN-5 R40-P2 (WEDGED; logged lines 438-481):")
    for s in [
        "  round guard -> 20 x 0x1008 + 0x1007 (log 438)",
        "  wr_data_exact INST(P2 472B) + REQ + pem1 + pem2 -> warm_pop #1 -> arm MERGED_GADGET -> warm_pop #2",
        "  restore_and_verify 0x124A PASS (log 439-440) = mid restore",
        "  rewrite HDR/PLACE/OUT+0x40 + HDR read -> seed OUT+0x20",
        "  arm CODE_VA 0x40E4EF10 PASS (0x124A write+readback; driver line 406)  <-- last completed op",
        "  warm_pop 0x1008 #3 = ARMED P2 PAYLOAD POP (line 408 -> warm_pop line 683) -> USB read timeout",
        "  finally restore_and_verify 0x124A (line 432): read16 raises -> log 441 ERROR, 442 HOOK RESTORE FAILED",
        "  status read (line 412) NEVER reached: no counter/status datum for P2 at the wedge.",
        "  Traceback: 1313 real_run -> 1111 leg_swap -> 408 run_round -> 683 warm_pop -> cmd_data(0x1008).",
    ]:
        print(s)
    print("RUN-6 R40-S1 (WEDGED; logged lines 424-478):")
    for s in [
        "  pre-arm: 2 read rounds -> pre-arm 0x7cf34000 PASS (log 434)",
        "  round guard -> 21 x 0x1008 + 0x1007 (log 435)",
        "  wr_data_exact INST(S1 468B) + HDR(REQ 32B slice 0/336/PLACE) + PLACE(pem1) + OUT+0x40(pem2)",
        "  warm_pop #1 -> arm MERGED_GADGET -> warm_pop #2 -> restore_and_verify PASS (log 436-437)",
        "  rewrite HDR/PLACE/OUT+0x40 + HDR read -> seed OUT+0x20 -> arm CODE_VA 0x40E4EF10 PASS (line 505)",
        "  warm_pop 0x1008 #3 = ARMED S1 PAYLOAD POP (line 507 -> warm_pop line 782) -> USB read timeout",
        "  finally restore_and_verify 0x124A (line 531): read16 raises -> log 438 ERROR, 439 HOOK RESTORE FAILED",
        "  status read (line 511) NEVER reached: no counter/status datum for S1 at the wedge.",
        "  Traceback: 1450 real_run -> 1221 leg_swap -> 507 run_round -> 782 warm_pop -> cmd_data(0x1008).",
    ]:
        print(s)

    print("\nPREMISE CORRECTION (from the log traceback + pinned driver):")
    print("  In run 6 the FIRST timeout is the armed S1 payload pop: warm_pop line 782 called from "
          "run_round line 507, which is AFTER arm(CODE_VA) at line 505.")
    print("  The logged 'RESTORE+VERIFY: ERROR' (log line 438) is the finally's restore attempt "
          "(run_round line 531) AFTER that pop timeout; its own read16 also timed out.")
    print("  Same shape in run 5: first timeout line 408 (after arm CODE_VA line 406); "
          "finally restore line 432 logged ERROR at line 441.")
    print("  Therefore: the pop NEVER RETURNED (no 0x1008 reply). Whether the S1 payload itself "
          "reached its restore/tail before the wedge is UNKNOWN (no status/counter readback exists).")
    print("  The 'payload completed then the worker's world broke after its return' reading is not "
          "supported by the log; it cannot be excluded that the payload returned into the 0x1008 "
          "handler and the handler then wedged before replying — the per-case boundary is UNKNOWN.")


# ----------------------------------------------------------------------------
# Q3 -- C' images + contrast
# ----------------------------------------------------------------------------
def load_cprime_images():
    spec = importlib.util.spec_from_file_location(
        "sidc_payload_t438", os.path.join(REPO, "tools", "h12", "sidc-payload.py"))
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    W4 = [int(w) & 0xFFFFFFFF for w in tool.MR4_IMAGE_WORDS]
    W4C = [int(w) & 0xFFFFFFFF for w in tool.MR4C_IMAGE_WORDS]
    b4 = b"".join(struct.pack("<I", w) for w in W4)
    b4c = b"".join(struct.pack("<I", w) for w in W4C)
    ck(len(b4) == 424 and hashlib.sha256(b4).hexdigest() == C_PRIME_SHA,
       "C' mode-4 proposed image = 424 B, SHA 2f583e99... (MR4_IMAGE_WORDS)")
    ck(len(b4c) == 428 and hashlib.sha256(b4c).hexdigest() == C_PRIME_M4C_SHA,
       "C' continuation image = 428 B, SHA 76a9fef7... (MR4C_IMAGE_WORDS)")
    spec2 = importlib.util.spec_from_file_location(
        "t289_cprime_image_t438",
        os.path.join(REPO, "scripts", "disassembly", "t289_cprime_image.py"))
    bld = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(bld)
    w2, _labels, _lit = bld.assemble()
    b2 = b"".join(struct.pack("<I", w) for w in w2)
    ck(b2 == b4, "T-289 builder assemble() reproduces the tool's mode-4 image byte-for-byte")
    zp4 = list(W4)
    idx4 = [i for i, w in enumerate(W4) if w == TAIL_LITERAL]
    ck(idx4 == [98], "C' mode-4 tail literal 0x4005B90C at word 98", str(idx4))
    zp4[idx4[0]] = ZP_WORKER
    bzp4 = b"".join(struct.pack("<I", w) for w in zp4)
    ck(sum(1 for a, b in zip(W4, zp4) if a != b) == 1,
       "C' mode-4 live zero-pop patch differs from the proposed image in exactly one word (TAIL)")
    print(f"C' mode-4 proposed sha {hashlib.sha256(b4).hexdigest()}")
    print(f"C' mode-4 live zero-pop (tail patched) sha {hashlib.sha256(bzp4).hexdigest()} (1-word diff @w98)")
    zp4c = list(W4C)
    idx4c = [i for i, w in enumerate(W4C) if w == TAIL_LITERAL]
    ck(idx4c == [99], "C' m4c tail literal 0x4005B90C at word 99", str(idx4c))
    zp4c[idx4c[0]] = ZP_WORKER
    bzp4c = b"".join(struct.pack("<I", w) for w in zp4c)
    ck(sum(1 for a, b in zip(W4C, zp4c) if a != b) == 1,
       "C' m4c live zero-pop patch differs from the proposed image in exactly one word (TAIL)")
    print(f"C' m4c live zero-pop (tail patched) sha {hashlib.sha256(bzp4c).hexdigest()} (1-word diff @w99)")
    return b4, b4c


def q3_cprime(dec: dict) -> None:
    C4, C4C, S1 = dec["C_M4"], dec["C_M4C"], dec["S1"]

    print("\n== Q3 C' CONTRAST ==")
    expect("C_M4", C4, 0x0b8, 0xe59f30d8, "ldr", "r3, [pc, #0xd8]")
    expect("C_M4", C4, 0x0bc, 0xe5932000, "ldr", "r2, [r3]")
    expect("C_M4", C4, 0x0c0, 0xe58c2034, "str", "r2, [ip, #0x34]")
    expect("C_M4", C4, 0x0d0, 0xe59f20c4, "ldr", "r2, [pc, #0xc4]")
    expect("C_M4", C4, 0x0d4, 0xe5832000, "str", "r2, [r3]")
    expect("C_M4", C4, 0x0d8, 0xee073f3b, "mcr", "p15, #0, r3, c7, c11, #1")
    expect("C_M4", C4, 0x0dc, 0xf57ff04f, "dsb", "sy")
    expect("C_M4", C4, 0x0e0, 0xe3a00000, "mov", "r0, #0")
    expect("C_M4", C4, 0x0e4, 0xee080f37, "mcr", "p15, #0, r0, c8, c7, #1")
    expect("C_M4", C4, 0x0e8, 0xf57ff04f, "dsb", "sy")
    expect("C_M4", C4, 0x0ec, 0xf57ff06f, "isb", "sy")
    expect("C_M4", C4, 0x138, 0xe3a02000, "mov", "r2, #0")
    expect("C_M4", C4, 0x13c, 0xe5832000, "str", "r2, [r3]")
    expect("C_M4", C4, 0x140, 0xee073f3b, "mcr", "p15, #0, r3, c7, c11, #1")
    expect("C_M4", C4, 0x144, 0xf57ff04f, "dsb", "sy")
    expect("C_M4", C4, 0x148, 0xe3a00000, "mov", "r0, #0")
    expect("C_M4", C4, 0x14c, 0xee080f37, "mcr", "p15, #0, r0, c8, c7, #1")
    expect("C_M4", C4, 0x150, 0xf57ff04f, "dsb", "sy")
    expect("C_M4", C4, 0x154, 0xf57ff06f, "isb", "sy")
    expect("C_M4", C4, 0x158, 0xe5932000, "ldr", "r2, [r3]")
    expect("C_M4", C4, 0x15c, 0xe58c203c, "str", "r2, [ip, #0x3c]")
    expect("C_M4", C4, 0x160, 0xe3520000, "cmp", "r2, #0")
    expect("C_M4", C4, 0x164, 0x13a020e5, "movne", "r2, #0xe5")
    expect("C_M4", C4, 0x168, 0x0a000000, "beq", "#0x40e4f080")
    expect("C_M4", C4, 0x16c, 0xe58c2024, "str", "r2, [ip, #0x24]")
    expect("C_M4", C4, 0x170, 0xe59c2038, "ldr", "r2, [ip, #0x38]")
    expect("C_M4", C4, 0x174, 0xe121f002, "msr", "cpsr_c, r2")
    expect("C_M4", C4, 0x180, 0xe59ff000, "ldr", "pc, [pc]")
    ck(C4["by_off"][0x0b8]["ldr_lit"]["value"] == 0x3F004000,
       "C' TTB literal = 0x3F004000 (L1[0]'s address; the L1 base)")
    ck(C4["by_off"][0x0d0]["ldr_lit"]["value"] == 0x3F006001,
       "C' map literal = 0x3F006001 (coarse table pointer to the PA-0 L2, reset builder's word)")
    ck(C4["by_off"][0x064]["ldr_lit"]["value"] == 0x3F00404A,
       "C' checks TTBR0 == 0x3F00404A (measured state)")
    ck(C4["by_off"][0x0d4]["cap_op"] == "r2, [r3]"
       and C4["by_off"][0x13c]["cap_op"] == "r2, [r3]",
       "C' has exactly two slot STRs: map 0x0d4 (0x3F006001) and restore 0x13c (0)")
    ck(C4["by_off"][0x138]["cap_mnem"] == "mov"
       and C4["by_off"][0x140]["cap_mnem"] == "mcr",
       "C' restore value is the immediate 0, followed by DCCMVAU")

    expect("C_M4C", C4C, 0x0b8, 0xe59f30dc, "ldr", "r3, [pc, #0xdc]")
    expect("C_M4C", C4C, 0x0d0, 0xe59f20c8, "ldr", "r2, [pc, #0xc8]")
    expect("C_M4C", C4C, 0x0d4, 0xe5832000, "str", "r2, [r3]")
    expect("C_M4C", C4C, 0x13c, 0xe3a02000, "mov", "r2, #0")
    expect("C_M4C", C4C, 0x140, 0xe5832000, "str", "r2, [r3]")
    expect("C_M4C", C4C, 0x144, 0xee073f3b, "mcr", "p15, #0, r3, c7, c11, #1")
    expect("C_M4C", C4C, 0x148, 0xf57ff04f, "dsb", "sy")
    expect("C_M4C", C4C, 0x14c, 0xe3a00000, "mov", "r0, #0")
    expect("C_M4C", C4C, 0x150, 0xee080f37, "mcr", "p15, #0, r0, c8, c7, #1")
    expect("C_M4C", C4C, 0x154, 0xf57ff04f, "dsb", "sy")
    expect("C_M4C", C4C, 0x158, 0xf57ff06f, "isb", "sy")
    expect("C_M4C", C4C, 0x15c, 0xe5932000, "ldr", "r2, [r3]")
    expect("C_M4C", C4C, 0x160, 0xe58c203c, "str", "r2, [ip, #0x3c]")
    expect("C_M4C", C4C, 0x164, 0xe3520000, "cmp", "r2, #0")
    expect("C_M4C", C4C, 0x168, 0x13a020e5, "movne", "r2, #0xe5")
    expect("C_M4C", C4C, 0x16c, 0x0a000000, "beq", "#0x40e4f084")
    expect("C_M4C", C4C, 0x170, 0xe58c2024, "str", "r2, [ip, #0x24]")
    expect("C_M4C", C4C, 0x184, 0xe59ff000, "ldr", "pc, [pc]")
    ck(C4C["by_off"][0x0d0]["ldr_lit"]["value"] == 0x3F006001
       and C4C["by_off"][0x0b8]["ldr_lit"]["value"] == 0x3F004000,
       "C' m4c map/TTB literals identical (0x3F006001 / 0x3F004000)")

    c_after = [n for o, n in maint_tokens(C4) if o >= 0x140]
    c_after_c = [n for o, n in maint_tokens(C4C) if o >= 0x144]
    ck(c_after == ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"],
       "C' mode-4 post-restore maintenance = [DCCMVAU, DSB, TLBIMVA, DSB, ISB]", str(c_after))
    ck(c_after_c == ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"],
       "C' m4c post-restore maintenance = [DCCMVAU, DSB, TLBIMVA, DSB, ISB]", str(c_after_c))
    s1_after_toks = [n for o, n in maint_tokens(S1) if o in (0x17c, 0x180, 0x184, 0x188, 0x18c)]
    ck(c_after == s1_after_toks,
       "C' and S1 execute the SAME maintenance op class sequence after their restore STR")
    ck(S1["by_off"][0x18c]["word"] == 0xEE072F95
       and C4["by_off"][0x154]["word"] == 0xF57FF06F,
       "ISB encodings differ: S1 MCR c7,c5,4 (EE072F95); C' ISB hint SY (F57FF06F)")
    ck(C4["by_off"][0x144]["word"] == 0xF57FF04F
       and S1["by_off"][0x180]["word"] == 0xEE073F9A,
       "DSB encodings differ: C' hint F57FF04F; S1 MCR c7,c10,4 (EE073F9A)")
    ck(C4["by_off"][0x140]["cap_op"] == "p15, #0, r3, c7, c11, #1"
       and S1["by_off"][0x17c]["cap_op"] == "p15, #0, r3, c7, c11, #1",
       "DCCMVAU (MCR c7,c11,1) same MCR class (operand: C' r3=0x3F004000 vs S1 r3=slot 0x3F005F3C)")
    ck(C4["by_off"][0x14c]["cap_op"] == "p15, #0, r0, c8, c7, #1"
       and S1["by_off"][0x184]["cap_op"] == "p15, #0, r2, c8, c7, #1",
       "TLBIMVA (MCR c8,c7,1) same MCR class (operand: C' r0=0 vs S1 r2=0x7cf00000)")
    c_after_offs = [0x140, 0x144, 0x148, 0x14c, 0x150, 0x154, 0x158, 0x15c, 0x160, 0x164,
                    0x168, 0x16c, 0x170, 0x174, 0x178, 0x17c, 0x180]
    print("C' mode-4 AFTER ITS RESTORE STR @0x13c (survived nine times):")
    for ln in code_sequence(C4, c_after_offs):
        print("  " + ln)

    log_sets = [
        ("research/captures/cprime-round1-2026-12-02.log", 1),
        ("research/captures/cprime-continuation-2026-12-02.log", 3),
        ("research/captures/cprime-service-region-2026-12-02.log", 5),
    ]
    total = 0
    for rel, want_rounds in log_sets:
        txt = "\n".join(read_text(rel))
        if "round1" in rel:
            rounds = len(re.findall(r"^T289 C' ROUND: verdict PASS n 2", txt, re.M))
        else:
            rounds = len(re.findall(r"^T289c ROUND \d+: src 0x[0-9a-f]+ verdict PASS n 2", txt, re.M))
        readbacks = len(re.findall(
            r"state 0x1 count 88 .*obs_L1 0x00000000 CPSR 0x6000001f L1_post 0x00000000", txt))
        p3 = len(re.findall(r"P3: payload trigger 0x2001; n=2; verdict PASS", txt))
        restores = len(re.findall(r"^RESTORE 0x124A: PASS", txt, re.M))
        ck(rounds == want_rounds, f"{rel}: {want_rounds} PASS n=2 round(s)", f"got {rounds}")
        ck(readbacks == want_rounds and p3 == want_rounds,
           f"{rel}: every round READBACK obs_L1=0 L1_post=0 CPSR=0x6000001f and P3 n=2 PASS",
           f"readbacks={readbacks} p3={p3}")
        ck(restores >= want_rounds and "Timeout" not in txt and "ERROR" not in txt,
           f"{rel}: restores verified, no timeout/error", f"restores={restores}")
        total += rounds
    ck(total == 9, "C' nine clean zero-pop rounds total (1 + 3 + 5)", f"got {total}")

    print("\nC'-vs-S1 DIFFERENCE TABLE:")
    rows = [
        ("entry identity", "L1[0] (VA 0x00000000; slot 0x3F004000, table offset 0); "
                           "RES_OBS_L1 == 0 in all 9 rounds (UNUSED entry)",
                           "L1[0x7cf] (slot 0x3F005F3C, table offset 0x5F3C); live 1 MiB identity "
                           "section mapping PA 0x7cf00000 (PL1 RO; the Linux-window page; in use)"),
        ("table value written", "0x3F006001 (coarse page-table pointer to PA-0 L2 at 0x3F006000)",
                               "0x7CF15406 = (0x7cf<<20)|0x15406 (section, AP[2] cleared: RW); "
                               "0x7CF1D406 stock (RO)"),
        ("table value restored", "0 (MOV r2,#0 -> STR; restores the prior 0)",
                                 "stock constant 0x7CF1D406 from REQ+8 (0x40E4EAC8+8), not the record"),
        ("memory attributes", "L2 leaf 0x00005615: 64 KB large page PA 0, XN=0, TEX=101 C=0 B=1 S=1 "
                              "(Normal WB-WA), AP[2:1]=10 (PL1 RO, AF=1)",
                              "section: TEX=101 C=0 B=1 S=1 (Normal WB-WA), XN=0; AP[2:1]=10 RO -> "
                              "00 RW (bit15 AP[2] cleared) -> 10 RO restored; 1 MiB section"),
        ("maintenance after restore STR", "DCCMVAU(c7,c11,1,r3=0x3F004000) -> DSB SY (F57FF04F) -> "
                                          "TLBIMVA(c8,c7,1,r0=0, MVA 0) -> DSB SY -> ISB SY (F57FF06F)",
                                          "DCCMVAU(c7,c11,1,r3=slot) -> DSB (MCR c7,c10,4) -> "
                                          "TLBIMVA(c8,c7,1,r2=MVA 0x7cf00000) -> DSB (MCR c7,c10,4) -> "
                                          "ISB (MCR c7,c5,4, EE072F95)"),
        ("maintenance after restore: survival", "executed cleanly 9/9 rounds; then LDR r2,[r3] read-back "
                                                "L1[0]==0 (+0x3C), compare, status/0xE5, CPSR restore "
                                                "(MSR cpsr_c), tail",
                                                "same class sequence; read-back L1[slot]==stock at 0x164-0x170; "
                                                "the S1 pop was armed once and never returned (run 6)"),
        ("data writes", "none into PA 0; copies 352 B [0,0x160) PA 0 -> OUT+0x40; only OUT + L1[0] + "
                        "its own header/result stores",
                        "writes the 336 B slice [0x7cf34000,0x7cf34150) from PLACE; DCCIMVAC x6 over "
                        "lines [0x7cf34000,0x7cf34150); then restore; no in-payload memcmp (verify round later)"),
        ("scratch / counter use", "OUT 0x40E4EB00: REQ 0x00.., RES_STATE +0x24, COUNT +0x28, SUM +0x2C, "
                                  "MAGIC +0x30, RES_OBS_L1 +0x34, RES_CPSR +0x38, RES_L1_POST +0x3C, "
                                  "data +0x40; counter +0x20 seeded; n=2 (2nd no-op)",
                                  "OUT 0x40E4EB00: counter +0x20, status +0x24, CPSR save +0x28, slot +0x30, "
                                  "record +0x34, MVA +0x38, slice dst scratch +0x3C; REQ 32 B at 0x40E4EAC8 "
                                  "(magic, PA, stock, 451, off, len, src, 0); n=2 (2nd no-op)"),
        ("arm/pop mechanics", "same 0x124A slot, merged gadget 0x40002740 then payload 0x40E4EF10 via RMW arm; "
                              "one 0x1008 per pop; zero-pop round (no separate warm-up pop); P0 free-head read 0x123A",
                              "same 0x124A slot + merged gadget + CODE_VA 0x40E4EF10; guard (21x0x1008), "
                              "separate warm-up pop, gadget pop, restore, rewrites, seed, payload pop; "
                              "pre-arm read rounds (2) before the swap round"),
        ("round shape", "P0/P0b/P1/P2/P3/P4: write 27 image + 26 request blocks; gadget arm+0x1008; payload "
                        "arm+0x1008; read 26 out blocks; restore+verify; one image per round, self-contained; "
                        "9 separate rounds",
                        "T-437 S6a: pre-arm -> guard -> write 468B image + 32B REQ + pem1/pem2 -> warm-up pop -> "
                        "gadget arm/pop -> restore -> rewrites/seed -> arm CODE_VA -> payload pop (hung); "
                        "S1 would be followed by S2 [336,451) and VERIFY round; S1 is the FIRST swap round"),
        ("boot state", "2026-12-02 boot; measured T289-1: MIDR 410FC075, MPIDR 80000000, SCTLR 20C5187D "
                       "(TRE=0,AFE=1,HA=0), TTBR0 3F00404A, TTBCR 21, DACR=1; L1[0]==0",
                       "2026-12-16 run-6 boot; pre-arm slot_vs_held/span_vs_stock/span_len PASS; GONOGO NORMAL "
                       "cpu1=24640 (0x6040) -> GO; L1[0] not measured; slot stock 0x7cf1d406 verified"),
        ("LED outcome", "no wedge: nine clean rounds, camera ends stock, switch responsive (LED not recorded)",
                        "hung at the S1 armed payload pop; LED solid green (run 6; commit e9974fc); "
                        "switch unresponsive; battery pull"),
    ]
    for k, c, s in rows:
        print(f"  - {k}: C' = {c} || S1 = {s}")
    ck(C4["by_off"][0x0d0]["ldr_lit"]["value"] != 0x7CF15406
       and C4["by_off"][0x138]["cap_mnem"] == "mov",
       "structural: C' writes a coarse-table pointer 0x3F006001 and restores 0")
    ck(S1["by_off"][0x0ec]["ldr_lit"]["value"] == 0x00015406
       and S1["by_off"][0x154]["cap_op"] == "r1, [r0, #8]",
       "structural: S1 writes the section remap MVA|0x15406 and restores the stock word from REQ+8")


# ----------------------------------------------------------------------------
# Self-test: in-memory mutants (decode only; never executes payloads)
# ----------------------------------------------------------------------------
def selftest(dec: dict, cblobs: dict) -> int:
    print("\n== SELF-TEST (in-memory decode mutants) ==")
    caught = 0
    total = 0

    def mutate(blob: bytes, off: int, new_word: int) -> bytes:
        b = bytearray(blob)
        struct.pack_into("<I", b, off, new_word)
        return bytes(b)

    m = decode_image("S1-mut-isb", mutate(dec["S1"]["blob"], 0x18c, 0xEE072F11),
                     BASE, PIN_PAYLOADS["S1"]["pool"])
    total += 1
    if maint_conformance(m)[0] is False:
        caught += 1
        print("ok   caught S1 ISB->ICIALLUIS @0x18c (gate fails)")
    else:
        print("FAIL mutant not caught: S1 ISB->ICIALLUIS")

    m = decode_image("S1-mut-src", mutate(dec["S1"]["blob"], 0x154, 0xE590100C),
                     BASE, PIN_PAYLOADS["S1"]["pool"])
    pred = lambda d: (d["by_off"][0x154]["word"] == 0xE5901008
                      and d["by_off"][0x158]["word"] == 0xE5831000)
    total += 1
    if pred(dec["S1"]) is True and pred(m) is False:
        caught += 1
        print("ok   caught S1 restore-source offset #8->#0xc @0x154")
    else:
        print("FAIL mutant not caught: S1 restore-source offset")

    m = decode_image("P2-mut-slot", mutate(dec["P2"]["blob"], 0x120, 0xE59C1034),
                     BASE, PIN_PAYLOADS["P2"]["pool"])
    pred = lambda d: (d["by_off"][0x120]["word"] == 0xE59C1030
                      and d["by_off"][0x124]["word"] == 0xE5902008
                      and d["by_off"][0x128]["word"] == 0xE5812000)
    total += 1
    if pred(dec["P2"]) is True and pred(m) is False:
        caught += 1
        print("ok   caught P2 slot-base load #0x30->#0x34 @0x120")
    else:
        print("FAIL mutant not caught: P2 slot-base load")

    m = decode_image("C4-mut-map", mutate(cblobs["m4"], 0x19c, 0x3F007001), BASE, 0x188)
    pred = lambda d: (d["by_off"][0x0d4]["word"] == 0xE5832000
                      and d["by_off"][0x0d0]["ldr_lit"]["value"] == 0x3F006001)
    total += 1
    if pred(dec["C_M4"]) is True and pred(m) is False:
        caught += 1
        print("ok   caught C' map literal 0x3F006001->0x3F007001 @0x19c")
    else:
        print("FAIL mutant not caught: C' map literal")

    m = decode_image("C4-mut-isb", mutate(cblobs["m4"], 0x154, 0xF57FF04F), BASE, 0x188)
    pred = lambda d: [n for o, n in maint_tokens(d) if o >= 0x140] == \
        ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"]
    total += 1
    if pred(dec["C_M4"]) is True and pred(m) is False:
        caught += 1
        print("ok   caught C' restore ISB-hint->DSB-hint @0x154")
    else:
        print("FAIL mutant not caught: C' restore ISB hint")

    print(f"SELFTEST: {caught}/{total} mutants caught")
    return 0 if caught == total else 1


# ----------------------------------------------------------------------------
def main() -> int:
    global CHECKS, FAILS
    want_selftest = "--self-test" in sys.argv[1:]
    gate_inputs()

    blobs = {}
    for nm, meta in PIN_PAYLOADS.items():
        blobs[nm] = read_bytes(meta["path"])
    c4, c4c = load_cprime_images()
    blobs["C_M4"] = c4
    blobs["C_M4C"] = c4c

    dec = {}
    for nm, meta in PIN_PAYLOADS.items():
        dec[nm] = decode_image(nm, blobs[nm], BASE, meta["pool"])
    dec["C_M4"] = decode_image("C_M4", c4, BASE, 0x188)
    dec["C_M4C"] = decode_image("C_M4C", c4c, BASE, 0x18c)

    if want_selftest:
        return selftest(dec, {"m4": c4, "m4c": c4c})

    print("\n== FULL INDEPENDENT DECODE (own raw fields + capstone; no source labels) ==")
    for nm in ("P1", "P2", "S1", "VERIFY", "C_M4", "C_M4C"):
        dump_decoded(dec[nm])

    q1_decodes(dec)
    q1_cp15_census(dec)
    q1_diff(dec)
    q2_logs()
    q3_cprime(dec)
    st = selftest(dec, {"m4": c4, "m4c": c4c})

    print("\n== RESULT ==")
    print(f"checks: {CHECKS}  fails: {len(FAILS)}")
    if FAILS:
        for f in FAILS:
            print("  FAIL:", f)
        return 1
    print("Q1 PASS (full decode + diff; frozen P1/P2 FAIL the maintenance gate as required)")
    print("Q2 PASS (op reconstruction; first timeout = armed payload pop, not round-exit restore)")
    print("Q3 PASS (C'-vs-S1 contrast; C' restore-then-maint tail survived 9/9 on unused L1[0])")
    print("Q4 PROVISIONAL (n=3; owner's restore-live correlate supported, not confirmed; causal mechanism UNKNOWN)")
    return 0 if st == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
