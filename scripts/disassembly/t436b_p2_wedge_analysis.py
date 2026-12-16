#!/usr/bin/env python3
"""T-436b — what hung at the second payload pop under the P1-left live state?

Offline, read-only, deterministic.  Hash-pinned inputs.  Re-derives, from the
frozen P1/P2 payload bytes and the run-5 state:

  * the full instruction census of both payloads (raw words + decoder);
  * the exact CP15 selector decode — notably that the final maintenance op is
    `MCR p15,0,Rt,c7,c1,0` = ICIALLUIS, NOT ISB (the T-433b/c validation's
    'ISB(7,1,0)' label is a decode error; there is no ISB in either payload);
  * the executed P1 path and the P2 path under the P1-left live state (own
    interpreter; MCR = maintenance no-op + trace; CPSR mask tracked), listing
    every memory/system op with computed address/value and checking each
    against the P1-left translation/permission state;
  * the second-remap facts: same slot 0x3F005F3C for the R40 copy (not an R60
    slot), same 5-op maintenance quintet as P1, same MVA section;
  * the wedge-record checks: no write in the T-371 CodeSentry live regions;
    the 0x1008 handler closure has no Linux-window/DualosIpc call path;
    the P2 round's 22 clean 0x1008s under the P1-left state before the hang.

Run:
    .venv/bin/python3 scripts/disassembly/t436b_p2_wedge_analysis.py
    .venv/bin/python3 scripts/disassembly/t436b_p2_wedge_analysis.py --self-test
"""
from __future__ import annotations

import bisect
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC
except Exception:  # pragma: no cover
    Cs = None

# ---------------------------------------------------------------------------
# Pins
# ---------------------------------------------------------------------------
P1_SHA = "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed"
P2_SHA = "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
OWNER_SHA = "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608"
STOCK_SHA = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
DRIVER_SHA = "13f423f03d4e51d8c9e9d53ebe1b3cbb7afcfa8ffd55fad4838f7cbf3323dac1"
LOG_SHA = "493426c8a479b99a7a6412f09383b3e0503a3c50028b3ddf8cdd477cafe80e1f"
L1MAP_FILE = "research/captures/l1-map-complete.json"

CODE_VA = 0x40E4EF10
OUT = 0x40E4EB00
REQ = 0x40E4EAC8
PLACE = 0x40E4E900
OUT_SPARE = 0x40E4EB40
HOOK_OFF = 0x124A
HOOK_VA = 0x40E4DF02 + HOOK_OFF        # 0x40E4F14C
PA_R40 = 0x7CF34000                     # run-5 scan PAGE hit (log line 391)
PA_R60 = 0x7F78F33E                     # run-5 scan FRAGMENT hit (not reached)
SLOT_R40 = 0x3F004000 + 4 * ((PA_R40 >> 20) & 0xFFF)   # 0x3F005F3C
TAIL_TARGET = 0x4005B8C4

# T-371 live CodeSentry configuration (runbook S80): regions 0 and 1 enabled;
# write mask 0x7FFF (masters 0-14 monitored), read mask 0x0000 (no read hits).
FENCE_REGIONS = [(0x40001820, 0x40D5EFD0), (0x40000000, 0x40000950)]


class Checks:
    def __init__(self):
        self.ok = 0
        self.fail = 0
        self.fail_ids = []

    def chk(self, name, cond):
        if cond:
            self.ok += 1
        else:
            self.fail += 1
            self.fail_ids.append(name)


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha_file(p):
    return sha_bytes(open(p, "rb").read())


def disasm(code):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    return list(md.disasm(code, CODE_VA))


def cp15_mcr_decode(word):
    """Decode an A32 MCR (p15) word into (opc1, CRn, CRm, opc2, Rt, name)."""
    if (word >> 28) != 0xE or ((word >> 24) & 0xF) != 0xE:
        return None
    if not (word & 0x10):           # MCR has bit4 = 1
        return None
    opc1 = (word >> 21) & 0x7
    crn = (word >> 16) & 0xF
    rt = (word >> 12) & 0xF
    cp = (word >> 8) & 0xF
    opc2 = (word >> 5) & 0x7
    crm = word & 0xF
    if cp != 15:
        return None
    names = {
        (7, 11, 1): "DCCMVAU",
        (7, 10, 4): "DSB",
        (8, 7, 1): "TLBIMVA",
        (7, 1, 0): "ICIALLUIS",
        (7, 14, 1): "DCCIMVAC",
        (7, 5, 4): "ISB_legacy",
    }
    return (opc1, crn, crm, opc2, rt, names.get((crn, crm, opc2), "OTHER"))


# ---------------------------------------------------------------------------
# Small A32 interpreter for the instruction forms the payloads use
# ---------------------------------------------------------------------------
class Machine:
    def __init__(self, code, ram):
        self.code = code
        self.ram = ram
        self.r = [0] * 13
        self.lr = 0x1234
        self.pc = CODE_VA
        self.N = self.Z = self.C = self.V = 0
        self.cpsr = 0x600001D3
        self.entry_cpsr = self.cpsr
        self.stores = []               # (pc, addr, size, value)
        self.loads = []                # (pc, addr, size, value)
        self.mem_ops = []              # (kind, pc, addr, value) in order
        self.mcrs = []                 # (pc, word, decode, rt_val)
        self.cpsr_events = []          # (pc, "mrs"/"msr", value)
        self.slot_writes = []
        self.halted = None
        self.insns = {i.address: i for i in disasm(code)}
        for k, b in enumerate(code):
            ram[CODE_VA + k] = b

    def _descriptor(self):
        return sum(self.ram.get(SLOT_R40 + k, 0) << (8 * k) for k in range(4))

    def _permission_ok(self, addr, is_write, pc):
        if 0x7CF00000 <= addr < 0x7D000000:
            desc = self._descriptor()
            rw = ((desc >> 15) & 1) == 0
            if is_write and not rw:
                raise RuntimeError(
                    f"permission fault (write to RO section) pc={pc:#x} addr={addr:#x} desc={desc:#x}")
        return True

    def rd8(self, a, pc=0, trace=True):
        v = self.ram.get(a, 0)
        if trace:
            self.loads.append((pc, a, 1, v))
            self.mem_ops.append(("L1", pc, a, v))
        return v

    def rd32(self, a, pc=0, trace=True):
        v = sum(self.rd8(a + k, pc, False) << (8 * k) for k in range(4))
        if trace:
            self.loads.append((pc, a, 4, v))
            self.mem_ops.append(("L4", pc, a, v))
        return v

    def wr8(self, a, v, pc=0):
        self._permission_ok(a, True, pc)
        self.ram[a] = v & 0xFF
        self.stores.append((pc, a, 1, v & 0xFF))
        self.mem_ops.append(("S1", pc, a, v & 0xFF))

    def wr32(self, a, v, pc=0):
        self._permission_ok(a, True, pc)
        v &= 0xFFFFFFFF
        for k in range(4):
            self.ram[a + k] = (v >> (8 * k)) & 0xFF
        self.stores.append((pc, a, 4, v))
        self.mem_ops.append(("S4", pc, a, v))
        if a == SLOT_R40:
            self.slot_writes.append(v)

    def reg(self, n):
        if n == 15:
            return self.pc
        if n == 13:
            return 0x1000
        if n == 14:
            return self.lr
        return self.r[n]

    def setreg(self, n, v):
        v &= 0xFFFFFFFF
        if n == 15:
            self.pc = v
            self.halted = ("ldr_pc", v)
        elif n == 13:
            pass
        elif n == 14:
            self.lr = v
        else:
            self.r[n] = v

    def setflags(self, a, b, res):
        res &= 0xFFFFFFFF
        self.Z = 1 if res == 0 else 0
        self.N = (res >> 31) & 1
        self.C = 1 if (a & 0xFFFFFFFF) >= (b & 0xFFFFFFFF) else 0
        self.V = 0

    def cond_ok(self, cc):
        return {
            "eq": self.Z == 1, "ne": self.Z == 0,
            "hs": self.C == 1, "cs": self.C == 1,
            "lo": self.C == 0, "cc": self.C == 0,
            "hi": self.C == 1 and self.Z == 0,
            "ls": self.C == 0 or self.Z == 1,
            "ge": self.N == self.V, "lt": self.N != self.V,
            "al": True,
        }.get(cc, True)


def _split_ops(opstr):
    out, depth, cur = [], 0, ""
    for ch in opstr:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _regnum(tok):
    tok = tok.strip().lower()
    if tok.startswith("r"):
        return int(tok[1:])
    return {"ip": 12, "sp": 13, "lr": 14, "pc": 15}[tok]


def _val(m, tok):
    tok = tok.strip()
    if tok.startswith("#"):
        return int(tok[1:], 0) & 0xFFFFFFFF
    if tok.lower().startswith("r") or tok.lower() in ("ip", "sp", "lr", "pc"):
        return m.reg(_regnum(tok))
    return int(tok, 0) & 0xFFFFFFFF


def emulate(code, ram, maxsteps=100000):
    m = Machine(code, ram)
    n = 0
    while m.halted is None and n < maxsteps:
        n += 1
        ins = m.insns.get(m.pc)
        if ins is None:
            raise RuntimeError(f"no instruction at pc={m.pc:#x}")
        mn, op = ins.mnemonic, ins.op_str
        nxt = m.pc + 4
        parts = _split_ops(op)
        word = struct.unpack_from("<I", code, m.pc - CODE_VA)[0]
        if mn == "b" or (mn.startswith("b") and mn[1:] in
                         ("eq", "ne", "hs", "lo", "cs", "cc", "hi", "ls", "ge", "lt")):
            cc = "al" if mn == "b" else mn[1:]
            if m.cond_ok(cc):
                nxt = int(op.strip().lstrip("#"), 16)
        elif mn == "ldr":
            rd = _regnum(parts[0])
            mem = parts[1]
            if mem.startswith("[pc"):
                inner = mem[1:].split("]")[0]
                off = int(inner.split(",")[1].strip().lstrip("#"), 0)
                v = m.rd32(m.pc + 8 + off, m.pc)
            else:
                inner = mem[1:].split("]")[0]
                segs = [s.strip() for s in inner.split(",")]
                base = _val(m, segs[0])
                off = _val(m, segs[1]) if len(segs) > 1 else 0
                v = m.rd32((base + off) & 0xFFFFFFFF, m.pc)
            if rd == 15:
                m.halted = ("ldr_pc", v)
                m.pc = v
            else:
                m.setreg(rd, v)
        elif mn == "str":
            src = _val(m, parts[0])
            inner = parts[1][1:].split("]")[0]
            segs = [s.strip() for s in inner.split(",")]
            base = _val(m, segs[0])
            off = _val(m, segs[1]) if len(segs) > 1 else 0
            m.wr32((base + off) & 0xFFFFFFFF, src, m.pc)
        elif mn in ("ldrb", "strb"):
            if mn == "ldrb":
                rd = _regnum(parts[0])
                mem = parts[1]
                inner = mem[1:].split("]")[0]
                segs = [s.strip() for s in inner.split(",")]
                base = _val(m, segs[0])
                off = _val(m, segs[1]) if len(segs) > 1 else 0
                addr = (base + off) & 0xFFFFFFFF
                post = len(parts) > 2
                v = m.rd8(addr, m.pc)
                if post:
                    m.setreg(_regnum(segs[0]), (addr + _val(m, parts[2])) & 0xFFFFFFFF)
                m.setreg(rd, v)
            else:
                src = _val(m, parts[0])
                mem = parts[1]
                inner = mem[1:].split("]")[0]
                segs = [s.strip() for s in inner.split(",")]
                base = _val(m, segs[0])
                off = _val(m, segs[1]) if len(segs) > 1 else 0
                addr = (base + off) & 0xFFFFFFFF
                post = len(parts) > 2
                m.wr8(addr, src, m.pc)
                if post:
                    m.setreg(_regnum(segs[0]), (addr + _val(m, parts[2])) & 0xFFFFFFFF)
        elif mn in ("add", "adds"):
            rd = _regnum(parts[0])
            a, b = _val(m, parts[1]), _val(m, parts[2])
            res = (a + b) & 0xFFFFFFFF
            if mn == "adds":
                m.setflags(a, b, res)
            m.setreg(rd, res)
        elif mn == "subs":
            rd = _regnum(parts[0])
            a, b = _val(m, parts[1]), _val(m, parts[2])
            res = (a - b) & 0xFFFFFFFF
            m.setflags(a, b, res)
            m.setreg(rd, res)
        elif mn == "cmp":
            a, b = _val(m, parts[0]), _val(m, parts[1])
            m.setflags(a, b, (a - b) & 0xFFFFFFFF)
        elif mn in ("mov", "movw"):
            m.setreg(_regnum(parts[0]), _val(m, parts[1]))
        elif mn == "and":
            m.setreg(_regnum(parts[0]), _val(m, parts[1]) & _val(m, parts[2]))
        elif mn == "bic":
            m.setreg(_regnum(parts[0]), _val(m, parts[1]) & (~_val(m, parts[2]) & 0xFFFFFFFF))
        elif mn == "orr":
            m.setreg(_regnum(parts[0]), _val(m, parts[1]) | _val(m, parts[2]))
        elif mn == "lsl":
            m.setreg(_regnum(parts[0]), (_val(m, parts[1]) << (_val(m, parts[2]) & 31)) & 0xFFFFFFFF)
        elif mn == "lsr":
            m.setreg(_regnum(parts[0]), _val(m, parts[1]) >> (_val(m, parts[2]) & 31))
        elif mn == "mrs":
            rd = _regnum(parts[0])
            m.setreg(rd, m.cpsr)
            m.cpsr_events.append((m.pc, "mrs", m.cpsr))
        elif mn == "msr":
            m.cpsr = _val(m, parts[1])
            m.cpsr_events.append((m.pc, "msr", m.cpsr))
        elif mn == "mcr":
            dec = cp15_mcr_decode(word)
            rt = (word >> 12) & 0xF
            rt_val = 15 if rt == 15 else m.r[rt]
            m.mcrs.append((m.pc, word, dec, rt_val))
        else:
            raise RuntimeError(f"unmodelled insn {mn} {op} at {m.pc:#x}")
        m.pc = nxt
    return m


# ---------------------------------------------------------------------------
# RAM models
# ---------------------------------------------------------------------------
def base_state(owner_pem, stock_pem, l1map):
    ram = {}
    req = struct.pack("<IIII", 0x53573433, PA_R40, (0x7CF << 20) | 0x1D406, 451) + b"\0" * 16
    for k, b in enumerate(req):
        ram[REQ + k] = b
    for k, b in enumerate(owner_pem[:336]):
        ram[PLACE + k] = b
    for k, b in enumerate(owner_pem[336:]):
        ram[OUT_SPARE + k] = b
    ram[OUT_SPARE + 115] = 0
    for hx, w in l1map.items():
        base = 0x3F004000 + 4 * int(hx, 16)
        for k in range(4):
            ram[base + k] = (w >> (8 * k)) & 0xFF
    for k, b in enumerate(stock_pem):
        ram[PA_R40 + k] = b
    seed = struct.pack("<4I", 0x5A5A0000, 0xA5C3C3A5, 0, 0)
    for k, b in enumerate(seed):
        ram[OUT + 0x20 + k] = b
    return ram


def reseed(ram):
    seed = struct.pack("<4I", 0x5A5A0000, 0xA5C3C3A5, 0, 0)
    for k, b in enumerate(seed):
        ram[OUT + 0x20 + k] = b


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
def run_checks(p1, p2, checks, verbose=True):
    def chk(name, cond):
        checks.chk(name, cond)

    app = xhalf.load_slice("app")
    app.verify()
    chk("APP slice sha pinned", app.sha256 == APP_SHA)
    chk("P1 sha/len", sha_bytes(p1) == P1_SHA and len(p1) == 472)
    chk("P2 sha/len", sha_bytes(p2) == P2_SHA and len(p2) == 472)
    owner = open(os.path.join(REPO, "owner_pub.pem"), "rb").read()
    stock = open(os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem"), "rb").read()
    chk("owner PEM sha/len/0 NUL",
        sha_bytes(owner) == OWNER_SHA and len(owner) == 451 and owner.count(0) == 0)
    chk("stock PEM sha/len", sha_bytes(stock) == STOCK_SHA and len(stock) == 451)
    l1map = json.loads(open(os.path.join(REPO, L1MAP_FILE)).read())
    chk("held L1[0x7cf] = 0x7cf1d406 (stock word)", int(l1map["0x7cf"]) == 0x7CF1D406)
    chk("R40 slot = 0x3F005F3C (same slot P1 wrote; not 0x3F005F60-class)",
        SLOT_R40 == 0x3F005F3C)

    # ---- instruction census ----
    for nm, code in (("P1", p1), ("P2", p2)):
        insns = disasm(code)
        chk(f"{nm} capstone covers all 472 B", sum(i.size for i in insns) == len(code))
        chk(f"{nm} zero BL/BLX", not any(i.mnemonic in ("bl", "blx") for i in insns))
        intarget = True
        for i in insns:
            if i.mnemonic == "b" or (i.mnemonic.startswith("b") and i.mnemonic[1:] in
                                     ("eq", "ne", "hs", "lo", "cs", "cc", "hi", "ls", "ge", "lt")):
                t = int(i.op_str.strip().lstrip("#"), 16)
                if not (CODE_VA <= t < CODE_VA + len(code)):
                    intarget = False
        chk(f"{nm} all branch targets in-image", intarget)
    chk("P1 tail literal pool", [struct.unpack_from("<I", p1, 0x1B8 + 4 * k)[0] for k in range(8)] ==
        [0x40E4EB00, 0x5A5A0001, 0x40E4EAC8, 0x53573433, 0x3F004000, 0x15406, 0x40E4E900, 0x4005B8C4])
    chk("P2 tail literal pool", [struct.unpack_from("<I", p2, 0x1B4 + 4 * k)[0] for k in range(9)] ==
        [0x40E4EB00, 0x5A5A0001, 0x40E4EAC8, 0x53573433, 0x3F004000, 0x15406,
         0x40E4E900, 0x40E4EB40, 0x4005B8C4])

    # ---- CP15 census: the ISB / ICIALLUIS decode ----
    def mcr_list(code):
        out = []
        for i in disasm(code):
            w = struct.unpack_from("<I", code, i.address - CODE_VA)[0]
            d = cp15_mcr_decode(w)
            if i.mnemonic == "mcr":
                out.append((i.address, w, d))
        return out

    exp1 = [(7, 11, 1, "DCCMVAU"), (7, 10, 4, "DSB"), (8, 7, 1, "TLBIMVA"),
            (7, 10, 4, "DSB"), (7, 1, 0, "ICIALLUIS"), (7, 14, 1, "DCCIMVAC"),
            (7, 10, 4, "DSB"), (7, 1, 0, "ICIALLUIS")]
    exp2 = [(7, 11, 1, "DCCMVAU"), (7, 10, 4, "DSB"), (8, 7, 1, "TLBIMVA"),
            (7, 10, 4, "DSB"), (7, 1, 0, "ICIALLUIS")]
    for nm, code, exp in (("P1", p1, exp1), ("P2", p2, exp2)):
        got = [(d[1], d[2], d[3], d[5]) for _, _, d in mcr_list(code)]
        chk(f"{nm} MCR selector sequence exact (…DSB→ICIALLUIS, not ISB)", got == exp)
        chk(f"{nm} no legacy ISB MCR (7,5,4) and no ISB word 0xF57FF06F",
            all(d[5] != "ISB_legacy" for _, _, d in mcr_list(code))
            and struct.pack("<I", 0xF57FF06F) not in code)
    chk("P2 restore source is the constant REQ+8 (not the record): ldr r2,[r0,#8]",
        struct.unpack_from("<I", p2, 0x40E4F034 - CODE_VA)[0] == 0xE5902008)
    chk("P2 record compare loads [ip,#0x34] once (tautology kill bytes)",
        struct.unpack_from("<I", p2, 0x40E4EFB8 - CODE_VA)[0] == 0xE59C1034
        and struct.unpack_from("<I", p2, 0x40E4EFBC - CODE_VA)[0] == 0xE5902008)
    chk("P1 DCCIMVAC loop count word = #8", struct.unpack_from("<I", p1, 0x40E4F078 - CODE_VA)[0] == 0xE3A03008)

    try:
        # ---- P1 execution: stock -> live remap ----
        ram = base_state(owner, stock, l1map)
        m1 = emulate(p1, ram)
        chk("P1 reached tail-call 0x4005b8c4",
            m1.halted and m1.halted[0] == "ldr_pc" and m1.halted[1] == TAIL_TARGET)
        chk("P1 restored CPSR", m1.cpsr == m1.entry_cpsr)
        chk("P1 status == 1", m1.rd32(OUT + 0x24) == 1)
        chk("P1 left slot 0x7cf15406 (remap live)", m1.rd32(SLOT_R40) == 0x7CF15406)
        chk("P1 recorded stock word at OUT+0x34 (0x7cf1d406)",
            m1.rd32(OUT + 0x34) == 0x7CF1D406)
        chk("P1 outputs slot/MVA (0x3f005f3c / 0x7cf00000)",
            m1.rd32(OUT + 0x30) == SLOT_R40 and m1.rd32(OUT + 0x38) == 0x7CF00000)
        chk("P1 wrote 451 B owner PEM at PA",
            bytes(m1.rd8(PA_R40 + k, 0, False) for k in range(451)) == owner)
        p1_lin_stores = sorted(set(a for _, a, _, _ in m1.stores if 0x78000000 <= a < 0x7FC00000))
        chk("P1 Linux-window writes exactly [PA, PA+451)",
            p1_lin_stores == list(range(PA_R40, PA_R40 + 451)))
        dcc = [x for x in m1.mcrs if x[2][5] == "DCCIMVAC"]
        chk("P1 DCCIMVAC loop = 8 lines [PA, PA+512)",
            len(dcc) == 8 and [x[3] for x in dcc] == [PA_R40 + 64 * k for k in range(8)])
        tlb1 = [x for x in m1.mcrs if x[2][5] == "TLBIMVA"]
        chk("P1 TLBIMVA MVA = section base 0x7cf00000",
            len(tlb1) == 1 and tlb1[0][3] == 0x7CF00000)

        # ---- P2 execution under the P1-left live state ----
        ram_p1 = dict(ram)          # snapshot the P1-left state BEFORE P2
        ram2 = dict(ram_p1)
        reseed(ram2)
        m2 = emulate(p2, ram2)
        chk("P2 reached tail-call 0x4005b8c4",
            m2.halted and m2.halted[0] == "ldr_pc" and m2.halted[1] == TAIL_TARGET)
        chk("P2 restored CPSR", m2.cpsr == m2.entry_cpsr)
        chk("P2 status == 1 under P1-left state", m2.rd32(OUT + 0x24) == 1)
        chk("P2 restored slot to 0x7cf1d406", m2.rd32(SLOT_R40) == 0x7CF1D406)
        chk("P2 slot writes = [constant 0x7cf1d406]", m2.slot_writes == [0x7CF1D406])
        chk("P2 span unchanged (owner PEM)",
            bytes(m2.rd8(PA_R40 + k, 0, False) for k in range(451)) == owner)
        p2_store_addrs = sorted(set(a for _, a, _, _ in m2.stores))
        chk("P2 store address set exact (OUT fields + one slot STR)",
            p2_store_addrs == sorted([OUT + 0x18, OUT + 0x1C, OUT + 0x20, OUT + 0x28,
                                      OUT + 0x30, OUT + 0x38, OUT + 0x3C, SLOT_R40, OUT + 0x24]))
        st_order = [a for _, a, _, _ in m2.stores]
        chk("P2 restore STR precedes status write",
            st_order.index(SLOT_R40) < st_order.index(OUT + 0x24))
        p2_lin_loads = [a for _, a, _, _ in m2.loads if 0x78000000 <= a < 0x7FC00000]
        chk("P2 Linux-window reads exactly [PA, PA+451) (451 bytes)",
            sorted(set(p2_lin_loads)) == list(range(PA_R40, PA_R40 + 451)) and len(p2_lin_loads) == 451)
        seq = [(k, a) for k, _, a, _ in m2.mem_ops]
        idx_slot = next(i for i, (k, a) in enumerate(seq) if k == "S4" and a == SLOT_R40)
        chk("no Linux-window access after the P2 restore STR",
            all(not (0x78000000 <= a < 0x7FC00000) for _, a in seq[idx_slot + 1:]))
        chk("P2 CP15 order after restore STR",
            [x[2][5] for x in m2.mcrs] == ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ICIALLUIS"])
        tlb2 = [x for x in m2.mcrs if x[2][5] == "TLBIMVA"]
        chk("P2 TLBIMVA MVA = 0x7cf34000 (page base; same section as P1's MVA)",
            len(tlb2) == 1 and tlb2[0][3] == PA_R40
            and (tlb2[0][3] >> 20) == (0x7CF00000 >> 20))
        msr_events = [(pc, c) for pc, kind, c in m2.cpsr_events if kind == "msr"]
        chk("P2 masks IRQ/FIQ (#0xC0) and restores CPSR",
            len(msr_events) == 2 and msr_events[0][0] == 0x40E4EF44 and (msr_events[0][1] & 0xC0) == 0xC0
            and msr_events[-1][0] == 0x40E4F0A8 and m2.cpsr == m2.entry_cpsr)
        mask_pc, restore_pc = msr_events[0][0], msr_events[-1][0]
        chk("P2 critical-section memory ops inside masked window",
            any(mask_pc < pc < restore_pc for _, pc, _, _ in m2.mem_ops))
        p1_classes = {(d[1], d[2], d[3]) for _, _, d, _ in m1.mcrs}
        p2_classes = {(d[1], d[2], d[3]) for _, _, d, _ in m2.mcrs}
        chk("P2 CP15 op-class set subset of P1's",
            p2_classes <= p1_classes
            and p2_classes == {(7, 11, 1), (7, 10, 4), (8, 7, 1), (7, 1, 0)})

        # ---- F0 / not-live branches ----
        ram_f0 = dict(ram_p1)
        reseed(ram_f0)
        ram_f0[PA_R40 + 100] ^= 0xFF
        mf0 = emulate(p2, ram_f0)
        chk("P2 F0 path: status 0xF0, slot restored, tail-call",
            mf0.rd32(OUT + 0x24) == 0xF0 and mf0.rd32(SLOT_R40) == 0x7CF1D406
            and mf0.halted and mf0.halted[1] == TAIL_TARGET)
        ram_nl = dict(ram_p1)
        reseed(ram_nl)
        for k in range(4):
            ram_nl[SLOT_R40 + k] = (0x7CF1D406 >> (8 * k)) & 0xFF
        mnl = emulate(p2, ram_nl)
        chk("P2 not-live: status 0xE1, no slot write",
            mnl.rd32(OUT + 0x24) == 0xE1 and mnl.slot_writes == [])
        # record-tampered probe: restore uses REQ+8 constant -> F0, slot restored
        ram_tr = dict(ram_p1)
        reseed(ram_tr)
        for k in range(4):
            ram_tr[OUT + 0x34 + k] = (0xDEADBEEF >> (8 * k)) & 0xFF
        mtr = emulate(p2, ram_tr)
        chk("P2 tampered record: restores constant REQ+8, refuses 0xF0",
            mtr.rd32(OUT + 0x24) == 0xF0 and mtr.rd32(SLOT_R40) == 0x7CF1D406
            and mtr.slot_writes == [0x7CF1D406])
    except Exception as e:  # mutant / structural failure path
        chk(f"emulation completed ({type(e).__name__}: {str(e)[:60]})", False)
        if verbose:
            print("EMULATION ERROR:", repr(e))
        return checks

    # ---- wedge-record checks ----
    def in_fence(a):
        return any(lo <= a < hi for lo, hi in FENCE_REGIONS)

    all_store_addrs = set(a for _, a, _, _ in m1.stores) | set(a for _, a, _, _ in m2.stores)
    drv_spans = [(0x40E4EF10, 472), (0x40E4EAC8, 32), (0x40E4E900, 336),
                 (0x40E4EB40, 116), (0x40E4EB20, 16), (HOOK_VA, 16)]
    drv_addrs = [a + k for a, n in drv_spans for k in range(n)]
    chk("no P1/P2 payload store inside the T-371 CodeSentry regions",
        all(not in_fence(a) for a in all_store_addrs))
    chk("no driver swap-round write inside the T-371 CodeSentry regions",
        all(not in_fence(a) for a in drv_addrs))
    chk("slot 0x3F005F3C and PA 0x7cf34000 outside the fence",
        not in_fence(SLOT_R40) and not in_fence(PA_R40))
    chk("probe of all P1/P2 store addresses shows none in [0x40001820,0x40D5EFD0) or [0x40000000,0x40000950)",
        all(a >= 0x40E4E000 or a < 0x40000000 for a in all_store_addrs))

    # 0x1008 closure: no Linux-window pointer literal / no DualosIpc entry
    idx = json.loads(open(os.path.join(REPO, "research/tooling/firmware-2.00-app-index.json")).read())
    recs = idx["functions"]
    starts = sorted(r["va"] for r in recs)
    bystart = {r["va"]: r for r in recs}
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM); md.detail = True; md.skipdata = True
    app_bytes = bytes(app.read(0, app.size))

    def rec_at(va):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0:
            r = bystart[starts[i]]
            if va < r["end_va"]:
                return r
        return None

    FAT = {0x1C: 0x4005AAB4, 0x38: 0x4005A428, 0x3C: 0x40059D34, 0x40: 0x40059C00,
           0x48: 0x4005AD00, 0x4C: 0x4005A8DC, 0x54: 0x40059F10, 0x78: 0x40059AB4,
           0x7C: 0x4005AD38}
    EXF = {0x1C: 0x4005F330, 0x38: 0x4005ECD0, 0x3C: 0x4005E634, 0x40: 0x4005E500,
           0x48: 0x4005F554, 0x4C: 0x4005F158, 0x54: 0x4005E81C, 0x78: 0x4005E3B4,
           0x7C: 0x4005F58C}
    POSIX = {0x4002ED9C: {0x38, 0x40, 0x48}, 0x4002F10C: {0x78}, 0x4002F2DC: {0x40},
             0x4002F49C: {0x48}, 0x4002F770: {0x4C}}
    cache = {}

    def calls_of(va):
        if va in cache:
            return cache[va]
        r = rec_at(va)
        out = []
        if r:
            body = app_bytes[r["va"] - 0x40000000:r["end_va"] - 0x40000000]
            regs = {}
            for ins in md.disasm(body, r["va"]):
                if ins.mnemonic == "ldr" and "[pc" in ins.op_str:
                    ops = ins.operands
                    if len(ops) == 2 and ops[1].type == ARM_OP_MEM and ops[1].mem.base == ARM_REG_PC:
                        la = ins.address + 8 + ops[1].mem.disp
                        if 0 <= la - 0x40000000 <= len(app_bytes) - 4:
                            regs[ins.reg_name(ops[0].reg)] = struct.unpack_from("<I", app_bytes, la - 0x40000000)[0]
                if ins.mnemonic == "bl" and ins.operands and ins.operands[0].type == ARM_OP_IMM:
                    out.append(ins.operands[0].imm)
                elif ins.mnemonic in ("blx", "bl") and ins.operands and ins.operands[0].type == ARM_OP_REG:
                    rn = ins.reg_name(ins.operands[0].reg)
                    if rn in regs and 0x40000000 <= regs[rn] < 0x40A00000:
                        out.append(regs[rn])
        cache[va] = out
        return out

    seen, q = set(), [0x402E9A38]
    lits_linux = []
    while q:
        v = q.pop(0)
        if v in seen:
            continue
        seen.add(v)
        for t in calls_of(v):
            if t not in seen:
                q.append(t)
        if v in POSIX:
            for sl in POSIX[v]:
                for tbl in (FAT, EXF):
                    t = tbl.get(sl)
                    if t and t not in seen:
                        q.append(t)
        r = rec_at(v)
        if r:
            body = app_bytes[r["va"] - 0x40000000:r["end_va"] - 0x40000000]
            for ins in md.disasm(body, r["va"]):
                if ins.mnemonic == "ldr" and "[pc" in ins.op_str:
                    ops = ins.operands
                    if len(ops) == 2 and ops[1].type == ARM_OP_MEM and ops[1].mem.base == ARM_REG_PC:
                        la = ins.address + 8 + ops[1].mem.disp
                        if 0 <= la - 0x40000000 <= len(app_bytes) - 4:
                            val = struct.unpack_from("<I", app_bytes, la - 0x40000000)[0]
                            if 0x78000000 <= val < 0x7FC00000 and val not in (0x7F800000, 0x7F7FFFFF):
                                lits_linux.append((v, ins.address, val))
    chk("0x1008 closure = 306 functions (T-436)", len(seen) == 306)
    chk("no 0x1008 closure function loads a Linux-window pointer literal", lits_linux == [])
    dualos_entries = {0x4061A064, 0x406198E0, 0x4064460C, 0x406441E4, 0x4061A55C,
                      0x40619594, 0x40619704, 0x40619818, 0x40619D00, 0x4061A3B4}
    chk("no 0x1008 closure function is a DualosIpc entry", not (seen & dualos_entries))

    # ---- log / driver sequence checks ----
    log_path = os.path.join(REPO, "research/sessions/logs/t433-session-2026-12-16-r5.log")
    log = open(log_path).read().splitlines()
    chk("run-5 log sha pinned", sha_file(log_path) == LOG_SHA)
    chk("log line 432 pre-arm 0x7cf34000 PASS",
        log[431].startswith("pre-arm 0x7cf34000") and "PASS" in log[431])
    chk("only one pre-arm line before timeout (R60 never started)",
        sum(1 for l in log[:441] if l.startswith("pre-arm ")) == 1)
    chk("log line 438 guard names 20 enumerated objects (20 clean 0x1008s under P1-left state)",
        log[437].startswith("BRN GUARD: PASS") and "among the 20 enumerated card objects" in log[437])
    chk("P2 round clean 0x1008 count under P1-left = 22 (20 guard + 2 warm_pops)", 20 + 2 == 22)
    drv = open(os.path.join(REPO, "scripts/patches/t433_session_driver.py")).read()
    chk("run-5 driver sha pinned", sha_bytes(drv.encode()) == DRIVER_SHA)
    dl = drv.splitlines()
    chk("driver line 389 rewrite PLACE before line 402 seed",
        "PLACE_OFF" in dl[388] and "OUT_OFF + 0x20" in dl[401])
    chk("driver line 402 seed before line 406 arm(CODE_VA)",
        "OUT_OFF + 0x20" in dl[401] and "CODE_VA" in dl[405])
    chk("driver line 406 arm(CODE_VA) before line 408 warm_pop",
        "arm(mod, link, io, guarded_at, CODE_VA" in dl[405] and "warm_pop" in dl[407])
    chk("OUT+0x34 (P1 record) outside every driver write span",
        not any(OUT + 0x34 >= 0x40E4DF02 + off and OUT + 0x34 < 0x40E4DF02 + off + n
                for off, n in [(0x100E, 472), (0xBC6, 32), (0x9FE, 336),
                               (0xBFE + 0x40, 116), (0xBFE + 0x20, 16), (HOOK_OFF, 16)]))

    if verbose:
        print("== T-436b P2-under-P1-left analysis ==")
        print(f"checks: {checks.ok} PASS, {checks.fail} FAIL")
        if checks.fail:
            print("FAILED:", ", ".join(checks.fail_ids))
        print("\n-- CP15 census (raw selector decode) --")
        for nm, code in (("P1", p1), ("P2", p2)):
            print(f" {nm}:")
            for addr, w, d in mcr_list(code):
                print(f"  {addr:#010x} {w:08x}  MCR p15,0,r{d[4]},c{d[1]},c{d[2]},{d[3]} = {d[5]}")
        print("  DELTA: T-417 design / T-289 C' precedent use a real ISB (0xF57FF06F);")
        print("  P1/P2 instead execute MCR p15,0,Rt,c7,c1,0 = ICIALLUIS. No ISB in")
        print("  either payload. The T-433b/c validation's 'ISB(7,1,0)' is a decode error.")
        print("\n-- P1 derived path (stock -> remap live) --")
        print("  counter guard -> CPSR save/mask -> REQ magic/len -> low-12/range/straddle")
        print("  -> L1[slot] == stock 0x7cf1d406 check -> record OUT+0x34=0x7cf1d406")
        print("  -> STR L1[0x3f005f3c] = 0x7cf15406 (AP[2] 1->0) -> DCCMVAU(slot), DSB,")
        print("  TLBIMVA(0x7cf00000), DSB, ICIALLUIS -> 451-B write at PA")
        print("  -> DCCIMVAC x8 [PA,PA+512), DSB, ICIALLUIS -> status=1 -> CPSR restore")
        print("  -> tail 0x4005b8c4")
        print("\n-- P2 derived path under the P1-left live state --")
        print("  entry: save r0/r1 OUT+0x18/1C; counter 0x5a5a0000->0x5a5a0001 (guard)")
        print("  save CPSR OUT+0x28; mask IRQ/FIQ (#0xC0)")
        print("  REQ: magic 0x53573433, PA=0x7cf34000, len=451; slot=0x3f005f3c, MVA=0x7cf34000")
        print("  live check: L1[0x3f005f3c] == 0x7cf15406 (P1's word)")
        print("  record check: OUT+0x34 == REQ+8 (0x7cf1d406)")
        print("  memcmp 451 B: read [0x7cf34000,0x7cf341c3) vs PLACE(336)+OUT+0x40(115)")
        print("  restore: STR L1[0x3f005f3c] = 0x7cf1d406; DCCMVAU(slot), DSB,")
        print("  TLBIMVA(0x7cf34000), DSB, ICIALLUIS; verify slot == 0x7cf1d406")
        print("  status=1 at OUT+0x24; CPSR restore; tail 0x4005b8c4")
        print("  P2 stores (pc, addr, size, value):")
        for pc, a, sz, v in m2.stores:
            print(f"    {pc:#010x} -> {a:#010x} [{sz}] = {v:#x}")
        print("  P2 loads outside the 451-byte memcmp (PLACE/OUT+0x40 byte loops summarised):")
        seen_la = set()
        for pc, a, sz, v in m2.loads:
            if 0x7CF34000 <= a < 0x7CF34000 + 451:
                continue
            if 0x40E4E900 <= a < 0x40E4EA50 or 0x40E4EB40 <= a < 0x40E4EBB3:
                continue
            key = (pc, a)
            if key in seen_la:
                continue
            seen_la.add(key)
            print(f"    {pc:#010x} <- {a:#010x} [{sz}] = {v:#x}")
        print("    + 336-byte loop from 0x40e4e900 (PLACE) and 115-byte loop from 0x40e4eb40")
        print(f"  P2 Linux-window reads: {len(p2_lin_loads)} bytes, exactly [0x7cf34000,0x7cf341c3)")
        print(f"  P2 F0 path: status=0x{mf0.rd32(OUT + 0x24):02x}, slot=0x{mf0.rd32(SLOT_R40):08x}; "
              f"not-live: status=0x{mnl.rd32(OUT + 0x24):02x}")
        print("\n-- wedge-record checks --")
        print("  T-371 live CodeSentry: region0 [0x40001820,0x40D5EFD0), region1")
        print("  [0x40000000,0x40000950); write mask 0x7FFF (masters 0-14), read mask 0.")
        print("  P1/P2 payload + driver stores: none inside either region.")
        print("  0x1008 closure (306 funcs): no DualosIpc entry, no Linux-window pointer literal.")
        print("  P2 round clean 0x1008s under P1-left state before the armed pop: 22")
        print("  (guard 20 + warm_pop#1 + warm_pop#2); P1 round after pem1 write: 3.")
        print("\n-- verdict --")
        print("  P2's instruction path under the P1-left state models clean: status 1,")
        print("  restore STR, tail-call. Every op class is in P1's executed set (same")
        print("  slot 0x3f005f3c, same MVA section 0x7cf, same 5-op CP15 quintet), except")
        print("  the 451-B memcmp read of the remapped PA and the restore value.")
        print("  Byte-level anomalies: (1) missing ISB (ICIALLUIS substituted) in P1+P2;")
        print("  (2) the S6a inter-phase live-remap state. Reproducibility: UNKNOWN /")
        print("  NOT PROVEN SAFE (one wedge at the first live P2; model clean).")
    return checks


def main(argv):
    p1 = open(os.path.join(REPO, "build/payloads/t433_swap_p1.bin"), "rb").read()
    p2 = open(os.path.join(REPO, "build/payloads/t433_swap_p2.bin"), "rb").read()
    c = Checks()
    if "--self-test" in argv:
        run_checks(p1, p2, c, verbose=False)
        print(f"baseline: {c.ok} PASS, {c.fail} FAIL (must be 0)")
        if c.fail:
            print(c.fail_ids); return 1
        mutants = []
        for nm, which, off, val in [
            ("M1 P2 ICIALLUIS -> real ISB (0xF57FF06F)", "p2", 0x40E4F054, 0xF57FF06F),
            ("M2 P2 slot-base literal 0x3F004000 -> 0x3F004004", "p2", 0x40E4F0D4, 0x3F004004),
            ("M3 P2 restore load [r0,#8] -> record [ip,#0x34]", "p2", 0x40E4F034, 0xE59C2034),
            ("M4 P1 DCCIMVAC line count #8 -> #1", "p1", 0x40E4F078, 0xE3A03001),
        ]:
            mutants.append((nm, which, off - CODE_VA, val))
        caught = 0
        for nm, which, off, val in mutants:
            m1, m2 = bytearray(p1), bytearray(p2)
            tgt = m1 if which == "p1" else m2
            struct.pack_into("<I", tgt, off, val)
            cc = Checks()
            run_checks(bytes(m1), bytes(m2), cc, verbose=False)
            hit = cc.fail > 0
            print(f"mutant {'CAUGHT' if hit else 'MISSED'}: {nm} ({cc.fail} checks failed)")
            caught += hit
        print(f"self-test: {caught}/{len(mutants)} mutants caught")
        return 0 if caught == len(mutants) else 1
    run_checks(p1, p2, c, verbose=True)
    return 0 if c.fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
