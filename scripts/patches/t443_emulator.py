#!/usr/bin/env python3
"""T-443 Option-1 emulator (importable; read-only; decode-only).

The T-437 gates' Machine adapted to the lr-clean rebuild:

  * entry lr is the non-zero sentinel 0x4005C6F0 (the `blx r3`
    at 0x4005C6EC installs it) — NEVER 0 (the X124 blind spot);
    every path is asserted at the tail with lr == 0x4005C6F0;
  * descriptor-aware section writes through the LIVE VA (the
    T-437 model: a Liux-window store lands only while L1[section]
    holds the remap word);
  * the architectural hint barriers `dsb sy` (0xF57FF04F) /
    `isb sy` (0xF57FF06F) are traced as DSB/ISB class ops
    (capstone's mnemonics; asserted against the raw words);
  * `bl maint` / `bx lr` execute (BL sets lr = next insn;
    BX jumps to lr's value — disassembly-verified in the bytes).

Imports: used by t443_gates.py (assertion runs) and t443_fake.py
(the fake-PTP pop execution). It never runs the structural census
— the gates do, with their own decoder. Deterministic, no
hardware.
"""
import capstone, json, os, struct

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SENTINEL_LR = 0x4005C6F0
TAIL_VA = 0x4005B8C4
NAMES = {
    (0, 7, 11, 1): "DCCMVAU",
    (0, 7, 10, 4): "DSB",
    (0, 8, 7, 1): "TLBIMVA",
    (0, 7, 5, 4): "ISB",
    (0, 7, 1, 0): "ICIALLUIS",
    (0, 7, 14, 1): "DCCIMVAC",
}
HINT_BARRIERS = {0xF57FF04F: "DSB", 0xF57FF06F: "ISB"}

CODE_VA = 0x40E4EF10
REQ_VA = 0x40E4EAC8
LINUX_LO = 0x78000000
LINUX_HI = 0x7FC00000


def raw_mcr(word):
    if (word >> 28) != 0xE or ((word >> 24) & 0xF) != 0xE:
        return None
    if ((word >> 8) & 0xF) != 15 or ((word >> 4) & 1) != 1:
        return None
    opc1 = (word >> 21) & 7
    L = (word >> 20) & 1
    crn = (word >> 16) & 0xF
    crm = word & 0xF
    opc2 = (word >> 5) & 7
    return (opc1, crn, crm, opc2)


def parse_ops(opstr):
    out, depth, cur = [], 0, ""
    for ch in opstr:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def regnum(tok):
    tok = tok.strip().lower()
    if tok.startswith("r"):
        return int(tok[1:])
    return {"ip": 12, "sp": 13, "lr": 14, "pc": 15}[tok]


class Machine:
    def __init__(self, code, ram, drop_span=False, corrupt_restore=False):
        self.code = code
        self.ram = ram
        self.r = [0] * 13
        self.lr = SENTINEL_LR  # the structural fix: NEVER 0
        self.sp = 0x3F010000
        self.pc = CODE_VA
        self.N = self.Z = self.C = self.V = 0
        self.stores = []
        self.mcr_trace = []
        self.dropped = []
        self.reg_writes = set()
        self.halted = False
        self.final_pc = None
        self.tail_lr = None
        self.drop_span = drop_span
        self.corrupt_restore = corrupt_restore
        self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        self.md.detail = True

    def rd8(self, a):
        return self.ram.get(a, 0)

    def rd32(self, a):
        return (self.rd8(a) | self.rd8(a + 1) << 8
                | self.rd8(a + 2) << 16 | self.rd8(a + 3) << 24)

    def _span_permitted(self, a):
        if not (LINUX_LO <= a < LINUX_HI):
            return True
        idx = (a >> 20) & 0xFFF
        desc = self.rd32(0x3F004000 + 4 * idx)
        return desc == ((idx << 20) | 0x15406)

    def wr8(self, a, v):
        v &= 0xFF
        if self.drop_span and LINUX_LO <= a < LINUX_HI:
            self.dropped.append((a, v))
            return
        if not self._span_permitted(a):
            self.dropped.append((a, v))
            return
        self.ram[a] = v
        self.stores.append((a, 1, v))

    def wr32(self, a, v):
        for k in range(4):
            self.wr8(a + k, (v >> (8 * k)) & 0xFF)
        if (self.corrupt_restore and a >= 0x3F004000 and a < 0x3F006000
                and (v & 0xFFFFF) == 0x1D406):
            for k in range(4):
                self.ram[a + k] = ((v & ~0x8000) >> (8 * k)) & 0xFF

    def reg(self, n):
        if n == 15:
            return (self.pc + 8) & 0xFFFFFFFF
        if n == 13:
            return self.sp
        if n == 14:
            return self.lr
        return self.r[n]

    def setreg(self, n, v):
        v &= 0xFFFFFFFF
        self.reg_writes.add(n)
        if n == 15:
            self.final_pc = v
            self.tail_lr = self.lr
            self.halted = True
        elif n == 13:
            self.sp = v
        elif n == 14:
            self.lr = v
        else:
            self.r[n] = v

    def setflags(self, a, b, res):
        self.Z = 1 if res == 0 else 0
        self.N = (res >> 31) & 1
        self.C = 1 if (a & 0xFFFFFFFF) >= (b & 0xFFFFFFFF) else 0

    def cond_ok(self, cc):
        n, z, c, v = self.N, self.Z, self.C, self.V
        return {"eq": z == 1, "ne": z == 0, "hs": c == 1, "lo": c == 0,
                "hi": c == 1 and z == 0, "ls": c == 0 or z == 1,
                "al": True}.get(cc, True)


def emulate(code, ram, drop_span=False, corrupt_restore=False, maxsteps=200000):
    m = Machine(code, ram, drop_span, corrupt_restore)
    for k, b in enumerate(code):
        ram[CODE_VA + k] = b
    idx = {i.address: i for i in m.md.disasm(code, CODE_VA)}
    m.pc = CODE_VA
    steps = 0
    while not m.halted and steps < maxsteps:
        steps += 1
        ins = idx.get(m.pc)
        if ins is None:
            break
        mn, op = ins.mnemonic, ins.op_str
        nxt = m.pc + 4
        parts = parse_ops(op)

        def R(tok):
            tok = tok.strip()
            if tok.startswith("#"):
                return int(tok[1:], 0)
            if tok.lower().startswith("r") or tok.lower() in ("ip", "sp", "lr", "pc"):
                return m.reg(regnum(tok))
            return int(tok, 0)

        if mn == "bx":
            m.pc = m.reg(regnum(parts[0].strip()))
            continue
        if mn == "bl":
            m.lr = nxt
            nxt = int(op.strip().lstrip("#"), 16)
        elif mn in ("b", "beq", "bne", "bhs", "blo", "bhi", "bls"):
            if m.cond_ok(mn[1:]):
                nxt = int(op.strip().lstrip("#"), 16)
        elif mn in ("dsb", "dmb", "isb"):
            w = struct.unpack_from("<I", code, m.pc - CODE_VA)[0]
            m.mcr_trace.append(("DSB" if mn == "dsb" else mn.upper(), None, w))
        elif mn == "ldr":
            mem = parts[1].strip()
            if mem.startswith("[pc"):
                inner = mem[1:].split("]")[0]
                off = int(inner.split(",")[1].strip().lstrip("#"), 0)
                v = m.rd32(m.pc + 8 + off)
            elif mem.startswith("["):
                inner = mem[1:].split("]")[0]
                segs = [s.strip() for s in inner.split(",")]
                base = m.reg(regnum(segs[0]))
                off = R(segs[1]) if len(segs) > 1 else 0
                v = m.rd32(base + off)
            else:
                v = m.rd32(R(mem))
            m.setreg(regnum(parts[0].strip()), v)
        elif mn == "str":
            src = R(parts[0].strip())
            mem = parts[1].strip()
            inner = mem[1:].split("]")[0]
            segs = [s.strip() for s in inner.split(",")]
            base = m.reg(regnum(segs[0]))
            off = R(segs[1]) if len(segs) > 1 else 0
            m.wr32(base + off, src)
        elif mn == "ldrb":
            mem = parts[1].strip()
            inner = mem[1:].split("]")[0]
            segs = [s.strip() for s in inner.split(",")]
            base = m.reg(regnum(segs[0]))
            off = R(segs[1]) if len(segs) > 1 else 0
            post = "," in mem.split("]")[1] if "]" in mem else False
            if post:
                incr = R(mem.split("]")[1].strip().lstrip(",").strip())
            elif len(parts) > 2 and parts[2].strip().startswith("#"):
                incr = R(parts[2].strip())
                post = True
            v = m.rd8(base + off)
            if post:
                m.setreg(regnum(segs[0]), base + off + incr)
            m.setreg(regnum(parts[0].strip()), v)
        elif mn == "strb":
            src = R(parts[0].strip())
            mem = parts[1].strip()
            inner = mem[1:].split("]")[0]
            segs = [s.strip() for s in inner.split(",")]
            base = m.reg(regnum(segs[0]))
            off = R(segs[1]) if len(segs) > 1 else 0
            post = ", " in mem.split("]")[1] if "]" in mem else False
            if post:
                incr = R(mem.split("]")[1].strip().lstrip(",").strip())
            elif len(parts) > 2 and parts[2].strip().startswith("#"):
                incr = R(parts[2].strip())
                post = True
            m.wr8(base + off, src)
            if post:
                m.setreg(regnum(segs[0]), base + off + incr)
        elif mn == "add":
            res = (R(parts[1].strip()) + R(parts[2].strip())) & 0xFFFFFFFF
            m.setflags(R(parts[1].strip()), R(parts[2].strip()), res)
            m.setreg(regnum(parts[0].strip()), res)
        elif mn == "subs":
            res = (R(parts[1].strip()) - R(parts[2].strip())) & 0xFFFFFFFF
            m.setflags(R(parts[1].strip()), R(parts[2].strip()), res)
            m.setreg(regnum(parts[0].strip()), res)
        elif mn == "cmp":
            a, b = R(parts[0].strip()), R(parts[1].strip())
            m.setflags(a, b, (a - b) & 0xFFFFFFFF)
        elif mn in ("mov", "movw", "movt"):
            m.setreg(regnum(parts[0].strip()), R(parts[1].strip()))
        elif mn == "and":
            m.setreg(regnum(parts[0].strip()), R(parts[1].strip()) & R(parts[2].strip()))
        elif mn == "bic":
            m.setreg(regnum(parts[0].strip()), R(parts[1].strip()) & ~R(parts[2].strip()) & 0xFFFFFFFF)
        elif mn == "orr":
            m.setreg(regnum(parts[0].strip()), R(parts[1].strip()) | R(parts[2].strip()))
        elif mn == "lsl":
            m.setreg(regnum(parts[0].strip()), (R(parts[1].strip()) << R(parts[2].strip())) & 0xFFFFFFFF)
        elif mn == "lsr":
            m.setreg(regnum(parts[0].strip()), R(parts[1].strip()) >> R(parts[2].strip()))
        elif mn == "mrs":
            m.setreg(regnum(parts[0].strip()), 0)
        elif mn == "msr":
            pass
        elif mn == "mcr":
            w = struct.unpack_from("<I", code, m.pc - CODE_VA)[0]
            t = raw_mcr(w)
            m.mcr_trace.append((NAMES.get(t, "UNKNOWN"), t,
                                m.reg((w >> 12) & 0xF)))
        else:
            raise RuntimeError(f"unmodeled {mn} {op}")
        m.pc = nxt
    return m


LEM_PEM = bytes((i * 7 + 11) & 0xFF for i in range(451))
_L1MAP = json.loads(open(os.path.join(REPO, "research", "captures",
                                      "l1-map-complete.json")).read())


def slot_of(pa):
    return 0x3F004000 + 4 * ((pa >> 20) & 0xFFF)


def stock_of(pa):
    return ((pa >> 20) << 20) | 0x1D406


def base_ram(pa, req, pem):
    ram = {}
    for k, b in enumerate(req):
        ram[REQ_VA + k] = b
    for k, b in enumerate(pem[:336]):
        ram[0x40E4E900 + k] = b
    for k, b in enumerate(pem[336:]):
        ram[0x40E4EB40 + k] = b
    for hx, w in _L1MAP.items():
        base = 0x3F004000 + 4 * int(hx, 16)
        for k in range(4):
            ram[base + k] = (w >> (8 * k)) & 0xFF
    stock_pem = open(os.path.join(REPO, "firmware", "extracted", "2.00",
                                  "linux-rootfs.unpacked", "etc", ".bpub.pem"), "rb").read()
    for k, b in enumerate(stock_pem):
        ram[pa + k] = b
    for k, b in enumerate((0x5A5A0000).to_bytes(4, "little")):
        ram[0x40E4EB20 + k] = b
    for k, b in enumerate((0xA5C3C3A5).to_bytes(4, "little")):
        ram[0x40E4EB24 + k] = b
    return ram


def reseed(ram):
    for k, b in enumerate((0x5A5A0000).to_bytes(4, "little")):
        ram[0x40E4EB20 + k] = b


def set_req(ram, req):
    for k, b in enumerate(req):
        ram[REQ_VA + k] = b


def expected_lines(pa, off, length):
    first = ((pa + off) & ~63)
    end = pa + off + length
    return len(list(range(first, end, 64))) if end > first else 0
