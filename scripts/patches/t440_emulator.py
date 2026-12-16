#!/usr/bin/env python3
"""T-440 alias-route emulator (importable; read-only; decode-only).

The T-437 gates' Machine adapted to the alias route:

  * writes to the alias VA range [0x20000000, 0x20100000) land at the
    target physical address (alias_word base + VA offset) only while
    L1[0x200] holds the alias word ((idx<<20)|0x15406 for the REQ PA);
    otherwise they are dropped (the fault analogue).
  * writes to the live Linux-window VA range [0x78000000, 0x7FC00000)
    are always dropped (a direct live-VA write is the fault class:
    the payload must never attempt it; the gates assert the attempt
    list is empty).
  * every other VA writes straight into the VA-keyed RAM dict.

Imports: Used by t440_gates.py (assertion runs) and t440_fake.py (the
fake-PTP pop execution). It never runs the structural census - the
gates do, with their own decoder. Deterministic, no hardware.
"""
import capstone, json, os, struct

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NAMES = {
    (0, 7, 11, 1): "DCCMVAU",
    (0, 7, 10, 4): "DSB",
    (0, 8, 7, 1): "TLBIMVA",
    (0, 7, 5, 4): "ISB",
    (0, 7, 1, 0): "ICIALLUIS",
    (0, 7, 14, 1): "DCCIMVAC",
}

CODE_VA = 0x40E4EF10
REQ_VA = 0x40E4EAC8
SLOT_A_VA = 0x3F004800
ALIAS_BASE_VA = 0x20000000
ALIAS_END_VA = 0x20100000
LINUX_LO = 0x78000000
LINUX_HI = 0x7FC00000


def raw_mcr(word):
    if (word >> 28) != 0xE or ((word >> 24) & 0xF) != 0xE:
        return None
    if ((word >> 8) & 0xF) != 15 or ((word >> 4) & 1) != 1:
        return None
    return ((word >> 20) & 0xF, (word >> 16) & 0xF, word & 0xF, (word >> 5) & 7)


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
    def __init__(self, code, ram, drop_span=False, corrupt_clear=False):
        self.code = code
        self.ram = ram
        self.r = [0] * 13
        self.lr = 0
        self.sp = 0x3F010000
        self.pc = CODE_VA
        self.N = self.Z = self.C = self.V = 0
        self.stores = []
        self.va_writes = []
        self.mcr_trace = []
        self.dropped = []
        self.live_va_write_attempts = []
        self.reg_writes = set()
        self.halted = False
        self.final_pc = None
        self.drop_span = drop_span
        self.corrupt_clear = corrupt_clear
        self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        self.md.detail = True

    def rd8(self, a):
        return self.ram.get(a, 0)

    def rd32(self, a):
        return (self.rd8(a) | self.rd8(a + 1) << 8
                | self.rd8(a + 2) << 16 | self.rd8(a + 3) << 24)

    def alias_expected(self):
        pa = self.rd32(REQ_VA + 4)
        return ((pa >> 20) << 20) | 0x15406

    def wr8(self, a, v):
        v &= 0xFF
        if ALIAS_BASE_VA <= a < ALIAS_END_VA:
            expected = self.alias_expected()
            if self.drop_span or self.rd32(SLOT_A_VA) != expected:
                self.dropped.append((a, v))
                return
            pa = (expected & 0xFFF00000) + (a - ALIAS_BASE_VA)
            self.ram[pa] = v
            self.stores.append((pa, 1, v))
            self.va_writes.append((a, pa, v))
            return
        if LINUX_LO <= a < LINUX_HI:
            self.live_va_write_attempts.append((a, v))
            self.dropped.append((a, v))
            return
        self.ram[a] = v
        self.stores.append((a, 1, v))

    def wr32(self, a, v):
        if self.corrupt_clear and a == SLOT_A_VA and v == 0:
            self.dropped.append((a, v))
            return
        for k in range(4):
            self.wr8(a + k, (v >> (8 * k)) & 0xFF)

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


def emulate(code, ram, drop_span=False, corrupt_clear=False, maxsteps=200000):
    m = Machine(code, ram, drop_span, corrupt_clear)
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
        if mn in ("b", "beq", "bne", "bhs", "blo", "bhi", "bls"):
            if m.cond_ok(mn[1:]):
                nxt = int(op.strip().lstrip("#"), 16)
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
    first = ((ALIAS_BASE_VA + (pa & 0xFFFFF) + off) & ~63)
    end = ALIAS_BASE_VA + (pa & 0xFFFFF) + off + length
    return len(list(range(first, end, 64))) if end > first else 0
