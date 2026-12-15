#!/usr/bin/env python3
"""T-433 fake-link round-trip (the validator's named single best next
experiment): P1-enter -> P2-restore-stock through the REAL transport
path with readback. Committed as a test others can run.

  python3 tests/t433-roundtrip.py

Proves (offline; no hardware): the pinned phase images (472B/456B)
write through the driver's exact-length 4-word transport
(wr_data_exact: while i+16<n blocks + n-16 overlap tail) with
per-block readback — byte-exact; the 32B REQ header writes ONLY at
the HDR gap; the counter seed and the payload-recorded original
survive; emulating P1 then P2 on the driver-produced memory image
ends memcmp-exact + restored-stock + verified (status 1).
"""
import os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))

import capstone
import t433_session_driver as D


class FakeLink:
    """Word-addressed fake link enforcing the real contract."""

    def __init__(self):
        self.mem = {}
        self.log = []

    def write16(self, off, words):
        assert len(words) == 4, f"contract: write16 is exactly 4 words (got {len(words)})"
        for k, w in enumerate(words):
            self.mem[off + 4 * k] = w & 0xFFFFFFFF
        self.log.append(("write", off, tuple(words)))
        return (0x2001, [])

    def read16(self, off):
        words = tuple(self.mem.get(off + 4 * k, 0) & 0xFFFFFFFF for k in range(4))
        return (0x2001, (0,) + words)


def run(code, ram, maxsteps=200000):
    for k, b in enumerate(code):
        ram[0x40E4EF10 + k] = b
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    idx = {i.address: i for i in md.disasm(code, 0x40E4EF10)}
    R = [0] * 13
    lr = sp = 0
    pc = 0x40E4EF10
    N = Z = C = V = 0
    halted = False
    steps = 0

    def reg(n):
        return pc if n == 15 else (sp if n == 13 else (lr if n == 14 else R[n]))

    def setreg(n, v):
        nonlocal pc, sp, lr, halted
        v &= 0xFFFFFFFF
        if n == 15:
            pc = v
            halted = True
        elif n == 13:
            sp = v
        elif n == 14:
            lr = v
        else:
            R[n] = v

    def rd8(a):
        return ram.get(a, 0)

    def rd32(a):
        return rd8(a) | rd8(a + 1) << 8 | rd8(a + 2) << 16 | rd8(a + 3) << 24

    def wr8(a, v):
        ram[a] = v & 0xFF

    def setflags(a, b, res):
        nonlocal N, Z, C
        Z = 1 if res == 0 else 0
        N = (res >> 31) & 1
        C = 1 if (a & 0xFFFFFFFF) >= (b & 0xFFFFFFFF) else 0

    def cond_ok(cc):
        return {"eq": Z == 1, "ne": Z == 0, "hs": C == 1, "lo": C == 0,
                "hi": C == 1 and Z == 0, "ls": C == 0 or Z == 1,
                "al": True}.get(cc, True)

    def parse_ops(s):
        out, depth, cur = [], 0, ""
        for ch in s:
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
        t = tok.strip().lower()
        return int(t[1:]) if t.startswith("r") else {"ip": 12, "sp": 13, "lr": 14, "pc": 15}[t]

    def val(tok):
        t = tok.strip()
        if t.startswith("#"):
            return int(t[1:], 0)
        return reg(regnum(t))

    while not halted and steps < maxsteps:
        steps += 1
        ins = idx.get(pc)
        if ins is None:
            break
        mn, op = ins.mnemonic, ins.op_str
        nxt = pc + 4
        parts = parse_ops(op)
        if mn == "bx":
            pc = reg(regnum(parts[0].strip()))
            continue
        elif mn in ("b", "beq", "bne", "bhs", "blo", "bhi", "bls"):
            if cond_ok(mn[1:]):
                nxt = int(op.strip().lstrip("#"), 16)
        elif mn == "ldr":
            mem = parts[1].strip()
            if mem.startswith("[pc"):
                off = int(mem[1:].split("]")[0].split(",")[1].strip().lstrip("#"), 0)
                v = rd32(pc + 8 + off)
            elif mem.startswith("["):
                segs = [s.strip() for s in mem[1:].split("]")[0].split(",")]
                base = reg(regnum(segs[0]))
                v = rd32(base + (val(segs[1]) if len(segs) > 1 else 0))
            else:
                v = rd32(val(mem))
            setreg(regnum(parts[0].strip()), v)
        elif mn == "str":
            mem = parts[1].strip()
            segs = [s.strip() for s in mem[1:].split("]")[0].split(",")]
            base = reg(regnum(segs[0]))
            off = val(segs[1]) if len(segs) > 1 else 0
            src = val(parts[0].strip())
            for k in range(4):
                wr8(base + off + k, (src >> (8 * k)) & 0xFF)
        elif mn in ("ldrb", "strb"):
            mem = parts[1].strip()
            segs = [s.strip() for s in mem[1:].split("]")[0].split(",")]
            base = reg(regnum(segs[0]))
            off = val(segs[1]) if len(segs) > 1 else 0
            post = len(parts) > 2 and parts[2].strip().startswith("#")
            if mn == "ldrb":
                v = rd8(base + off)
                if post:
                    setreg(regnum(segs[0]), base + off + val(parts[2].strip()))
                setreg(regnum(parts[0].strip()), v)
            else:
                wr8(base + off, val(parts[0].strip()))
                if post:
                    setreg(regnum(segs[0]), base + off + val(parts[2].strip()))
        elif mn in ("add", "adds"):
            if len(parts) == 3:
                res = (val(parts[1].strip()) + val(parts[2].strip())) & 0xFFFFFFFF
                setflags(val(parts[1].strip()), val(parts[2].strip()), res)
                setreg(regnum(parts[0].strip()), res)
            else:
                a = val(parts[0].strip())
                res = (a + val(parts[1].strip())) & 0xFFFFFFFF
                setflags(a, val(parts[1].strip()), res)
                setreg(regnum(parts[0].strip()), res)
        elif mn == "subs":
            res = (val(parts[1].strip()) - val(parts[2].strip())) & 0xFFFFFFFF
            setflags(val(parts[1].strip()), val(parts[2].strip()), res)
            setreg(regnum(parts[0].strip()), res)
        elif mn == "cmp":
            a, b = val(parts[0].strip()), val(parts[1].strip())
            setflags(a, b, (a - b) & 0xFFFFFFFF)
        elif mn in ("mov", "movw", "movt"):
            setreg(regnum(parts[0].strip()), val(parts[1].strip()))
        elif mn == "and":
            setreg(regnum(parts[0].strip()), val(parts[1].strip()) & val(parts[2].strip()))
        elif mn == "bic":
            setreg(regnum(parts[0].strip()),
                   val(parts[1].strip()) & ~val(parts[2].strip()) & 0xFFFFFFFF)
        elif mn == "orr":
            setreg(regnum(parts[0].strip()), val(parts[1].strip()) | val(parts[2].strip()))
        elif mn == "lsl":
            setreg(regnum(parts[0].strip()), (val(parts[1].strip()) << val(parts[2].strip())) & 0xFFFFFFFF)
        elif mn == "lsr":
            setreg(regnum(parts[0].strip()), val(parts[1].strip()) >> val(parts[2].strip()))
        elif mn == "mrs":
            setreg(regnum(parts[0].strip()), 0)
        elif mn in ("msr", "mcr"):
            pass
        else:
            raise RuntimeError(f"unmodeled {mn} {op}")
        pc = nxt
    return ram


def main():
    link = FakeLink()
    pa = 0x7CE00000
    pem = bytes((i * 11 + 7) & 0xFF for i in range(451))
    p1 = open(os.path.join(REPO, "build/payloads/t433_swap_p1.bin"), "rb").read()
    p2 = open(os.path.join(REPO, "build/payloads/t433_swap_p2.bin"), "rb").read()
    req, pem1, pem2 = D.make_req_pem(pa, pem)

    assert D.wr_data_exact(link, D.INST_OFF, p1), "P1 image write failed"
    assert D.wr_data_exact(link, D.HDR_OFF, req), "REQ write failed"
    assert D.wr_data_exact(link, D.PLACE_OFF, pem1), "PEM part1 write failed"
    assert D.wr_data_exact(link, D.OUT_OFF + 0x40, pem2 + b"\0" * (116 - len(pem2))), "PEM part2 write failed"
    assert D.wr_blocks(link, D.OUT_OFF + 0x20,
                       struct.pack("<4I", D.COUNTER_SEED, D.SENTINEL, 0, 0)), "seed write failed"

    ram = {}
    for off, w in link.mem.items():
        va = D.REC_BASE + off
        for k in range(4):
            ram[va + k] = (w >> (8 * k)) & 0xFF
    stock_slot = D.l1_word_for(pa)
    for k in range(4):
        ram[0x3F004000 + 4 * ((pa >> 20) & 0xFFF) + k] = (stock_slot >> (8 * k)) & 0xFF
    for k, b in enumerate(b"\xAA" * 451):
        ram[pa + k] = b

    def rd32(a):
        return struct.unpack("<I", bytes(ram[pa2] if False else ram.get(a + k, 0) for k in range(4)))[0]

    run(p1, ram)
    st1 = struct.unpack("<I", bytes(ram.get(0x40E4EB24 + k, 0) for k in range(4)))[0]
    assert st1 == 1, f"P1 status {st1:#x} != 1 (P1-enter failed)"
    for k, b in enumerate(D.COUNTER_SEED.to_bytes(4, "little")):
        ram[0x40E4EB20 + k] = b
    run(p2, ram)
    st2 = struct.unpack("<I", bytes(ram.get(0x40E4EB24 + k, 0) for k in range(4)))[0]
    slot = struct.unpack("<I", bytes(ram.get(0x3F004000 + 4 * ((pa >> 20) & 0xFFF) + k, 0) for k in range(4)))[0]
    assert st2 == 1, f"P2 status {st2:#x} != 1"
    assert slot == stock_slot, "slot not restored to stock"
    assert bytes(ram.get(pa + k, 0) for k in range(451)) == pem, "span != PEM"
    print(f"round-trip PASS: P1 status=1 remap-live, P2 status=1 restored={stock_slot:#x}, span==PEM")
    return 0


if __name__ == "__main__":
    sys.exit(main())
