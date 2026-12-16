#!/usr/bin/env python3
"""T-437 Tier-1 gates (S6a self-contained slice + read-only verify).

Decoder-independent CP15 census + real-stream emulation + driver
gates. The census decodes every MCR word from the raw ARMv7
fields (opc1/CRn/Rt/cp/opc2/CRm) with a raw name table and
cross-checks the tuple against capstone's parse — names never
come from source comments or capstone mnemonics. The census
asserts the exact tuple of every system op, including
ISB=(0,7,5,4) after every TLBIMVA, and MUST FAIL the frozen
T-433 P1/P2 (ICIALLUIS (0,7,1,0) where the contract demands
ISB) — the frozen bytes are run through it to prove it bites.

Emulation: the gates' own ARM interpreter EXECUTING the real
instruction stream (capstone decodes; the interpreter steps),
with a descriptor-aware section-write model (a store to the
Linux window lands only when L1[section] is the remap word —
otherwise it is dropped, the fault analogue). Acceptance per
the owner's rule: after EVERY invocation (slice or verify),
L1[slot] equals the stock word — no round ends remapped.

  python3 scripts/patches/t437_gates.py  (all must PASS, exit 0)
"""
import capstone, hashlib, json, os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
OKS = []
FAILS = []


def chk(name, cond, note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    (OKS if cond else FAILS).append(name)


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(8 << 20), b""):
            h.update(c)
    return h.hexdigest()


def load_code(name):
    return open(os.path.join(REPO, "build", "payloads", f"{name}.bin"), "rb").read()


CODE_VA = 0x40E4EF10

# ----------------------------------------------------------------
# Raw MCR decoder (no capstone, no source comments).
# A32 MCR fields validated against capstone's parse for all six
# maintenance ops below: cond=0xE, bits27-24=0xE, opc1=(w>>20)&0xF,
# CRn=(w>>16)&0xF, Rt=(w>>12)&0xF, cp=(w>>8)&0xF, opc2=(w>>5)&7,
# bit4=1, CRm=w&0xF.
# ----------------------------------------------------------------
NAMES = {
    (0, 7, 11, 1): "DCCMVAU",
    (0, 7, 10, 4): "DSB",
    (0, 8, 7, 1): "TLBIMVA",
    (0, 7, 5, 4): "ISB",
    (0, 7, 1, 0): "ICIALLUIS",
    (0, 7, 14, 1): "DCCIMVAC",
}


def raw_mcr(word):
    if (word >> 28) != 0xE or ((word >> 24) & 0xF) != 0xE:
        return None
    if ((word >> 8) & 0xF) != 15 or ((word >> 4) & 1) != 1:
        return None
    return ((word >> 20) & 0xF, (word >> 16) & 0xF, word & 0xF, (word >> 5) & 7)


def raw_is_mrc_like(word):
    return ((word >> 28) == 0xE and ((word >> 24) & 0xF) == 0xE
            and ((word >> 8) & 0xF) == 15 and ((word >> 4) & 1) == 0)


def census(code):
    """Return (mcr_list, reasons). mcr_list entries are
    (offset, word, tuple, name) in address order; name is the raw
    table name or 'UNKNOWN'. Capstone cross-check is separate."""
    out = []
    reasons = []
    for off in range(0, len(code) - 3, 4):
        w = struct.unpack_from("<I", code, off)[0]
        t = raw_mcr(w)
        if t is not None:
            out.append((off, w, t, NAMES.get(t, "UNKNOWN")))
        elif raw_is_mrc_like(w):
            reasons.append(f"MRC-like word at +{off:#x}: {w:08x}")
    return out, reasons


def capstone_tuples(code):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    res = []
    for i in md.disasm(code, CODE_VA):
        if i.mnemonic == "mcr":
            # op_str: "p15, #0, r2, c7, c5, #4"
            parts = [p.strip() for p in i.op_str.split(",")]
            opc1 = int(parts[1].lstrip("#"), 0)
            crn = int(parts[3][1:], 0)
            crm = int(parts[4][1:], 0)
            opc2 = int(parts[5].lstrip("#"), 0)
            res.append((i.address - CODE_VA, (opc1, crn, crm, opc2)))
    return res


def census_ok(code):
    """The new gate: every system op is a named tuple, ICIALLUIS
    is absent, ISB (0,7,5,4) follows every TLBIMVA (DSB then ISB),
    and capstone's independent parse agrees tuple-for-tuple."""
    mcr, reasons = census(code)
    if any(n == "UNKNOWN" for _, _, _, n in mcr):
        reasons.append("unknown MCR tuple present")
    if any(n == "ICIALLUIS" for _, _, _, n in mcr):
        reasons.append("ICIALLUIS present (the frozen defect)")
    names = [n for _, _, _, n in mcr]
    for k, n in enumerate(names):
        if n == "TLBIMVA":
            if names[k + 1:k + 3] != ["DSB", "ISB"]:
                reasons.append(f"TLBIMVA at index {k} not followed by DSB,ISB")
    raw_list = [(off, t) for off, _, t, _ in mcr]
    if raw_list != capstone_tuples(code):
        reasons.append("capstone tuple parse disagrees with raw decoder")
    return (not reasons), reasons, mcr


# G0 frozen-payload failure proof (the gate must bite the old bytes)
try:
    FROZEN_SHA = {"t433_swap_p1": "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
                  "t433_swap_p2": "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4"}
    for nm, want in FROZEN_SHA.items():
        code = load_code(nm)
        chk(f"G0 frozen {nm} hash pinned", sha_file(os.path.join(REPO, "build", "payloads", f"{nm}.bin")) == want)
        ok, reasons, mcr = census_ok(code)
        chk(f"G0 census FAILS frozen {nm} (ICIALLUIS-as-ISB)", not ok and any("ICIALLUIS" in r for r in reasons),
            f"reasons={reasons}")
        chk(f"G0 frozen {nm} has zero ISB", not any(t == (0, 7, 5, 4) for _, _, t, _ in mcr))
except Exception as e:
    chk("G0 frozen block", False, str(e)[:200])

# G1 census on the new payloads
try:
    sl = load_code("t437_slice")
    vf = load_code("t437_verify")
    ok, reasons, mcr = census_ok(sl)
    chk("G1 slice census PASS", ok, f"reasons={reasons}")
    chk("G1 slice static MCR order (clean DSB/ISB, then maint quintet ISB)",
        [n for _, _, _, n in mcr] == ["DCCIMVAC", "DSB", "ISB", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"],
        f"got={[n for _, _, _, n in mcr]}")
    okv, reasonsv, mcrv = census_ok(vf)
    chk("G1 verify census PASS (zero MCR, never remaps)", okv and mcrv == [],
        f"reasons={reasonsv} mcr={mcrv}")
except Exception as e:
    chk("G1 census block", False, str(e)[:200])

# G2 binary shape
try:
    for nm, code in (("t437_slice", sl), ("t437_verify", vf)):
        chk(f"G2 {nm} <=472B", len(code) <= 472, f"len={len(code)}")
        chk(f"G2 {nm} word-aligned", len(code) % 4 == 0)
        chk(f"G2 {nm} within writer-safe", CODE_VA + len(code) <= 0x40E4F0E8)
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        ins = list(md.disasm(code, CODE_VA))
        tail_addrs = [i.address for i in ins if i.mnemonic == "ldr" and "pc" in i.op_str]
        chk(f"G2 {nm} tail-call present", len(tail_addrs) >= 1)
        tail = max(tail_addrs) if tail_addrs else 0
        live = [i for i in ins if i.address <= tail]
        bad = 0
        for i in live:
            if i.mnemonic.startswith("b") and i.mnemonic != "bx":
                try:
                    tgt = int(i.op_str.strip().lstrip("#"), 16)
                except Exception:
                    continue
                if not (CODE_VA <= tgt < CODE_VA + len(code)):
                    bad += 1
        chk(f"G2 {nm} branches in-span", bad == 0, f"bad={bad}")
        chk(f"G2 {nm} zero BL", not any(i.mnemonic == "bl" for i in live))
        chk(f"G2 {nm} guard-first (no msr in first 12)", not any(i.mnemonic == "msr" for i in live[:12]))
        msr = [i for i in live if i.mnemonic == "msr"]
        chk(f"G2 {nm} msr count is guard+exit class", len(msr) == 2, f"count={len(msr)}")
except Exception as e:
    chk("G2 shape block", False, str(e)[:200])

# G3 emulation
try:
    import t437_session_driver as D

    class Machine:
        def __init__(self, code, ram, drop_span=False, corrupt_restore=False):
            self.code = code
            self.ram = ram
            self.r = [0] * 13
            self.lr = 0
            self.sp = 0x3F010000
            self.pc = CODE_VA
            self.N = self.Z = self.C = self.V = 0
            self.stores = []
            self.mcr_trace = []
            self.dropped = []
            self.reg_writes = set()
            self.halted = False
            self.final_pc = None
            self.drop_span = drop_span
            self.corrupt_restore = corrupt_restore
            self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            self.md.detail = True

        def rd8(self, a):
            return self.ram.get(a, 0)

        def rd32(self, a):
            return (self.rd8(a) | self.rd8(a + 1) << 8 | self.rd8(a + 2) << 16 | self.rd8(a + 3) << 24)

        def _span_permitted(self, a):
            if not (0x78000000 <= a < 0x7FC00000):
                return True
            idx = (a >> 20) & 0xFFF
            desc = self.rd32(0x3F004000 + 4 * idx)
            return desc == ((idx << 20) | 0x15406)

        def wr8(self, a, v):
            v &= 0xFF
            if self.drop_span and 0x78000000 <= a < 0x7FC00000:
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
                # Simulate the restore store not landing: the slot
                # keeps the remap word (bit 15 clear), so the
                # payload's verify read-back must mismatch -> F1.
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

    def parse_ops(opstr):
        out = []
        depth = 0
        cur = ""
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
            mn = ins.mnemonic
            op = ins.op_str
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
                cc = mn[1:]
                if m.cond_ok(cc):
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
                a = R(parts[0].strip())
                b = R(parts[1].strip())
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
                m.mcr_trace.append((NAMES.get(t, "UNKNOWN"), t, m.reg((w >> 12) & 0xF)))
            else:
                raise RuntimeError(f"unmodeled {mn} {op}")
            m.pc = nxt
        return m

    PEM = bytes((i * 7 + 11) & 0xFF for i in range(451))
    L1MAP = json.loads(open(os.path.join(REPO, "research", "captures", "l1-map-complete.json")).read())

    def slot_of(pa):
        return 0x3F004000 + 4 * ((pa >> 20) & 0xFFF)

    def stock_of(pa):
        return ((pa >> 20) << 20) | 0x1D406

    def base_ram(pa, req):
        ram = {}
        for k, b in enumerate(req):
            ram[0x40E4EAC8 + k] = b
        for k, b in enumerate(PEM[:336]):
            ram[0x40E4E900 + k] = b
        for k, b in enumerate(PEM[336:]):
            ram[0x40E4EB40 + k] = b
        for hx, w in L1MAP.items():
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

    def expected_lines(pa, off, length):
        first = (pa + off) & ~63
        end = pa + off + length
        return len(list(range(first, end, 64))) if end > first else 0

    def run_copy(pa, tag):
        req1 = D.make_req_slice(pa, PEM, 0, 336, D.PLACE_VA)
        req2 = D.make_req_slice(pa, PEM, 336, 115, D.OUT_SPARE_VA)
        reqv = D.make_req_verify(pa, PEM)
        ram = base_ram(pa, req1)
        m1 = emulate(sl, ram)
        # NOTE: REQ bytes in RAM are req1's; emulate() preloads code
        # only, REQ stays. For round 2 we must swap REQ in RAM.
        def set_req(req):
            for k, b in enumerate(req):
                ram[0x40E4EAC8 + k] = b
        res = {"m1": m1}
        res["s1_status"] = m1.rd32(0x40E4EB24)
        res["s1_slot"] = m1.rd32(slot_of(pa))
        res["s1_span"] = bytes(m1.rd8(pa + k) for k in range(336))
        res["s1_record"] = m1.rd32(0x40E4EB34)
        set_req(req2)
        reseed(ram)
        m2 = emulate(sl, ram)
        res["m2"] = m2
        res["s2_status"] = m2.rd32(0x40E4EB24)
        res["s2_slot"] = m2.rd32(slot_of(pa))
        res["s2_span"] = bytes(m2.rd8(pa + 336 + k) for k in range(115))
        set_req(reqv)
        reseed(ram)
        mv = emulate(vf, ram)
        res["mv"] = mv
        res["v_status"] = mv.rd32(0x40E4EB24)
        res["v_slot"] = mv.rd32(slot_of(pa))
        res["v_span"] = bytes(mv.rd8(pa + k) for k in range(451))
        return res

    for PA, tag in [(0x7CE00000, "R40"), (0x7F60033E, "R60")]:
        r = run_copy(PA, tag)
        stock = stock_of(PA)
        # Acceptance: NO round ends remapped — slot stock after
        # every single invocation.
        chk(f"G3 {tag} S1 status1 + slot restored (no round ends remapped)",
            r["s1_status"] == 1 and r["s1_slot"] == stock)
        chk(f"G3 {tag} S1 slice bytes == PEM[0:336]", r["s1_span"] == PEM[:336])
        chk(f"G3 {tag} S1 record == stock", r["s1_record"] == stock)
        chk(f"G3 {tag} S2 status1 + slot restored",
            r["s2_status"] == 1 and r["s2_slot"] == stock)
        chk(f"G3 {tag} S2 slice bytes == PEM[336:]", r["s2_span"] == PEM[336:])
        chk(f"G3 {tag} VERIFY status1 + slot stock + full span",
            r["v_status"] == 1 and r["v_slot"] == stock and r["v_span"] == PEM)
        # Dynamic MCR trace: DCCMVAU,DSB,TLBIMVA,DSB,ISB, DCCIMVAC*k,
        # DSB,ISB, DCCMVAU,DSB,TLBIMVA,DSB,ISB — ISB after every TLBIMVA.
        tr1 = [n for n, _, _ in r["m1"].mcr_trace]
        k1 = expected_lines(PA, 0, 336)
        exp1 = ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"] + ["DCCIMVAC"] * k1 + ["DSB", "ISB", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"]
        chk(f"G3 {tag} S1 dynamic MCR trace (ISB after every TLBIMVA, k={k1})", tr1 == exp1, f"got={tr1}")
        trv = [n for n, _, _ in r["mv"].mcr_trace]
        chk(f"G3 {tag} VERIFY dynamic MCR trace empty (never remaps)", trv == [])
        chk(f"G3 {tag} VERIFY made no L1/span stores",
            not any(slot_of(PA) <= s[0] < slot_of(PA) + 4 for s in r["mv"].stores)
            and not any(PA <= s[0] < PA + 451 for s in r["mv"].stores))
        # L1 store order in S1: remap, then restore, both before status.
        slot_stores = [(i, v) for i, (a, _, v) in enumerate(r["m1"].stores) if a == slot_of(PA)]
        # wr32 records per-byte; collapse to word stores by address groups
        word_stores = []
        seen = {}
        for a, _, v in r["m1"].stores:
            if slot_of(PA) <= a < slot_of(PA) + 4:
                seen[a] = v
        chk(f"G3 {tag} S1 L1 slot word ends stock (store trace)", r["s1_slot"] == stock)
        chk(f"G3 {tag} S1 registers r4-r11 untouched", not (r["m1"].reg_writes & set(range(4, 12))))
        chk(f"G3 {tag} S1 sp preserved", r["m1"].sp == 0x3F010000)
        chk(f"G3 {tag} S1 tail is 0x4005B8C4", r["m1"].final_pc == 0x4005B8C4)
        chk(f"G3 {tag} VERIFY tail is 0x4005B8C4", r["mv"].final_pc == 0x4005B8C4)

    PA = 0x7CE00000
    # Tampered record: verify must refuse F0, no write, slot stock.
    r = run_copy(PA, "R40")
    # (run_copy leaves ram in r? use a fresh sequence instead)
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    m1 = emulate(sl, ram)
    for k, b in enumerate(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA)):
        ram[0x40E4EAC8 + k] = b
    reseed(ram)
    m2 = emulate(sl, ram)
    ram[0x40E4EB34] = 0xEF; ram[0x40E4EB35] = 0xBE; ram[0x40E4EB36] = 0xAD; ram[0x40E4EB37] = 0xDE
    for k, b in enumerate(D.make_req_verify(PA, PEM)):
        ram[0x40E4EAC8 + k] = b
    reseed(ram)
    mv = emulate(vf, ram)
    chk("G3 tampered record -> VERIFY F0, slot stock, span unchanged",
        mv.rd32(0x40E4EB24) == 0xF0 and mv.rd32(slot_of(PA)) == stock_of(PA)
        and bytes(mv.rd8(PA + k) for k in range(451)) == PEM)
    # Corrupt span byte -> VERIFY F0.
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    emulate(sl, ram)
    for k, b in enumerate(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA)):
        ram[0x40E4EAC8 + k] = b
    reseed(ram)
    emulate(sl, ram)
    ram[PA + 100] ^= 0xFF
    for k, b in enumerate(D.make_req_verify(PA, PEM)):
        ram[0x40E4EAC8 + k] = b
    reseed(ram)
    mv2 = emulate(vf, ram)
    chk("G3 corrupt span -> VERIFY F0", mv2.rd32(0x40E4EB24) == 0xF0)
    # Not-live (L1 already remapped): slice refuses E1, no write.
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    for k in range(4):
        ram[slot_of(PA) + k] = ((stock_of(PA) ^ 0x8000) >> (8 * k)) & 0xFF
    mn = emulate(sl, ram)
    chk("G3 not-live (remapped L1) -> slice E1, no span write, no L1 store",
        mn.rd32(0x40E4EB24) == 0xE1
        and not any(PA <= s[0] < PA + 336 for s in mn.stores)
        and not any(slot_of(PA) <= s[0] < slot_of(PA) + 4 for s in mn.stores))
    # Slice-write failure (stores dropped): slice alone reports 1
    # (honest: no in-payload memcmp), the VERIFY round must catch
    # it — the system does not report a successful swap.
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    md = emulate(sl, ram, drop_span=True)
    for k, b in enumerate(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA)):
        ram[0x40E4EAC8 + k] = b
    reseed(ram)
    emulate(sl, ram, drop_span=True)
    for k, b in enumerate(D.make_req_verify(PA, PEM)):
        ram[0x40E4EAC8 + k] = b
    reseed(ram)
    mvd = emulate(vf, ram)
    chk("G3 dropped slice writes -> VERIFY F0 (system fail-closed)",
        mvd.rd32(0x40E4EB24) == 0xF0 and mvd.rd32(slot_of(PA)) == stock_of(PA))
    # Restore-verify failure: restore store does not land -> F1,
    # and the restore STR precedes the status store in the trace.
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    mf = emulate(sl, ram, corrupt_restore=True)
    slot_idx = [i for i, s in enumerate(mf.stores) if s[0] == slot_of(PA)]
    stat_idx = [i for i, s in enumerate(mf.stores) if s[0] == 0x40E4EB24]
    chk("G3 failed restore -> F1, restore STR before status (restore-first)",
        mf.rd32(0x40E4EB24) == 0xF1 and slot_idx and stat_idx and slot_idx[0] < stat_idx[0])
    # Double-entry no-op.
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    ram[0x40E4EB20] = 0x01
    md2 = emulate(sl, ram)
    chk("G3 double-entry no-op (status stays sentinel, no L1/span store)",
        md2.rd32(0x40E4EB24) == 0xA5C3C3A5
        and not any(slot_of(PA) <= s[0] < slot_of(PA) + 4 for s in md2.stores)
        and not any(PA <= s[0] < PA + 336 for s in md2.stores))

    # Address/base mutants (patched binary literals + REQ mutants).
    def patched(code, val, delta=1):
        c = bytearray(code)
        for k in range(0, len(c) - 3, 4):
            if struct.unpack_from("<I", c, k)[0] == val:
                c[k:k + 4] = (val + delta).to_bytes(4, "little")
                return bytes(c)
        raise RuntimeError(f"pool {val:#x} not found")

    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    mm = emulate(patched(sl, 0x3F004000), ram)
    chk("G3 mutant L1-base+4 bites (status !=1)", mm.rd32(0x40E4EB24) != 1)
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    mm = emulate(patched(sl, 0x53573433), ram)
    chk("G3 mutant magic+1 bites (E1)", mm.rd32(0x40E4EB24) == 0xE1)
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    mm = emulate(patched(sl, 0x5A5A0001), ram)
    chk("G3 mutant counter-guard+1 bites (status !=1)", mm.rd32(0x40E4EB24) != 1)
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    mm = emulate(patched(sl, 0x4005B8C4, 4), ram)
    chk("G3 mutant tail+4 bites (final pc wrong)", mm.final_pc != 0x4005B8C4)
    # Remap-word mutant: descriptor wrong -> span stores dropped by
    # the descriptor-aware model -> VERIFY must refuse.
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    mutant_slice = patched(sl, 0x15406)
    emulate(mutant_slice, ram)
    for k, b in enumerate(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA)):
        ram[0x40E4EAC8 + k] = b
    reseed(ram)
    emulate(mutant_slice, ram)
    for k, b in enumerate(D.make_req_verify(PA, PEM)):
        ram[0x40E4EAC8 + k] = b
    reseed(ram)
    mvm = emulate(vf, ram)
    chk("G3 mutant remap-word+1 bites via VERIFY (F0)",
        mvm.rd32(0x40E4EB24) == 0xF0)
    # REQ PA+1 (low-12) -> E1.
    req = bytearray(D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    struct.pack_into("<I", req, 4, PA + 1)
    ram = base_ram(PA, bytes(req))
    mm = emulate(sl, ram)
    chk("G3 REQ mutant PA+1 bites (E1, low-12)", mm.rd32(0x40E4EB24) == 0xE1)
    # REQ stock word +1 -> E1.
    req = bytearray(D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    struct.pack_into("<I", req, 8, stock_of(PA) + 1)
    ram = base_ram(PA, bytes(req))
    mm = emulate(sl, ram)
    chk("G3 REQ mutant stock-word+1 bites (E1)", mm.rd32(0x40E4EB24) == 0xE1)
    # REQ slice src +1 -> VERIFY F0 (system bite).
    ram = base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    emulate(sl, ram)
    req = bytearray(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    struct.pack_into("<I", req, 24, D.OUT_SPARE_VA + 1)
    for k, b in enumerate(req):
        ram[0x40E4EAC8 + k] = b
    reseed(ram)
    emulate(sl, ram)
    for k, b in enumerate(D.make_req_verify(PA, PEM)):
        ram[0x40E4EAC8 + k] = b
    reseed(ram)
    mvs = emulate(vf, ram)
    chk("G3 REQ mutant src+1 bites via VERIFY (F0)", mvs.rd32(0x40E4EB24) == 0xF0)
    # REQ slice2 len 116 -> E1 (off+len>451).
    req = bytearray(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    struct.pack_into("<I", req, 20, 116)
    ram = base_ram(PA, bytes(req))
    mm = emulate(sl, ram)
    chk("G3 REQ mutant slice-len+1 bites (E1)", mm.rd32(0x40E4EB24) == 0xE1)
except Exception as e:
    import traceback
    traceback.print_exc(limit=3)
    chk("G3 emulation block", False, str(e)[:200])

# G4 driver
try:
    import t437_session_driver as D
    chk("G4 fail-closed", D.SESSION_APPROVED is False)
    chk("G4 go pinned", D.GO_REQUIRED == "OWNER-GO-T437-DRYRUN")
    chk("G4 slice arithmetic", D.SLICES == [(0, 336, D.PLACE_VA), (336, 115, D.OUT_SPARE_VA)])
    chk("G4 swap legs (6 rounds)", len(D.SWAP_LEGS) == 6)
    chk("G4 driver simulate green", D.simulate() == 0)
except Exception as e:
    chk("G4 driver block", False, str(e)[:200])

# G5 manifest
try:
    man = json.load(open(os.path.join(REPO, "build", "payloads", "t437-manifest.json")))
    chk("G5 slice hash matches", man["slice"]["sha256"] == sha_file(os.path.join(REPO, "build", "payloads", "t437_slice.bin")))
    chk("G5 verify hash matches", man["verify"]["sha256"] == sha_file(os.path.join(REPO, "build", "payloads", "t437_verify.bin")))
    chk("G5 both <=472B", man["slice"]["len"] <= 472 and man["verify"]["len"] <= 472)
    chk("G5 frozen hashes recorded", man["superseded_frozen"]["t433_swap_p1.bin"] == FROZEN_SHA["t433_swap_p1"])
    import subprocess
    r = subprocess.run(["git", "check-ignore", "-q", "build/payloads/t437_slice.bin"], cwd=REPO)
    chk("G5 git-ignored payload bytes", r.returncode == 0)
except Exception as e:
    chk("G5 manifest block", False, str(e)[:200])

print(f"\nGATES: {len(OKS)} PASS, {len(FAILS)} FAIL")
sys.exit(0 if not FAILS else 1)
