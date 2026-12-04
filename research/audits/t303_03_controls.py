#!/usr/bin/env python3
"""T-303 step 3: planted controls.
  gen <dir>      write <dir>/control.bin (synthetic A32 words, one per 4 bytes, base 0x40000000) and control.sha256
  run <dir>      needs <dir>/control-ghidra.txt (t303_Sweep pseudo output on control.bin); decodes with xhalf.Slice,
                 Capstone and the independent spec reference (written from the encoding diagrams, NOT from xhalf);
                 prints per-class agreement and then runs the comparator-bite mutation controls (in memory)."""
import hashlib, os, sys, struct, itertools, collections, re, json
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
from t303_norm import norm, dec_class, xh_class, CONDS
BASE = 0x40000000

def gen_words():
    W = []
    imms = [0, 1, 0x7ffffe, 0x7fffff, 0x800000, 0x800001, 0xffffff, 0x123456, 0xabcdef]
    for cond in range(15):                                        # B / BL, every cond except 1111
        for L in (0, 1):
            for i in imms: W.append((cond << 28) | (5 << 25) | (L << 24) | i)
    for H in (0, 1):                                              # BLX (immediate), cond 1111, both H
        for i in imms: W.append((0xF << 28) | (5 << 25) | (H << 24) | i)
    for rt in (0, 3, 13, 14, 15):                                 # LDR literal, P=1 W=0, both U
        for cond in (0, 1, 14):
            for U in (0, 1):
                for imm in (0, 1, 4, 0x7ff, 0x800, 0xfff):
                    W.append((cond << 28) | 0x051F0000 | (U << 23) | (rt << 12) | imm)
    var = {"P0_U0": 0xE41F3008, "P0_U1": 0xE49F3008, "P0_W1_U0(LDRT)": 0xE43F3008, "P0_W1_U1(LDRT)": 0xE4BF3008,
           "P1_W1_U0": 0xE53F3008, "P1_W1_U1": 0xE5BF3008, "LDRB_P1_U1": 0xE5DF3008, "I1_regoffset": 0xE79F3008,
           "STR_L0_P1_U1": 0xE58F3008, "Rn_r14": 0xE59E3008, "Rn_r13": 0xE59D3008, "cond1111_PLD-literal": 0xF59F3008,
           "cond1111_PLD-literal_U0": 0xF51F3008}
    W += list(var.values())
    for op in range(16):                                          # bits 23:20 sweep under 0011xxxx, cond AL
        W.append(0xE3000000 | (op << 20) | (0xA << 16) | (5 << 12) | 0x123)
    for cond in range(16):                                        # MOVW/MOVT all conds incl 1111
        for kind in (0x30, 0x34):
            for rd in (0, 12, 13, 15):
                for imm16 in (0, 0xffff, 0x1234, 0x8000):
                    W.append((cond << 28) | (kind << 20) | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xfff))
    return sorted(set(W), key=W.index)

def spec_ref(w, va):
    """Independent reference decode of xhalf's four classes from the DDI0406C diagrams (A8.8.18 B, A8.8.25 BL/BLX imm,
    A8.8.62 LDR literal, A8.8.102 MOV imm A2 = MOVW, A8.8.106 MOVT). Returns the same tuple shape as t303_norm.dec_class."""
    cond = w >> 28
    def sx(v, b): return v - (1 << b) if v >> (b - 1) else v
    if (w >> 25) & 7 == 5:
        off = sx((w & 0xFFFFFF) << 2, 26)
        if cond == 15: return ("blx_imm", 15, (va + 8 + off + (((w >> 24) & 1) << 1)) & 0xFFFFFFFF)
        return ("bl" if (w >> 24) & 1 else "b", cond, (va + 8 + off) & 0xFFFFFFFF)
    # LDR literal: cond 010 P=1 U 0 W=0 L=1 1111 Rt imm12
    if cond != 15 and ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) == 1 and ((w >> 22) & 1) == 0 \
            and ((w >> 21) & 1) == 0 and ((w >> 20) & 1) == 1 and ((w >> 16) & 15) == 15:
        imm = w & 0xFFF; U = (w >> 23) & 1
        return ("ldr_literal", cond, (w >> 12) & 15, (va + 8 + (imm if U else -imm)) & 0xFFFFFFFF)
    if cond != 15 and (w >> 24) & 15 == 3 and (w >> 20) & 15 in (0, 4):
        return ("movw" if (w >> 20) & 15 == 0 else "movt", cond, (w >> 12) & 15, ((w >> 16) & 15) << 12 | (w & 0xFFF))
    return None

def decode_all(d):
    import capstone, xhalf
    data = open(os.path.join(d, "control.bin"), "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    assert sha == open(os.path.join(d, "control.sha256")).read().strip(), "control.bin hash drift"
    sl = xhalf.Slice(os.path.join(d, "control.bin"), expected_sha256=sha, expected_size=len(data), va_base=BASE, name="ctl").verify()
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    gh = [ln.rstrip("\n").split("|", 2) for ln in open(os.path.join(d, "control-ghidra.txt"))]
    rows = []
    for i in range(len(data) // 4):
        va = BASE + 4 * i; w = struct.unpack_from("<I", data, 4 * i)[0]
        assert int(gh[i][0], 16) == va and int(gh[i][1], 16) == w
        r = list(md.disasm_lite(data[4 * i:4 * i + 4], va))
        ct = ("%s %s" % (r[0][2], r[0][3])).strip() if r else "<undefined>"
        dw = sl.decode_word(va)
        from t303_01_dump import xh_fields
        rows.append((va, w, xh_fields(dw), ct, gh[i][2]))
    return rows

if __name__ == "__main__":
    cmd, d = sys.argv[1], sys.argv[2]
    if cmd == "gen":
        os.makedirs(d, exist_ok=True)
        W = gen_words()
        b = b"".join(struct.pack("<I", w) for w in W)
        open(os.path.join(d, "control.bin"), "wb").write(b)
        open(os.path.join(d, "control.sha256"), "w").write(hashlib.sha256(b).hexdigest() + "\n")
        print("control words:", len(W), "sha256", hashlib.sha256(b).hexdigest())

def run(d):
    from t303_02_xclass import xclass_compare
    rows = decode_all(d)
    print("synthetic words:", len(rows))
    # ---- (1) per-word four-way table: spec reference vs xhalf vs Capstone vs Ghidra
    dis = []; tally = collections.Counter()
    for va, w, xt, ct, gt in rows:
        ref = spec_ref(w, va); xc = xh_class(xt)
        cc = None if ct == "<undefined>" else dec_class(ct, va)
        gc = None if gt == "<undefined>" else dec_class(gt, va)
        k = ref[0] if ref else "none"
        for nm, v in (("xhalf", xc), ("capstone", cc), ("ghidra", gc)):
            tally[(k, nm, "agree" if v == ref else "DIFF")] += 1
            if v != ref: dis.append((nm, "%08x" % w, ref, v, ct if nm == "capstone" else gt if nm == "ghidra" else xt))
    print("per-class agreement with the spec reference (class = reference class, 'none' = reference says not-xhalf-class):")
    for k in sorted(set(x[0] for x in tally)):
        print("  %-12s" % k, {nm: "%d/%d" % (tally[(k, nm, 'agree')], tally[(k, nm, 'agree')] + tally[(k, nm, 'DIFF')]) for nm in ("xhalf", "capstone", "ghidra")})
    print("disagreements vs spec reference:", len(dis))
    for x in dis[:40]: print("  ", x)
    # ---- (2) comparator-bite mutation controls on the synthetic stream
    base = list(rows)
    n0, _, cnt0, _ = xclass_compare(base)
    def flagged(c): return sum(v for k, v in c.items() if k[1] != "agree")
    print("baseline flagged (xhalf vs Capstone/Ghidra on synthetic):", flagged(cnt0))
    def mut_xh(f):  # f: fields-string -> fields-string
        def g(r):
            va, w, xt, ct, gt = r; return (va, w, f(xt), ct, gt)
        return g
    def setf(xt, key, fn):
        p = xt.split("|")
        for i, x in enumerate(p):
            if x.startswith(key + "="): p[i] = "%s=%x" % (key, fn(int(x.split("=")[1], 16)))
        return "|".join(p)
    def xh_muts():
        return {"target+4": lambda xt: setf(xt, "target", lambda v: v + 4) if "target=" in xt else xt,
                "cond^1": lambda xt: setf(xt, "cond", lambda v: v ^ 1) if "cond=" in xt else xt,
                "rt+1": lambda xt: setf(xt, "rt", lambda v: (v + 1) & 15) if "rt=" in xt else xt,
                "pool+4": lambda xt: setf(xt, "pool", lambda v: v + 4) if "pool=" in xt else xt,
                "rd+1": lambda xt: setf(xt, "rd", lambda v: (v + 1) & 15) if "rd=" in xt else xt,
                "imm16^1": lambda xt: setf(xt, "imm16", lambda v: v ^ 1) if "imm16=" in xt else xt,
                "kind-swap": lambda xt: (xt.replace("movw", "TMP").replace("movt", "movw").replace("TMP", "movt") if xt.startswith("mov") else
                                         ("bl|" + xt[2:] if xt.startswith("b|") else ("b|" + xt[3:] if xt.startswith("bl|") else xt))),
                "drop-class": lambda xt: "unknown"}
    out = {}
    for name, f in xh_muts().items():
        rr = [mut_xh(f)(r) for r in base]
        changed = sum(1 for a, b in zip(base, rr) if a[2] != b[2])
        _, _, c, _ = xclass_compare(rr)
        out[("xhalf", name)] = (changed, flagged(c) - flagged(cnt0))
    def dec_muts():
        def tgtp(t):
            m = re.search(r"0x[0-9a-f]+", t)
            return t[:m.start()] + hex(int(m.group(0), 16) + 4) + t[m.end():] if m else t
        def regp(t):
            m = re.search(r"\br(\d+)\b", t)
            return t[:m.start()] + "r%d" % ((int(m.group(1)) + 1) % 13) + t[m.end():] if m else t
        def condp(t):
            m = re.match(r"^(bl|b|ldr|movw|movt)(eq|ne|hs|cs|lo|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?(?=[ ])", t)
            if not m: return t
            return m.group(1) + ("ne" if m.group(2) in (None, "eq") else "eq") + t[m.end():]
        def kindp(t):
            return re.sub(r"^bl(?=[ a-z])" , "b", t) if re.match(r"^bl[ ]|^bl(eq|ne|hs|cs|lo|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le) ", t) else \
                   re.sub(r"^movw", "movt", t) if t.startswith("movw") else re.sub(r"^movt", "movw", t) if t.startswith("movt") else \
                   re.sub(r"^b(?!l)", "bl", t) if re.match(r"^b(eq|ne|hs|cs|lo|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)? ", t) else t
        return {"target/imm+4": tgtp, "first-reg+1": regp, "cond-flip": condp, "kind-swap": kindp, "to-undefined": lambda t: "<undefined>"}
    for D, idx in (("capstone", 3), ("ghidra", 4)):
        for name, f in dec_muts().items():
            rr = []; changed = 0
            for r in base:
                t = r[idx]
                xc = xh_class(r[2])
                nt = f(t) if (xc is not None and t != "<undefined>") else t       # mutate only words xhalf claims
                changed += (nt != t)
                rr.append(r[:idx] + (nt,) + r[idx + 1:])
            _, _, c, _ = xclass_compare(rr)
            out[(D, name)] = (changed, flagged(c) - flagged(cnt0))
    # reverse direction: decoder says class, xhalf says nothing
    for D, idx in (("capstone", 3), ("ghidra", 4)):
        rr = []; changed = 0
        for r in base:
            if xh_class(r[2]) is None and r[idx] != "<undefined>" and changed < 50:
                nt = "b #0x40000000" if D == "capstone" else "b 0x40000000"
                rr.append(r[:idx] + (nt,) + r[idx + 1:]); changed += 1
            else: rr.append(r)
        _, _, c, _ = xclass_compare(rr)
        out[(D, "decoder-claims-class-xhalf-silent")] = (changed, flagged(c) - flagged(cnt0))
    for k, (ch, fl) in out.items():
        print("MUTATION %-9s %-34s rows changed %4d  new flags %4d  %s" % (k[0], k[1], ch, fl, "BITES" if ch and fl >= ch else ("n/a" if not ch else "MISS")))
    bad = [k for k, (ch, fl) in out.items() if ch and fl < ch]
    print("mutation controls that failed to bite:", bad)
    if bad: sys.exit(1)

if __name__ == "__main__" and sys.argv[1] == "run":
    run(sys.argv[2])
