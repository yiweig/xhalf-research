#!/usr/bin/env python3
"""Banked MSR/MRS smoke (2026-12-04): census + four-way decode comparison.

Read-only. Subcommands:
  census  <out_dir>               hash-gate both 2.00 slices, list every aligned word matching the
                                  DDI0406C banked MSR/MRS encodings, write VA lists for Ghidra and
                                  a synthetic control binary covering every (R, SYSm) encoding.
  compare <out_dir>               join the census with Ghidra / Capstone / LLVM / the ARM ARM table.

Encodings (ARM DDI0406C.d, B9.3.9 MRS (Banked register), B9.3.10 MSR (Banked register), A1):
  MSR banked: cond 00010 R 10 M1:4 1111 001 m 0000 Rn   mask 0x0FB0FEF0 value 0x0120F200
  MRS banked: cond 00010 R 00 M1:4 Rd   001 m 0000 0000 mask 0x0FB00EFF value 0x01000200
  SYSm = m:M1. Register map: B9.2.3 "Banked register encodings" (table B9-4 in some printings);
  reserved/UNPREDICTABLE SYSm values decode to None here.
"""
import hashlib, json, os, re, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
SLICES = {
    "APP": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
            "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    "UPD": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
            "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
}
BASE = 0x40000000
CONDS = ["eq","ne","hs","lo","mi","pl","vs","vc","hi","ls","ge","lt","gt","le","",None]

# B9.2.3, R == 0 (SYSm -> register); R == 1 -> SPSR_<mode>.
REG_R0 = {0:"r8_usr",1:"r9_usr",2:"r10_usr",3:"r11_usr",4:"r12_usr",5:"sp_usr",6:"lr_usr",
          8:"r8_fiq",9:"r9_fiq",10:"r10_fiq",11:"r11_fiq",12:"r12_fiq",13:"sp_fiq",14:"lr_fiq",
          16:"lr_irq",17:"sp_irq",18:"lr_svc",19:"sp_svc",20:"lr_abt",21:"sp_abt",
          22:"lr_und",23:"sp_und",28:"lr_mon",29:"sp_mon",30:"elr_hyp",31:"sp_hyp"}
REG_R1 = {14:"spsr_fiq",16:"spsr_irq",18:"spsr_svc",20:"spsr_abt",22:"spsr_und",
          28:"spsr_mon",30:"spsr_hyp"}

def is_msr_b(w): return (w & 0x0FB0FEF0) == 0x0120F200
def is_mrs_b(w): return (w & 0x0FB00EFF) == 0x01000200

def armarm(w):
    """Reference decode straight from the DDI0406C tables; None if not a defined banked form."""
    cond = CONDS[w >> 28]
    if cond is None:            # cond == 1111: unconditional space, not this instruction
        return None
    R, m, M1 = (w >> 22) & 1, (w >> 8) & 1, (w >> 16) & 0xF
    reg = (REG_R1 if R else REG_R0).get((m << 4) | M1)
    if reg is None:
        return None
    if is_msr_b(w):
        return f"msr{cond} {reg}, r{w & 0xF}"
    if is_mrs_b(w):
        return f"mrs{cond} r{(w >> 12) & 0xF}, {reg}"
    return None

def load(name):
    rel, sha = SLICES[name]
    data = open(os.path.join(ROOT, rel), "rb").read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        sys.exit(f"FAIL-CLOSED: {name} sha256 {got} != pinned {sha}")
    return data

def control_words():
    """Every (R, SYSm) for MSR and MRS, cond AL, plus the four T-015 words. Includes reserved
    SYSm values deliberately: a correct decoder must reject those (negative controls)."""
    ws = []
    for R in (0, 1):
        for sysm in range(32):
            m, M1 = sysm >> 4, sysm & 0xF
            ws.append(0xE120F200 | (R << 22) | (M1 << 16) | (m << 8) | 3)          # msr <b>, r3
            ws.append(0xE1000200 | (R << 22) | (M1 << 16) | (5 << 12) | (m << 8))  # mrs r5, <b>
    return ws

def census(out):
    os.makedirs(out, exist_ok=True)
    hits = []
    for name in SLICES:
        data = load(name)
        for off in range(0, len(data) - 3, 4):
            w = int.from_bytes(data[off:off+4], "little")
            if is_msr_b(w) or is_mrs_b(w):
                hits.append({"slice": name, "va": BASE + off, "word": w})
        with open(os.path.join(out, f"{name}.vas"), "w") as f:
            f.writelines(f"{h['va']:x}\n" for h in hits if h["slice"] == name)
    ctl = control_words()
    with open(os.path.join(out, "control.bin"), "wb") as f:
        f.write(b"".join(w.to_bytes(4, "little") for w in ctl))
    with open(os.path.join(out, "control.vas"), "w") as f:
        f.writelines(f"{BASE + 4*i:x}\n" for i in range(len(ctl)))
    json.dump(hits, open(os.path.join(out, "census.json"), "w"), indent=1)
    for name in SLICES:
        n = [h for h in hits if h["slice"] == name]
        print(f"census {name}: {len(n)} aligned words match a banked MSR/MRS encoding")

ALIAS = {"sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12", "sp": "r13", "lr": "r14", "pc": "r15"}

def norm(s):
    """Syntax-only: case/whitespace, and R5 = whole-token core-register aliases (ip==r12 etc.).
    R5 never touches banked names: 'sp_irq' is one token (the '_' is a word character)."""
    s = s.lower().replace("(ghidrascript)", "")
    s = re.sub(r"(?<![\w])(sb|sl|fp|ip|sp|lr|pc)(?![\w])", lambda m: ALIAS[m.group(1)], s)
    return s.replace(" ", "").replace("\t", "")

def selftest():
    """Planted controls for the normalizer: each pair must stay DIFFERENT after norm()."""
    must_differ = [("mrs r12, spsr_irq", "mrs ip, spsr_fiq"),   # wrong banked reg survives R5
                   ("msr sp_irq, r3", "msr r13_irq, r3"),       # R5 must not rewrite sp_irq
                   ("msr sp_irq, r3", "msr sp_irq, r2"),        # wrong Rn
                   ("mrs r14, lr_irq", "mrs r13, lr_irq"),      # wrong Rd via alias
                   ("mrseq r3, lr_irq", "mrsne r3, lr_irq")]    # wrong cond
    must_match = [("mrs r12, spsr_irq", "mrs ip, spsr_irq"), ("mrs r14, lr_irq", "mrs lr, lr_irq")]
    bad = [p for p in must_differ if norm(p[0]) == norm(p[1])] + \
          [p for p in must_match if norm(p[0]) != norm(p[1])]
    print(f"normalizer selftest: {len(must_differ)} must-differ + {len(must_match)} must-match, "
          f"{len(bad)} failures {bad}")
    if bad: sys.exit("FAIL-CLOSED: normalizer control failed")

def capstone_dec(words):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    out = []
    for w in words:
        ins = list(md.disasm(w.to_bytes(4, "little"), 0))
        out.append(f"{ins[0].mnemonic} {ins[0].op_str}" if ins else "<undefined>")
    return out

def llvm_dec(words, out, triple):
    """Assemble the words as .inst into an ELF object, then llvm-objdump it (Apple LLVM)."""
    s = os.path.join(out, f"llvm-{triple}.s"); o = s[:-2] + ".o"
    with open(s, "w") as f:
        f.write(".text\n.arm\n" + "".join(f".inst 0x{w:08x}\n" for w in words))
    subprocess.run(["xcrun", "clang", f"--target={triple}", "-c", s, "-o", o], check=True)
    txt = subprocess.run(["xcrun", "llvm-objdump", "-d", f"--triple={triple}", o],
                         check=True, capture_output=True, text=True).stdout
    res = {}
    for ln in txt.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+[0-9a-f]{8}\s+(.*)$", ln)
        if m:
            t = m.group(2).split("@")[0].strip()
            res[int(m.group(1), 16)] = "<undefined>" if t.startswith("<unknown>") else t
    return [res.get(4*i, "<missing>") for i in range(len(words))]

def ghidra_rows(path):
    rows = {}
    for ln in open(path):
        if "PW|" not in ln: continue
        _, a, w, t = ln[ln.index("PW|"):].rstrip("\n").split("|", 3)
        rows[int(a, 16)] = (int(w, 16), t.replace("(GhidraScript)", "").strip())
    return rows

def compare(out, mutate=False):
    selftest()
    hits = json.load(open(os.path.join(out, "census.json")))
    groups = {"APP": [h for h in hits if h["slice"] == "APP"],
              "UPD": [h for h in hits if h["slice"] == "UPD"]}
    ctl = control_words()
    groups["CTL"] = [{"slice": "CTL", "va": BASE + 4*i, "word": w} for i, w in enumerate(ctl)]
    summary = {}
    planted = {}
    for g, rows in groups.items():
        gh = ghidra_rows(os.path.join(out, f"ghidra-{g}.log"))
        words = [r["word"] for r in rows]
        cs = capstone_dec(words)
        lv = llvm_dec(words, out, "armv7ve-none-eabi") if words else []
        lv8 = llvm_dec(words, out, "armv8a-none-eabi") if words else []
        tally = {"ghidra_ok": 0, "capstone_ok": 0, "llvm_v7ve_ok": 0, "llvm_v8a_ok": 0, "n": 0}
        print(f"\n== {g}: {len(rows)} words")
        for r, c, l7, l8 in zip(rows, cs, lv, lv8):
            gw, gt = gh[r["va"]]
            if gw != r["word"]:
                sys.exit(f"FAIL-CLOSED: Ghidra word {gw:08x} != file word {r['word']:08x} at {r['va']:x}")
            ref = armarm(r["word"])
            if mutate and g == "CTL":
                # Planted controls, both directions, on rows whose Ghidra verdict is known:
                # (1) a reserved row (Ghidra correctly <undefined>) given a bogus decode -> must drop;
                # (2) a defined row (Ghidra <undefined>) given the correct decode -> must rise.
                if mutate == "bogus" and ref is None and not planted.get("bogus"):
                    gt = "msr r8_usr,r3"; planted["bogus"] = r["va"]
                elif mutate == "fix" and ref is not None and not planted.get("fix"):
                    gt = ref; planted["fix"] = r["va"]
            refn = norm(ref) if ref else "<undefined>"
            def ok(t): return (norm(t) if t != "<undefined>" else "<undefined>") == refn
            res = {k: ok(t) for k, t in (("ghidra", gt), ("capstone", c),
                                         ("llvm_v7ve", l7), ("llvm_v8a", l8))}
            tally["n"] += 1
            for k, v in res.items(): tally[k + "_ok"] += v
            flag = "".join("G" if not res["ghidra"] else "-" for _ in [0]) + \
                   ("C" if not res["capstone"] else "-") + \
                   ("L" if not res["llvm_v7ve"] else "-") + ("8" if not res["llvm_v8a"] else "-")
            if g != "CTL" or flag != "----":
                print(f"{r['va']:08x} {r['word']:08x} ref={ref or '<reserved/undef>':<22} "
                      f"ghidra={gt:<22} capstone={c:<22} llvm7ve={l7:<22} llvm8a={l8:<22} miss={flag}")
        summary[g] = tally
        print(f"   {g} agreement with the DDI0406C table: {tally}")
    if mutate:
        print(f"planted at: { {k: hex(v) for k, v in planted.items()} }")
    json.dump(summary, open(os.path.join(out, "summary.json" if not mutate else "summary-mut.json"), "w"), indent=1)
    return summary

if __name__ == "__main__":
    cmd, out = sys.argv[1], sys.argv[2]
    if cmd == "census": census(out)
    elif cmd == "compare": compare(out)
    elif cmd == "control-bogus": compare(out, mutate="bogus")   # Ghidra CTL tally must drop 62 -> 61
    elif cmd == "control-fix": compare(out, mutate="fix")       # Ghidra CTL tally must rise 62 -> 63
    else: sys.exit("usage: census|compare|control-bogus|control-fix <out_dir>")
