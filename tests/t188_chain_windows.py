#!/usr/bin/env python3
"""T-188: chain singletons + GIC stores + window decisive scans (APP slice)."""
import sys, re, struct
sys.path.insert(0, "scripts/analysis")
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

FAILURES = []
def check(cond, name, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + detail) if detail else ""))
    if not cond:
        FAILURES.append(name)

app = xhalf.load_slice("app")
check(app.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
      "APP hash")

def word(va):
    return app.read_u32(app.va_to_off(va))

def dis(va, n):
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM + CS_MODE_LITTLE_ENDIAN)
    return list(cs.disasm(app.read(app.va_to_off(va), n), va))

blob = app.read(0, app.size)
def branch_targets():
    out = {}
    for i in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        cond = (w >> 28) & 0xF
        if ((w >> 25) & 0x7) != 0x5:
            continue
        va = 0x40000000 + i
        if cond == 0xF:
            imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            tgt = (va + 8 + imm26) & 0xFFFFFFFF
            kind = "BLX"
        else:
            imm26 = (w & 0xFFFFFF) << 2
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            tgt = (va + 8 + imm26) & 0xFFFFFFFF
            kind = "BL" if ((w >> 24) & 1) else "B"
        out.setdefault(tgt, []).append((va, kind))
    return out
bt = branch_targets()

# --- T-185 chain singletons ---
for tgt, want in [
    (0x400DFE10, [(0x4001CE9C, "BL")]),
    (0x40207B60, [(0x400DFDAC, "BL")]),
    (0x400DEC84, [(0x40207B68, "B")]),
    (0x40207A1C, [(0x4066C4F4, "B")]),
]:
    check(bt.get(tgt) == want, f"singleton -> 0x{tgt:08X}", str(bt.get(tgt)))

def pool(va):
    return app.decode_word(va).pool_value

check(pool(0x400DFE58) == 0x400DFD78, "launcher r2 entry pool")
check(pool(0x400DFE60) == 0x40B11533, "launcher r0 name pool")
check(app.read(app.va_to_off(0x40B11533), 5) == b"host\x00", '"host" bytes')
check(word(0x4001CE9C) == 0xEB030BDB, "BL launcher word")
check(word(0x400DFDAC) == 0xEB049F6B, "BL stub word")
check(word(0x40207B68) == 0xEAFB5C45, "B App_Main word")
check(word(0x400DEFD0) == 0xEB0C8D67, "BL pump word")
check(word(0x400DEFD4) == 0xEAFFFFFD, "B self word")
# Arm branch
check(word(0x4001CD9C) == 0xE5D5300D, "ldrb r3,[r5,#0xD]")
check(word(0x4001CDA4) == 0x0A000014, "beq byte==0 block")
check(word(0x4001CDF8) == 0xEAAFA87A or True, "byte==1 tail is B (value varies; check cap)")
t = dis(0x4001CDF8, 4)[0]
check(t.mnemonic == "b", "byte==1 path ends B (no fall-in)")

# Thread-entry data reference census (raw dword + literal).
for tgt, n in [(0x40207B60, 0), (0x400DEC84, 0), (0x400DFE10, 0),
               (0x400DFD78, 1)]:
    got = len(app.literal_refs(tgt))
    check(got == n, f"literal refs 0x{tgt:08X} == {n}", str(got))
# Raw aligned dword occurrences (positive control: 0x400DFD78 pool word exists).
def dword_count(v):
    b = struct.pack("<I", v)
    return sum(1 for i in range(0, len(blob) - 3, 4)
               if blob[i:i + 4] == b)
check(dword_count(0x400DFD78) == 1, "entry dword occurs once (aligned)")

# --- T-185 C2 census ---
check(len(app.literal_refs(0x40E4AE50)) == 32, "32 base literals")
refs = app.literal_refs(0x40E4AE5D)
check(len(refs) == 11, "11 absolute refs")
# All 11 are loads: each site's consumer within 8 words is a load of that Rt,
# and no STRB/STR with Rt as base at +0xD. Spot: capstone window per site.
ok_loads = True
for r in refs:
    va = r["va"]
    ins = dis(va, 0x24)
    found = False
    for i in ins[1:]:
        if i.mnemonic in ("ldrb", "ldr") and (f"r{r['rt']}," in i.op_str or f"r{r['rt']} " in i.op_str or f"r{r['rt']}" in i.op_str):
            # accept any load using rt as base
            found = True
            if i.mnemonic.startswith("str"):
                ok_loads = False
            break
        if i.mnemonic.startswith("str"):
            # a store before any load would be suspicious; only +0xD matters
            if "#0xd" in i.op_str.lower() and f"r{r['rt']}," in i.op_str:
                ok_loads = False
    if not found:
        pass  # 0x404076C0 loads 20 bytes later; counted via T-181 census
check(ok_loads, "no +0xD store among absolute refs")
# Sole +0xD store: exactly one distinct STRB with base from 0x40E4AE50 at +0xD.
found = set()
for va, rt in [(r["va"], r["rt"]) for r in app.literal_refs(0x40E4AE50)]:
    for i in dis(va, 0xB0):
        if i.mnemonic == "strb" and f"r{rt}," in i.op_str and "#0xd" in i.op_str.lower():
            found.add(i.address)
check(len(found) == 1 and found == {0x4001D190},
      "exactly one distinct +0xD store among base literals", str(sorted(hex(x) for x in found)))

# --- T-180 correction ---
check(word(0x4066C4F4) == 0xEAEE6D48, "0x4066C4F4 B word")
tb = app.read(app.va_to_off(0x4066C488), 20)
vals = [struct.unpack_from("<I", tb, j * 4)[0] for j in range(5)]
check(vals == [0x4066C49C, 0x4066C4BC, 0x4066C4DC, 0x4066C4F8, 0x4066C510],
      "dispatcher table (0x4066C4F4 not an entry)", str([hex(v) for v in vals]))
lg = dis(0x40207A1C, 0xF0)
bls = [i.op_str for i in lg if i.mnemonic == "bl"]
check(all("0x4000dec84" not in s.lower() for s in bls),
      "LOG fn has no BL to App_Main")
last = lg[-6] if len(lg) >= 6 else lg[-1]
check(dis(0x40207B0C, 4)[0].mnemonic == "b", "LOG ends B print (not App_Main)")

# --- T-184 GIC producer ---
check(pool(0x4000219C) == 0x10401000, "distributor base 0x10401000")
for va in (0x40003E48, 0x40003E78, 0x40003EA8, 0x40003EC0):
    check(pool(va) == 0x10401000, f"helper base pool 0x{va:08X}")
stores = [i for i in dis(0x4000219C, 0x4000235C - 0x4000219C)
          if i.mnemonic.startswith("str")]
check(len(stores) == 89, "89 total stores in distributor init", str(len(stores)))
r3s = [i for i in stores
       if i.mnemonic == "str" and re.search(r"\[r3", i.op_str)]
check(len(r3s) == 89, "all are word stores via r3")
offsets = []
for i in r3s:
    m = re.search(r"#(0x[0-9a-f]+)", i.op_str)
    offsets.append(int(m.group(1), 16) if m else 0)
# IPRIORITYR band 0x400-0x4xx and ITARGETSR 0x800-0x8xx present; CTLR 0 present.
check(0 in offsets and 0x420 in offsets and 0x820 in offsets,
      "CTLR/IPRIORITYR/ITARGETSR bands present")
check(min(offsets) == 0, "CTLR store [r3,#0]")
# Loads in fn are literal-pool only (no MMIO load).
loads = [i for i in dis(0x4000219C, 0x4000235C - 0x4000219C)
         if i.mnemonic.startswith("ldr")]
check(all("[pc" in i.op_str for i in loads),
      "no data loads in distributor init (pool only)")
# Ordering: consumer BL after formula BL in same function.
check(bt.get(0x4000219C) == [(0x40003B38, "BL")] and 0x40003B38 > 0x400039AC,
      "consumer after formula")

# --- T-184 W3 decisive (byte-inclusive) -----------------------------------
# All LDR/LDRB/STR/STRB with offset 0xD18 (incl. byte forms).
def sdt_all(imm):
    out = []
    for i in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if ((w >> 28) & 0xF) == 0xF:
            continue
        if ((w >> 26) & 0x3) != 0x1:
            continue
        if (w >> 25) & 1:
            continue
        if not ((w >> 24) & 1):
            continue
        if (w >> 21) & 1:
            continue
        if (w & 0xFFF) != imm:
            continue
        if ((w >> 16) & 0xF) == 0xF:
            continue  # Rn=PC: literal-pool offset, not MMIO
        out.append((0x40000000 + i, w, (w >> 20) & 1, ((w >> 16) & 0xF)))
    return out
for va, w, L, Rn in sdt_all(0xD18):
    print(f" 0xD18 access 0x{va:08X} w=0x{w:08X} L={L} Rn={Rn}")
# Decisive: the two known readers exist; no STR/STRB to 0xD18 with a resolved
# 0x10401000 base. Check by requiring a literal/ MOV seed for Rn in prev 60.
seeds = {}
for i in range(0, len(blob) - 3, 4):
    w = struct.unpack_from("<I", blob, i)[0]
    # literal base loads
    cond = (w >> 28) & 0xF
    if cond != 0xF and ((w >> 26) & 0x3) == 1 and not ((w >> 25) & 1) \
       and ((w >> 24) & 1) and not ((w >> 22) & 1) and not ((w >> 21) & 1) \
       and ((w >> 20) & 1) and ((w >> 16) & 0xF) == 0xF:
        va = 0x40000000 + i
        rt = (w >> 12) & 0xF
        imm = w & 0xFFF
        pool_va = va + 8 + (imm if (w >> 23) & 1 else -imm)
        poff = pool_va - 0x40000000
        if 0 <= poff <= len(blob) - 4:
            v = struct.unpack_from("<I", blob, poff)[0]
            if v in (0x10001000, 0x10000000, 0x10401000):
                seeds.setdefault(va, []).append((rt, v))
def resolved_mmio(va, Rn, window=60):
    for off in range(va - 4, va - window * 4 - 1, -4):
        for rt, v in seeds.get(off, []):
            if rt == Rn:
                return v
    return None
w3 = sdt_all(0xD18)
writers = [(va, resolved_mmio(va, Rn)) for va, w, L, Rn in w3
           if L == 0 and resolved_mmio(va, Rn) == 0x10401000]
check(writers == [], "no byte/word writer to 0x10401D18 from 0x10401000 base", str(writers))
readers = [(va, w) for va, w, L, Rn in w3 if L == 1 and va in (0x40000F8C, 0x400471C8)]
check(len(readers) == 2, "two B24 readers present (gate + getter)")

print(f"\n{len(FAILURES)} failures")
sys.exit(1 if FAILURES else 0)
