#!/usr/bin/env python3
"""T-215: independent audit of T-214 (EnablePTPAP vendor ops 0x1021..0x1027).

Run: python3 -I tests/t215-enableptpap-audit.py
Exit 2 on input-hash mismatch, 1 on any FAIL, 0 otherwise.
Own decoders (raw A32 bit fields) with a Capstone cross-check on key words.
Does not import or run any T-214 code. VA = 0x40000000 + file offset (PROVISIONAL).
"""
import hashlib, os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000

with open(PATH, "rb") as f:
    D = f.read()
if hashlib.sha256(D).hexdigest() != SHA:
    print("HASH MISMATCH"); sys.exit(2)
END = BASE + len(D)
NW = len(D) // 4
W = struct.unpack_from("<%dI" % NW, D, 0)

try:
    import capstone
    CS = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
except Exception:
    CS = None

res = {"PASS": 0, "FAIL": 0, "INCONCLUSIVE": 0}
def rec(tag, ok, msg):
    v = "PASS" if ok is True else ("FAIL" if ok is False else "INCONCLUSIVE")
    res[v] += 1
    print(f"{v:12s} {tag}: {msg}")

def w(va): return W[(va - BASE) // 4]
def cstr(va):
    o = va - BASE; e = D.index(b"\0", o); return D[o:e].decode("latin1")

def br_target(va, x):
    """B/BL (cond != 0xF) target, else None."""
    if (x & 0x0E000000) != 0x0A000000 or (x >> 28) == 0xF: return None
    off = x & 0xFFFFFF
    if off & 0x800000: off -= 1 << 24
    return va + 8 + (off << 2)

def lit(va):
    """LDR Rt,[PC,#+/-imm12] (word): returns literal value."""
    x = w(va)
    assert (x & 0x0F7F0000) == 0x051F0000, hex(x)
    imm = x & 0xFFF
    p = va + 8 + (imm if (x >> 23) & 1 else -imm)
    return w(p)

def movw(x):
    return ((x >> 4) & 0xF000) | (x & 0xFFF) if (x & 0x0FF00000) == 0x03000000 else None

def cs(va):
    if CS is None: return None
    i = list(CS.disasm(struct.pack("<I", w(va)), va))
    return (i[0].mnemonic + " " + i[0].op_str) if i else "??"

# whole-slice direct branch index and pointer-word finder (own scan)
BR = {}
for i, x in enumerate(W):
    t = br_target(BASE + 4 * i, x)
    if t is not None: BR.setdefault(t, []).append(BASE + 4 * i)
def ptrwords(v):
    b = struct.pack("<I", v); out = []; i = D.find(b)
    while i >= 0:
        if i % 4 == 0: out.append(BASE + i)
        i = D.find(b, i + 1)
    return out
def litrefs(v):
    out = []
    for p in ptrwords(v):
        for va in range(p - 4100, p + 4100, 4):
            if BASE <= va < END and (w(va) & 0x0F7F0000) == 0x051F0000 and (w(va) >> 28) != 0xF:
                x = w(va); imm = x & 0xFFF
                if va + 8 + (imm if (x >> 23) & 1 else -imm) == p: out.append(va)
    return out

# ---------------- controls ----------------
rec("CTL-1", br_target(0x405C9040, w(0x405C9040)) == 0x405CA428, "known-positive BL 0x405C9040 -> Ptp_Init")
rec("CTL-2", br_target(0x405CA444, w(0x405CA444)) is None, "negative: ldrb word is not a branch")
rec("CTL-3", lit(0x405219D0) == 0x40BC87EE and cstr(0x40BC87EE) == "D:\\EnablePTPAP.txt", "literal decoder: D:\\EnablePTPAP.txt")
if CS:
    rec("CTL-4", cs(0x405CA7F4) == "ldrls pc, [pc, r3, lsl #2]", "Capstone agrees on jump-table word")
else:
    rec("CTL-4", None, "Capstone unavailable")

# ---------------- V1 gate ----------------
rec("V1-a", [w(a) for a in range(0x405219CC, 0x405219E4, 4)] ==
    [0xE92D4008, 0xE59F000C, 0xEBF0EAD4, 0xE2900000, 0x13A00001, 0xE8BD8008],
    "0x405219CC: r0 = (0x4015C52C(path) != 0)")
rec("V1-b", w(0x4015C530) == 0xE3A01010 and br_target(0x4015C534, w(0x4015C534)) == 0x4013F4AC
    and w(0x4015C53C) == 0x01A04005 and br_target(0x4015C544, w(0x4015C544)) == 0x4013F500
    and w(0x4015C548) == 0xE1A04000 and w(0x4015C558) == 0xE1A00004,
    "0x4015C52C: open(mode 0x10); fail -> 0; else return size")
rec("V1-c", w(0x40011394) == 0xA59D0018 and w(0x400113B4) == 0xE3E00000 and cstr(lit(0x400113A0)) == "vfsFileSizeGet",
    "size = stat+0x18; error -> -1 (counts as present)")
rec("V1-d", br_target(0x405C9030, w(0x405C9030)) == 0x405219CC and lit(0x405C9034) == 0x40E139D8
    and w(0x405C903C) == 0xE5C30000 and br_target(0x405C9040, w(0x405C9040)) == 0x405CA428,
    "attach fn: flag = check(); strb; bl Ptp_Init")
rec("V1-e", w(0x405C8FD4) == 0xE3004F8E and lit(0x405C8FC0) == 0x40E65950 and w(0x405C8FE0) == 0xE19530B4
    and br_target(0x405C8FE8, w(0x405C8FE8)) == 0x405C9030 and br_target(0x405C901C, w(0x405C901C)) == 0x405C9030
    and br_target(0x405C902C, w(0x405C902C)) == 0x40205FC4,
    "mount gate u16 [0x40E65950+0xF8E]: 0 -> file check; non-zero after remount -> tail-b return")
rec("V1-f", w(0x404E8AB0) == 0xE18700B5 and w(0x404E8AC4) == 0x13A03001 and w(0x404E8AC8) == 0xE1C430B2,
    "gate = (mount error code [0x40E65950+0x1010] != 0) stored at struct+2")
rec("V1-g", lit(0x405CA440) == 0x40E139D8 and w(0x405CA444) == 0xE5D33000 and w(0x405CA448) == 0xE3530000
    and br_target(0x405CA44C, w(0x405CA44C)) == 0x405CA4E4, "Ptp_Init: flag==0 skips the 7 registrations")
regs = []
for a in range(0x405CA458, 0x405CA4E4, 4):
    v = movw(w(a))
    if v and 0x1021 <= v <= 0x1027: regs.append(v)
rec("V1-h", regs == list(range(0x1021, 0x1028)) and lit(0x405CA460) == 0x405CA67C, "ops 0x1021..0x1027 -> handler 0x405CA67C")
fl = [s for s in litrefs(0x40E139D8)]
rec("V1-i", sorted(fl) == [0x405C9034, 0x405CA440], "flag literal refs: exactly 2 (one write, one read)")
rec("V1-j", sorted(BR.get(0x405CA428, [])) == [0x404D6A9C, 0x405C9040] and ptrwords(0x405CA428) == [],
    "Ptp_Init: 2 direct branch sources, 0 pointer words")
# correction: registrations are cumulative
rec("V1-k", BR.get(0x402E75A0, []) == [0x405E693C] and ptrwords(0x402E75A0) == []
    and w(0x405E6924) == 0xE3520000 and br_target(0x405E6930, w(0x405E6930)) == 0x405E693C,
    "delete 0x402E75A0 reached only from group 0x100 with handler==0; all 7 group-0x100 sites pass handler!=0")
rec("V1-l", [w(a) for a in (0x402E7548, 0x402E7554)] == [0xE5945008, 0xE594500C] and w(0x402E7584) == 0xE35C0064,
    "add: first free slot (handler==0 && extra==0), no duplicate check, 100 slots")
rec("V1-m", br_target(0x404D6A9C, w(0x404D6A9C)) == 0x405CA428 and w(0x404D6A2C) == 0x404D6A58 and w(0x404D6A4C) == 0x404D6A64,
    "Card-IN arm: uwMode 0x8000 -> 0x404D6A58 and 0x8008 -> 0x404D6A64 both reach Ptp_Init without recomputing the flag")

# ---------------- V2 transport ----------------
rec("V2-a", [w(a) for a in range(0x402E7564, 0x402E7578, 4)] == [0xE084C20C, 0xE58C0034, 0xE58C1038, 0xE58C203C, 0xE58C3040]
    and lit(0x402E7560) == 0x4136B650, "slot = 0x4136B650+16i: code +0x34, flag +0x38, handler +0x3C, extra +0x40")
r650 = litrefs(0x4136B650); r684 = litrefs(0x4136B684)
rec("V2-b", all(0x402E6000 <= a < 0x402E8000 for a in r650 + r684) and len(r650) == 35 and r684 == [0x402E7540],
    f"all {len(r650)}+{len(r684)} literal refs to table base lie in pima module [0x402E6000,0x402E8000)")
rec("V2-c", sorted(litrefs(0x402E778C)) == [0x402E52D8, 0x402E5E74] and BR.get(0x402E778C) is None,
    "dispatcher 0x402E778C: only 2 literal refs, both in sidc/pima_sidc.c paths")
rec("V2-d", litrefs(0x402E75E8) == [0x402E5C2C] and BR.get(0x402E75E8) == [0x402E7800],
    "handler lookup: BL from dispatcher + literal in SIDC data-out path 0x402E5C2C (T-214 missed this)")
rec("V2-e", w(0x405804A0) == 0xE2412B26 and w(0x405804A4) == 0xE2422003 and w(0x405804A8) == 0xE3520002
    and br_target(0x405804AC, w(0x405804AC)) == 0x405829F8,
    "Wi-Fi tree: op>0x101B -> (op-0x9803)>2 unsigned -> default 0x405829F8")
ok = all(((op - 0x9803) & 0xFFFFFFFF) > 2 for op in range(0x1021, 0x1028))
rec("V2-f", ok and br_target(0x40582A04, w(0x40582A04)) == 0x4057AE4C and w(0x4057EE34) == 0xE3A00000
    and w(0x40582A2C) == 0xE3A03005 and w(0x40582A58) == 0xE3A03020 and w(0x40582AA4) == 0xE5C43007,
    "default -> Customer_Opration_Handle -> 0 -> response bytes 05 20 = 0x2005")
hits = [BASE + 4 * i for i in range(NW) if movw(W[i]) in range(0x1021, 0x1028)
        and (0x40580000 <= BASE + 4 * i < 0x40583000 or 0x4057A000 <= BASE + 4 * i < 0x4057F000)]
rec("V2-g", hits == [], "no movw #0x1021..0x1027 in the Wi-Fi windows")

# ---------------- V3 read arm ----------------
rec("V3-a", [w(a) for a in range(0x405CAC90, 0x405CACA8, 4)] == [0xE5945004, 0xE1A04825, 0xE1A04804, 0xE3540000, 0xE6FF5075, 0x1A000022],
    "mode = P1 & 0xFFFF0000, off = uxth(P1)")
rec("V3-b", lit(0x405CACB0) == 0x40E4DF02 and w(0x405CACB4) == 0xE3A02010 and w(0x405CACB8) == 0xE0811005
    and w(0x405CACC0) == 0xE58D4014 and br_target(0x405CACC4, w(0x405CACC4)) == 0x40008B8C,
    "memcpy(sp+0x18, REC+off, 0x10); [sp+0x14]=0")
bls = [br_target(a, w(a)) for a in range(0x405CACA8, 0x405CAD34, 4) if br_target(a, w(a))]
rec("V3-c", set(bls) <= {0x40004064, 0x40008B8C, 0x405E6AC0, 0x405CAD70}, f"read-arm callees only printf/memcpy/reply: {sorted(map(hex,set(bls)))}")
rec("V3-d", w(0x405CAD08) == 0xE3A01005 and movw(w(0x405CAD20)) == 0x2001 and br_target(0x405CAD2C, w(0x405CAD2C)) == 0x405E6AC0,
    "reply 0x2001, n=5")
rec("V3-e", lit(0x40334F4C) == 0x4138DEBC and lit(0x40334F68) == 0x4138DEC0 and w(0x40334F50) == 0x83A02005,
    "0x40334F34 stages code/n(<=5)/params")
rec("V3-f", lit(0x402E58CC) == 0x40334F9C and w(0x402E58A4) == 0xE1C130B4 and w(0x402E58C8) == 0xE281100C and w(0x402E58E0) == 0xE282200C,
    "SIDC response sender builds container type 3, params at +0xC, len 0xC+4n")
rec("V3-g", w(0x405CAD74) == 0xE3A02000 and w(0x405CAD78) == 0xE1C320B0 and lit(0x405CAD70) == 0x413E3308,
    "only other store: staging op field cleared")

# ---------------- V4 write arm ----------------
rec("V4-a", w(0x405CAD34) == 0xE3540801 and lit(0x405CAD44) == 0x40E4DF02 and lit(0x405CAD48) == 0x413E3310
    and w(0x405CAD4C) == 0xE0800005 and w(0x405CAD50) == 0xE3A02010,
    "mode==0x10000: memcpy(REC+uxth(P1), staging+8 (P2..P5), 0x10); no compare on off")
rec("V4-b", br_target(0x405CAD38, w(0x405CAD38)) == 0x405CAD5C and cstr(lit(0x405CAD5C)).find("Wrong Param1") >= 0,
    "other hi16 values: 'Wrong Param1' + 0x2001/0")
rec("V4-c", w(0x402E77A8) == 0xE3530014 and w(0x402E5E60) == 0xE5943000 and w(0x402E5E6C) == 0xE243300C,
    "caller-side: only param-byte count <= 0x14 asserted; no check of P1")
rec("V4-d", [w(a) for a in (0x405CA68C, 0x405CA698, 0x405CA6A4, 0x405CA6B0, 0x405CA6B8)] ==
    [0xE590100C, 0xE5901010, 0xE5901014, 0xE5901018, 0xE590101C],
    "handler copies P1..P5 from fixed offsets regardless of sent param count")

# ---------------- V5 ColdData ops / data phase ----------------
rec("V5-a", w(0x405CAB24) == 0xE3540001 and w(0x405CAB38) == 0xE3A02B01 and lit(0x405CAB40) == 0x40E4DF02
    and cstr(lit(0x405CAB44)) == "A:\\RO_RES\\COLDDATA.BIN" and br_target(0x405CAB48, w(0x405CAB48)) == 0x40125E4C,
    "0x1025 P1=1 -> save(path,0,0x400,REC)")
rec("V5-b", br_target(0x405CAC44, w(0x405CAC44)) == 0x40125D94 and w(0x405CAC38) == 0xE3A02B01,
    "0x1025 P1=0 -> load(path,0,0x400,REC)")
rec("V5-c", br_target(0x405CABC8, w(0x405CABC8)) == 0x405AEE70 and lit(0x405CABC4) == 0x40E668DC
    and br_target(0x405AEE88, w(0x405AEE88)) == 0x40536348,
    "0x1025 P1=1 also re-inits storage (0x405AEE70 -> 0x40536348 sp5kDcfFs*) - side effect not in T-214")
hb = set(br_target(a, w(a)) for a in range(0x405CA818, 0x405CAB14, 4) if br_target(a, w(a)))
rec("V5-d", hb <= {0x40004064, 0x40008B8C, 0x4000CDF0, 0x405E6AC0, 0x405CA89C, 0x405CAD7C, 0x405CA858, 0x405CA894,
                   0x405CA958, 0x405CA9D0, 0x405CA898, 0x405CACFC, 0x405CAD64},
    "0x1021..0x1024 arms: no call outside printf/memcpy/memset/reply")
rec("V5-e", w(0x402E7818) == 0xE3500001 and br_target(0x402E7820, w(0x402E7820)) == 0x402E783C and w(0x402E7848) == 0xE12FFF3A
    and br_target(0x402E78F4, w(0x402E78F4)) == 0x402E7D60,
    "flag 1 -> handler called, built-in processing skipped")
rec("V5-f", lit(0x402E5EC8) == 0x4136B484 and w(0x402E5ECC) == 0xE594304C and br_target(0x402E5ED8, w(0x402E5ED8)) == 0x402E5890,
    "no data phase unless [0x4136B484+0x4C]!=0 (not written by the handler)")
rec("V5-g", None, "a host-initiated data-out phase would re-enter the handler via 0x402E5C4C (blx); whether SIDC accepts it is UNKNOWN")

# ---------------- V6 routes ----------------
rec("V6-a", sorted(BR.get(0x405C8F64, [])) == [0x405C9C44, 0x40684CB8] and ptrwords(0x405C8F64) == [],
    "EnterUIDpsGroup: 2 tail-B, 0 pointer words")
rec("V6-b", sorted(litrefs(0x40BC91CB)) == [0x404D6A70, 0x40523624, 0x40546F5C, 0x405C90CC, 0x405C90EC],
    "'External Memory' literal refs (0x40546F5C is a 5-byte memcpy in DPS test data)")
rec("V6-c", BR.get(0x40335130) == [0x405E6988] and ptrwords(0x40335130) == [] and ptrwords(0x405E6868) == [],
    "storage description setter only via 0x405E6868 group 0x206")
rec("V6-d", None, "live session route: DATA FLOW via the 'External Memory' description; which site ran is not observable statically")

print("\nSUMMARY", res)
sys.exit(1 if res["FAIL"] else 0)
