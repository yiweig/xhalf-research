#!/usr/bin/env python3
"""T-214: the D:\\EnablePTPAP.txt vendor command set (ops 0x1021..0x1027). Static, read-only.

Built on scripts/analysis/xhalf.py (hash-verified slice).  Exit 2 on slice mismatch,
exit 1 on any FAIL, else 0.  va = 0x40000000 + file offset (PROVISIONAL).
Run: python3 -I scripts/disassembly/t214_enableptpap_command_set.py
Report: research/disassembly/T-214-enableptpap-command-set.md

Every assertion decodes the little-endian A32 word(s) it cites; the function names are role
labels taken from in-binary strings, not symbols.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))
import xhalf  # noqa: E402

try:
    SL = xhalf.load_slice("app")
except xhalf.ArtifactError as exc:
    print("SLICE VERIFICATION FAILED: %s" % exc)
    sys.exit(2)

B = 0x40000000
DATA = SL.read(0, SL.size)
NW = len(DATA) // 4
W = struct.unpack("<%dI" % NW, DATA)
P = F = 0


def chk(name, cond, detail=""):
    global P, F
    if cond:
        P += 1
        print("PASS  %s %s" % (name, detail))
    else:
        F += 1
        print("FAIL  %s %s" % (name, detail))


def w(va):
    return W[(va - B) >> 2]


def cstr(va):
    o = va - B
    return DATA[o:DATA.index(b"\0", o)].decode("latin1")


def movw(word):
    """MOVW Rd,#imm16 (cond AL) -> (rd, imm) or None."""
    if (word & 0x0FF00000) == 0x03000000 and (word >> 28) == 0xE:
        return (word >> 12) & 0xF, (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return None


def ldr_lit(va):
    """LDR Rt,[pc,#+/-imm] at va -> (rt, pool_addr, value) or None."""
    x = w(va)
    if (x & 0x0F7F0000) == 0x051F0000 and (x >> 28) == 0xE:
        off = x & 0xFFF
        pa = va + 8 + (off if (x >> 23) & 1 else -off)
        return (x >> 12) & 0xF, pa, w(pa)
    return None


def btarget(va):
    x = w(va)
    if (x >> 25) & 7 != 5 or (x >> 28) == 0xF:
        return None
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + imm * 4, bool((x >> 24) & 1)


def callers(target, lo=B, hi=B + len(DATA)):
    out = []
    for va in range(lo, hi, 4):
        t = btarget(va)
        if t and t[0] == target:
            out.append((va, "BL" if t[1] else "B"))
    return out


def words(val):
    return [B + 4 * i for i, x in enumerate(W) if x == val]


print("slice %s  %d B  sha256 %s  VERIFIED" % (SL.name, SL.size, SL.sha256))

# --- constants ----------------------------------------------------------------------
EXISTS = 0x405219CC       # D:\EnablePTPAP.txt existence/size check
PTP_INIT = 0x405CA428     # "Ptp_Init"
REG = 0x405E6868          # config/registration vararg dispatcher
TBL_ADD = 0x402E753C      # op-table add
TBL_DEL = 0x402E75A0
TBL_GET_H = 0x402E75E8    # handler lookup
TBL_GET_F = 0x402E7668    # flag lookup
PIMA = 0x402E778C         # "sidc/pima.c" command dispatcher
SIDC = 0x402E5D78         # "sidc/pima_sidc.c" USB SIDC command handler
HANDLER = 0x405CA67C      # vendor-op handler for 0x1021..0x1027
RAMREC = 0x40E4DF02
FLAG = 0x40E139D8
ATTACH = 0x405C8F64       # "EnterUIDpsGroup"
SAVE, LOAD = 0x40125E4C, 0x40125D94
RESP = 0x405E6AC0

# --- Q2: the activation flag --------------------------------------------------------
r = ldr_lit(EXISTS + 4)
chk("A1 0x405219CC loads &\"D:\\EnablePTPAP.txt\" and calls 0x4015C52C",
    r and r[2] == 0x40BC87EE and cstr(0x40BC87EE) == "D:\\EnablePTPAP.txt"
    and r[1] == 0x405219E4 and btarget(EXISTS + 8) == (0x4015C52C, True),
    "pool 0x405219E4=0x%08X %r" % (r[2], cstr(r[2])) if r else "")
chk("A2 result is normalised 'nonzero' (adds r0,r0,#0 ; movne r0,#1)",
    w(EXISTS + 0xC) == 0xE2900000 and w(EXISTS + 0x10) == 0x13A00001)
chk("A3 0x405219CC has exactly one direct caller, the attach function at 0x405C9030",
    callers(EXISTS) == [(0x405C9030, "BL")] and words(EXISTS) == [],
    "callers=%s pointer-words=%s" % (callers(EXISTS), words(EXISTS)))
chk("A4 caller stores the result byte at [0x40E139D8] (ldr r3,=FLAG ; strb r0,[r3])",
    (ldr_lit(0x405C9034) or (0, 0, 0))[2] == FLAG and w(0x405C903C) == 0xE5C30000)
chk("A5 the flag's only pool-word uses are the writer 0x405C929C and the Ptp_Init reader 0x405CA5BC",
    words(FLAG) == [0x405C929C, 0x405CA5BC], "words=%s" % [hex(x) for x in words(FLAG)])
# file size semantics: open(mode 0x10) -> 0x4013F500 (size) -> close
chk("A6 0x4015C52C = open(path,0x10) ; size (0x4013F500) ; close ; return size",
    w(0x4015C530) == 0xE3A01010 and btarget(0x4015C534) == (0x4013F4AC, True)
    and btarget(0x4015C544) == (0x4013F500, True) and btarget(0x4015C550) == (0x4013F604, True))
chk("A7 size getter's non-handle leg is 'vfsFileSizeGet' (0x40011380 -> 0x4002F2DC, error -> -1)",
    cstr(0x40ADC898) == "vfsFileSizeGet" and (ldr_lit(0x400113A0) or (0, 0, 0))[2] == 0x40ADC898
    and btarget(0x4001138C) == (0x4002F2DC, True) and w(0x400113B4) == 0xE3E00000)

# attach function gating
chk("A8 attach fn 0x405C8F64 logs \"EnterUIDpsGroup\" (pool 0x405C927C)",
    cstr(w(0x405C927C)) == "EnterUIDpsGroup" and (ldr_lit(0x405C8F74) or (0, 0, 0))[2] == w(0x405C927C))
chk("A9 mount-ok gate: ldrh [0x40E65950+0xF8E] ==0 -> 0x405C9030 else return 1 (twice: 0x405C8FE0, 0x405C9014)",
    w(0x405C8FE0) == 0xE19530B4 and w(0x405C8FE4) == 0xE3530000 and btarget(0x405C8FE8) == (0x405C9030, False)
    and w(0x405C9014) == 0xE19530B4 and btarget(0x405C901C) == (0x405C9030, False)
    and (ldr_lit(0x405C8FC0) or (0, 0, 0))[2] == 0x40E65950 and movw(w(0x405C8FD4)) == (4, 0xF8E))
chk("A10 mount helper 0x404E8A6C writes u16 [struct+2] = (mount-error [0x40E65950+0x1010] != 0)",
    movw(w(0x404E8AAC)) == (5, 0x1010) and w(0x404E8AB0) == 0xE18700B5 and w(0x404E8AC4) == 0x13A03001
    and w(0x404E8AC8) == 0xE1C430B2 and w(0x404E8B84) == 0x40E65950)
chk("A11 attach fn entries: tail-B from 0x405C9C44 (USB-IN-create 0x405C9C18) and 0x40684CB8 only",
    callers(ATTACH) == [(0x405C9C44, "B"), (0x40684CB8, "B")] and words(ATTACH) == [],
    "callers=%s" % [(hex(a), k) for a, k in callers(ATTACH)])
chk("A12 0x405C9C18 is reached from 7 direct sites (0x404D61A8..0x40518578, UI state-machine arms)",
    len(callers(0x405C9C18)) == 7, "n=%d" % len(callers(0x405C9C18)))
chk("A13 Ptp_Init has exactly two callers: attach fn BL 0x405C9040 and the Card-IN arm BL 0x404D6A9C",
    callers(PTP_INIT) == [(0x404D6A9C, "BL"), (0x405C9040, "BL")] and words(PTP_INIT) == [],
    "callers=%s" % [(hex(a), k) for a, k in callers(PTP_INIT)])
chk("A14 Card-IN arm 0x404D6A58 is the uwMode 0x8000 case of a 9-entry jump table and logs 'Ignore Card IN ... PictBridge'",
    w(0x404D6A2C) == 0x404D6A58 and w(0x404D6A1C) == 0xE2433902 and cstr(0x40BB9B19).startswith("Ignore Card IN")
    and cstr(0x40BB9B04) == "gsUI.uwMode= 0x%04x\n")
chk("A15 Ptp_Init does not recompute the flag: it reads the stale byte [0x40E139D8] (ldrb ; cmp #0 ; beq skip)",
    (ldr_lit(0x405CA440) or (0, 0, 0))[2] == FLAG and w(0x405CA444) == 0xE5D33000 and w(0x405CA448) == 0xE3530000
    and btarget(0x405CA44C) == (0x405CA4E4, False))
chk("A16 log strings: Ptp_Init banner and ' Enable PTP AP  !!!'",
    "Ptp_Init" in cstr(0x40BFE359) and cstr(0x40BFE36C).strip().startswith("Enable PTP AP"))

# --- Q1: registration ---------------------------------------------------------------
ops = {}
va = 0x405CA450
cur = {}
while va < 0x405CA4E4:
    x = w(va)
    m = movw(x)
    if m and m[0] == 1:
        cur["op"] = m[1]
    l = ldr_lit(va)
    if l and l[0] == 3:
        cur["h"] = l[2]
    t = btarget(va)
    if t and t[0] == REG and t[1]:
        ops[cur.get("op")] = cur.get("h")
        cur = {}
    va += 4
# the 0x1027 call has movw r1 after `mov r0,#0x100`; handled above because both movw hits r1
chk("A17 Ptp_Init registers exactly ops 0x1021..0x1027, all -> handler 0x405CA67C",
    sorted(ops) == list(range(0x1021, 0x1028)) and set(ops.values()) == {HANDLER}, "ops=%s" % {hex(k): hex(v) for k, v in sorted(ops.items())})
chk("A18 each registration is call REG(group=0x100, op, flag=1, handler); 0x405CA464 = mov r0,#0x100, 0x405CA45C = mov r2,#1",
    w(0x405CA464) == 0xE3A00C01 and w(0x405CA45C) == 0xE3A02001)
chk("A19 the registrations sit only on the flag!=0 path (cmp #0 ; beq 0x405CA4E4 skips 0x405CA450..0x405CA4E0)",
    btarget(0x405CA44C) == (0x405CA4E4, False))

# registrar dispatcher: group 0x100 -> TBL_ADD (handler!=0) / TBL_DEL
chk("A20 REG compares group==0x100 -> 0x405E691C: ldm args; if handler(r2)!=0 bl TBL_ADD else bl TBL_DEL",
    w(0x405E689C) == 0xE3520C01 and btarget(0x405E68A0) == (0x405E691C, False)
    and w(0x405E691C) == 0xE8930007 and w(0x405E6924) == 0xE3520000
    and btarget(0x405E6934) == (TBL_ADD, True) and btarget(0x405E693C) == (TBL_DEL, True))
chk("A21 TBL_ADD writes {code,flag,handler,extra} at base 0x4136B650+0x34+16*i for the first free slot (i<0x64)",
    w(0x402E7564) == 0xE084C20C and w(0x402E7568) == 0xE58C0034 and w(0x402E756C) == 0xE58C1038
    and w(0x402E7570) == 0xE58C203C and w(0x402E7574) == 0xE58C3040 and (ldr_lit(0x402E7560) or (0, 0, 0))[2] == 0x4136B650
    and w(0x402E7584) == 0xE35C0064)
chk("A22 TBL_GET_H returns [slot+0x3C] (handler); TBL_GET_F returns [slot+0x38] (flag); both scan 0x64 slots of 16 B from 0x4136B650+0x34",
    w(0x402E7608) == 0xE592003C and w(0x402E7688) == 0xE5920038 and w(0x402E7614) == 0xE3530064 and w(0x402E7694) == 0xE3530064
    and w(0x402E75F4) == 0xE282C034 and w(0x402E7674) == 0xE282C034
    and (ldr_lit(0x402E75EC) or (0, 0, 0))[2] == 0x4136B650)
chk("A23 TBL_GET_H has exactly one caller: the pima dispatcher 0x402E778C at 0x402E7800",
    callers(TBL_GET_H) == [(0x402E7800, "BL")] and words(TBL_GET_H) == [0x402E5D60],
    "pointer-words=%s (0x402E5D60 is a literal-pool word inside the SIDC function, not code)" % [hex(x) for x in words(TBL_GET_H)])
tbl_users = sorted({(a & ~3) for a in words(0x4136B650)} | set(words(0x4136B684)))
chk("A24 every pool word referencing the table 0x4136B650/0x4136B684 lies in 0x402E6500..0x402E7E00 (the pima/sidc library)",
    all(0x402E6500 <= a < 0x402E7E00 for a in tbl_users) and len(tbl_users) > 0,
    "n=%d range=0x%08X..0x%08X" % (len(tbl_users), min(tbl_users), max(tbl_users)))
chk("A25 pima dispatcher 0x402E778C: lookups, then `sub r0,r7,#0xC ; mov r1,r8 ; mov r2,r5 ; blx sl` calls the handler",
    btarget(0x402E7800) == (TBL_GET_H, True) and btarget(0x402E7814) == (TBL_GET_F, True)
    and w(0x402E783C) == 0xE247000C and w(0x402E7848) == 0xE12FFF3A and w(0x402E7804) == 0xE250A000)
chk("A26 pima dispatcher carries its own assert text 'sidc/pima.c' (pool 0x402E7DD8) and 'Error' (0x402E7DD4)",
    cstr(w(0x402E7DD8)) == "sidc/pima.c" and cstr(w(0x402E7DD4)) == "Error")
chk("A27 pima dispatcher is called only through pointer words (0x402E56C8, 0x402E6238), no direct BL",
    words(PIMA) == [0x402E56C8, 0x402E6238] and callers(PIMA) == [])
chk("A28 USB SIDC command handler 0x402E5D78 loads 0x402E778C (0x402E5E74), passes r1=[cmd+8], r2=cmd+0xC and blx's it",
    (ldr_lit(0x402E5E74) or (0, 0, 0))[2] == PIMA and w(0x402E5E90) == 0xE5941008 and w(0x402E5E94) == 0xE284200C
    and w(0x402E5E98) == 0xE12FFF3C and w(0x402E5E58) == 0xE1D400B6)
chk("A29 SIDC handler is 'sidc/pima_sidc.c' ('Not a command block') and is the slot-2 handler pointer at 0x402E635C",
    cstr(w(0x402E6228)) == "Not a command block" and cstr(w(0x402E622C)) == "sidc/pima_sidc.c"
    and words(SIDC) == [0x402E635C], "pointer-words=%s" % [hex(x) for x in words(SIDC)])

# --- Q1 negative: Wi-Fi/ThreadX PTP-IP dispatcher does not consult the table ---------
lo, hi = 0x40580000, 0x40583000
hits = [va for va in range(lo, hi, 4) if movw(w(va)) and 0x1021 <= movw(w(va))[1] <= 0x1027]
chk("A30 no MOVW #0x1021..0x1027 anywhere in the Wi-Fi PTP dispatcher window [0x40580000,0x40583000)",
    hits == [], "hits=%s" % [hex(h) for h in hits])
chk("A31 Wi-Fi dispatcher 0x405802A0 logs 'Hce_PTP_RecvPacket_Process' and validator 0x4058010C default returns 1 (valid)",
    cstr(w(0x40581284)) == "Hce_PTP_RecvPacket_Process" and w(0x40580260) == 0xE3A00001 and w(0x40580264) == 0xE8BD8010)
cust = [va for va in range(0x4057AE4C, 0x4057AF0C, 4) if movw(w(va))]
chk("A32 Customer_Opration_Handle 0x4057AE4C compares only 0x90xx opcodes in its dispatch prologue; default -> 0x4057EE34 returns 0",
    all(0x9000 <= movw(w(v))[1] <= 0x90FF for v in cust if movw(w(v))[0] == 3) and cust != []
    and w(0x4057EE34) == 0xE3A00000, "opcodes=%s" % sorted({hex(movw(w(v))[1]) for v in cust if movw(w(v))[0] == 3}))
chk("A33 no pool word for the table 0x4136B650/0x4136B684 or for TBL_GET_H/TBL_GET_F/PIMA in 0x40580000..0x40583000 or 0x4057A000..0x4057F000",
    all(not (0x40580000 <= a < 0x40583000 or 0x4057A000 <= a < 0x4057F000)
        for a in words(0x4136B650) + words(0x4136B684) + words(TBL_GET_H) + words(TBL_GET_F) + words(PIMA)))

# --- Q3: the handler and its op table ----------------------------------------------
chk("A34 handler 0x405CA67C copies cmd container to staging 0x413E3308: op@+0 (u16 [cmd+6]), txid@+2 (u16 [cmd+8]), p1..p5 -> +4,+8,+0xC,+0x10,+0x14 (cmd+0xC..+0x1C)",
    w(0x405CA67C) == 0xE1D010B8 and (ldr_lit(0x405CA680) or (0, 0, 0))[2] == 0x413E3308
    and w(0x405CA688) == 0xE1C310B2 and w(0x405CA68C) == 0xE590100C and w(0x405CA694) == 0xE5831004
    and w(0x405CA698) == 0xE5901010 and w(0x405CA6A0) == 0xE5831008 and w(0x405CA6A4) == 0xE5901014
    and w(0x405CA6AC) == 0xE583100C and w(0x405CA6B0) == 0xE5901018 and w(0x405CA6B4) == 0xE5831010
    and w(0x405CA6B8) == 0xE590101C and w(0x405CA6BC) == 0xE5831014 and w(0x405CA690) == 0xE1D020B6)
JT = 0x405CA7FC
tab = [w(JT + 4 * i) for i in range(7)]
chk("A35 handler dispatch: sub 0x1000 - 0x21, cmp #6, ldrls pc,[pc,r3,lsl 2]; jump table = %s" % [hex(t) for t in tab],
    w(0x405CA7E8) == 0xE2433A01 and w(0x405CA7EC) == 0xE2433021 and w(0x405CA7F0) == 0xE3530006
    and w(0x405CA7F4) == 0x979FF103 and tab == [0x405CA818, 0x405CA8AC, 0x405CA9D8, 0x405CAA40, 0x405CAB14, 0x405CAC4C, 0x405CAC80]
    and btarget(0x405CA7F8) == (0x405CAD70, False))
chk("A36 unknown-op fallthrough 0x405CAD70 clears the op field and returns without any reply",
    w(0x405CAD70) == 0xE59F300C and w(0x405CAD74) == 0xE3A02000 and w(0x405CAD78) == 0xE1C320B0)
chk("A37 op 0x1021 'Language Setting': p1==1 -> strh [0x40E4DF02+0xC4]=p2 (no save); p1==0 -> reply 0x2001 w/ 1 param",
    (ldr_lit(0x405CA834) or (0, 0, 0))[2] == RAMREC and w(0x405CA840) == 0xE1C43CB4
    and cstr(w(0x405CADA8)) == "\n\n******** Process Language Setting Write  *********\n\n"
    and cstr(w(0x405CADB0)).startswith("\n\n******** Process Language Setting read")
    and w(0x405CA86C) == 0xE1D34CB4 and movw(w(0x405CA888)) == (0, 0x2001) and w(0x405CA880) == 0xE3A01001)
chk("A38 op 0x1022 'User ID Setting': p1==1 -> 4x memcpy(rec+0x3E/0x40/0x42/0x44, &p2..p5, 2); p1==0 -> memcpy 8 B out, reply 2 params; text says USER ID no longer used",
    [(ldr_lit(a) or (0, 0, 0))[2] for a in (0x405CA8D8, 0x405CA8E8, 0x405CA8F8, 0x405CA908)] == [0x40E4DF40, 0x40E4DF42, 0x40E4DF44, 0x40E4DF46]
    and all(w(a) == 0xE3A02002 for a in (0x405CA8D4, 0x405CA8E4, 0x405CA900))
    and cstr(w(0x405CADBC)).endswith("current model!!\x1b[m\n") and w(0x405CA9B8) == 0xE3A01002
    and cstr(w(0x405CADE4)) == "\n\n******** Process User ID Setting Read  *********\n\n")
chk("A39 op 0x1023 (no title string, logs 'usBarCode'): memcpy(stack, 0x40E4DF0E, 0x14) then reply 0x2001 with 5 params (record +0xC..+0x1F); p1 not checked",
    (ldr_lit(0x405CA9EC) or (0, 0, 0))[2] == 0x40E4DF0E and w(0x405CA9E8) == 0xE3A02014
    and btarget(0x405CA9F4) == (0x40008B8C, True) and w(0x405CAA3C) == 0xEA0000AE
    and btarget(0x405CAA3C) == (0x405CACFC, False) and w(0x405CAD08) == 0xE3A01005 and movw(w(0x405CAD20)) == (0, 0x2001)
    and btarget(0x405CAD2C) == (RESP, True))
chk("A40 op 0x1024 'Serial number Setting Write': memcpy(0x40E4DF0E <- 0x413E330C (=p1..p5), 0x14); log; NO save call; reply 0x2001 with 0 params",
    (ldr_lit(0x405CAA44) or (0, 0, 0))[2] == 0x413E330C and (ldr_lit(0x405CAA48) or (0, 0, 0))[2] == 0x40E4DF0E
    and w(0x405CAA40) == 0xE3A02014 and btarget(0x405CAA4C) == (0x40008B8C, True)
    and cstr(w(0x405CAE0C)).startswith("\n\n******** Process Seaial number Setting Write")
    and btarget(0x405CAB10) == (0x405CAD64, False))
chk("A41 op 0x1025: p1==1 -> 'ColdData Write' -> bl 0x40125E4C(path, r1=0, r2=0x400, r3=0x40E4DF02); p1==0 -> 'ColdData Read'; else 'Wrong Param1'",
    w(0x405CAB24) == 0xE3540001 and w(0x405CAB38) == 0xE3A02B01 and w(0x405CAB3C) == 0xE3A01000
    and (ldr_lit(0x405CAB40) or (0, 0, 0))[2] == RAMREC and cstr((ldr_lit(0x405CAB44) or (0, 0, 0))[2]) == "A:\\RO_RES\\COLDDATA.BIN"
    and btarget(0x405CAB48) == (SAVE, True) and w(0x405CAC24) == 0xE3540000
    and cstr(w(0x405CAE64)).endswith("Process ColdData Read  *********\n\n")
    and cstr(w(0x405CAE40)).endswith("Process ColdData Write  *********\n\n")
    and cstr(w(0x405CAE88)) == "\x1b[31mWrong Param1 setting!!!!\x1b[m")
chk("A42 op 0x1025 read leg: bl 0x40125D94(path, r1=0 (r4), 0x400, 0x40E4DF02), then reply 0x2001 / 0 params; no store to the record in between",
    w(0x405CAC34) == 0xE1A01004 and btarget(0x405CAC44) == (LOAD, True) and btarget(0x405CAC48) == (0x405CAD64, False)
    and (ldr_lit(0x405CAC3C) or (0, 0, 0))[2] == RAMREC)
chk("A43 op 0x1025 write leg: between the p1==1 test (0x405CAB28) and the save (0x405CAB48) there is no store into the record (no STR/STRB/STRH/STM)",
    all(not (((w(a) >> 26) & 3) == 1 and ((w(a) >> 20) & 1) == 0) and (w(a) & 0x0E100000) != 0x08000000
        for a in range(0x405CAB2C, 0x405CAB48, 4)))
chk("A44 op 0x1025 write leg: after the save only RAM/state housekeeping and calls; no second COLDDATA save in 0x405CA67C..0x405CAD84",
    [a for a, _ in callers(SAVE, 0x405CA67C, 0x405CAD84)] == [0x405CAB48],
    "save callers in handler=%s" % [hex(a) for a, _ in callers(SAVE, 0x405CA67C, 0x405CAD84)])
chk("A45 the only other file-write primitive near the record, 0x4015B928, is not called from the handler range",
    callers(0x4015B928, 0x405CA67C, 0x405CAD84) == [])
chk("A46 op 0x1026 has no title string: p1==1 -> reply 0x2001/0 params; p1==0 -> reply 0x2001 with 3 zero params; else 0x200A",
    w(0x405CAC4C) == 0xE5942004 and w(0x405CAC50) == 0xE3520001 and btarget(0x405CAC54) == (0x405CAD64, False)
    and w(0x405CAC64) == 0xE3A01003 and movw(w(0x405CAC6C)) == (0, 0x2001) and movw(w(0x405CAC78)) == (0, 0x200A))
# 0x1027
chk("A47 op 0x1027 splits p1: hi16==0 -> 'ColdData Send..', hi16==0x10000 -> 'ColdData Write..', else 'Wrong Param1'; lo16 = offset (uxth), NO range check",
    w(0x405CAC90) == 0xE5945004 and w(0x405CAC94) == 0xE1A04825 and w(0x405CAC98) == 0xE1A04804
    and w(0x405CAC9C) == 0xE3540000 and w(0x405CACA0) == 0xE6FF5075 and btarget(0x405CACA4) == (0x405CAD34, False)
    and w(0x405CAD34) == 0xE3540801 and btarget(0x405CAD38) == (0x405CAD5C, False)
    and not any((w(a) & 0x0FF0F000) in (0x03500000, 0x01500000, 0x03700000, 0x01700000) and ((w(a) >> 16) & 0xF) == 5
                for a in range(0x405CAC90, 0x405CAD60, 4)))
chk("A48 op 0x1027 'Send..': memcpy(sp+0x18 <- 0x40E4DF02 + offset, 0x10) then reply 0x2001 with 5 params {0, dw0..dw3}",
    (ldr_lit(0x405CACB0) or (0, 0, 0))[2] == RAMREC and w(0x405CACB4) == 0xE3A02010 and w(0x405CACB8) == 0xE0811005
    and w(0x405CACBC) == 0xE28D0018 and btarget(0x405CACC4) == (0x40008B8C, True)
    and w(0x405CACC0) == 0xE58D4014 and w(0x405CAD08) == 0xE3A01005 and w(0x405CAD14) == 0xE59D2014
    and btarget(0x405CAD2C) == (RESP, True) and w(0x405CAD0C) == 0xE58D3000)
chk("A49 op 0x1027 'Write..': memcpy(0x40E4DF02 + offset <- 0x413E3310 (=p2..p5), 0x10), reply 0x2001/0 params; RAM only, no save",
    (ldr_lit(0x405CAD44) or (0, 0, 0))[2] == RAMREC and (ldr_lit(0x405CAD48) or (0, 0, 0))[2] == 0x413E3310
    and w(0x405CAD4C) == 0xE0800005 and w(0x405CAD50) == 0xE3A02010 and btarget(0x405CAD54) == (0x40008B8C, True)
    and btarget(0x405CAD58) == (0x405CAD64, False))
chk("A50 reply helper 0x405E6AC0(code, n, p...) packs n params and calls 0x40334F34, the same response setter the dispatcher uses for its 0x2005 reply",
    btarget(0x405E6B40) == (0x40334F34, True) and movw(w(0x402E78A8)) == (0, 0x2005)
    and (ldr_lit(0x402E78AC) or (0, 0, 0))[2] == 0x40334F34 and w(0x402E78B0) == 0xE12FFF3C)
chk("A51 0x40334F34 stages {code u16 @0x4138DEBC, n u8 (cap 5) @+2, params u32[n] @0x4138DEC0} verbatim; the handler never touches the data-phase buffer args (r1,r2 are clobbered at entry)",
    w(0x40334F54) == 0xE5C32002 and w(0x40334F58) == 0xE1C300B0 and w(0x40334F50) == 0x83A02005
    and (ldr_lit(0x40334F68) or (0, 0, 0))[2] == 0x4138DEC0 and w(0x405CA67C) == 0xE1D010B8)

# --- Q4/Q5 support: load and save semantics ----------------------------------------
chk("A52 0x40125D94 is a tail-B to the generic file loader 0x4015BA48; loader opens with mode 0x10, size-checks, seeks, reads, closes (no write helper called)",
    btarget(LOAD) == (0x4015BA48, False) and w(0x4015BA74) == 0xE3A01010 and btarget(0x4015BA78) == (0x4013F4AC, True)
    and btarget(0x4015BAC4) == (0x4013F598, True) and callers(0x4015B928, 0x4015BA48, 0x4015BB4C) == []
    and callers(SAVE, 0x4015BA48, 0x4015BB4C) == [])
chk("A53 loader size checks: off > size or off+len > size -> 'ui size exceed', no read, buffer NOT cleared (no memset call in 0x4015BA48..0x4015BB4C)",
    cstr(w(0x4015BB40)).startswith("ui size exceed") and w(0x4015BA88) == 0xE1560000 and btarget(0x4015BA90) == (0x4015BAE4, False)
    and callers(0x4000CDF0, 0x4015BA48, 0x4015BB4C) == [])
chk("A54 boot-time loader of the same file into the same buffer exists: 0x405219A0 -> bl 0x40125D94(path,0,0x400,0x40E4DF02) then ldrb [+0xA]",
    (ldr_lit(0x405219A4) or (0, 0, 0))[2] == RAMREC and btarget(0x405219B8) == (LOAD, True) and w(0x405219AC) == 0xE3A02B01 and w(0x405219BC) == 0xE5D4000A)
chk("A55 save 0x40125E4C: path==COLDDATA && len==0x400 && off==0 -> checksum = 0x4015BD58(buf,0x3FE) (8-bit byte sum), logged, stored UNCONDITIONALLY as u16 at +0x3FE (strh), then file write 0x4015B928",
    btarget(0x40125E80) == (0x4015BB4C, True) and w(0x40125E8C) == 0xE3560B01 and w(0x40125E90) == 0x03570000
    and movw(w(0x40125E98)) == (5, 0x3FE) and btarget(0x40125EA4) == (0x4015BD58, True) and w(0x40125EC8) == 0xE184A0B5
    and btarget(0x40125EDC) == (0x4015B928, True)
    and w(0x4015BD68) == 0xE0833002 and w(0x4015BD6C) == 0xE6EF3073 and w(0x4015BD64) == 0xE7D02001)
chk("A56 the 0x1025 write path passes (off=0,len=0x400) literally, so the save re-stamps +0x3FE and nothing else (no +4/+6/+8 forcing in 0x405CA67C..0x405CAD84)",
    w(0x405CAB38) == 0xE3A02B01 and w(0x405CAB3C) == 0xE3A01000
    and not any(ldr_lit(a) and ldr_lit(a)[2] in (0x40E4DF06, 0x40E4DF08, 0x40E4DF0A) for a in range(0x405CA67C, 0x405CAD84, 4)))

# --- report ----------------------------------------------------------------------------
print("\nop table (ops registered iff D:\\EnablePTPAP.txt size != 0 and card mounted at USB attach):")
NAMES = {0x1021: "Language Setting W/R", 0x1022: "User ID Setting W/R", 0x1023: "(untitled) read 20 B @rec+0xC",
         0x1024: "Serial number Setting Write", 0x1025: "ColdData Write/Read", 0x1026: "(untitled) stub",
         0x1027: "ColdData Send../Write.."}
for k in range(0x1021, 0x1028):
    print("  0x%04X -> handler 0x%08X  arm 0x%08X  %s" % (k, ops.get(k, 0), tab[k - 0x1021], NAMES[k]))
print("\nSUMMARY: %d PASS, %d FAIL" % (P, F))
sys.exit(1 if F else 0)
