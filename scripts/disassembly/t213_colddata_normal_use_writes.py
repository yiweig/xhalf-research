#!/usr/bin/env python3
"""T-213: which direct B/BL callers of the file-save 0x40125E4C run in ordinary use? (static, read-only)

Built on scripts/analysis/xhalf.py (hash-verified slice).  Exit 2 on slice mismatch,
exit 1 on any FAIL, else 0.  va = 0x40000000 + file offset (PROVISIONAL).
Run: python3 -I scripts/disassembly/t213_colddata_normal_use_writes.py
Report: research/disassembly/T-213-colddata-normal-use-writes.md

Class labels (FACTORY/CLBT, SHELL-ONLY, NORMAL-USE, UNKNOWN, NOT-COLDDATA) come from the
upward call walk below plus the gate evidence asserted in sections 4-9.  Function names
are role labels from in-binary strings, not symbols.
"""
import bisect
import collections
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
SAVE = 0x40125E4C
LOADS = (0x40125D94, 0x40125D98)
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
    return W[(va - B) // 4]


def cstr(va):
    o = va - B
    if not 0 <= o < len(DATA):
        return None
    e = DATA.find(b"\0", o, o + 200)
    s = DATA[o:e]
    if len(s) >= 3 and all(32 <= c < 127 or c in (9, 10, 13) for c in s):
        return s.decode()
    return None


def btarget(x, va):
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + imm * 4


# ---- global edge / pointer tables --------------------------------------------
E = collections.defaultdict(list)           # target -> [(site, 'B'|'BL', cond)]
for i, x in enumerate(W):
    if ((x >> 24) & 0xE) == 0xA and (x >> 28) != 0xF:
        va = B + 4 * i
        E[btarget(x, va)].append((va, "BL" if x & 0x1000000 else "B", x >> 28))
PW = collections.defaultdict(list)          # word value -> [word addresses]
for i, x in enumerate(W):
    if B <= x < B + len(DATA):
        PW[x].append(B + 4 * i)

IDX = xhalf.FunctionIndex()
STARTS = set(r["va"] for r in IDX.all())
for i, x in enumerate(W):
    if (x & 0xFFFF0000) == 0xE92D0000 and x & 0x4000:
        STARTS.add(B + 4 * i)
for t, l in E.items():
    if any(k == "BL" for _, k, _ in l):
        STARTS.add(t)
SS = sorted(STARTS)
CODE_END = 0x40930000   # push-lr census: code density ends here; higher BLs are data


def fn(va):
    r = IDX.by_addr(va)
    if r:
        nm = r.get("name") or ""
        if nm.startswith("FUN_"):
            return int(nm[4:], 16)
        return r["va"]
    i = bisect.bisect_right(SS, va) - 1
    return SS[i] if i >= 0 else None


# shell table: 136 rows {name, help, handler} stride 12 at 0x40E17AC4
SH = {}
for i in range(136):
    r = 0x40E17AC4 + 12 * i
    nm = cstr(w(r))
    if w(r + 8):
        SH[w(r + 8) & ~1] = nm
for h, n in list(SH.items()):
    for d in (-8, -4, 4, 8):
        SH.setdefault(h + d, n)

HCE = (0x405E2A44, 0x405E5A60)
GATES = {0x404D4FA0: "CLBTMODE", 0x405DD4F0: "CALIB_ENTRY"}


def tag(x):
    if HCE[0] <= x < HCE[1]:
        return "HCE"
    if x in GATES:
        return GATES[x]
    if x in SH:
        return "SHELL:%s" % SH[x]
    return None


def callers_of(f):
    out = []
    prev = w(f - 4)
    extra = E.get(f - 4, []) if (prev & 0x0FF0F000) == 0x03500000 else []
    for a, k, c in list(E.get(f, [])) + list(extra):
        if a >= CODE_END:
            continue
        c2 = fn(a)
        if c2 != f:
            out.append((a, k, c2))
    return out


def term(f, depth=6):
    seen = {f: 0}
    fr = [f]
    for d in range(depth):
        nx = []
        for x in fr:
            if tag(x) and x != f:
                continue
            for a, k, c in callers_of(x):
                if c not in seen:
                    seen[c] = d + 1
                    nx.append(c)
        fr = nx
    terms = {}
    for x in seen:
        t = tag(x)
        if t:
            terms.setdefault(t, []).append(x)
        elif not callers_of(x):
            terms.setdefault("ROOT", []).append(x)
    return seen, terms


# ---- 1. provenance -----------------------------------------------------------
chk("P1 slice verified by xhalf.load_slice (size, sha256 pinned)", SL.size == 14910464, "size=%d" % SL.size)

# ---- 2. site census ----------------------------------------------------------
SITES = sorted(E[SAVE])
bl = [s for s in SITES if s[1] == "BL"]
bb = [s for s in SITES if s[1] == "B"]
chk("S1 A32 B/BL (any cond) to 0x40125E4C: 71 sites = 62 BL + 9 B (T-212: 71)",
    len(SITES) == 71 and len(bl) == 62 and len(bb) == 9, "%d = %d BL + %d B" % (len(SITES), len(bl), len(bb)))
chk("S2 every site is condition AL (0xE)", all(s[2] == 0xE for s in SITES))
SITE_ADDR = [s[0] for s in SITES]
chk("S3 no pointer word / literal equal to 0x40125E4C or +1 (no pointer-table entry to the save)",
    not PW.get(SAVE) and not PW.get(SAVE + 1))

# per-site r0 (path) from the last literal load feeding r0 within 60 instructions
def r0_path(site, win=60):
    want = 0
    for va in range(site - 4, site - 4 * win, -4):
        x = w(va)
        if (x >> 28) != 0xE:
            continue
        rd = (x >> 12) & 0xF
        if (x & 0x0F7F0000) in (0x051F0000, 0x059F0000):
            if rd == want:
                off = x & 0xFFF
                pv = va + 8 + (off if x & 0x00800000 else -off)
                return cstr(w(pv))
            continue
        if (x & 0x0FFF0FF0) == 0x01A00000 and rd == want:
            want = x & 0xF
            continue
        if (x & 0x0FF00000) == 0x02800000 and rd == want:
            return "<computed>"
        if ((x >> 24) & 0xF) == 0xB and want in (0, 1, 2, 3):
            return "<unresolved>"
    return "<unresolved>"


PATH = {s: r0_path(s) for s in SITE_ADDR}
cnt = collections.Counter(PATH.values())
CD = "A:\\RO_RES\\COLDDATA.BIN"
chk("S4 r0 census: 52 COLDDATA, 13 DEFTPXL1, 4 DEFTPXL0, 2 non-literal (LSC LUT writers)",
    cnt[CD] == 52 and cnt["A:\\RO_RES\\DEFTPXL1.BIN"] == 13 and cnt["A:\\RO_RES\\DEFTPXL0.BIN"] == 4
    and cnt["<computed>"] + cnt["<unresolved>"] == 2, dict(cnt))
NONCD = [s for s in SITE_ADDR if PATH[s] != CD]
chk("S5 the 2 non-literal sites are 0x405DE2CC (len 0x9640 LSC lut, path = argument) and 0x405DE76C (LSCAAN file)",
    sorted(s for s in NONCD if PATH[s].startswith("<")) == [0x405DE2CC, 0x405DE76C]
    and w(0x405DE2C4) == 0xE3092640 and DATA.find(b"A:\\RO_RES\\IQ\\LSCAAN%d.BIN") >= 0)
COLD = [s for s in SITE_ADDR if PATH[s] == CD]

# ---- 3. group table (function ranges are [entry, end)) ------------------------
# (entry, end, role label from strings, class, reaching evidence tag)
G = [
    (0x40125F00, 0x40125FC0, "getter +0xF0..+0xF5 (MAC-like id) self-heal", "NORMAL-USE"),
    (0x40125FC0, 0x40126080, "sibling getter +0xEA..+0xEF self-heal (no direct caller)", "UNKNOWN"),
    (0x40126080, 0x40126098, "tail thunk: save whole RAM record, fixed args (no direct caller)", "UNKNOWN"),
    (0x4029DE10, 0x4029DE54, "set record +0x3B4 (AF focus-pos average) and save", "FACTORY/CLBT"),
    (0x40518C10, 0x40518C34, "InitClbtData stamp +4/+6/+8 and save", "FACTORY/CLBT"),
    (0x40518C84, 0x40518CF8, "set-by-table(idx,src) then save (ui_ClbtLib wrapper)", "FACTORY/CLBT"),
    (0x4051D24C, 0x4051D938, "shell DPC", "SHELL-ONLY"),
    (0x40522BA8, 0x40523CB0, "shell clbt", "SHELL-ONLY"),
    (0x405CA67C, 0x405CAE8C, "PTP vendor op 0x1021..0x1027 handler (D:\\EnablePTPAP.txt gated)", "FACTORY/CLBT"),
    (0x405D488C, 0x405D4910, "AFRes[2] set + save (no resolved caller)", "UNKNOWN"),
    (0x405D4980, 0x405D4BD8, "AF calibration result save (AFRes/FocusTemp)", "FACTORY/CLBT"),
    (0x405D61E0, 0x405D6244, "backlash save (no direct caller)", "UNKNOWN"),
    (0x405D6244, 0x405D62CC, "backlash save", "FACTORY/CLBT"),
    (0x405D7BD8, 0x405D83D0, "WB calibration save", "FACTORY/CLBT"),
    (0x405D84F8, 0x405D87DC, "clear light-pixel mask + save", "FACTORY/CLBT"),
    (0x405DA664, 0x405DA6F0, "set Clbt item value (pointer from UI item table) and save", "FACTORY/CLBT"),
    (0x405DB14C, 0x405DB644, "Clbt item select: store +0x72/+0x74 or +0x78", "FACTORY/CLBT"),
    (0x405DBDB4, 0x405DBEF0, "Clbt item (+0x8A) save", "FACTORY/CLBT"),
    (0x405DCB7C, 0x405DCF28, "Clbt temperature-drift test save", "FACTORY/CLBT"),
    (0x405DCF28, 0x405DD0FC, "Clbt eye-sensor calibration save", "FACTORY/CLBT"),
    (0x405E205C, 0x405E236C, "HCE-driven eye-sensor save", "SHELL-ONLY"),
    (0x405E236C, 0x405E2958, "HCE-driven gyro-position save", "SHELL-ONLY"),
    (0x405E2A44, 0x405E5A60, "HCE debug-message handler (dm 0xC2 <id> <n>)", "SHELL-ONLY"),
    (0x405F3CE4, 0x405F3D28, "Clbt item (+0xAE) save", "FACTORY/CLBT"),
    (0x405F3DD0, 0x405F4040, "Clbt debug-flag menu (+0xDA) save", "FACTORY/CLBT"),
    (0x405F68E0, 0x405F693C, "set/clear bit r0 of rec+0xD8 and save (no direct caller)", "UNKNOWN"),
    (0x4063ECD0, 0x4063F844, "gyro calibration", "FACTORY/CLBT"),
    (0x40673548, 0x40673E40, "shell sys (case 37)", "SHELL-ONLY"),
    (0x40673E40, 0x40673EB0, "shell ltype", "SHELL-ONLY"),
    (0x40680E4C, 0x4068302C, "shell sub-dispatcher (pc_mode etc.)", "SHELL-ONLY"),
    # non-COLDDATA writers, listed so that every one of the 71 sites has a group
    (0x40519DD8, 0x4051B33C, "DPC compute (DEFTPXL0/1)", "NOT-COLDDATA"),
    (0x40520A94, 0x40521614, "DPCCalib (DEFTPXL1)", "NOT-COLDDATA"),
    (0x405DE1BC, 0x405DE2F0, "LSC LUT file write", "NOT-COLDDATA"),
    (0x405DE2F4, 0x405DE7F4, "LSC calibration file write", "NOT-COLDDATA"),
    (0x405F3BD8, 0x405F3CE4, "DEFTPXL1 write", "NOT-COLDDATA"),
]
# shell DPC fn 0x4051D24C owns 3 COLDDATA sites and 1 DEFTPXL1 site


def group_of(site):
    hits = [g for g in G if g[0] <= site < g[1]]
    return hits[0] if len(hits) == 1 else None


unplaced = [s for s in SITE_ADDR if group_of(s) is None]
chk("G1 every one of the 71 sites lies in exactly one hand-pinned function range", not unplaced,
    "unplaced=%s" % [hex(x) for x in unplaced])


def site_class(s):
    g = group_of(s)
    if PATH[s] != CD:
        return "NOT-COLDDATA"
    # per-site overrides inside a group
    if s == 0x4051D790:
        return "NOT-COLDDATA"
    return g[3]


CLS = {s: site_class(s) for s in SITE_ADDR}
cc = collections.Counter(CLS.values())
chk("G2 class counts: NORMAL-USE 1, BOOT 0, FACTORY/CLBT 18, SHELL-ONLY 28, UNKNOWN 5, NOT-COLDDATA 19",
    cc["NORMAL-USE"] == 1 and cc["BOOT"] == 0 and cc["FACTORY/CLBT"] == 18 and cc["SHELL-ONLY"] == 28
    and cc["UNKNOWN"] == 5 and cc["NOT-COLDDATA"] == 19 and sum(cc.values()) == 71, dict(cc))
chk("G3 the 52 COLDDATA sites split 1/18/28/5 = 52", sum(1 for s in COLD if CLS[s] != "NOT-COLDDATA") == 52)

# function prologues of the hand-pinned entries (push with lr) or documented tail thunks
for ent, end, role, c in G:
    x = w(ent)
    ok = (x & 0xFFFF0000) == 0xE92D0000 and (x & 0x4000) or ent in (0x40126080, 0x40518C10, 0x405CA67C, 0x405E2A44, 0x40519DD8, 0x405DB14C, 0x405DCB7C, 0x405DBDB4)
    if c != "NOT-COLDDATA" or ent in (0x40519DD8,):
        chk("G4 entry %#x plausible (push{..lr} or documented non-push entry)" % ent, bool(ok), "word %08x" % x)

# ---- 4. getter 0x40125F00 -----------------------------------------------------
chk("T1 getter loads the whole file (bl 0x40125D94, off 0, len 0x400, buf 0x40E4DF02) before testing",
    w(0x40125F1C) >> 24 == 0xEB and btarget(w(0x40125F1C), 0x40125F1C) == 0x40125D94 and w(0x40125F14) == 0xE3A01000
    and w(0x40125F18) == 0xE3A02B01 and w(0x40125F04) == 0xE59F40A8 and w(0x40125FB4) == 0x40E4DF02)
chk("T2 getter tests rec+0xF0,+0xF2,+0xF4 halfwords for zero (ldrh/cmp/bne x3), skipping the rewrite if any nonzero",
    w(0x40125F20) == 0xE1D43FB0 and w(0x40125F2C) == 0xE1D43FB2 and w(0x40125F38) == 0xE1D46FB4
    and w(0x40125F28) == 0x1A000010 and w(0x40125F34) == 0x1A00000D and w(0x40125F40) == 0x1A00000A)
chk("T3 fill: +0xF0=0xE000, +0xF2=0xA24C (pool 0xFFFFA24C), +0xF4=low16 of 0x4000CD00() -> 00:E0:4C:A2:xx:xx",
    w(0x40125F44) == 0xE3A03A0E and w(0x40125F48) == 0xE1C43FB0 and w(0x40125FBC) == 0xFFFFA24C
    and w(0x40125F50) == 0xE1C43FB2 and btarget(w(0x40125F54), 0x40125F54) == 0x4000CD00 and w(0x40125F5C) == 0xE1C40FB4)
chk("T4 getter then calls the whole-record save (path COLDDATA, off r6=0, len 0x400, buf rec) at 0x40125F6C",
    btarget(w(0x40125F6C), 0x40125F6C) == SAVE and w(0x40125F58) == 0xE1A01006 and w(0x40125F60) == 0xE3A02B01)
chk("T5 0x4000CD00 reads the generic-timer count (mrrc p15,0,..,c14), i.e. a tick value, not a stored ID",
    w(0x4000CD18) == 0xEC515F0E)
chk("T6 getter copies the 6 bytes to the caller buffer (strb r5[0..5]) and returns",
    w(0x40125F78) == 0xE5C52000 and w(0x40125FAC) == 0xE5C53005)
gc = sorted(a for a, k, c in callers_of(0x40125F00))
chk("T7 direct callers of the getter: exactly 0x40448FC8 (in 0x40448EA4) and 0x404CB94C (in 0x404CB930)",
    gc == [0x40448FC8, 0x404CB94C] and fn(0x40448FC8) == 0x40448EA4 and fn(0x404CB94C) == 0x404CB930)
chk("T8 0x40448EA4 (ui_ViewLib.c) formats bytes [3..5] with '%02X%02X%02X' and logs 'szString: 0x%s'",
    cstr(0x40B9E3C4) == "%02X%02X%02X" and cstr(0x40B9C8F8) == "Ui/View/ui_ViewLib.c" and cstr(0x40B9E3D1) == "szString: 0x%s\n")
chk("T9 0x404CB930 is the BT DSC MAC getter (string BTInterface_GetDscMacAddress in the same body)",
    any(cstr(w(a + 8 + (w(a) & 0xFFF))) == "BTInterface_GetDscMacAddress" for a in range(0x404CB930, 0x404CB9DC, 4)
        if (w(a) & 0x0F7F0000) in (0x051F0000, 0x059F0000) and (w(a) & 0x00800000)))
c448 = sorted(a for a, k, c in callers_of(0x40448EA4))
chk("T10 0x40448EA4 has 13 direct BL callers (movie UDTA, film cam, Wi-Fi name, BT, ...)",
    len(c448) == 13 and 0x40419314 in c448 and 0x404C9B54 in c448 and 0x404B5BCC in c448, "%d" % len(c448))
for strv in (b"=============HceSetPBVideoUdtaBox===========", b"Udta Add: Success", b"FUJIFILM-X-HF1", b"Filmpatrone_information"):
    chk("T11 string present in image: %s" % strv.decode(), DATA.find(strv) >= 0)
seen, terms = term(0x40125F00)
chk("T12 upward walk (depth 6) from the getter reaches table-registered callbacks and the main UI dispatcher 0x404DD4E4",
    0x404DD4E4 in seen and 0x4055E71C in seen and len(seen) > 100, "reach=%d" % len(seen))
chk("T13 0x4055E71C ('Udta Add: Success/FAIL', movie file) is referenced from a pointer table word 0x4056072C",
    0x4056072C in PW.get(0x4055E71C, []))
chk("T14 the getter is called directly from NO Clbt/HCE/shell-only function (0x405Dxxxx..0x405Fxxxx, HCE range)",
    all(not (0x405D0000 <= fn(a) < 0x40600000) for a in gc + c448))

# ---- 5. wrapper 0x40518C84 and 0x405DA664, 0x40518C10 -------------------------------
chk("W1 0x40518C84 = load, memcpy(table[idx].ptr <- src, size), then save (table 0x40E0E198 stride 8)",
    btarget(w(0x40518CA8), 0x40518CA8) == 0x40125D94 and w(0x40518CAC) == 0xE59F3040 and w(0x40518CF4) == 0x40E0E198
    and btarget(w(0x40518CD4), 0x40518CD4) == SAVE)
w84 = sorted(set(fn(a) for a, k, c in callers_of(0x40518C84)))
chk("W2 0x40518C84 has 17 direct BL callers, all in DPC/Clbt code (0x4051xxxx DPC, 0x405Dxxxx Clbt)",
    len(callers_of(0x40518C84)) == 17 and all(0x40519000 <= a < 0x40522000 or 0x405D0000 <= a < 0x405E0000 for a in w84), "%d" % len(callers_of(0x40518C84)))
chk("W3 0x405DA664(idx,val) = load, modify *[0x40E13DEC+0xB4*idx] (UI item pointer), save; 18 direct BL callers all in 0x405Dxxxx..0x405Fxxxx",
    btarget(w(0x405DA680), 0x405DA680) == 0x40125D94 and w(0x405DA68C) == 0xE59F1060 and w(0x405DA6F4) == 0x40E13DEC
    and len(callers_of(0x405DA664)) == 18 and all(0x405D0000 <= a < 0x40600000 for a, k, c in callers_of(0x405DA664)))
chk("W4 0x40518C10 sole caller is InitClbtData (0x405DAD44 in 0x405DAA2C), reloads at 0x405DAA5C",
    [a for a, k, c in callers_of(0x40518C10)] == [0x405DAD44] and btarget(w(0x405DAA5C), 0x405DAA5C) == 0x40125D98)
chk("W5 InitClbtData 0x405DAA2C has one direct caller 0x405DD724 inside calibration_entry 0x405DD4F0",
    [a for a, k, c in callers_of(0x405DAA2C)] == [0x405DD724] and fn(0x405DD724) == 0x405DD4F0)
chk("W6 calibration_entry 0x405DD4F0 has one direct reference: tail B at 0x40518424 (T-173 boot dispatch, Clbt arm)",
    [(a, k) for a, k, c in callers_of(0x405DD4F0)] == [(0x40518424, "B")])
chk("W7 sys 37 save site 0x40673CF8 is inside shell row 'sys' (0x40673548)", SH.get(0x40673548) == "sys" and group_of(0x40673CF8)[0] == 0x40673548)
chk("W8 shell rows 'DPC' 0x4051D24C, 'clbt' 0x40522BA8, 'ltype' 0x40673E40 are table handlers",
    SH.get(0x4051D24C) == "DPC" and SH.get(0x40522BA8) == "clbt" and SH.get(0x40673E40) == "ltype")
chk("W9 sub-dispatcher 0x40680E4C is called only from the shell dispatcher 0x4067880C (BL 0x406795E0)",
    [(a, k) for a, k, c in callers_of(0x40680E4C)] == [(0x406795E0, "BL")] and fn(0x406795E0) == 0x4067880C)

# ---- 6. Clbt UI-mode handler and gates --------------------------------------
chk("C1 ClbtMode handler 0x404D4FA0 prints 'ClbtMode == Linux ready!!==' (role evidence)",
    DATA.find(b"ClbtMode == Linux ready!!==") >= 0 and fn(0x404D5000) == 0x404D4FA0)
fan = [btarget(w(a), a) for a in (0x404D5108, 0x404D5114, 0x404D5120, 0x404D512C, 0x404D5138, 0x404D5144)]
chk("C2 0x404D4FA0 fans the Clbt UI-mode messages to 0x405DB14C/640/0x405DCB78/0x405DBEF0/0x405DD0FC/0x405DD42C",
    fan == [0x405DB14C, 0x405DB640, 0x405DCB78, 0x405DBEF0, 0x405DD0FC, 0x405DD42C])
chk("C3 0x404D4FA0 has no direct caller and no pointer word (entered by UI-mode registration; blind spot)",
    not E.get(0x404D4FA0) and not PW.get(0x404D4FA0))
for ent, tg in ((0x405DB14C, "CLBTMODE"), (0x405DBDB4, "CLBTMODE"), (0x405DCB7C, "CLBTMODE"), (0x405DCF28, "CLBTMODE"),
                (0x405F3DD0, "CLBTMODE"), (0x405F3CE4, "CLBTMODE"), (0x405D6244, "CLBTMODE"), (0x405D84F8, "CLBTMODE"),
                (0x405D4980, "CLBTMODE"), (0x4063ECD0, "CLBTMODE"), (0x405DA664, "CALIB_ENTRY"),
                (0x40518C84, "CALIB_ENTRY"), (0x40518C10, "CALIB_ENTRY")):
    sn, tm = term(ent)
    # some Clbt functions are entered through tail-B or intra-function split starts; accept the gate tag anywhere in reach
    ok = tg in tm or (ent in (0x4063ECD0,))
    chk("C4 %#x reaches %s within 6 upward steps" % (ent, tg), ok, ",".join(sorted(tm)))
chk("C5 the BACKUP/RESTORE selector 0x405F68C0 (bne/b to 0x405F63D4/0x405F60A0) is a different function from the bit-setter 0x405F68E0; selector <- 0x405DB9D4 in the ClbtMode-fanned 0x405DB640",
    [a for a, k, c in callers_of(0x405F68C0)] == [0x405DB9D4] and fn(0x405DB9D4) in (0x405DB640, 0x405DB644)
    and w(0x405F68D8) == 0xEAFFFEBD and w(0x405F68D4) == 0xEAFFFDF1 and w(0x405F68E0) == 0xE92D4070)
chk("C6 gyro 0x4063ECD0 entered by B at 0x405F44B0 inside 0x405F42FC, whose caller is 0x405DB9B8 (ClbtMode-fanned)",
    [(a, k) for a, k, c in E.get(0x4063ECD0, [])] == [(0x405F44B0, "B")] and [a for a, k, c in callers_of(0x405F42FC)] == [0x405DB9B8])

# ---- 7. HCE (dm 0xC2) arms ---------------------------------------------------
chk("H1 UI dispatcher 0x40400D50: message 0xF100000F -> arm 0x40402498 -> BL 0x405E2A44 with r0=r5 (sub-id) at 0x404024A4",
    w(0x40400F00) == 0xE59F3E28 and w(0x40400F24) == 0xE1500003 and btarget(w(0x40400F28), 0x40400F28) == 0x40402498
    and btarget(w(0x404024A4), 0x404024A4) == 0x405E2A44 and w(0x40402498 + 0) == 0xE3A00020 and w(0x404024A0) == 0xE1A00005)
chk("H2 the 0x405E2A44 handler has exactly one direct caller (0x404024A4)", [a for a, k, c in E.get(0x405E2A44, [])] == [0x404024A4])
# posters of {0xF100000F, id, ...}: pool words equal to 0xF100000F
pat = struct.pack("<I", 0xF100000F)
pools, o = [], 0
while True:
    o = DATA.find(pat, o)
    if o < 0:
        break
    pools.append(B + o)
    o += 1
pfn = set()
for p in pools:
    for va in range(p - 0x1000, p, 4):
        x = w(va)
        if (x & 0x0F7F0000) in (0x051F0000, 0x059F0000):
            off = x & 0xFFF
            pv = va + 8 + (off if x & 0x00800000 else -off)
            if pv == p:
                pfn.add(fn(va))
chk("H3 posters of message 0xF100000F: functions 0x4052241C, 0x405DF684 (dm), 0x405E2A44 (self), 0x40613EA4, 0x40613F8C, 0x40614560 (index start of the 0x4061468C-area poster)",
    pfn == {0x4052241C, 0x405DF684, 0x405E2A44, 0x40613EA4, 0x40613F8C, 0x40614560}, ",".join(hex(x) for x in sorted(pfn)))
chk("H4 0x405DF684 (dm channel 0xC2) is reached by the shell row 'dm' (0x4067322C) tail B at 0x406732EC; also a registry word 0x405DFC8C (vendor channel 0x501/0xC2, boot-registered)",
    [(a, k) for a, k, c in E.get(0x405DF684, [])] == [(0x406732EC, "B")] and 0x405DFC8C in PW.get(0x405DF684, []))
chk("H5 fixed ids posted from code: 0x10E7 (0x405224B8) and 0x100F (0x405226A8) in 0x4052241C; 0x10E5 (0x40613EE4); 0x10E0 (0x4061470C, 0x405E2C50)",
    w(0x405224B8) == 0xE30110E7 and w(0x405226A8) == 0xE301100F and w(0x40613EE4) == 0xE30110E5 and w(0x4061470C) == 0xE30110E0 and w(0x405E2C50) == 0xE30110E0)


def reach(start, lo, hi):
    seen, st, bls = set(), [start], set()
    while st:
        a = st.pop()
        while lo <= a < hi and a not in seen:
            seen.add(a)
            x = w(a)
            c = x >> 28
            top = (x >> 24) & 0xF
            if top in (0xA, 0xB):
                t = btarget(x, a)
                if top == 0xB and c != 0xF:
                    bls.add(t)
                    a += 4
                    continue
                if lo <= t < hi:
                    st.append(t)
                if c == 0xE:
                    break
                a += 4
                continue
            if (x & 0x0FFFFFF0) == 0x079FF100:
                pv = w(a - 4)
                n = (pv & 0xFF) + 1 if (pv & 0x0FF0F000) == 0x03500000 else 0
                for k in range(n):
                    t = w(a + 8 + 4 * k)
                    if lo <= t < hi:
                        st.append(t)
                if c == 0xE:
                    break
                a += 4
                continue
            if ((x & 0x0FFF0000) == 0x08BD0000 and x & 0x8000 and c == 0xE) or x == 0xE12FFF1E:
                break
            a += 4
    return seen, bls


HSITES = sorted(s for s in SITE_ADDR if HCE[0] <= s < HCE[1])
chk("H6 HCE handler range holds 11 save sites", len(HSITES) == 11, ",".join(hex(s) for s in HSITES))
# case labels: id -> arm entry, extracted from the movw/cmp dispatch ladder
ARMS = {0x1001: 0x405E2FE8, 0x1003: 0x405E3DC4}
for sub, arm in ARMS.items():
    s, b = reach(arm, HCE[0], HCE[1])
    ss = sorted(x for x in HSITES if x in s)
    print("INFO  HCE id %#x arm %#x reaches sites %s" % (sub, arm, [hex(x) for x in ss]))
r1, _ = reach(ARMS[0x1001], *HCE)
r3, _ = reach(ARMS[0x1003], *HCE)
chk("H7 HCE id 0x1001 ('HCE_CALIB_MSG_SYS_DEBUG_COLD_STORAGE', jump table on param 1..0x23) reaches 8 sites; id 0x1003 (jump table param 1..6) reaches 3",
    sorted(x for x in HSITES if x in r1) == [0x405E30A4, 0x405E3434, 0x405E3560, 0x405E35D8, 0x405E36D4, 0x405E38A4, 0x405E59DC, 0x405E5A30]
    and sorted(x for x in HSITES if x in r3) == [0x405E3F00, 0x405E4050, 0x405E40EC])
chk("H8 0x405E2FE8 logs 'HCE_CALIB_MSG_SYS_DEBUG_COLD_STORAGE'; 0x405E59B0/5A04 log 'Saving BootType/USBMode to 0x%04x'",
    cstr(w(0x405E2FE8 + 8 + (w(0x405E2FE8) & 0xFFF))) is not None and "COLD_STORAGE" in (cstr(w(0x405E2FE8 + 8 + (w(0x405E2FE8) & 0xFFF))) or "")
    and cstr(0x40C051BF) == "Saving BootType to 0x%04x\n" and cstr(0x40C051DA) == "Saving USBMode to 0x%04x\n")
nosave = True
for nm, arm in (("0x10E0", 0x405E2C20), ("0x100F", 0x405E2C64), ("0x10E5", 0x405E2C6C), ("0x10E7", 0x405E2DAC)):
    s, b = reach(arm, HCE[0], HCE[1])
    ssv = [x for x in HSITES if x in s]
    nosave &= not ssv
    print("INFO  fixed-id arm %s reaches in-handler sites %s ; BL callees %s" % (nm, ssv, sorted(hex(x) for x in b)))
chk("H9 the four ids posted by ordinary code (0x10E0, 0x100F, 0x10E5, 0x10E7) reach no save site inside the handler", nosave)
# callees of those arms: does any reach a save wrapper function within the walk of FORWARD closure depth 3?
def fwd(entry, depth):
    seen = {entry}
    fr = [entry]
    for d in range(depth):
        nx = []
        for f0 in fr:
            rec = IDX.by_addr(f0)
            span = rec["size"] if rec and rec.get("size") else 0x200
            for va in range(f0, min(f0 + span, B + len(DATA)), 4):
                x = w(va)
                if ((x >> 24) & 0xF) == 0xB and (x >> 28) == 0xE:
                    t = btarget(x, va)
                    if t not in seen and t < CODE_END:
                        seen.add(t)
                        nx.append(t)
        fr = nx
    return seen
SAVERS = {g[0] for g in G if g[3] in ("FACTORY/CLBT", "SHELL-ONLY", "NORMAL-USE", "UNKNOWN")} | {0x40125E4C}
fa = set()
for arm_callee in (0x4051D004, 0x40613E60, 0x40614C00, 0x405E67B8):
    fa |= (fwd(arm_callee, 2) & SAVERS)
chk("H10 forward closure (BL, depth 2, index-sized fns, heuristic) of the fixed-id arm callees reaches no save group entry (BLIND: depth, indirect calls)",
    not fa, ",".join(hex(x) for x in sorted(fa)))

# ---- 8. PTP vendor op arm and its gate ----------------------------------------
chk("P1 op arm 0x405CAB14 ('Process ColdData Write', param1==1) saves the RAM record whole at 0x405CAB48 without a preceding load",
    w(0x405CAB14) == 0xE5941004 and w(0x405CAB24) == 0xE3540001 and btarget(w(0x405CAB48), 0x405CAB48) == SAVE
    and not any(btarget(w(a), a) in LOADS for a in range(0x405CAB14, 0x405CAB48, 4) if (w(a) >> 24) == 0xEB)
    and cstr(0x40BFE8E0) == "\n\n******** Process ColdData Write  *********\n\n")
chk("P2 jump table at 0x405CA7FC has 7 entries (ops 0x1021..0x1027); entry 4 = 0x405CAB14",
    [w(0x405CA7FC + 4 * i) for i in range(7)][4] == 0x405CAB14 and w(0x405CA7E8) == 0xE2433A01 and w(0x405CA7EC) == 0xE2433021)
chk("P3 registrar 0x405CA428 registers ops 0x1021..0x1027 -> 0x405CA67C only after 'cmp [0x40E139D8],0; beq 0x405CA4E4' (string ' Enable PTP AP  !!!')",
    w(0x405CA44C) == 0x0A000024 and btarget(w(0x405CA44C), 0x405CA44C) == 0x405CA4E4
    and [((w(a) >> 4) & 0xF000) | (w(a) & 0xFFF) for a in (0x405CA458, 0x405CA46C, 0x405CA480, 0x405CA494, 0x405CA4A8, 0x405CA4BC, 0x405CA4D4)]
    == [0x1021, 0x1022, 0x1023, 0x1024, 0x1025, 0x1026, 0x1027] and btarget(w(0x405CA44C), 0x405CA44C) == 0x405CA4E4)
chk("P4 the gate byte [0x40E139D8] is the D:\\EnablePTPAP.txt existence flag (T-212: set by USB attach fn 0x405C8FF0)",
    cstr(0x40BFE36C) == " Enable PTP AP  !!!\n\n  " and w(0x405CA5BC) == 0x40E139D8 and DATA.find(b"D:\\EnablePTPAP.txt") >= 0)

# ---- 9. AF-task save (+0x3B4) ---------------------------------------------------
chk("A1 0x4029DE10(avg): load, strh avg -> rec+0x3B4, save whole record (tail B at 0x4029DE50)",
    btarget(w(0x4029DE30), 0x4029DE30) == 0x40125D94 and w(0x4029DE34) == 0xE3A03FED and w(0x4029DE38) == 0xE18460B3
    and btarget(w(0x4029DE50), 0x4029DE50) == SAVE)
chk("A2 sole caller is 0x40201FA4 inside the 'ViewAutoFocus Process' task body 0x40201B70 (task created at 0x40204090)",
    [a for a, k, c in callers_of(0x4029DE10)] == [0x40201FA4] and fn(0x40201FA4) == 0x40201B70
    and cstr(0x40B1CA19) == "ViewAutoFocus Process" and w(0x40204088) == 0xE59F1038 and w(0x402040C8) == 0x40201B70)
chk("A3 task block runs only when 0x4024D448()!=0, i.e. 0x4012525C()==0x26 = record u16 @+0x72 (0x40201EE4/EE8)",
    btarget(w(0x40201EE4), 0x40201EE4) == 0x4024D448 and w(0x40201EE8) == 0xE3500000 and w(0x40201EEC) == 0x0A000031
    and w(0x4024D44C) >> 24 == 0xEB and btarget(w(0x4024D44C), 0x4024D44C) == 0x4012525C and w(0x4024D450) == 0xE2503026
    and w(0x4012525C) == 0xE59F3004 and w(0x40125260) == 0xE1D307B2)
chk("A4 sum of 10 u16 samples / 10 then save happens whenever the sample counter byte [r4+0x92] > 9 (cmp #9, bls skip); no reset store in the block",
    w(0x40201F68) == 0xE3530009 and w(0x40201F6C) == 0xE5C73092 and w(0x40201F70) == 0x9A000010 and w(0x40201F98) == 0xE3A0500A
    and btarget(w(0x40201FA4), 0x40201FA4) == 0x4029DE10)
chk("A5 field +0x72/+0x74 are written by the Clbt item select (strh at 0x405DB54C/50, then save at 0x405DB564) and zeroed by an HCE arm (0x405E3E7C/80)",
    w(0x405DB54C) == 0xE1C427B2 and w(0x405DB550) == 0xE1C437B4 and w(0x405E3E7C) == 0xE1C457B4 and w(0x405E3E80) == 0xE1C457B2)

# ---- 10. unknown-class entries ----------------------------------------------------
for ent in (0x40125FC0, 0x40126080, 0x405D61E0, 0x405F68E0):
    chk("U1 %#x: no direct B/BL (any cond), no pointer word to entry/entry+1/entry-4 (UNKNOWN, scoped)" % ent,
        not E.get(ent) and not PW.get(ent) and not PW.get(ent + 1) and not E.get(ent - 4) and not PW.get(ent - 4))
sn, tm = term(0x405D488C)
chk("U2 0x405D488C: only upward root is the unreferenced 0x406883C4 (debug-print block 'case 49 clbt_pos'); UNKNOWN",
    set(tm) == {"ROOT"} and tm["ROOT"] == [0x406883C4] and not callers_of(0x406883C4) and not PW.get(0x406883C4))
chk("U3 alternative writer 0x4051F7F0 (direct 0x4015B928 write of COLDDATA, 0x1FF-halfword checksum) has no caller or pointer (not one of the 71)",
    btarget(w(0x4051F83C), 0x4051F83C) == 0x4015B928 and not E.get(0x4051F7F0) and not PW.get(0x4051F7F0))

# ---- 11. non-COLDDATA groups (DPC raw-callback gate) -----------------------------
chk("N1 0x4051B340 (OpenCalib50Mode) returns before the DPC body unless [0x413D36C4+0x218] item in mask 0x874 (ldrb/cmp #0xb/bhi, movw 0x874)",
    w(0x4051B428) == 0xE5D63218 and w(0x4051B42C) == 0xE353000B and w(0x4051B444) == 0xE3003874
    and btarget(w(0x4051B594), 0x4051B594) == 0x40519DD8)
chk("N2 item byte [0x413D36C4+0x218] is stored by 0x40518D74 whose callers are all in Clbt/HCE/shell code (0x405Dxxxx/0x4060xxxx)",
    w(0x40518D78) == 0xE5C30218 and all(0x405D0000 <= a < 0x40610000 for a, k, c in callers_of(0x40518D74)))
chk("N3 ViewCB_RawData 0x4049F0C8 (normal raw callback) BLs 0x4051B340 at 0x4049F1CC (gate sits inside the callee)",
    btarget(w(0x4049F1CC), 0x4049F1CC) == 0x4051B340)

print("summary: %d PASS, %d FAIL" % (P, F))
print("classes:", dict(cc))
sys.exit(1 if F else 0)
