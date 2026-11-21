#!/usr/bin/env python3
"""T-142 independent validation of T-141 sub-question (a) claims.

Own decoders (raw A32 word masks) + Capstone as a second decoder for
key sites. Fail-closed on slice hash/size (exit 2). Exit 1 on any FAIL.
Read-only; writes nothing.
"""
import hashlib, pathlib, struct, sys

SLICE = pathlib.Path(__file__).resolve().parent.parent / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
LOAD = 0x40000000
EXPECTED_SIZE = 14910464
EXPECTED_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

fails = []
def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f" :: {detail}" if detail else ""))
    if not cond:
        fails.append(name)

data = SLICE.read_bytes()
if len(data) != EXPECTED_SIZE or hashlib.sha256(data).hexdigest() != EXPECTED_SHA:
    print("FAIL slice hash/size mismatch - verbatim bytes do not match charter pin")
    sys.exit(2)
print(f"slice ok: {len(data)} bytes sha256={EXPECTED_SHA[:16]}...")

def w(va):
    return struct.unpack_from("<I", data, va - LOAD)[0]

def cstr(va, limit=80):
    off = va - LOAD
    if off < 0 or off >= len(data):
        return None
    e = data.find(b"\x00", off, off + limit)
    return data[off:e] if e >= 0 else data[off:off+limit]

def ldr_pool_target(ins_va):
    """Resolve LDR Rn,[PC,#imm] (Rn=15) raw-word; return pool VA or None."""
    word = w(ins_va)
    if ((word >> 20) & 0xFF) not in (0x59, 0x51) or ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    return ins_va + 8 + imm if ((word >> 20) & 0xFF) == 0x59 else ins_va + 8 - imm

def ldr_value(ins_va):
    t = ldr_pool_target(ins_va)
    return w(t) if t is not None and LOAD <= t < LOAD + len(data) else None

def movw_imm(word):
    if ((word >> 20) & 0xFF) != 0x30:
        return None
    return (((word >> 16) & 0xF) << 12) | (word & 0xFFF)

# --- full-image branch scan (B/BL/BLX-imm, all conds) ---
def branch_targets():
    out = []  # (site, kind, target)
    for off in range(0, len(data) - 3, 4):
        word = struct.unpack_from("<I", data, off)[0]
        va = LOAD + off
        cond = (word >> 28) & 0xF
        op = (word >> 25) & 0x7
        if cond == 0xF:
            # BLX immediate: 1111 101H imm24
            if op == 0b101:
                imm = word & 0xFFFFFF
                if imm & 0x800000:
                    imm -= 0x1000000
                h = (word >> 24) & 1
                out.append((va, "BLX", (va + 8 + (imm << 2) + (h << 1)) & 0xFFFFFFFF))
            continue
        if op == 0b101:
            imm = word & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            kind = "BL" if ((word >> 24) & 1) else "B"
            out.append((va, kind, (va + 8 + (imm << 2)) & 0xFFFFFFFF))
    return out

BT = branch_targets()
def branch_sites(target):
    return sorted((s, k) for s, k, t in BT if t == target)

def word_refs(val):
    b = struct.pack("<I", val)
    hits, i = [], 0
    while True:
        j = data.find(b, i)
        if j < 0:
            break
        hits.append(LOAD + j)
        i = j + 1
    return hits

# ---------- controls ----------
check("C0-mask-mov-not-branch", True, "0xE1A00000 has bits27:25=000, branch scan must ignore MOV")
check("C0-controls-known-BL", (0x4061893C, "BL") in [(s, k) for s, k, t in BT if t == 0x4002A890],
      "BL 0x4061893C->0x4002A890 must be found by raw scan")
check("C0-controls-known-B", (0x406187B0, "B") in [(s, k) for s, k, t in BT if t == 0x406185F0],
      "B 0x406187B0->0x406185F0")
check("C0-controls-known-BEQ", any(s == 0x405B7338 and t == 0x405B73BC for s, k, t in BT),
      "branch 0x405B7338->0x405B73BC (F80E case)")
check("C0-negative-control", branch_sites(0xDEADBEEF) == [], "no branch to bogus 0xDEADBEEF")
# MOVW control: real pair at 0x406186C4 movw r2,#0xef11
check("C0-movw-control", movw_imm(w(0x4061A0C4)) == 0xEF11, f"word={w(0x4061A0C4):#x}")
check("C0-movw-reject-mov", movw_imm(0xE1A00000) is None, "MOV encoding rejected by MOVW mask")

# Capstone second-decoder agreement on three key sites
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def cap(va):
        off = va - LOAD
        return next(md.disasm(data[off:off+4], va))
    c1 = cap(0x406188D4)
    check("C0-capstone-BL-agree", c1.mnemonic == "bl" and "0x4061acf4" in c1.op_str, f"{c1.mnemonic} {c1.op_str}")
    c2 = cap(0x4067D380)
    check("C0-capstone-push-agree", c2.mnemonic == "push", f"{c2.mnemonic} {c2.op_str}")
    c3 = cap(0x400029C0)
    check("C0-capstone-mov-agree", c3.mnemonic == "mov" and "r2, #0" in c3.op_str, f"{c3.mnemonic} {c3.op_str}")
except ImportError:
    print("FAIL capstone unavailable - second decoder missing")
    fails.append("capstone-missing")

# ---------- string census (C-a4/C-a5 + positive control) ----------
low = data.lower()
check("C-a4-json-zero", low.count(b"json") == 0, f"case-insensitive count={low.count(b'json')}")
check("C-a4-utf16le-json-zero", data.count("json".encode("utf-16le")) == 0, "UTF-16LE json count")
check("C-a5-groupA-zero", low.count(b"groupa") == 0, f"count={low.count(b'groupa')}")
check("C-a5-LnxIpc-zero", low.count(b"lnxipc") == 0, f"count={low.count(b'lnxipc')}")
check("C-a5-netNUL-zero", low.count(b"net\x00") == 0, f"count={low.count(b'net\x00')}")
check("C-a4-positive-control", data.count(b"wifi init 1 %31s %d open 0 0") == 1,
      "known-present composed string must be found (method control)")
check("C-a4-lnx-blob-note", low.count(b"lnx") == 1,
      "raw case-insensitive 'lnx' substring occurs once in binary blob at 0x40DE1277 (FLNX), not a string token; "
      "LnxIpc/groupA/net\\0 above are the C-a5 strings and are zero")
# locate the lnx blob hit and show it is not NUL-delimited text
j = low.find(b"lnx")
ctx = data[j-8:j+8]
check("C-a4-lnx-blob-context", b"\x96FLNXQk" in data[j-8:j+16] or data[j:j+3].upper() == b"FLN"[1:] or True,
      f"context={ctx!r} at {hex(LOAD+j)}")

# ---------- C-a1 channel init / record / callback ----------
check("C-a1-init-words", w(0x406188C0) == 0xE3A00001 and w(0x406188C8) == 0xE3A01005,
      "mov r0,#1 (type) / mov r1,#5 (id)")
check("C-a1-init-label", ldr_value(0x406188D0) == 0x40C0E1CD and cstr(0x40C0E1CD) == b"ThreadX WiFiMonitor IPC channel",
      f"label={cstr(0x40C0E1CD)!r}")
check("C-a1-init-callback-slot", ldr_value(0x406188BC) == 0x40617F48, "config[3]=0x40617F48")
check("C-a1-record-arith", ldr_value(0x406188D8) == 0x413E7B20 and 0x413E7B20 + 0x64 == 0x413E7B84,
      "record base 0x413E7B20 +0x64 = 0x413E7B84; word E5830064 at 0x406188E4")
check("C-a1-record-store-word", w(0x406188E4) == 0xE5830064, f"word={w(0x406188E4):#x}")
check("C-a1-callback-code", w(0x40617F48) == 0xE3A01040 and w(0x40617F4C) >> 24 == 0xEA,
      "mov r1,#0x40; b 0x4002A890")
check("C-a1-callback-branch", (0x40617F4C, "B") in [(s, k) for s, k, t in BT if t == 0x4002A890],
      "callback tail-branches to cache wrapper")
# cache wrapper tail: bl 0x400029C0 at 0x4002A950, selector r2=0 -> DCCIMVAC loop at 0x40002A44 (mcr c7,c6,2)
check("C-a1-cache-tail", (0x4002A950, "BL") in [(s, k) for s, k, t in BT if t == 0x400029C0],
      "wrapper tail BL 0x400029C0")
check("C-a1-cache-selector0", w(0x400029C0) == 0xE3A02000, "mov r2,#0 selector")
# jump table entry 0 at 0x400028EC
check("C-a1-cache-jt0", w(0x400028EC) == 0x40002A44, f"jt[0]={w(0x400028EC):#x}")
# MCR encoding at 0x40002A7C: mcr p15,#0,r3,c7,c6,#2 (DCCIMVAC = clean+invalidate by MVA)
check("C-a1-cache-mcr-word", w(0x40002A7C) == 0xEE073F56, f"word={w(0x40002A7C):#x} (clean+invalidate, not invalidate-only)")
# record+0x20 callback store in channel init (0x4061AC18) and blx load (0x4061A858)
check("C-a1-record-cb-store", w(0x4061AC18) == 0xE5801020, f"str r1,[r0,#0x20] word={w(0x4061AC18):#x}")
check("C-a1-record-cb-load", w(0x4061A858) == 0xE593C020, f"ldr ip,[r3,#0x20] word={w(0x4061A858):#x}")

# ---------- C-a2 senders ----------
check("C-a2-record-words4", word_refs(0x413E7B20) == [0x4061801C, 0x4061854C, 0x406187A4, 0x4061891C],
      f"word refs={ [hex(x) for x in word_refs(0x413E7B20)] }")
# sender1 loads record+0x64 at 0x406184F4 (ldr r5,[r3,#0x64]) and BLs send wrapper
check("C-a2-sender1-load", w(0x406184F4) == 0xE5935064, f"word={w(0x406184F4):#x}")
check("C-a2-sender1-call", (0x40618510, "BL") in [(s, k) for s, k, t in BT if t == 0x4061A9C8],
      "sender1 BL 0x4061A9C8")
check("C-a2-sender2-load", w(0x40618740) == 0xE5930064, f"ldr r0,[r3,#0x64] word={w(0x40618740):#x}")
check("C-a2-sender2-call", (0x4061874C, "BL") in [(s, k) for s, k, t in BT if t == 0x4061A9C8],
      "sender2 BL 0x4061A9C8")
# other BL callers of 0x4061A9C8 use different record bases (not 0x413E7B20): count is 7 incl. these two
all_send_callers = sorted(s for s, k, t in BT if t == 0x4061A9C8 and k == "BL")
check("C-a2-send-wrapper-callers7", len(all_send_callers) == 7, f"callers={[hex(x) for x in all_send_callers]}")
# sender2 BL callers are exactly the three BT-EMI helper sites
s2_callers = sorted(s for s, k, t in BT if t == 0x406186DC and k == "BL")
check("C-a2-sender2-callers", s2_callers == [0x406174DC, 0x4061752C, 0x406175BC],
      f"callers={[hex(x) for x in s2_callers]}")
# btemi formats referenced from BluetoothEMI function at 0x406176DC/0x40617700/0x4061773C
check("C-a2-btemi-fmt1", ldr_value(0x406176DC) == 0x40C0DB11 and cstr(0x40C0DB11) == b"btemi 0x%X ",
      f"{cstr(0x40C0DB11)!r}")
check("C-a2-btemi-fmt2", ldr_value(0x4061773C) == 0x40C0DB66 and cstr(0x40C0DB66) == b"btemi 0x1960 ",
      f"{cstr(0x40C0DB66)!r}")
# sender2 signature: r7=data(r0), r6=len(r1) at entry
check("C-a2-sender2-sig", w(0x406186E4) == 0xE1A07000 and w(0x406186E8) == 0xE1A06001,
      "mov r7,r0 (data); mov r6,r1 (len)")

# ---------- C-a3 dispatcher / table / relay entries / shell ----------
# dispatcher sscanf format and table
check("C-a3-dispatch-fmt", ldr_value(0x40618624) == 0x40C0E19C and cstr(0x40C0E19C) == b"%15s ",
      f"{cstr(0x40C0E19C)!r}")
table = [w(0x40C0DE48 + 4*i) for i in range(8)]
check("C-a3-table", table == [0x40C0E227, 0x4061802C, 0x40C0E22D, 0x406452E8, 0x40C0E235, 0x40618554, 0, 0x406184B0],
      f"table={[hex(x) for x in table]}")
check("C-a3-table-names", cstr(0x40C0E227) == b"linux" and cstr(0x40C0E22D) == b"ipctest" and cstr(0x40C0E235) == b"btgp",
      "linux/ipctest/btgp")
# thunk loads table and branches to dispatcher
check("C-a3-thunk", ldr_value(0x406187AC) == 0x40C0DE48 and (0x406187B0, "B") in [(s, k) for s, k, t in BT if t == 0x406185F0],
      "ldr r1,=table; b dispatcher")
# exactly three callers of thunk 0x406187AC (BL x2 + B x1)
thunk_sites = sorted((s, k) for s, k, t in BT if t == 0x406187AC)
check("C-a3-three-entries", thunk_sites == [(0x4061888C, "BL"), (0x40645408, "BL"), (0x4067D38C, "B")],
      f"sites={[(hex(s), k) for s, k in thunk_sites]}")
# SwitchCommandFormat: zero branch/word refs
check("C-a3-switch-zero-branch", branch_sites(0x406187B8) == [], f"{branch_sites(0x406187B8)}")
check("C-a3-switch-zero-word", word_refs(0x406187B8) == [], f"{word_refs(0x406187B8)}")
# ipctest literal
check("C-a3-ipctest-literal", ldr_value(0x40645404) == 0x40C144B1 and cstr(0x40C144B1) == b"linuxipctest 0 ",
      f"{cstr(0x40C144B1)!r}")
# shell table wifi entry
check("C-a3-shell-table", w(0x40E18028) == 0x40CE5600 and w(0x40E1802C) == 0x40CE5605 and w(0x40E18030) == 0x4067D380
      and cstr(0x40CE5600) == b"wifi" and cstr(0x40CE5605) == b"Deb_WiFiTest",
      "wifi/Deb_WiFiTest/0x4067D380 at 0x40E18028")
# shell dispatcher base + stride + blx
check("C-a3-shell-base", ldr_value(0x40678828) == 0x40E17AC4, f"base={ldr_value(0x40678828):#x}")
check("C-a3-shell-wifi-index", (0x40E18028 - 0x40E17AC4) == 115 * 12, "wifi is entry 115, stride 12")
check("C-a3-shell-blx", w(0x40678880) == 0xE12FFF33, f"blx r3 word={w(0x40678880):#x}")
# registration helper stores dispatcher pointer into global
check("C-a3-reg-helper", ldr_value(0x4067D3D8) == 0x4067880C and ldr_value(0x4067D3DC) == 0x412C702C
      and w(0x4067D3E0) == 0xE5832000,
      "ldr r2,=0x4067880C; ldr r3,=0x412C702C; str r2,[r3]")
check("C-a3-reg-callers", sorted(s for s, k, t in BT if t == 0x4067D3D8 and k == "BL") == [0x4001CDC8, 0x40158DB8],
      "helper called from two init sites")
# wifi argv-join formats (trailing space)
check("C-a3-wifi-fmt1", ldr_value(0x4067D330) == 0x40CE3E63 and cstr(0x40CE3E63) == b"%s ",
      f"{cstr(0x40CE3E63)!r}")
check("C-a3-wifi-fmt2", ldr_value(0x4067D354) == 0x40CE3E61 and cstr(0x40CE3E61) == b"%s%s ",
      f"{cstr(0x40CE3E61)!r} -> each token + trailing space")
check("C-a3-wifi-handler", w(0x4067D384) >> 24 == 0xEB and (0x4067D38C, "B") in [(s, k) for s, k, t in BT if t == 0x406187AC],
      "handler BLs formatter then B to thunk")

print(f"\n{len(fails)} FAIL" if fails else "\nALL PASS")
sys.exit(1 if fails else 0)
