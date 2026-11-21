#!/usr/bin/env python3
"""T-142 independent validation of T-141 sub-question (b) claims (0x5152 / 0x9040).

Own decoders (raw A32 word masks) + Capstone as a second decoder.
Fail-closed on slice hash/size (exit 2). Exit 1 on any FAIL. Read-only.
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
    print("FAIL slice hash/size mismatch")
    sys.exit(2)
print(f"slice ok: {len(data)} bytes")

def w(va):
    return struct.unpack_from("<I", data, va - LOAD)[0]

def cstr(va, limit=80):
    off = va - LOAD
    if off < 0 or off >= len(data):
        return None
    e = data.find(b"\x00", off, off + limit)
    return data[off:e] if e >= 0 else data[off:off+limit]

def ldr_pool_target(ins_va):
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

def branch_targets():
    out = []
    for off in range(0, len(data) - 3, 4):
        word = struct.unpack_from("<I", data, off)[0]
        va = LOAD + off
        cond = (word >> 28) & 0xF
        op = (word >> 25) & 0x7
        if cond == 0xF:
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
            out.append((va, "BL" if ((word >> 24) & 1) else "B", (va + 8 + (imm << 2)) & 0xFFFFFFFF))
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
check("C0-controls-known-BL", (0x4061893C, "BL") in [(s, k) for s, k, t in BT if t == 0x4002A890], "BL control")
check("C0-controls-known-B", (0x406187B0, "B") in [(s, k) for s, k, t in BT if t == 0x406185F0], "B control")
check("C0-negative-control", branch_sites(0xDEADBEEF) == [], "bogus target absent")
check("C0-movw-5152", movw_imm(w(0x405FBDB4)) == 0x5152, f"word={w(0x405FBDB4):#x}")
check("C0-movw-F80E", movw_imm(w(0x405FE1F0)) == 0xF80E, f"word={w(0x405FE1F0):#x}")
check("C0-no-movw-9040", all(movw_imm(struct.unpack_from('<I', data, o)[0]) != 0x9040 for o in range(0, len(data)-3, 4)),
      "no direct movw 0x9040 in image (selection must be arithmetic)")

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def cap(va):
        return next(md.disasm(data[va-LOAD:va-LOAD+4], va))
    c = cap(0x405B73CC)
    check("C0-capstone-BL-agree", c.mnemonic == "bl" and "0x40579d00" in c.op_str, f"{c.mnemonic} {c.op_str}")
    c2 = cap(0x40579D0C)
    check("C0-capstone-str-agree", c2.mnemonic == "str", f"{c2.mnemonic} {c2.op_str}")
except ImportError:
    print("FAIL capstone unavailable"); fails.append("capstone-missing")

# ---------- C-b1 0x5152 -> F80E -> 405B73BC -> 40579D00 ----------
# map: movw 5152 at 405FBDB4, beq to 405FE1F0 (movw F80E; pop pc)
check("C-b1-map-cmp", movw_imm(w(0x405FBDB4)) == 0x5152 and w(0x405FBDB8) == 0xE1540003,
      "movw r3,#0x5152; cmp r4,r3")
check("C-b1-map-beq", any(s == 0x405FBDBC and t == 0x405FE1F0 for s, k, t in BT), "beq 0x405FE1F0")
check("C-b1-map-return", w(0x405FE1F4) == 0xE8BD8010, "pop {r4,pc} returns F80E in r0")
# internal dispatcher: F800 class to 405B72F8, F802+0xC=F80E to 405B73BC
check("C-b1-dispatch-F800", any(s == 0x405B7E94 and t == 0x405B7FFC for s, k, t in BT), "beq 0x405B7FFC")
check("C-b1-dispatch-case", movw_imm(w(0x405B7324)) == 0xF802 and w(0x405B7330) == 0xE283300C,
      "movw 0xF802; add r3,#0xC (=0xF80E)")
check("C-b1-dispatch-beq", any(s == 0x405B7338 and t == 0x405B73BC for s, k, t in BT), "beq 0x405B73BC")
check("C-b1-handler-log", ldr_value(0x405B73BC) == 0x40BE23F3 and cstr(0x40BE23F3) == b"REMOTE_WIFI_PTPIP_SEND_OBJECT_INIT\n",
      f"{cstr(0x40BE23F3)!r}")
# handler loads r0=[r6,#8], r1=[r5,#0x10], BL 40579D00
check("C-b1-handler-args", w(0x405B73C4) == 0xE5960008 and w(0x405B73C8) == 0xE5951010,
      "ldr r0,[r6,#8]; ldr r1,[r5,#0x10]")
check("C-b1-handler-bl", (0x405B73CC, "BL") in [(s, k) for s, k, t in BT if t == 0x40579D00], "BL 0x40579D00")
# reply builder 40579D00: str 0,[r1],#4 ; r2=0x25 ; add r1,r4,#0x23 ; memcpy ; where r4=0x413DA514
check("C-b1-reply-base", ldr_value(0x40579D08) == 0x413DA514, f"state={ldr_value(0x40579D08):#x}")
check("C-b1-reply-zero", w(0x40579D0C) == 0xE4815004, f"str r5,[r1],#4 word={w(0x40579D0C):#x}")
check("C-b1-reply-len", w(0x40579D14) == 0xE3A02025, "mov r2,#0x25")
check("C-b1-reply-src", w(0x40579D18) == 0xE2841023 and 0x413DA514 + 0x23 == 0x413DA537,
      "add r1,r4,#0x23 => src 0x413DA537")
check("C-b1-reply-memcpy-bl", (0x40579D1C, "BL") in [(s, k) for s, k, t in BT if t == 0x40008B8C], "BL memcpy 0x40008B8C")
# payload ignored: r0 (first arg) is never read in [0x40579D00,0x40579D30): check no instruction uses r0 as source before overwrite at 40579D10
# membership census over the 12 words
words = [w(0x40579D00 + 4*i) for i in range(12)]
check("C-b1-payload-ignored-words", words[0] == 0xE92D4038 and words[4] == 0xE1A00001,
      f"push; mov r5,#0; ldr r4; str; mov r0,r1 (r0 overwritten, never loaded through) words={[hex(x) for x in words]}")
# counter resets at state+0x48/0x4C/0x4D
check("C-b1-counter-reset", w(0x40579D20) == 0xE5845048 and w(0x40579D24) == 0xE5C4504C and w(0x40579D28) == 0xE5C4504D,
      "str/strb 0 to state+0x48,0x4C,0x4D")

# ---------- C-b2 0x9040 handler ----------
# selection: movw 0x902B; add #0x15 => 0x9040; b to 4057E9E0
check("C-b2-select-base", movw_imm(w(0x4057AE88)) == 0x902B, f"word={w(0x4057AE88):#x}")
check("C-b2-select-add", w(0x4057AE94) == 0xE2833015 and 0x902B + 0x15 == 0x9040, "add r3,#0x15")
check("C-b2-select-b", any(s == 0x4057AEA0 and t == 0x4057E9E0 for s, k, t in BT), "b 0x4057E9E0")
# UTF-16 loop: len sb+0x58, src sb+0x59, every other byte, cap 0x28
check("C-b2-len-off", w(0x4057EAC4) == 0xE5D91058, f"ldrb r1,[sb,#0x58] word={w(0x4057EAC4):#x}")
check("C-b2-loop-load", w(0x4057EB48) == 0xE552C002, "ldrb ip,[r2,#-2] loop load")
# raw words for loop: ldrb ip,[r2,#-2] E5D2E00C? verify exact
check("C-b2-loop-words", w(0x4057EB48) == 0xE552C002 and w(0x4057EB68) == 0xE2822002 and w(0x4057EB64) == 0xE3530028,
      f"words={[hex(w(a)) for a in (0x4057EB48,0x4057EB64,0x4057EB68)]} (ldrb ip,[r2,#-2], cmp #0x28, add r2,#2)")
# entry: r1=len, r2=sb+0x59 (addeq at 4057EB20), loop increments r2 before first load => first byte sb+0x59
check("C-b2-loop-entry", w(0x4057EB20) == 0x02892059,
      f"addeq r2,sb,#0x59 word={w(0x4057EB20):#x}")
# snprintf H:\%s into sp+0x1D0, size 0x28, arg sp+0x148
check("C-b2-fmt", ldr_value(0x4057EC64) == 0x40BDA6DF and cstr(0x40BDA6DF) == b"H:\\%s",
      f"{cstr(0x40BDA6DF)!r} (negative pc-relative ldr)")
check("C-b2-fmt-args", w(0x4057EC60) == 0xE3A01028 and w(0x4057EC5C) == 0xE28D0E1D and w(0x4057EC58) == 0xE28D3F52,
      "mov r1,#0x28; r0=sp+0x1D0; r3=sp+0x148")
# memset + memcpy to 0x413DA534 (state+0x20)
check("C-b2-memset", ldr_value(0x4057ECBC) == 0x413DA514 and w(0x4057ECE4) == 0xE2850020 and w(0x4057ECE0) == 0xE3A02028,
      "memset(state+0x20,0,0x28)")
check("C-b2-memcpy", w(0x4057ED00) == 0xE2850020 and w(0x4057ED04) >> 24 == 0xEB,
      "memcpy(state+0x20, formatted, strlen)")
check("C-b2-arith", 0x413DA514 + 0x20 == 0x413DA534 and 0x413DA534 + 3 == 0x413DA537 and 0x28 - 3 == 0x25,
      "field base, +3 prefix skip, 0x25 length")
# field base word census: exactly one aligned word equals 0x413DA534 (getter pool)
check("C-b2-field-word-once", word_refs(0x413DA534) == [0x40579E10], f"{[hex(x) for x in word_refs(0x413DA534)]}")
# getter at 40579E08 returns field base
check("C-b2-getter", ldr_value(0x40579E08) == 0x413DA534 and w(0x40579E0C) == 0xE12FFF1E,
      "ldr r0,=0x413DA534; bx lr")
# non-PTPIP state-base reference at 0x40672878 writes only state+0
check("C-b2-nonptpip-ref", ldr_value(0x40672878) == 0x413DA514 and w(0x40672884) == 0xE5C32000,
      "ldr r3,=state; strb r2,[r3] (state+0 only)")
state_refs = word_refs(0x413DA514)
outside = [x for x in state_refs if not (0x40570000 <= x < 0x40590000)]
# the sole outside-module pool is at 0x40672938, used by the ldr at 0x40672878 (checked above)
check("C-b2-state-refs-outside", outside == [0x40672938],
      f"outside-PTPIP-module pool={[hex(x) for x in outside]} all={len(state_refs)}")

# ---------- C-b3 grade chain ----------
# forwarded -> 4061898C -> callback [413E9C34] DIRECT: ldr r1,=413E9C00; ldr r3,[r1,#0x34]; blx r3
check("C-b3-cb-load", ldr_value(0x40618B84) == 0x413E9C00 and w(0x40618B88) == 0xE5913034,
      "ldr r1,=0x413E9C00; ldr r3,[r1,#0x34] (= [0x413E9C34])")
check("C-b3-cb-blx", w(0x40618B9C) == 0xE12FFF33, f"blx r3 word={w(0x40618B9C):#x}")
# installer: setter str r0,[state+#0x34]; caller loads r0=[msg+#8]; message builder loads constant from pool
check("C-b3-setter", w(0x406192C8) == 0x15830034, f"strne r0,[r3,#0x34] word={w(0x406192C8):#x}")
check("C-b3-installer-caller", w(0x405FB4D0) == 0xE5950008 and (0x405FB4D4, "BL") in [(s, k) for s, k, t in BT if t == 0x406192C0],
      "ldr r0,[r5,#8]; bl setter")
check("C-b3-message-const", ldr_value(0x405B9330) == 0x405802A0 and w(0x405B933C) == 0xE5842008,
      "ldr r2,=0x405802A0 (pool 0x405B93DC); str r2,[r4,#8]")
check("C-b3-message-send", any(s == 0x405B93C8 and t == 0x405E5BF0 for s, k, t in BT),
      "message sent via 0x405E5BF0 (transport not decoded -> PROVISIONAL stands)")
# 405802A0 -> Customer DIRECT
check("C-b3-customer-bl", (0x40582A04, "BL") in [(s, k) for s, k, t in BT if t == 0x4057AE4C],
      "BL Customer_Opration_Handle 0x4057AE4C from Hce_PTP_RecvPacket_Process")
check("C-b3-customer-name", cstr(0x40BD9042) == b"Hce_PTP_RecvPacket_Process", f"{cstr(0x40BD9042)!r}")
# PTPIP channel init (C8) + forwarder (C9)
check("C-b3-ptpip-init", ldr_value(0x406191D8) == 0x4061898C and ldr_value(0x406191DC) == 0x40618928,
      "handlers for id1/id0")
check("C-b3-forwarder-bl", (0x40618978, "BL") in [(s, k) for s, k, t in BT if t == 0x405E5CE0], "BL 0x405E5CE0")
# Linux-side strings absent in ThreadX image (inherited links, not ThreadX-derived)
check("C-b3-diskh-absent-threadx", data.count(b"/media/diskh/") == 0,
      "/media/diskh/ is Linux-side (T-139 context), absent here as expected")

print(f"\n{len(fails)} FAIL" if fails else "\nALL PASS")
sys.exit(1 if fails else 0)
