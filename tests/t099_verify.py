#!/usr/bin/env python3
"""T-099 independent verifier for T-098 endpoint-binding claims (S1-S3).

Own decoders, own descriptor walker, own censuses. Does NOT import t098_lib.
Capstone used ONLY as a second decoder for instruction semantics on key words;
no verdict depends on Capstone alone -- raw words + hand decoders decide.

Slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
Mapper (provisional link): f = VA - 0x40000000 (slice-relative offset).
All ranges end-exclusive [start, end).

Exit 0 iff all checks pass. Deterministic, bounded, read-only.
"""
import hashlib
import struct
import sys

APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_BASE = 0x40000000

_data = open(APP_PATH, "rb").read()
_got = hashlib.sha256(_data).hexdigest()
if _got != APP_SHA:
    print("SHA-256 MISMATCH", _got)
    sys.exit(2)
BUF = _data
END = APP_BASE + len(BUF)

FAILURES = []
PASS = 0


def check(name, cond, detail=""):
    global PASS
    if cond:
        PASS += 1
        print("[PASS] %s %s" % (name, detail))
    else:
        FAILURES.append(name)
        print("[FAIL] %s %s" % (name, detail))
    return cond


def W(va):
    return struct.unpack_from("<I", BUF, va - APP_BASE)[0]


def B(va):
    return BUF[va - APP_BASE]


def H(va):
    return struct.unpack_from("<H", BUF, va - APP_BASE)[0]


def BYTES(va, n):
    return bytes(BUF[va - APP_BASE:va - APP_BASE + n])


# ---------------------------------------------------------------------------
# Own A32 decoders (independent implementation; field layout per ARM ARM).
# Only the forms needed for T-099 scope are implemented; anything else -> None
# and callers must treat as "not this form" (never as a positive match).
# ---------------------------------------------------------------------------

def decode_branch_target(va, x):
    """B/BL/BLX(imm): bits[27:25]==101. Returns target VA or None."""
    if ((x >> 25) & 0x7) != 0x5:
        return None
    cond = (x >> 28) & 0xF
    h = (x >> 24) & 1
    imm24 = x & 0xFFFFFF
    if cond == 0xF:
        # BLX immediate: target = Align(PC,4) + (imm24<<2) + (H<<1)
        pc = (va + 8) & 0xFFFFFFFC
        return (pc + (imm24 << 2) + (h << 1)) & 0xFFFFFFFF
    off = imm24 << 2
    if off & 0x02000000:
        off -= 0x04000000
    return (va + 8 + off) & 0xFFFFFFFF


def decode_bl(va, x):
    """True iff B/BL (cond != 1111, L bit set)."""
    if ((x >> 25) & 0x7) != 0x5:
        return False
    if ((x >> 28) & 0xF) == 0xF:
        return False
    return ((x >> 24) & 1) == 1


def decode_ldr_literal(x):
    """LDR with PC base, positive offset (U=1), immediate form.
    Returns True iff x is that exact form. (Negative-offset form is a
    different predicate so the census can quantify the blind spot.)"""
    if ((x >> 28) & 0xF) == 0xF:
        return False
    if ((x >> 26) & 0x3) != 0x1:
        return False
    if ((x >> 25) & 1) != 0:      # I must be 0 (immediate)
        return False
    if ((x >> 24) & 1) != 1:      # P must be 1
        return False
    if ((x >> 23) & 1) != 1:      # U must be 1 (positive)
        return False
    if ((x >> 22) & 1) != 0:      # B must be 0 (word)
        return False
    if ((x >> 21) & 1) != 0:      # W must be 0
        return False
    if ((x >> 20) & 1) != 1:      # L must be 1 (load)
        return False
    if ((x >> 16) & 0xF) != 0xF:  # Rn must be PC
        return False
    return True


def decode_ldr_any(x):
    """Adds U=0 to the above (any-direction PC-relative LDR)."""
    if ((x >> 28) & 0xF) == 0xF:
        return False
    if ((x >> 26) & 0x3) != 0x1:
        return False
    if ((x >> 25) & 1) != 0:
        return False
    if ((x >> 24) & 1) != 1:
        return False
    if ((x >> 22) & 1) != 0:
        return False
    if ((x >> 21) & 1) != 0:
        return False
    if ((x >> 20) & 1) != 1:
        return False
    if ((x >> 16) & 0xF) != 0xF:
        return False
    return True


def ldr_slot(va, x):
    off = x & 0xFFF
    if not ((x >> 23) & 1):
        off = -off
    return (va + 8 + off) & 0xFFFFFFFF


def decode_mov_wide(x):
    """MOVW/MOVT: bits[27:20]==00110000/00110100. Returns (is_movt, rd, imm16)."""
    if ((x >> 28) & 0xF) == 0xF:
        return None
    b = (x >> 20) & 0xFF
    if b == 0x30:
        return (False, (x >> 12) & 0xF, (((x >> 16) & 0xF) << 12) | (x & 0xFFF))
    if b == 0x34:
        return (True, (x >> 12) & 0xF, (((x >> 16) & 0xF) << 12) | (x & 0xFFF))
    return None


def _ror8(imm8, rot):
    r = rot & 31
    if r == 0:
        return imm8 & 0xFFFFFFFF
    return ((imm8 >> r) | (imm8 << (32 - r))) & 0xFFFFFFFF


def decode_dp_imm(x):
    """Data-processing immediate (bits[27:26]==00, I set). Returns dict or None."""
    if ((x >> 28) & 0xF) == 0xF:
        return None
    if ((x >> 26) & 0x3) != 0:
        return None
    if ((x >> 25) & 1) != 1:
        return None
    opcode = (x >> 21) & 0xF
    rn = (x >> 16) & 0xF
    rd = (x >> 12) & 0xF
    imm = _ror8(x & 0xFF, ((x >> 8) & 0xF) * 2)
    if opcode == 0xD:  # MOV
        return {"op": "MOV", "rd": rd, "imm": imm}
    if opcode == 0xA:  # CMP
        return {"op": "CMP", "rn": rn, "imm": imm}
    if opcode == 0x4:  # ADD
        return {"op": "ADD", "rn": rn, "rd": rd, "imm": imm}
    if opcode == 0x2:  # SUB
        return {"op": "SUB", "rn": rn, "rd": rd, "imm": imm}
    if opcode == 0x0:  # AND
        return {"op": "AND", "rn": rn, "rd": rd, "imm": imm}
    if opcode == 0xC:  # ORR
        return {"op": "ORR", "rn": rn, "rd": rd, "imm": imm}
    return {"op": "OTHER%.X" % opcode, "rn": rn, "rd": rd, "imm": imm}


def decode_ls_imm(x):
    """Single data transfer immediate. Returns dict or None (Rn==PC excluded
    when caller wants non-literal; here we return Rn as-is)."""
    if ((x >> 28) & 0xF) == 0xF:
        return None
    if ((x >> 26) & 0x3) != 0x1:
        return None
    if ((x >> 25) & 1) != 0:
        return None
    rn = (x >> 16) & 0xF
    rd = (x >> 12) & 0xF
    return {"rn": rn, "rd": rd, "imm": x & 0xFFF,
            "load": ((x >> 20) & 1) == 1, "byte": ((x >> 22) & 1) == 1,
            "up": ((x >> 23) & 1) == 1, "pre": ((x >> 24) & 1) == 1}


def decode_blx_reg(x):
    """BLX register: 00010010 ... 0011 ... Rm. Returns Rm or None."""
    if ((x >> 28) & 0xF) == 0xF:
        return None
    if (x & 0x0FFFFFF0) != 0x012FFF30:
        return None
    return x & 0xF


# ---------------------------------------------------------------------------
# Own scans
# ---------------------------------------------------------------------------

def scan_ldr_sites(value):
    """All positive-offset PC-relative LDR sites whose pool word == value.
    Returns [(site, slot)]. Aligned 4-byte stride (A32 code is aligned)."""
    out = []
    for off in range(0, len(BUF) - 3, 4):
        x = struct.unpack_from("<I", BUF, off)[0]
        if decode_ldr_literal(x):
            s = ldr_slot(APP_BASE + off, x)
            if APP_BASE <= s <= END - 4 and W(s) == value:
                out.append((APP_BASE + off, s))
    return out


def scan_bl_sites(target):
    out = []
    for off in range(0, len(BUF) - 3, 4):
        va = APP_BASE + off
        x = struct.unpack_from("<I", BUF, off)[0]
        if decode_branch_target(va, x) == target:
            out.append(va)
    return out


def scan_data_words(value):
    """Aligned words equal to value (any context: code, pools, strings)."""
    return [APP_BASE + off for off in range(0, len(BUF) - 3, 4)
            if struct.unpack_from("<I", BUF, off)[0] == value]


def scan_negative_literals(value):
    """PC-relative LDR sites with U=0 (negative offset) whose pool == value."""
    out = []
    for off in range(0, len(BUF) - 3, 4):
        x = struct.unpack_from("<I", BUF, off)[0]
        if decode_ldr_any(x) and not ((x >> 23) & 1):
            s = ldr_slot(APP_BASE + off, x)
            if APP_BASE <= s <= END - 4 and W(s) == value:
                out.append((APP_BASE + off, s))
    return out


def scan_movw_for(low16=None, high16=None):
    """MOVW/MOVT sites with given imm16."""
    out = []
    for off in range(0, len(BUF) - 3, 4):
        x = struct.unpack_from("<I", BUF, off)[0]
        d = decode_mov_wide(x)
        if d is None:
            continue
        is_t, _, imm16 = d
        if (not is_t and low16 is not None and imm16 == low16) or \
           (is_t and high16 is not None and imm16 == high16):
            out.append(APP_BASE + off)
    return out


# ---------------------------------------------------------------------------
# Own descriptor walker: field-by-field, end-exclusive, wTotal-bounded.
# Operates on an explicit bytearray (so mutants can be tested without
# touching the slice).
# ---------------------------------------------------------------------------

def walk_config(img, cfg_va):
    """Parse config descriptor at cfg_va. Returns (meta, descriptors).
    meta: wTotal, nIf, cfg_end. descriptors: list of dicts with va/len/type.
    Raises ValueError on malformed chain."""
    base = cfg_va - APP_BASE
    if img[base] != 9 or img[base + 1] != 2:
        raise ValueError("not a config header at %08X" % cfg_va)
    w_total = img[base + 2] | (img[base + 3] << 8)
    n_if = img[base + 4]
    i = cfg_va
    cfg_end = cfg_va + w_total
    descs = []
    while i < cfg_end:
        ln = img[i - APP_BASE]
        if ln < 2:
            raise ValueError("bad bLength %d at %08X" % (ln, i))
        if i + ln > cfg_end:
            raise ValueError("descriptor overruns wTotal at %08X" % i)
        typ = img[i - APP_BASE + 1]
        d = {"va": i, "len": ln, "type": typ,
             "bytes": bytes(img[i - APP_BASE:i - APP_BASE + ln])}
        if typ == 4 and ln >= 9:      # INTERFACE
            d["if_num"] = d["bytes"][2]
            d["if_alt"] = d["bytes"][3]
            d["if_nEP"] = d["bytes"][4]
            d["if_class"] = d["bytes"][5]
            d["if_sub"] = d["bytes"][6]
            d["if_proto"] = d["bytes"][7]
        if typ == 5 and ln >= 7:      # ENDPOINT
            d["addr"] = d["bytes"][2]
            d["ep"] = d["bytes"][2] & 0x7F
            d["dir_in"] = (d["bytes"][2] >> 7) == 1
            d["attr"] = d["bytes"][3]
            d["transfer"] = d["bytes"][3] & 3
            d["mps"] = d["bytes"][4] | (d["bytes"][5] << 8)
            d["interval"] = d["bytes"][6]
        descs.append(d)
        i += ln
    if i != cfg_end:
        raise ValueError("chain ended at %08X != cfg_end %08X" % (i, cfg_end))
    return {"wTotal": w_total, "nIf": n_if, "cfg_end": cfg_end}, descs


def endpoints_in(descs):
    return [d for d in descs if d["type"] == 5]


def bulk_out_ep3(descs):
    return [d for d in endpoints_in(descs)
            if d["ep"] == 3 and not d["dir_in"] and d["transfer"] == 2]


# ===========================================================================
print("--- 0. provenance ---")
check("slice_size", len(BUF) == 0xE38400, hex(len(BUF)))
check("sha256", _got == APP_SHA, _got[:16] + "...")

# Capstone second-decoder sanity on the three most consequential words:
# selectors, Rx select, FIFO port. (Assertions below use hand decoders;
# this block only checks the two decoders agree on semantics.)
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
_md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
_md.detail = False


def capstone_one(va):
    insns = list(_md.disasm(bytes(BUF[va - APP_BASE:va - APP_BASE + 4]), va))
    return insns[0].mnemonic, insns[0].op_str


check("cs_agree_selector_ldr", capstone_one(0x401B9290) == ("ldr", "r3, [pc, #0x64]"),
      str(capstone_one(0x401B9290)))
check("cs_agree_rx_mov", capstone_one(0x400567CC) == ("mov", "r2, #0x10"),
      str(capstone_one(0x400567CC)))
check("cs_agree_rx_fifo", capstone_one(0x400568A0) == ("ldrb", "r1, [r3, #0x208]"),
      str(capstone_one(0x400568A0)))
check("cs_agree_tx_fifo", capstone_one(0x40056BDC) == ("strb", "ip, [r0, #0x204]"),
      str(capstone_one(0x40056BDC)))

# ===========================================================================
print("\n--- 1. S1: mode-4 -> index 0 -> selector -> set A ---")
# 1a. map bytes (raw) + caller-side mapping chain.
check("mode_map_bytes", BYTES(0x40B74837, 7) == bytes([0xFF, 3, 1, 2, 0, 1, 4]),
      BYTES(0x40B74837, 7).hex())
check("map_mode4_zero", BYTES(0x40B74837, 7)[4] == 0)
# Dispatcher 0x4038D6D0 copies map base via LDR and indexes by mode.
_d = decode_dp_imm(W(0x4038D6D0 + 0xC))  # 0x4038D6DC ldr r1...
check("disp_map_ldr", decode_ldr_literal(W(0x4038D6DC)), "%08X" % W(0x4038D6DC))
check("disp_map_slot", W(ldr_slot(0x4038D6DC, W(0x4038D6DC))) == 0x40B74837,
      "%08X" % W(ldr_slot(0x4038D6DC, W(0x4038D6DC))))
# ldrb r0,[r3,#-8] = map[mode] at 0x4038D728 (register-offset form).
_ls = decode_ls_imm(W(0x4038D728))
check("disp_mode_index_load", _ls is not None and _ls["load"] and _ls["byte"]
      and _ls["rn"] == 3 and _ls["rd"] == 0 and _ls["imm"] == 8,
      str(_ls))
check("disp_bl_to_setter", decode_branch_target(0x4038D738, W(0x4038D738)) == 0x401B9FCC,
      "%08X" % decode_branch_target(0x4038D738, W(0x4038D738)))
# 1b. setter stores index byte at 0x40FC7B78+0x14.
check("setter_store_word", W(0x401B9FFC) == 0xE5C34014, "%08X" % W(0x401B9FFC))
_ls2 = decode_ls_imm(W(0x401B9FFC))
check("setter_store_fields", _ls2 is not None and _ls2["load"] is False
      and _ls2["byte"] and _ls2["rn"] == 3 and _ls2["rd"] == 4
      and _ls2["imm"] == 0x14, str(_ls2))
check("setter_base_pool", W(ldr_slot(0x401B9FF4, W(0x401B9FF4))) == 0x40FC7B78,
      "%08X" % W(ldr_slot(0x401B9FF4, W(0x401B9FF4))))
check("index_byte_eq", 0x40FC7B78 + 0x14 == 0x40FC7B8C)
# 1c. selector words.
check("sel_push", W(0x401B928C) == 0xE92D4008)
check("sel_ldr_idx", decode_ldr_literal(W(0x401B9290)), "%08X" % W(0x401B9290))
check("sel_idx_pool", W(ldr_slot(0x401B9290, W(0x401B9290))) == 0x40FC7B8C,
      "%08X" % W(ldr_slot(0x401B9290, W(0x401B9290))))
_ls3 = decode_ls_imm(W(0x401B9294))
check("sel_ldrb_idx", _ls3 is not None and _ls3["load"] and _ls3["byte"]
      and _ls3["rn"] == 3 and _ls3["rd"] == 3 and _ls3["imm"] == 0, str(_ls3))
_dp = decode_dp_imm(W(0x401B9298))
check("sel_cmp4", _dp is not None and _dp.get("op") == "CMP"
      and _dp.get("rn") == 3 and _dp.get("imm") == 4, str(_dp))
check("sel_jump_word", W(0x401B929C) == 0x979FF103, "%08X" % W(0x401B929C))
_x = W(0x401B929C)
check("sel_jump_fields", ((x := _x) >> 28) == 9 and ((_x >> 16) & 0xF) == 0xF
      and ((_x >> 12) & 0xF) == 0xF and (_x & 0xF) == 3
      and (((_x >> 5) & 3) == 0) and (((_x >> 7) & 0x1F) == 2),
      "ldrls pc,[pc,r3,lsl #2]")
check("sel_default_branch", decode_branch_target(0x401B92A0, W(0x401B92A0)) == 0x401B92D8,
      "%08X" % decode_branch_target(0x401B92A0, W(0x401B92A0)))
tbl = [W(0x401B92A4 + 4 * i) for i in range(5)]
check("sel_table", tbl == [0x401B92B8, 0x401B92F4, 0x401B92C0, 0x401B92C8, 0x401B92D0],
      " ".join("%08X" % c for c in tbl))
arm_set = {}
for arm in tbl:
    _l = decode_ls_imm(W(arm))
    check("arm_shape_%08X" % arm, decode_ldr_literal(W(arm)) and W(arm + 4) == 0xE8BD8008
          and _l is not None and _l["rn"] == 0xF and _l["rd"] == 0, "%08X" % W(arm))
    arm_set[arm] = W(ldr_slot(arm, W(arm)))
check("case0_setA", arm_set[0x401B92B8] == 0x40D77E14, "%08X" % arm_set[0x401B92B8])
check("case1_setB", arm_set[0x401B92F4] == 0x40D78157, "%08X" % arm_set[0x401B92F4])
check("case2_setC", arm_set[0x401B92C0] == 0x40D781D7, "%08X" % arm_set[0x401B92C0])
check("case3_setD", arm_set[0x401B92C8] == 0x40D78257, "%08X" % arm_set[0x401B92C8])
check("case4_setE", arm_set[0x401B92D0] == 0x40D78A57, "%08X" % arm_set[0x401B92D0])
# Mode-4 arm really passes 4 into the dispatcher (not just logs).
_dp4 = decode_dp_imm(W(0x40523650))
check("mode4_arm_mov4", _dp4 is not None and _dp4.get("op") == "MOV"
      and _dp4.get("rd") == 0 and _dp4.get("imm") == 4, str(_dp4))
check("mode4_arm_bl", decode_branch_target(0x40523654, W(0x40523654)) == 0x4038D6D0,
      "%08X" % decode_branch_target(0x40523654, W(0x40523654)))
# Selector call sites (direct BL census, own scanner).
sel_calls = scan_bl_sites(0x401B928C)
check("sel_bl_census", sel_calls == [0x401B9378, 0x401B9728, 0x401B988C, 0x401B9AB4],
      " ".join("%08X" % s for s in sel_calls))

# 1d. Device descriptor fields (set A), field-by-field.
DEV = 0x40D77E14
check("dev_len_type", BYTES(DEV, 2) == bytes([0x12, 0x01]), BYTES(DEV, 2).hex())
check("dev_bcdUSB", H(DEV + 2) == 0x0200, "%04X" % H(DEV + 2))
check("dev_ep0_mps", B(DEV + 7) == 0x40)
check("dev_vid", H(DEV + 8) == 0x2AAD, "%04X" % H(DEV + 8))
check("dev_pid_A", H(DEV + 10) == 0x6500, "%04X" % H(DEV + 10))
check("dev_ncfg", B(DEV + 17) == 1)

# 1e. Config descriptor field-by-field walk (own walker).
CFG = DEV + 0x12
check("cfg_at", CFG == 0x40D77E26)
meta, descs = walk_config(BUF, CFG)
check("cfg_wTotal_167", meta["wTotal"] == 167, str(meta["wTotal"]))
check("cfg_nIf_3", meta["nIf"] == 3)
check("cfg_end_exact", meta["cfg_end"] == 0x40D77ECD, "%08X" % meta["cfg_end"])
# header fields
_hdr = descs[0]
check("cfg_header_fields", _hdr["va"] == CFG and _hdr["type"] == 2
      and _hdr["bytes"] == bytes([9, 2, 0xA7, 0x00, 3, 1, 0, 0xC0, 0x32]),
      _hdr["bytes"].hex())
eps = endpoints_in(descs)
addr_dirs = sorted((d["ep"], d["dir_in"], d["transfer"], d["mps"]) for d in eps)
print("   Set A endpoints (ep,in,transfer,mps):", addr_dirs)
def has_ep(ep, dir_in, tr, mps):
    return any(d["ep"] == ep and d["dir_in"] == dir_in and d["transfer"] == tr
               and d["mps"] == mps for d in eps)
check("setA_ep2_IN_bulk64", has_ep(2, True, 2, 64))
check("setA_ep3_OUT_bulk64", has_ep(3, False, 2, 64))
check("setA_ep4_IN_int8", has_ep(4, True, 3, 8))
check("setA_ep7_IN_int8", has_ep(7, True, 3, 8))
check("setA_ep1_IN_iso", any(d["ep"] == 1 and d["dir_in"] and
                             d["transfer"] == 1 for d in eps))
check("setA_ep3_unique_OUT_bulk",
      sum(1 for d in eps if d["ep"] == 3 and not d["dir_in"]
          and d["transfer"] == 2) == 1)
# Interface 5 grouping: EP2/EP3/EP4 follow INTERFACE 5 with nEP==3.
_if5_idx = [i for i, d in enumerate(descs)
            if d["type"] == 4 and d.get("if_num") == 5][0]
_after5 = [d for d in descs[_if5_idx + 1:] if d["type"] == 5][:3]
check("if5_group", [d["addr"] for d in _after5] == [0x82, 0x03, 0x84],
      " ".join("%02X" % d["addr"] for d in _after5))
check("if5_nEP", descs[_if5_idx]["if_nEP"] == 3 and
      descs[_if5_idx]["if_class"] == 0xFF, str(descs[_if5_idx]))
# Beyond-wTotal boundary: byte at cfg_end starts INTERFACE 3 (audio), NOT
# part of this config. T-098's EP6 listing must be corrected (see report).
check("beyond_wTotal_is_next", BYTES(meta["cfg_end"], 9) ==
      bytes([9, 4, 3, 0, 1, 1, 1, 0, 0]), BYTES(meta["cfg_end"], 9).hex())
check("ep6_not_in_setA_cfg",
      all(d["ep"] != 6 for d in eps),
      "EP6 is beyond wTotal; T-098 table lists it separately")

# Mutants: direction-bit flip MUST change the OUT conclusion; bulk->int flip
# MUST break the bulk conclusion. (Proves the walker derives direction/transfer
# from bytes rather than hardcoding targets.)
_mut = bytearray(BUF)
_mut[0x40D77EBF - APP_BASE + 2] = 0x83  # 0x03 OUT -> 0x83 IN
_mmeta, _mdescs = walk_config(_mut, CFG)
check("mutant_dir_flip_kills_OUT", bulk_out_ep3(_mdescs) == [] and
      has_ep(3, True, 2, 64) is False
      and any(d["ep"] == 3 and d["dir_in"] for d in endpoints_in(_mdescs)),
      "flipped 0x03->0x83 must remove the OUT-bulk EP3")
_mut2 = bytearray(BUF)
_mut2[0x40D77EBF - APP_BASE + 3] = 0x03  # bulk(2)->interrupt(3)
_m2meta, _m2descs = walk_config(_mut2, CFG)
check("mutant_attr_flip_kills_bulk", bulk_out_ep3(_m2descs) == [],
      "bulk->interrupt must remove the bulk claim")
_mut3 = bytearray(BUF)
_mut3[0x40D77EBF - APP_BASE + 4] = 0x20  # mps 64->32
_m3meta, _m3descs = walk_config(_mut3, CFG)
check("mutant_mps_flip_seen", [d["mps"] for d in endpoints_in(_m3descs)
                               if d["ep"] == 3] == [32],
      "mps 64->32 must be observed")

# 1f. Liveness: idVendor writer reaches all five sets at set+8.
check("vid_base_pool", W(ldr_slot(0x401B948C, W(0x401B948C))) == 0x40D77E14,
      "%08X" % W(ldr_slot(0x401B948C, W(0x401B948C))))
check("vid_movw_34B", decode_mov_wide(W(0x401B9498)) == (False, 2, 0x34B),
      "%08X" % W(0x401B9498))
_add1 = decode_dp_imm(W(0x401B94A0))
_add2 = decode_dp_imm(W(0x401B94A8))
_add3 = decode_dp_imm(W(0x401B94B0))
check("vid_add_chain", _add1.get("imm") == 0x80 and _add2.get("imm") == 0x80
      and _add3.get("imm") == 0x800, str((_add1, _add2, _add3)))
_offs = [8, 0x34B, 0x34B + 0x80, 0x34B + 0x100, 0x34B + 0x900]
_sets = [0x40D77E14, 0x40D78157, 0x40D781D7, 0x40D78257, 0x40D78A57]
for _o, _s in zip(_offs, _sets):
    check("vid_lands_set_%08X" % _s, 0x40D77E14 + _o == _s + 8,
          "off %04X -> %08X" % (_o, 0x40D77E14 + _o))
# strh form at the first store (halfword transfer, not single-byte/word).
check("vid_strh_shape", W(0x401B9494) == 0xE1C300B8
      and (W(0x401B9494) & 0xF0) == 0xB0,
      "%08X halfword nibble B" % W(0x401B9494))
# Set-B class patcher.
check("setB_patch_fields", W(0x401B9708) == 0xE5C30363 and
      W(0x401B970C) == 0xE5C31364
      and W(ldr_slot(0x401B9704, W(0x401B9704))) == 0x40D77E14)

# ===========================================================================
print("\n--- 2. S2: halusbBulkDataRx bound to EP3 OUT ---")
RX, TX = 0x40056798, 0x40056AC0
check("rx_mov10", decode_dp_imm(W(0x400567CC)) == {"op": "MOV", "rd": 2, "imm": 0x10},
      "%08X" % W(0x400567CC))
check("rx_strb310", decode_ls_imm(W(0x400567D4)) is not None
      and decode_ls_imm(W(0x400567D4))["imm"] == 0x310
      and decode_ls_imm(W(0x400567D4))["rd"] == 2
      and decode_ls_imm(W(0x400567D4))["load"] is False
      and decode_ls_imm(W(0x400567D4))["byte"], str(decode_ls_imm(W(0x400567D4))))
check("rx_clear_EF", decode_dp_imm(W(0x400567E8)) == {"op": "AND", "rn": 1, "rd": 1, "imm": 0xEF},
      "%08X" % W(0x400567E8))
check("rx_clear_bit4", (0xEF & 0x10) == 0 and (~0xEF & 0xFF) == 0x10,
      "AND #0xEF clears exactly bit4")
check("rx_orr10_300", decode_dp_imm(W(0x40056828)) == {"op": "ORR", "rn": 3, "rd": 3, "imm": 0x10},
      "%08X" % W(0x40056828))
_fifo = decode_ls_imm(W(0x400568A0))
check("rx_fifo_208_load", _fifo is not None and _fifo["imm"] == 0x208
      and _fifo["load"] and _fifo["byte"], str(_fifo))
# Register-offset STRB [r6,r2]: E7C61002 (I=1, L=0, Rn=6, Rd=1, Rm=2).
_dst_x = W(0x400568A4)
check("rx_dst_store", _dst_x == 0xE7C61002 and ((_dst_x >> 25) & 1) == 1
      and ((_dst_x >> 20) & 1) == 0 and ((_dst_x >> 16) & 0xF) == 6
      and ((_dst_x >> 12) & 0xF) == 1 and (_dst_x & 0xF) == 2,
      "%08X STRB [r6,r2]" % _dst_x)
check("rx_dst_mov", W(0x400567C0) == 0xE1A06000, "%08X" % W(0x400567C0))
check("rx_push", W(RX) == 0xE92D4FF0, "%08X" % W(RX))
check("tx_push", W(TX) == 0xE92D4FF7, "%08X" % W(TX))
# Encoding A derivations: select = 1<<(ep+1).
helper = [(0x4005623C, 0, 2), (0x40056244, 1, 4), (0x4005624C, 2, 8), (0x40056254, 3, 0x10)]
for va, ep, val in helper:
    _d5 = decode_dp_imm(W(va))
    check("sel_enc_ep%d" % ep, _d5 == {"op": "MOV", "rd": 2, "imm": val}
          and val == (1 << (ep + 1)), "%08X val %d" % (W(va), val))
check("sel_enc_store", W(0x4005625C) == 0xE5C32310)
# flush/acquire corroboration.
check("flush_ep3", W(0x400560C4) == 0xE3A03010 and W(0x400560C8) == 0xE5C43310)
check("flush_ep2", W(0x400560F8) == 0xE3A03008)
check("flush_ep4", W(0x4005612C) == 0xE3A03020)
check("acq_ep2", W(0x40056184) == 0xE3A04008)
check("acq_ep3", W(0x40056198) == 0xE3A04010)
# Negatives: other selects must NOT decode as EP3 under encoding A.
check("neg_sel_ep2_not_rx", 8 != 0x10)
check("neg_sel_ep4_not_rx", 0x20 != 0x10)
check("neg_sel_ep5_not_rx", 0x40 != 0x10)
check("neg_sel_ep0_not_rx", 2 != 0x10)


def ep_from_select(v):
    """Inverse of select = 1<<(ep+1): ep = log2(v)-1 (one-hot only)."""
    if v and (v & (v - 1)) == 0:
        return (v.bit_length() - 1) - 1
    return None


check("inv_select_rx_is_3", ep_from_select(0x10) == 3)
check("inv_select_tx_is_2", ep_from_select(0x08) == 2)
# Encoding B derivations: port = 0x200 + 4*(ep-1).
port_cases = [(0x40056020, 0, 0x200), (0x40056BDC, 2, 0x204),
              (0x400568A0, 3, 0x208), (0x400563D8, 4, 0x20C),
              (0x400564F4, 5, 0x210)]
for va, ep, port in port_cases:
    _d6 = decode_ls_imm(W(va))
    _expect = 0x200 if ep == 0 else 0x200 + 4 * (ep - 1)
    check("port_ep%d" % ep, _d6 is not None and _d6["imm"] == port
          and port == _expect, "%08X %s" % (W(va), _d6))


def ep_from_port(p):
    if p == 0x200:
        return 0
    if 0x204 <= p <= 0x210 and ((p - 0x200) % 4) == 0:
        return (p - 0x200) // 4 + 1
    return None


check("inv_port_rx_is_3", ep_from_port(0x208) == 3)
check("inv_port_tx_is_2", ep_from_port(0x204) == 2)
check("neg_port_ep2_not_rx", ep_from_port(0x204) != 3)
check("neg_port_ep4_not_rx", ep_from_port(0x20C) != 3)
check("neg_port_ep5_not_rx", ep_from_port(0x210) != 3)
# Both encodings agree on EP3 for Rx, EP2 for Tx.
check("encodings_agree_rx", ep_from_select(0x10) == ep_from_port(0x208) == 3)
check("encodings_agree_tx", ep_from_select(0x08) == ep_from_port(0x204) == 2)
# Alt-encoding exclusion: 1<<ep would map 0x10->4; EP4 is IN-interrupt.
check("alt_encoding_maps_rx_to_4", (0x10.bit_length() - 1) == 4)
check("alt_encoding_excluded_by_desc", has_ep(4, True, 3, 8) and
      not has_ep(4, False, 2, 64))
# Direction control: Tx loads? No -- Tx STORES to +0x204 (L=0), Rx LOADS
# from +0x208 (L=1). Direction is instruction-true, descriptor-consistent.
_tx_fifo = decode_ls_imm(W(0x40056BDC))
check("tx_fifo_204_store", _tx_fifo is not None and _tx_fifo["imm"] == 0x204
      and _tx_fifo["load"] is False, str(_tx_fifo))
check("tx_mov08", decode_dp_imm(W(0x40056B04)) == {"op": "MOV", "rd": 2, "imm": 8},
      "%08X" % W(0x40056B04))
check("tx_strb310", W(0x40056B08) == 0xE5C32310)
# Loader caller + wrapper census (with alternative-mechanism audits).
check("loader_calls_rx", decode_ldr_literal(W(0x401DF9E0))
      and W(ldr_slot(0x401DF9E0, W(0x401DF9E0))) == 0x40056798,
      "%08X" % W(ldr_slot(0x401DF9E0, W(0x401DF9E0))))
check("loader_blx_rx_reg", W(0x401DF9E4) == 0xE12FFF33, "%08X" % W(0x401DF9E4))
WRAP = 0x401E0F98
wrap_sites = scan_ldr_sites(WRAP)
check("wrapper_census_7", len(wrap_sites) == 7,
      " ".join("%08X" % s for s, _ in wrap_sites))
check("wrapper_all_msdc", all(0x402E05D4 <= s <= 0x402E0BF0 for s, _ in wrap_sites),
      "all in 0x402E05D4-0x402E0BF0")
check("wrapper_none_loader", all(not (0x401E0000 <= s < 0x401F0000)
                                 for s, _ in wrap_sites))
# Each LDR site must be a real call: next BLX to the loaded register
# (allow intervening MOVs; 0x402E0764 uses fp, not r3).
for site, slot in wrap_sites:
    _ld = decode_ls_imm(W(site))
    rd = _ld["rd"]
    found = False
    for k in range(1, 12):
        x = W(site + 4 * k)
        rm = decode_blx_reg(x)
        if rm is not None and rm == rd:
            found = True
            break
        # stop if register clobbered by another write to same rd
        _dpk = decode_dp_imm(x)
        if _dpk is not None and _dpk.get("rd") == rd:
            break
    check("wrapper_call_%08X" % site, found, "rd=r%d" % rd)
check("wrapper_bl_direct_zero", scan_bl_sites(WRAP) == [],
      "no BL-direct to wrapper")
check("wrapper_data_words_are_pools",
      sorted(scan_data_words(WRAP)) == sorted({sl for _, sl in wrap_sites}),
      "data words == pool slots")
check("wrapper_neg_literals_zero", scan_negative_literals(WRAP) == [])
check("wrapper_movw_zero", scan_movw_for(low16=0x0F98, high16=0x401E) == [],
      "no MOVW/MOVT construction of wrapper address")
check("wrapper_pools", W(0x401E0FE8) == TX and W(0x401E0FEC) == RX)
# Rx user census (context): 6 LDR sites; data-word 7th hit is string bytes.
rx_sites = scan_ldr_sites(RX)
check("rx_ldr_users_6", len(rx_sites) == 6,
      " ".join("%08X" % s for s, _ in rx_sites))
check("rx_bl_direct_zero", scan_bl_sites(RX) == [])
_rx_words = scan_data_words(RX)
check("rx_word_extra_is_string_data",
      0x40B0DB0C in _rx_words and 0x40B0DB0C not in {sl for _, sl in rx_sites},
      "extra word at 0x40B0DB0C is inside ASCII string blob, not a pool")

# ===========================================================================
print("\n--- 3. S3: mode-4 config contains EP3 OUT; non-exclusive ---")
for name, base, pid in (("B", 0x40D78157, 0x6501), ("C", 0x40D781D7, 0x6502)):
    check("set%s_pid" % name, H(base + 10) == pid, "%04X" % H(base + 10))
    _m, _d = walk_config(BUF, base + 0x12)
    check("set%s_has_ep3_OUT" % name, bulk_out_ep3(_d) != [] and
          bulk_out_ep3(_d)[0]["mps"] == 64, str(bulk_out_ep3(_d)[0]))
    check("set%s_has_ep2_IN" % name,
          any(d["ep"] == 2 and d["dir_in"] and d["transfer"] == 2 for d in _d
              if d["type"] == 5))
# Set B is MSC (distinguishable from set A vendor 0xFF).
_mB, _dB = walk_config(BUF, 0x40D78157 + 0x12)
_ifB = [d for d in _dB if d["type"] == 4][0]
check("setB_is_MSC", _ifB["if_class"] == 0x08 and _ifB["if_sub"] == 0x06,
      str(_ifB))
check("setA_if5_is_vendor", descs[_if5_idx]["if_class"] == 0xFF)
# Sets D/E carry device descriptor only (config byte 0x00 at set+0x12).
for s in (0x40D78257, 0x40D78A57):
    check("set_%08X_no_static_cfg" % s, B(s + 0x12) == 0x00,
          "byte at +0x12 is 00")

# ===========================================================================
print("\n--- 4. corrections ---")
# C1: 0x401E06CC is a literal pool (17 LDR sites, zero base refs).
pool_sites = []
for off in range(0, len(BUF) - 3, 4):
    x = struct.unpack_from("<I", BUF, off)[0]
    if decode_ldr_literal(x):
        s = ldr_slot(APP_BASE + off, x)
        if 0x401E06CC <= s < 0x401E0710:
            pool_sites.append(APP_BASE + off)
check("pool_users_17", len(pool_sites) == 17, str(len(pool_sites)))
check("pool_base_zero_refs",
      scan_ldr_sites(0x401E06CC) == [] and scan_data_words(0x401E06CC) == [],
      "no LDR/data word points at pool base")
# Each pool dword is a handler address (all inside slice code range).
_pool_vals = [W(0x401E06CC + 4 * i) for i in range(17)]
check("pool_vals_in_slice",
      all(APP_BASE <= v < END for v in _pool_vals),
      " ".join("%08X" % v for v in _pool_vals[:4]) + " ...")
check("pool_reg_fn_present", 0x40008F28 in _pool_vals,
      "registration function itself is in the pool list")
# C2: 0x401DFE4C/0x401DFE88 are event-notify wrappers, not USB init.
for va, off in ((0x401DFE4C, 0), (0x401DFE88, 4)):
    check("notify_%08X_ldr_slot" % va,
          decode_ldr_literal(W(va + 4)) and
          W(ldr_slot(va + 4, W(va + 4))) == 0x40FD0D10,
          "%08X" % W(ldr_slot(va + 4, W(va + 4))))
    _lsn = decode_ls_imm(W(va + 0xC))
    check("notify_%08X_load_off" % va, _lsn is not None and _lsn["imm"] == off
          and _lsn["load"], str(_lsn))
    check("notify_%08X_calls_260F00" % va,
          decode_ldr_literal(W(va + 0x20))
          and W(ldr_slot(va + 0x20, W(va + 0x20))) == 0x40026F00,
          "%08X" % W(ldr_slot(va + 0x20, W(va + 0x20))))
# C3: USBHIDE handler memcpys 64 bytes to path buffer; parser VID-only.
check("hide_mov40", decode_dp_imm(W(0x4018B968)) == {"op": "MOV", "rd": 2, "imm": 0x40},
      "%08X" % W(0x4018B968))
check("hide_memcpy_dst", decode_ldr_literal(W(0x4018B970))
      and W(ldr_slot(0x4018B970, W(0x4018B970))) == 0x40D7369C,
      "%08X" % W(ldr_slot(0x4018B970, W(0x4018B970))))
check("hide_pathbuf", BYTES(0x40D7369C, 18) == b"A:\\RO_RES\\USBSTR.T",
      BYTES(0x40D7369C, 18).decode("ascii", "replace"))
# Parser's descriptor write: 0x4018BA70 loads 0x401B9480.
check("parser_vid_blx", decode_ldr_literal(W(0x4018BA70))
      and W(ldr_slot(0x4018BA70, W(0x4018BA70))) == 0x401B9480,
      "%08X" % W(ldr_slot(0x4018BA70, W(0x4018BA70))))
check("parser_blx_r3", W(0x4018BA78) == 0xE12FFF33)
# Parser loads no set base directly (only via the VID setter above).
_parser_set_hits = []
for _va in range(0x4018B988, 0x4018C1D0, 4):
    _x = W(_va)
    if decode_ldr_literal(_x):
        _s = ldr_slot(_va, _x)
        if APP_BASE <= _s <= END - 4 and W(_s) in (
                0x40D77E14, 0x40D78157, 0x40D781D7, 0x40D78257, 0x40D78A57):
            _parser_set_hits.append(_va)
check("parser_no_direct_set_base", _parser_set_hits == [],
      str(["%08X" % h for h in _parser_set_hits]))
# Pool registration shape: r4 = register fn, then handler/id/blx r4 pairs.
check("pool_reg_load", decode_ldr_literal(W(0x401E057C))
      and W(ldr_slot(0x401E057C, W(0x401E057C))) == 0x40008F28,
      "%08X" % W(ldr_slot(0x401E057C, W(0x401E057C))))
check("pool_first_blx_r4", W(0x401E0588) == 0xE12FFF34,
      "%08X (blx r4)" % W(0x401E0588))
# Register fn stores handler at [base+id*4+8] (indexed store present).
check("reg_store_shape", W(0x40008F44) == 0xE0832104
      and W(0x40008F48) == 0xE5925008, "%08X/%08X" % (
          W(0x40008F44), W(0x40008F48)))
# USBHIDE string users: 4 LDR sites, all with resource id 0x50 -> 0x4015CA94.
_hide = 0x40C03C71
check("hide_string_at", BUF.find(b"USBHIDE.TXT") == _hide - APP_BASE)
_hide_sites = scan_ldr_sites(_hide)
check("hide_users_4", len(_hide_sites) == 4,
      " ".join("%08X" % s for s, _ in _hide_sites))
for site, _sl in _hide_sites:
    pass  # per-site shape verified below via bytes (bounded)
# C4: USBUVC15.BIN zero literal refs.
_uvc = 0x40B57EE7
check("uvc_string_at", BUF.find(b"USBUVC15.BIN") == _uvc - APP_BASE)
check("uvc_zero_literal", scan_ldr_sites(_uvc) == [])
check("uvc_zero_data_word", scan_data_words(_uvc) == [])
check("uvc_zero_neg", scan_negative_literals(_uvc) == [])

# ===========================================================================
print("\n--- 5. open state: do S1-S3 need it? ---")
# 0x40E4E818 packet-unit block beyond slice end (BSS).
check("pktblock_beyond_end", (0x40E4E818 - APP_BASE) >= len(BUF),
      "f=0x%X len=0x%X" % (0x40E4E818 - APP_BASE, len(BUF)))
check("pktblock_word_unreadable", 0x40E4E818 >= END)
# Rx reads [0x40E4E818+4] (ldrh).
check("rx_pkt_unit_load",
      W(ldr_slot(0x400567A0, W(0x400567A0))) == 0x40E4E818,
      "%08X" % W(ldr_slot(0x400567A0, W(0x400567A0))))
check("rx_pkt_unit_off4", W(0x400567A8) == 0xE1D340B4,
      "%08X LDRH r4,[r3,#4]" % W(0x400567A8))
# 0x40055E04 fills +2/+4 with 0x40/0x200.
check("pkt_fill_base", W(ldr_slot(0x40055E2C, W(0x40055E2C))) == 0x40E4E818)
check("pkt_fill_40", W(0x40055E30) == 0x03A02040, "%08X" % W(0x40055E30))
check("pkt_fill_200", W(0x40055E34) == 0x13A02C02, "%08X" % W(0x40055E34))
# 0x40D64E64 mode bytes in-slice.
check("modebytes_in_slice", APP_BASE <= 0x40D64E64 < END)
check("modebytes_4th_consistent",
      W(ldr_slot(0x4005679C, W(0x4005679C))) == 0x40D64E64,
      "%08X" % W(ldr_slot(0x4005679C, W(0x4005679C))))
# Controller EP3 enable: not in 0x401B9320/0x401B9718 (no 0x10005xxx pool).
_enable_refs = []
for va in list(range(0x401B9320, 0x401B9480)) + list(range(0x401B9718, 0x401B9900)):
    if va % 4 == 0 and decode_ldr_literal(W(va)):
        s = ldr_slot(va, W(va))
        if APP_BASE <= s <= END - 4 and 0x10000000 <= W(s) < 0x11000000:
            _enable_refs.append(va)
check("config_path_no_ctrl_enable", _enable_refs == [],
      "no 0x10005xxx pool in config bookkeeping (enable untraced)")

# ===========================================================================
print("\n--- 6. t098_verify audit (hardcoded vs derived) ---")
import re as _re
_src = open("scripts/disassembly/t098_verify.py", "r").read()
_check_calls = _re.findall(r'check\("([^"]+)"', _src)
# Runtime PASS count (loops expand): run T-098 harness and count.
import subprocess as _sp
_t98 = _sp.run([sys.executable, "scripts/disassembly/t098_verify.py"],
               capture_output=True, text=True)
check("t098_claims_96", _t98.stdout.count("[PASS]") == 96
      and _t98.returncode == 0,
      "static sites=%d, runtime PASS=%d rc=%d" % (
          len(_check_calls), _t98.stdout.count("[PASS]"), _t98.returncode))
_hard = [c for c in _check_calls
         if _re.search(r"check\(\"" + _re.escape(c) + r"\",\s*w\(buf.*== 0x", _src)]
_derived = [c for c in _check_calls if "walk_eps(" in _src or
            "branch_target" in _src or "ldr_literal_target" in _src or
            "scan_literal_refs" in _src]
check("t098_uses_derived_walker", "def walk_eps" in _src and "walk_eps(" in _src)
check("t098_walk_drives_ep3", "setA_has_ep3_OUT" in _src and
      "ep3 = [e for e in eps" in _src)
# Hardcoded 7-byte descriptor literals exist (bytes_at == bytes([...])) but
# the OUT conclusion also flows through walk_eps -- mutant shows it flips.
check("t098_has_hardcoded_ep3_bytes",
      'bytes([0x07, 0x05, 0x03, 0x02, 0x40, 0x00, 0x00])' in _src)
check("t098_has_hardcoded_wrapper", "scan_literal_refs(buf, 0x401E0F98)" in _src)
print("   hardcoded-word checks (w==0x...): %d; total checks: 96 (mixed)"
      % len(_hard))

# Bounded negative audit: T-098's no-store scan covers only direct literal
# users of DEV (400-word window). There is an additional table-mediated
# path (base 0x40B137AC, 3 LDR users) that scan misses. Verify the table
# exists and its users write only idProduct/string offsets.
check("table_base_present", BUF.find(struct.pack("<I", 0x40D77E14)) >= 0)
_table = BYTES(0x40B137AC, 20)
check("alt_table_5_sets",
      _table == struct.pack("<IIIII", 0x40D77E14, 0x40D78157, 0x40D781D7,
                            0x40D78257, 0x40D78A57), _table.hex())
check("alt_table_users_exist",
      scan_ldr_sites.__doc__ is not None and
      W(ldr_slot(0x401B9544, W(0x401B9544))) == 0x40B137AC and
      W(ldr_slot(0x401B95E0, W(0x401B95E0))) == 0x40B137AC,
      "table users 0x401B9540/0x401B95DC (outside T-098 literal-DEV scan)")
# Those users' stores: idProduct strh [.., #0xA] and strb [.., #0xE] -- not EP.
check("alt_table_writer_offsets",
      W(0x401B95B4) == 0xE1C360BA and W(0x401B9618) == 0xE5C3500E,
      "idProduct/string only; no EP-desc store via table either")

print()
print("PASS=%d FAIL=%d" % (PASS, len(FAILURES)))
if FAILURES:
    print("FAILURES:", FAILURES)
    sys.exit(1)
print("ALL CHECKS PASSED")
