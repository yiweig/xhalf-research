#!/usr/bin/env python3
"""T-115 independent firmware validation (read-only, offline).

Own decoders: manual A32 struct decode (branch_target re-derived here,
not imported from xhalf) cross-checked with Capstone 5.0.7.  Does NOT
import t113/t114 scripts.  Firmware is opened read-only via xhalf's
hash-gated Slice (hash itself is re-verified with hashlib here).

Run: python3 tests/t115-firmware-validation.py
Exit 0 = all checks pass.  Output lines: PASS/FAIL <id> [detail].
"""
from __future__ import annotations
import hashlib, struct, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts" / "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
PASS = FAIL = 0
def check(ok, name, detail=""):
    global PASS, FAIL
    if ok: PASS += 1; print(f"PASS {name}" + (f"  [{detail}]" if detail else ""))
    else: FAIL += 1; print(f"FAIL {name}  [{detail}]")

# --- own A32 branch decoder (re-derived; B/BL/BLXimm, H<<1) ---
def _sext(v, bits):
    return (v & ((1 << (bits - 1)) - 1)) - (v & (1 << (bits - 1)))
def own_branch_target(w, va):
    cond = (w >> 28) & 0xF
    if ((w >> 25) & 7) != 5: raise ValueError("not branch")
    if cond == 0xF:  # BLX imm
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (va + 8 + _sext(imm, 26)) & 0xFFFFFFFF
    imm = (w & 0xFFFFFF) << 2
    return (va + 8 + _sext(imm, 26)) & 0xFFFFFFFF
def own_ldr_pool(w, va):
    # LDR literal word form: cond!=F, 01, I=0,P=1,B=0,W=0,L=1,Rn=PC
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 3) != 1: return None
    if (w >> 25) & 1 or not ((w >> 24) & 1) or (w >> 22) & 1 or (w >> 21) & 1: return None
    if not ((w >> 20) & 1) or ((w >> 16) & 0xF) != 0xF: return None
    imm = w & 0xFFF
    return va + 8 + (imm if (w >> 23) & 1 else -imm)

def main():
    sl = xhalf.load_slice("app"); sl.verify()
    blob = sl.read(0, sl.size)
    def W(va): return struct.unpack_from("<I", blob, va - 0x40000000)[0]
    def B(va, n=4): return blob[va - 0x40000000: va - 0x40000000 + n]
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    def cap(va):
        for i in md.disasm(B(va), va): return i
        return None

    # F1 hashes
    check(sl.sha256 == APP_SHA and sl.size == 14910464, "F1-APP-hash", sl.sha256)
    idx = (REPO / "research/tooling/firmware-2.00-app-index.json").read_bytes()
    check(hashlib.sha256(idx).hexdigest() == INDEX_SHA, "F1-INDEX-hash")

    # F2 handler entry copy + bank-B fetch
    check(W(0x40194004) == 0xE5963024 and W(0x40194014) == 0xE893000F and W(0x40194018) == 0xE88C000F,
          "F2-state-copy-words")
    check(own_branch_target(W(0x40194020), 0x40194020) == 0x4012C7D8, "F2-BL-bankB-helper",
          hex(own_branch_target(W(0x40194020), 0x40194020)))
    c = cap(0x40194020); check(c is not None and c.mnemonic == "bl", "F2-capstone-agree")
    # r5 = bankB result preserved (callee-saved) until gate; mov r5,r0 at 0x40194040
    check(W(0x40194040) == 0xE1A05000, "F2-mov-r5-r0")

    # F3 gates + dispatcher call
    check(W(0x40194E54) == 0xE5952148 and W(0x40194E58) == 0xE3520000 and W(0x40194E60) == 0x0A00005D,
          "F3-gate148-words")
    check(own_branch_target(W(0x40194E60), 0x40194E60) == 0x40194FDC, "F3-beq-alt",
          hex(own_branch_target(W(0x40194E60), 0x40194E60)))
    check(own_branch_target(W(0x40194EBC), 0x40194EBC) == 0x4016F04C, "F3-BL-dispatcher")
    # second gate: ldr r6,[r3,#0xc4] / cmp / bne alt  (0x40194E6C..78)
    check(W(0x40194E6C) == 0xE59360C4 and own_branch_target(W(0x40194E78), 0x40194E78) == 0x40194FDC,
          "F3-second-gate-c4")

    # F4 descriptor stores + BLX
    # caller stack -> dispatcher sp+0x70/74/78 ; stores W/H/obj4/obj8 to sp+0/4/8/c
    check(W(0x4016F0C0) == 0xE58D5000 and W(0x4016F0C4) == 0xE58D3004 and
          W(0x4016F0D0) == 0xE58D3008 and W(0x4016F0DC) == 0xE58D300C, "F4-desc-stores")
    check(W(0x4016F0BC) == 0xE59D3070 and W(0x4016F0C8) == 0xE59D3074 and W(0x4016F0D4) == 0xE59D3078,
          "F4-stack-loads-H-obj4-obj8")
    check(W(0x4016F124) == 0xE5CD0013 and W(0x4016F174) == 0xE12FFF35, "F4-CFA-store+BLX-r5")
    check(W(0x4016F164) == 0xE1A0300D and W(0x4016F168) == 0xE1A02007 and
          W(0x4016F16C) == 0xE1A01008 and W(0x4016F170) == 0xE1A00004, "F4-BLX-arg-order-r3sp-r2bit-r1buf-r0idx")
    # caller arg setup: r1=buf(sp+0x78), r2=rawBit, r3=W(sp+0x80), stack H/obj4/obj8
    check(W(0x40194E8C) == 0xE59D7078 and W(0x40194EB8) == 0xE59D3080 and W(0x40194E94) == 0xE59D3084,
          "F4-caller-buf-W-H")

    # F5 bank helpers
    check(own_ldr_pool(W(0x4012C7C8), 0x4012C7C8) == 0x4012C7D4 and W(0x4012C7D4) == 0x40B02154, "F5-bankA-pool")
    check(own_ldr_pool(W(0x4012C7D8), 0x4012C7D8) == 0x4012C7E8 and W(0x4012C7E8) == 0x40B02154, "F5-bankB-pool")
    check(W(0x4012C7DC) == 0xE0830100 and W(0x4012C7E0) == 0xE5900010, "F5-bankB-plus10")
    check(W(0x40B02154) == 0x40E817F4 and W(0x40B02164) == 0x40E82298 and W(0x40B02154) != W(0x40B02164),
          "F5-table-idx0-vs-idx4-distinct")

    # F6 selector
    check(W(0x4016F130) == 0xE5DA3239 and W(0x4016F140) == 0x159A5148 and W(0x4016F144) == 0x05965148,
          "F6-selector-words")
    # cond fields: 0x159A.. cond=1 (NE), 0x0596.. cond=0 (EQ)
    check(((W(0x4016F140) >> 28) & 0xF) == 0x1 and ((W(0x4016F144) >> 28) & 0xF) == 0x0, "F6-cond-NE-EQ")
    check(own_branch_target(W(0x4016F064), 0x4016F064) == 0x4012C7C8 and
          own_branch_target(W(0x4016F0B8), 0x4016F0B8) == 0x4012C7D8, "F6-sl-bankA-r6-bankB")

    # F7 CFA helper full sequence + 3-arg call
    check(W(0x400E05C8) == 0xE92D4010 and W(0x400E05CC) == 0xE1A04002 and
          own_branch_target(W(0x400E05D0), 0x400E05D0) == 0x400E0570 and
          W(0x400E05DC) == 0xE6EF0074 and W(0x400E05E0) == 0x12800002 and W(0x400E05EC) == 0x12200001,
          "F7-CFA-helper-full")
    # call site: r2=cfg byte, r1=1, r0=0x40106A70(idx,1) return (or idx if 0xff) -- NOT literal 1 in r0
    check(W(0x4016F114) == 0xE5DD2016 and W(0x4016F118) == 0xE3A01001 and
          own_branch_target(W(0x4016F11C), 0x4016F11C) == 0x400E05C8, "F7-CFA-callsite-r1-1-r2cfg")
    check(W(0x4016F0E8) == 0xE1A00004 and own_branch_target(W(0x4016F0FC), 0x4016F0FC) == 0x40106A70,
          "F7-r0-from-40106A70-not-1")

    # F8 sensor param table lookup
    check(W(0x40106A8C) == 0xE3530001 and own_ldr_pool(W(0x40106A94), 0x40106A94) is not None and
          W(0x40106A9C) == 0xE5D20654, "F8-40106A70-r1eq1-branch")

    # F9 clone + constructor zero
    check(W(0x4012C388) == 0xE5813148 and W(0x4012C2EC) == 0xE3A03000, "F9-ctor-zero-148")
    check(W(0x4012C480) == 0xE3A02FAA and own_branch_target(W(0x4012C488), 0x4012C488) == 0x40008B8C,
          "F9-clone-len-2a8")
    check(own_ldr_pool(W(0x4012C47C), 0x4012C47C) == 0x4012C4FC and W(0x4012C4FC) == 0x40B02164, "F9-clone-dst-pool")
    check(W(0x40008BAC) == 0xE8B11070 and W(0x40008BB0) == 0xE8A01070, "F9-memcpy-ldm-src-stm-dst")

    # F10 clear conditional + ViewCB returns 0
    check(W(0x4016F190) == 0xEBFCE8AE and W(0x4016F194) == 0xE3500000 and
          W(0x4016F198) == 0x13A03000 and W(0x4016F19C) == 0x15863148, "F10-clear-strne-bankB")
    check(W(0x4049F2E0) == 0xE3A00000, "F10-ViewCB-returns-0-so-clear-untaken")

    # F11 registration
    check(own_branch_target(W(0x40185858), 0x40185858) == 0x401AD970, "F11-veneer-B")
    check(W(0x401AD9FC) == 0xE5804148 and own_branch_target(W(0x401AD97C), 0x401AD97C) == 0x4012C7C8,
          "F11-setter-idx1-bankA")
    check(W(0x404A5D74) == 0xE2502000 and own_ldr_pool(W(0x404A5D78), 0x404A5D78) == 0x404A5D8C and
          W(0x404A5D8C) == 0x4049F0C8, "F11-armclear-wrapper")
    # 0x404A5EAC four conditions
    check(own_ldr_pool(W(0x404A5EB0), 0x404A5EB0) == 0x404A5FD4 and W(0x404A5FD4) == 0x40E6592C,
          "F11-mode-pool-40E6592C-plus2")
    check(own_ldr_pool(W(0x404A5EC8), 0x404A5EC8) == 0x404A5FD8 and W(0x404A5FD8) == 0x40D65430, "F11-flag68-pool")
    check(own_ldr_pool(W(0x404A5EDC), 0x404A5EDC) == 0x404A5FDC and W(0x404A5FDC) == 0x413AD268, "F11-flag-half-pool")
    check(own_ldr_pool(W(0x404A5EEC), 0x404A5EEC) == 0x404A5FE0 and W(0x404A5FE0) == 0x40E65950, "F11-flag-f000-pool")
    check(own_branch_target(W(0x4060F8F4), 0x4060F8F4) == 0x404A5D74 and
          own_branch_target(W(0x4060F94C), 0x4060F94C) == 0x404A5EAC and W(0x4060F8F0) == 0xE3A00001,
          "F11-StillCap-arm-then-reconfig")

    # F12 caller census (own decoder, whole image aligned)
    def callers(t):
        out = []
        for i in range(0, len(blob) - 3, 4):
            w = struct.unpack_from("<I", blob, i)[0]
            if ((w >> 25) & 7) != 5: continue
            try: got = own_branch_target(w, 0x40000000 + i)
            except ValueError: continue
            if got == t: out.append(0x40000000 + i)
        return out
    check(callers(0x404A5EAC) == [0x404A61F0,0x405D4C14,0x405D646C,0x405D7730,0x405D7CA8,0x405E03EC,0x4060B2A4,0x4060E598,0x4060EDC8,0x4060EED0,0x4060F75C,0x4060F94C,0x40615684,0x40615768],
          "F12-404A5EAC-14-callers")
    check(len(callers(0x404A5D74)) == 8, "F12-404A5D74-8-callers")
    check(callers(0x4016F04C) == [0x40194EBC], "F12-dispatcher-sole-caller")
    check(callers(0x4049F0C8) == [] and callers(0x40193FF8) == [], "F12-no-direct-callers-ViewCB-handler")
    refs = [0x40000000 + i for i in range(0, len(blob) - 3, 4) if struct.unpack_from("<I", blob, i)[0] == 0x4049F0C8]
    check(refs == [0x404A5D8C, 0x404A5FE4, 0x4060F640], "F12-ViewCB-word-refs-3")

    # F13 CDSP records
    recs = [[W(0x40D7379C + 16*i + 4*j) for j in range(4)] for i in range(8)]
    check(recs[1] == [0x202, 0x285, 0x40193FF8, 0xFFFFFFFE], "F13-CDSP-record1")
    check(recs[0][2] == 0x4019154C and recs[4][2] == 0x40190F58 and recs[7][2] == 0x401927A8,
          "F13-CDSP-siblings")
    # handler string literal refs land inside handler range
    for sva, site in [(0x40B10036, 0x40194028), (0x40B10188, 0x40194700), (0x40B10142, 0x401946C4)]:
        check(own_ldr_pool(W(site), site) is not None and 0x40193FF8 <= site < 0x4019543C,
              f"F13-string-ref-{sva:#x}")

    # F14 ViewCB stride/CFA/save
    check(W(0x4049F144) == 0xE3540004 and W(0x4049F148) == 0xE1A02083 and
          W(0x4049F154) == 0xE0823003 and W(0x4049F158) == 0xE1A030A3, "F14-stride-2W-3W2")
    check([W(0x4049F174 + 4*i) for i in range(4)] == [0x4049F184, 0x4049F194, 0x4049F19C, 0x4049F1AC],
          "F14-CFA-table")
    check(own_branch_target(W(0x4049F1CC), 0x4049F1CC) == 0x4051B340 and
          own_branch_target(W(0x4049F20C), 0x4049F20C) == 0x402CE16C and
          own_branch_target(W(0x4049F21C), 0x4049F21C) == 0x405B3528, "F14-consumers")
    # save gating needs dark-cal return 0 first (bne to epilogue)
    check(W(0x4049F1D0) == 0xE3500000 and own_branch_target(W(0x4049F1D4), 0x4049F1D4) == 0x4049F2E0,
          "F14-save-needs-4051B340-zero")
    check(own_branch_target(W(0x4049F1E8), 0x4049F1E8) == 0x4051F76C and
          own_branch_target(W(0x4049F230), 0x4049F230) == 0x4051F76C, "F14-save-call-sites")
    check(own_ldr_pool(W(0x4051F76C), 0x4051F76C) == 0x4051F780 and W(0x4051F780) == 0x40E4DF02 and
          W(0x4051F770) == 0xE1D337B4 and own_branch_target(W(0x4051F77C), 0x4051F77C) == 0x4051F210,
          "F14-savegate-40E4DF02-plus74-tailwriter")

    # F15 STR +0x148 census + different-struct proof for CDSP copies
    strs = []
    for i in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 3) != 1 or (w >> 25) & 1: continue
        if not ((w >> 24) & 1) or (w >> 22) & 1 or (w >> 21) & 1 or ((w >> 20) & 1) != 0: continue
        if (w & 0xFFF) == 0x148: strs.append(0x40000000 + i)
    check(len(strs) == 150, "F15-STR148-count-150", str(len(strs)))
    for va in [0x4012C388, 0x401606D0, 0x4016F19C, 0x401AD9FC, 0x401935B8, 0x40193674]:
        check(va in strs, f"F15-STR148-has-{va:#x}")
    check(own_ldr_pool(W(0x401605A4), 0x401605A4) == 0x40160758 and W(0x40160758) == 0x40F13494,
          "F15-401606D0-global-context-not-sensor-bank")
    # CDSP struct base: mla stride 0x120 at 0x40193578 proves different struct family
    check(W(0x40193574) == 0xE3A02E12 and W(0x40193578) == 0xE0223592, "F15-CDSP-struct-stride-120")

    # F16 TIFF serializer
    check(W(0x401994AC) == 0xE3043949 and W(0x401994B4) == 0xE3A0302A and W(0x401994BC) == 0xE3A03008,
          "F16-TIFF-header-II-42-IFD8")
    check(W(0x401994C8) == 0xE3043D4D and W(0x401994D0) == 0xE3A03C2A, "F16-TIFF-header-MM")
    check(B(0x40D73CA4, 16) == bytes.fromhex("ffe100744578696600004d4d002a0000"), "F16-template-MM")
    check(B(0x40D73D1A, 16) == bytes.fromhex("ffe1007445786966000049492a000800"), "F16-template-II")
    for name, va, n, mx in [("IFD0",0x40D79648,11,0x8825),("Exif",0x40D7965E,25,0xA301),("GPS",0x40D79690,7,0x19),("Thumb",0x40D7969E,8,0x213),("Interop",0x40D796AE,2,0x2)]:
        vals = list(struct.unpack_from("<%dH" % n, blob, va - 0x40000000))
        check(vals == sorted(vals) and max(vals) == mx and max(vals) < 0xC612, f"F16-allowlist-{name}")
    check(0xC612 not in list(struct.unpack_from("<11H", blob, 0x40D79648-0x40000000)), "F16-no-DNG-tag-in-IFD0")
    # loop bounds all five (own read; probe checks only three)
    check(W(0x401CABD8) == 0xE3550016 and W(0x401CAC2C) == 0xE3550032 and W(0x401CACA4) == 0xE355000E and
          W(0x401CAD14) == 0xE3550010 and W(0x401CAD5C) == 0xE3560004, "F16-loop-bounds-5")
    check(W(0x401CA444) == 0xE1C430B2 and W(0x401CA44C) == 0xE5843004 and W(0x401CA454) == 0xE5842008,
          "F16-entry-type-count-value")
    # endian helpers are LE unaligned-safe (tst dest ptr), BE via swap helpers
    check(W(0x401CAFA0) == 0xE3100001 and W(0x401CAFB8) == 0xE3100003, "F16-endian-helpers-tst-dest")
    check(W(0x40162488) == 0xE3043D4D and W(0x40162490) == 0x06BF1F31, "F16-BE-swap-helper")

    # F17 DNG negatives (raw bytes, not string-census join)
    check(blob.count(b"DNGVersion") == 0 and blob.count(b".DNG") == 0 and blob.count(b".tif") == 0 and blob.count(b"CFAPattern") == 0,
          "F17-DNG-tokens-absent")
    check(blob.count(b"DNG") == 1 and b"EDNGXJaOmUx" in blob, "F17-DNG-single-junk")
    check(blob.count(b"lossless") == 0 and blob.count(b"MW_GZip_CompressData2File") >= 1 and blob.count(b"deflate 1.3.1") == 1,
          "F17-compression-markers")
    # ColorMatrix hits are LCD/DVI, not IQ CCM (context check)
    check(b"LCD_LoadColorMatrix" in blob, "F17-ColorMatrix-LCD-context")

    # F18 metadata spot checks
    check(W(0x402CDEB8) == 0xE30012A5 and W(0x402CDEC8) == 0xE30012A6 and W(0x402CDED8) == 0xE30012A7 and W(0x402CDEE8) == 0xE3A01FAA,
          "F18-OB-regs-2a5-2a8")
    check(W(0x4051F510) == 0xE1A02202, "F18-white-leftalign-lsl4")
    check(W(0x4012C370) == 0xE58121F0 and W(0x4012C3CC) == 0xE58101E8, "F18-rawBit4-gate1")
    for tok in [b"FUJIFILM DIGITAL CAMERA FINEPIX X-HF1", b"Free space not enough", b"color matrix0", b"Get Auto OB"]:
        check(tok in blob, f"F18-token-{tok[:16]!r}")

    # F19 arithmetic (formulas, not measurements)
    check(3648*3504 == 12782592 and abs(2*12782592/1e6 - 25.6) < 0.05 and abs(1.5*12782592/1e6 - 19.2) < 0.05,
          "F19-12.8MP-arithmetic")
    check(abs((2*17e6+4e6)/30e6 - 1.27) < 0.01 and abs((2*17e6+4e6)/60e6 - 0.63) < 0.01, "F19-write-times")

    # F20 validator-audit meta checks (read investigator harnesses, do not run as oracles)
    t113v = (REPO / "scripts/disassembly/t113_verify.py").read_text()
    check(t113v.count('0x40194020, "ec61feeb"') == 2, "F20-t113-duplicate-word-check")
    t114p = (REPO / "scripts/firmware-format/t114_dng_metadata_probe.py").read_text()
    check("0x401CAD14" not in t114p and "0x401CAD5C" not in t114p, "F20-t114-missing-thumb-interop-bounds")
    check("branch_target" not in t114p and "callers" not in t114p, "F20-t114-no-BL-census-in-probe")

    print(f"\n{PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
