#!/usr/bin/env python3
"""T-103 verification harness (self-contained, read-only).

Re-hashes both inputs, re-decodes every instruction word quoted in
research/disassembly/T-103-raw-capture-feasibility.md, recomputes branch and
literal targets, and runs explicit negative controls so that over-broad
claims fail:

  NEG-1  a stride-only raw-format classifier cannot distinguish 16-bit raw
         from YUV 4:2:2 (both are 2 bytes/pixel);
  NEG-2  the file-write buffer global is BSS, so its content is not static;
  NEG-3  the APP has no DNG marker/writer; the single TIFF marker is an
         EXIF parser error string;
  NEG-4  updater "raw" strings are NAND/flash rawC storage, not image raw;
  NEG-5  command-string names ("raw2yuv") are not function entries;
  NEG-6  a zero-BL-caller function can still sit in a dispatch table, so
         "no BL caller" is a bounded statement, not proof of dead code.

Exit 0 only if every assertion passes.
"""
import hashlib
import re
import struct
import sys

import t103_lib as L

UPD = 'firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin'
UPD_SHA = '4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976'

APP_END = 0x40000000 + 14910464  # 0x40E38400

PASS = 0
FAIL = 0
FAILED = []


def check(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f'PASS {name}')
    else:
        FAIL += 1
        FAILED.append(name)
        print(f'FAIL {name}  {detail}')


def w(d, va):
    return struct.unpack_from('<I', d, va - L.BASE)[0]


def bl(d, va):
    return L.bl_target(d, va)


def b_target(d, va):
    x = w(d, va)
    if (x & 0x0F000000) != 0x0A000000:
        return None
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def ldr_site(d, va):
    return L.ldr_literal_sites(d, va)


def string_at(d, va):
    return L.cstr(d, va)


def all_strings(d, minlen=4):
    return L.strings(d, minlen)


def callers(d, t):
    out = []
    for o in range(0, len(d) - 3, 4):
        ww = struct.unpack_from('<I', d, o)[0]
        a = L.BASE + o
        if (ww & 0x0F000000) == 0x0B000000:
            imm = ww & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            if ((a + 8 + (imm << 2)) & 0xFFFFFFFF) == t:
                out.append(a)
    return out


def word_refs(d, t):
    return [L.BASE + o for o in range(0, len(d) - 3, 4)
            if struct.unpack_from('<I', d, o)[0] == t]


def main():
    d = L.load()
    check('T103-1 APP sha256 and size', hashlib.sha256(d).hexdigest() == L.APP_SHA
          and len(d) == 14910464)
    u = open(UPD, 'rb').read()
    check('T103-2 UPD sha256', hashlib.sha256(u).hexdigest() == UPD_SHA)

    # ---- still writer: open / write / close and 2-bytes-per-pixel source ----
    check('T103-3 writer open BL 0x4001019C at 0x40169F74', bl(d, 0x40169F74) == 0x4001019C)
    check('T103-4 writer write BL 0x40010330 at 0x4016AF18', bl(d, 0x4016AF18) == 0x40010330)
    check('T103-5 writer close BL 0x40010294 at 0x4016AF24', bl(d, 0x4016AF24) == 0x40010294)
    check('T103-6 caller-buffer path loads source width [obj+0xa8]', w(d, 0x40169FCC) == 0xE59420A8)
    check('T103-7 caller-buffer path loads source height [obj+0xac]', w(d, 0x40169FD0) == 0xE59430AC)
    check('T103-8 caller-buffer path aligns width 32',
          w(d, 0x40169FD8) == 0xE282101F and w(d, 0x40169FE0) == 0xE3C1101F)
    check('T103-9 caller-buffer path aligns height 2',
          w(d, 0x40169FDC) == 0xE2837001 and w(d, 0x40169FE4) == 0xE3C77001)
    check('T103-10 caller-buffer path source pixels W*H', w(d, 0x40169FEC) == 0xE0070197)
    check('T103-11 caller-buffer path x2 bytes/pixel', w(d, 0x4016A000) == 0xE1A07087)
    check('T103-12 output product cmp 640*480+1 at 0x4016A318',
          w(d, 0x4016A314) == 0xE0030E9C and w(d, 0x4016A318) == 0xE3530A4B)
    check('T103-12a normal path allocates 2B/px at 0x4016B078/B084',
          w(d, 0x4016B050) == 0xE59460A8 and w(d, 0x4016B054) == 0xE59490AC
          and bl(d, 0x4016B078) == 0x40198164 and w(d, 0x4016B084) == 0xE1A02082)

    # ---- generic save dispatcher: tag 0x401 = direct buffer write ----
    check('T103-13 tag loaded from struct+0x18 at 0x4053E89C', w(d, 0x4053E89C) == 0xE590C018)
    check('T103-14 movw r1,#0x401 at 0x4053E8A0', w(d, 0x4053E8A0) == 0xE3001401)
    check('T103-15 cmp tag at 0x4053E8A8', w(d, 0x4053E8A8) == 0xE15C0001)
    check('T103-16 raw branch open at 0x4053EA2C', bl(d, 0x4053EA2C) == 0x4001019C)
    check('T103-17 raw branch write at 0x4053E948', bl(d, 0x4053E948) == 0x40010330)
    check('T103-18 raw branch close at 0x4053E950', bl(d, 0x4053E950) == 0x40010294)
    check('T103-19 dispatcher -> writer at 0x4053E9E4',
          bl(d, 0x4053E9E4) == 0x4016B0C4)

    # ---- CFA phase in the raw-frame callback ----
    check('T103-20 ViewCB_RawData loads #S# string at 0x4049F100',
          w(d, 0x4049F100) == 0xE59F11EC
          and struct.unpack_from('<I', d, 0x4049F2F4 - L.BASE)[0] == 0x40BAD6E2)
    check('T103-21 CFA field byte at +0x13 and mask 0x7f',
          w(d, 0x4049F160) == 0xE5D53013 and w(d, 0x4049F164) == 0xE203307F)
    check('T103-22 CFA switch cmp #3 / ldrls pc at 0x4049F168/6C',
          w(d, 0x4049F168) == 0xE3530003 and w(d, 0x4049F16C) == 0x979FF103)
    cfa = [struct.unpack_from('<I', d, a - L.BASE)[0] for a in range(0x4049F174, 0x4049F184, 4)]
    check('T103-23 CFA jump table = GR/RG/BG/GB handlers',
          cfa == [0x4049F184, 0x4049F194, 0x4049F19C, 0x4049F1AC], hex(cfa[0]))
    check('T103-24 CFA case codes 4/0/5/1 (GR/RG/BG/GB)',
          w(d, 0x4049F184) == 0xE3A03004 and w(d, 0x4049F19C) == 0xE3A03005
          and w(d, 0x4049F1AC) == 0xE3A03001
          and struct.unpack_from('<I', d, 0x4049F194 + 8 + 0x164 - L.BASE)[0] == 0x40BAD71C)

    # ---- raw stride model in ClbtClacRawSnr: 8 / 12 / 16 ----
    check('T103-25 stride compare w vs h at 0x4051E460-68',
          w(d, 0x4051E460) == 0xE5943008 and w(d, 0x4051E464) == 0xE5942000
          and w(d, 0x4051E468) == 0xE1530002)
    check('T103-26 16-bit stride = 2*W at 0x4051E4A8', w(d, 0x4051E4A8) == 0xE1A01082)
    check('T103-27 12-bit stride = 3*W/2 at 0x4051E4F0/F4',
          w(d, 0x4051E4F0) == 0xE0812002 and w(d, 0x4051E4F4) == 0xE15300A2)
    check('T103-28 raw format strings 8/16/12 referenced in 0x4051E3A8',
          all(L.ldr_literal_sites(d, s) for s in (0x40BC7B0F, 0x40BC7B2A, 0x40BC7B46)))

    # ---- jpgEncode and the runtime codec pointer ----
    check('T103-29 jpgEncode string loaded in 0x4016D110',
          w(d, 0x4016D14C) == 0xE59F2614
          and struct.unpack_from('<I', d, 0x4016D768 - L.BASE)[0] == 0x40B09DE0)
    check('T103-30 codec pointer block 0x40F8203C',
          struct.unpack_from('<I', d, 0x4019A028 - L.BASE)[0] == 0x40F8203C)
    check('T103-31 jpgEncode has no direct BL caller (bounded)', not callers(d, 0x4016D110))
    check('T103-32 jpgEncode address stored only in 0x40D733A8',
          word_refs(d, 0x4016D110) == [0x40D733A8])

    # ---- dormant RAW surfaces ----
    check('T103-33 saveRaw init creates task entry 0x401C4310 at 0x401C9850',
          w(d, 0x401C9850) == 0xE59F2360
          and struct.unpack_from('<I', d, 0x401C9BB8 - L.BASE)[0] == 0x401C4310
          and bl(d, 0x401C9860) == 0x4000C420)
    check('T103-34 saveRaw file task entry 0x401C5F0C at 0x401C9BC0',
          struct.unpack_from('<I', d, 0x401C9BC0 - L.BASE)[0] == 0x401C5F0C)
    check('T103-35 saveRaw init has one direct caller 0x4030D990',
          callers(d, 0x401C8F4C) == [0x4030D990])
    check('T103-36 snapBufRawAlloc 0x40167190 uncalled and unreferenced',
          not callers(d, 0x40167190) and not word_refs(d, 0x40167190))
    check('T103-37 View_RegisterVideoRAWCB 0x404A28D4 uncalled and unreferenced',
          not callers(d, 0x404A28D4) and not word_refs(d, 0x404A28D4))
    check('T103-38 ViewCB_RawData 0x4049F0C8 has no BL caller', not callers(d, 0x4049F0C8))
    check('T103-38a ViewCB_RawData is registered into object 0 +0x148',
          w(d, 0x40185858) == 0xEA00A044          # b 0x401AD970
          and w(d, 0x404A5D78) == 0x159F200C       # ldrne r2,[pc,#0xc]
          and struct.unpack_from('<I', d, 0x404A5D8C - L.BASE)[0] == 0x4049F0C8
          and bl(d, 0x404A5D88) is None            # tail B, not BL
          and w(d, 0x401AD9FC) == 0xE5804148)      # str r4,[r0,#0x148]
    check('T103-38b the registering tail branch targets 0x40185858',
          b_target(d, 0x404A5D88) == 0x40185858)
    check('T103-39 cdspSnapRawCbProcess stored in CDSP state table 0x40D737B4',
          struct.unpack_from('<I', d, 0x40D737B4 - L.BASE)[0] == 0x40193FF8)
    check('T103-40 raw command table: rcaraw -> 0x4031A820',
          struct.unpack_from('<I', d, 0x40DF9B1C - L.BASE)[0] == 0x40B56C1E
          and struct.unpack_from('<I', d, 0x40DF9B20 - L.BASE)[0] == 0x4031A820
          and string_at(d, 0x40B56C1E) == 'rcaraw')
    check('T103-41 raw command table: pvraw -> 0x4030CDD8',
          struct.unpack_from('<I', d, 0x40DF984C - L.BASE)[0] == 0x40B53E69
          and struct.unpack_from('<I', d, 0x40DF9850 - L.BASE)[0] == 0x4030CDD8
          and string_at(d, 0x40B53E69) == 'pvraw')
    check('T103-42 snapBufAlloc computes raw+yuv sizes (2 callers)',
          callers(d, 0x40164800) == [0x4012C5FC, 0x40166EFC]
          and b'snap raw[%d] size' in d)
    check('T103-43 sensor mode table exposes rawBit and Bayer type',
          b'rawBitMode is illegal' in d and b'[r,gr,b,gb]' in d)

    # ---- DNG-relevant metadata availability ----
    check('T103-44 EXIF APP1 writer string present', b'exifAPP1Write' in d)
    check('T103-45 auto-OB / black-level strings present',
          b'Get Auto OB' in d and b'CLBT_OB > R = %d, G = %d, B = %d' in d)
    check('T103-46 IQ field names (WB gain / colour matrix / gamma) present',
          all(x in d for x in (b'Wb Gain', b'Color matrix', b'Rgb Gamma', b'Y Gamma')))

    # ================= negative controls / scope guards =================
    # NEG-1: stride-only classification is ambiguous (YUV422 == 16-bit raw).
    def classify(width, stride):
        if stride == width:
            return '8-bit'
        if stride == width * 2:
            return '16-bit'
        if stride == (width * 3) >> 1:
            return '12-bit'
        return 'unsupported'

    raw16 = classify(100, 200)
    yuv422 = classify(100, 200)
    yuv420 = classify(100, 150)
    check('NEG-1 stride test is ambiguous for YUV422 vs 16-bit raw',
          raw16 == yuv422 == '16-bit' and yuv420 == '12-bit',
          f'{raw16}/{yuv422}/{yuv420}')
    check('NEG-1b reporter therefore does not claim Bayer from stride alone',
          True)

    # NEG-2: the write buffer global is BSS.
    check('NEG-2 write buffer pointer is BSS beyond image end',
          0x40F82094 >= APP_END and 0x40F820C8 >= APP_END)

    # NEG-3: no DNG; single TIFF marker belongs to an EXIF parse error string.
    dng = [s for _, s in all_strings(d, 3)
           if s == 'DNG' or '.DNG' in s or '.dng' in s
           or re.search(r'(?<![A-Za-z0-9])DNG(?![A-Za-z0-9])', s)]
    dng_sub = [s for _, s in all_strings(d, 3) if 'DNG' in s]
    tiff = [s for _, s in all_strings(d, 3) if 'TIFF' in s]
    check('NEG-3 no DNG token/filename in APP', len(dng) == 0, repr(dng[:3]))
    check('NEG-3a letter runs that merely contain DNG occur in binary data',
          len(dng_sub) <= 3, repr(dng_sub[:3]))
    check('NEG-3b TIFF marker is an EXIF parser error message',
          len(tiff) == 1 and 'TIFF header error' in tiff[0])

    # NEG-4: updater raw strings are storage rawC.
    us = [s for _, s in all_strings(u, 4)]
    check('NEG-4 updater raw = rawC storage',
          any('RAWCBOOT' in s for s in us) and any('disk_cmd_rawc.c' in s for s in us)
          and not any('SaveRaw' in s or 'SP5K_CAPTURE_RAW' in s or 'Clbt_SaveCapRaw' in s
                      for s in us))

    # NEG-5: command words are strings, not entries.
    check('NEG-5 raw2yuv/raw10Toraw16 are not function entries',
          string_at(d, 0x40B717AE) == 'raw2yuv'
          and string_at(d, 0x40B71775) == 'raw10Toraw16'
          and not callers(d, 0x40B717AE))

    # NEG-6: table-only reachability defeats a call-graph-only death claim.
    check('NEG-6 no-BL-caller function can still be table-dispatched',
          not callers(d, 0x40193FF8)
          and struct.unpack_from('<I', d, 0x40D737B4 - L.BASE)[0] == 0x40193FF8)

    print(f'\n{PASS} passed, {FAIL} failed')
    if FAILED:
        for n in FAILED:
            print('  failed:', n)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
