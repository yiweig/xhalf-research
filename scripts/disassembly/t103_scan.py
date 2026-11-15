#!/usr/bin/env python3
"""T-103: RAW/still-capture marker inventory for the 2.00 main app.

Read-only, deterministic. Prints, for a curated marker set:
  * string VA and text,
  * every A32 PC-relative literal load whose loaded value equals that VA,
  * a containing-function estimate (nearest preceding push{...,lr}) and
  * the direct BL callers / aligned-word occurrences of selected functions.

The containing-function estimate is a heuristic and is never used as the sole
basis for a claim in the report; instruction addresses are the evidence.
"""
import struct
import sys

import t103_lib as L

MARKERS = [
    (0x40B09DE0, 'jpgEncode'),
    (0x40B096EB, 'snapYuv2ExifJpgWrite'),
    (0x40BAD6E2, '#S#ViewCB_RawData#N#'),
    (0x40BAD6FD, 'Raw FP:SENSOR_FIRST_PIXEL_GR!'),
    (0x40BADF23, 'View_RegisterVideoRAWCB:%d'),
    (0x40B0E72D, 'RAW_READY'),
    (0x40B0770E, 'SNAP_CAP_RAW'),
    (0x40B08B87, 'snapBufRawAlloc'),
    (0x40B08DED, 'snap raw[%d] size %d %d, rawBit %d, #%d'),
    (0x40B08E32, 'snap raw buf size %d, yuv %d, total %d'),
    (0x40B0AD85, 'Total size: raw %d, yuv %d, total %d'),
    (0x40B14989, 'saveRaw_SaveFrm_Task_Sensor0'),
    (0x40B14AB8, 'saveRaw_SaveFile_Task_Sensor0'),
    (0x40B15E82, 'Raw save start...'),
    (0x40B15EC3, 'cap mode must be raw[0] or yuv[1]'),
    (0x40B0737F, 'cap auto ob [r,gr,b,gb]'),
    (0x40B077C8, 'cap auto cur ob [r,gr,b,gb]'),
    (0x40B37DDE, 'Get Auto OB'),
    (0x40B0DE44, 'iCatRawImgInfoSet'),
    (0x40B10036, 'cdspSnapRawCbProcess'),
    (0x40B10188, 'iCatTune raw flow, skip WB callback'),
    (0x40B0A6F6, 'exifPre_CB'),
    (0x40B10C06, 'exifAPP1Write'),
    (0x40BDA265, 'ObjectCompressedSize'),
    (0x40C127ED, 'This sensor is Raw sensor'),
    (0x40C127D1, 'This sensor is YUV sensor'),
    (0x40C12A95, 'get raw info OK'),
    (0x40B566D1, 'snap attr raw=1'),
    (0x40B566EA, 'snap attr raw=0'),
    (0x40B53C1A, 'Pv raw save switch'),
    (0x40B4B6F3, 'sp5kStillCapStoreConfirm'),
    (0x40BC7B0F, 'SP5K_CAPTURE_RAW_FMT_8_BIT'),
    (0x40BC7B2A, 'SP5K_CAPTURE_RAW_FMT_16_BIT'),
    (0x40BC7B46, 'SP5K_CAPTURE_RAW_FMT_12_BIT'),
    (0x40BC856E, 'Clbt_SaveCapRaw S'),
    (0x40BC58C3, 'There is no Preview RAW to save!'),
    (0x40C0F5EB, 'TIFF header error'),
    (0x40B717AE, 'raw2yuv'),
    (0x40B71775, 'raw10Toraw16'),
]

FUNCS = [
    (0x40169F14, 'snapYuv2ExifJpgWrite'),
    (0x4016B0C4, 'snapshot encode/write request'),
    (0x4016D110, 'jpgEncode'),
    (0x401980A4, 'writer mode/state helper'),
    (0x40198164, 'buffer-size helper'),
    (0x4053E898, 'generic save dispatcher (tag 0x401 = raw write)'),
    (0x400D8538, 'sensorDoFuncSnapExpBegin'),
    (0x400D83A0, 'sonyim283_SensorRegCtrl'),
    (0x4049F0C8, 'ViewCB_RawData'),
    (0x404A28D4, 'View_RegisterVideoRAWCB'),
    (0x4051E3A8, 'ClbtClacRawSnr'),
    (0x4051F210, 'D:\\DCIM\\*.RAW writer'),
    (0x40521614, 'Clbt_SaveCapRaw'),
    (0x40519320, 'preview RAW save'),
    (0x40641754, 'host RAW flow cb A'),
    (0x4064193C, 'host RAW flow cb B'),
    (0x40641B20, 'raw->URGENT_CB request'),
    (0x40164800, 'snapBufAlloc'),
    (0x40167190, 'snapBufRawAlloc'),
    (0x40193FF8, 'cdspSnapRawCbProcess'),
    (0x401C8F4C, 'savePrvFrm / saveRaw init'),
    (0x401C4310, 'saveRaw_SaveFrm_Task_Sensor0'),
    (0x401C4020, 'saveRaw_SaveFrm_Task_Sensor1'),
    (0x401C5F0C, 'saveRaw_SaveFile_Task_Sensor0'),
    (0x4030BD88, 'SaveRaw command'),
    (0x4030CDD8, 'Save pv raw command'),
    (0x4031A820, 'cmdCdspRcaRaw'),
    (0x4036EDF8, 'cmdFPGA_CdspPV'),
    (0x405D3660, '12-bit raw setter'),
    (0x405D76C0, '16-bit raw setter'),
]


def scan(data):
    callers = {}
    for o in range(0, len(data) - 3, 4):
        w = struct.unpack_from('<I', data, o)[0]
        a = L.BASE + o
        if (w & 0x0F000000) == 0x0B000000:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            callers.setdefault((a + 8 + (imm << 2)) & 0xFFFFFFFF, []).append(a)
    return callers


def main():
    data = L.load()
    print(f'APP {len(data)} bytes sha256-ok')
    callers = scan(data)
    print('\n== marker strings ==')
    for va, name in MARKERS:
        if not name:
            continue
        try:
            text = L.cstr(data, va)
        except Exception:
            text = '<not a string>'
        sites = L.ldr_literal_sites(data, va)
        print(f'{va:08x} {name!r}  text={text[:60]!r}')
        if not sites:
            print('    no PC-relative literal load found')
        for a, kind, imm in sites[:4]:
            p = L.nearest_prologue(data, a)
            print(f'    {kind} @{a:08x} imm=0x{imm:x} func~{p and hex(p)}')
    print('\n== function reachability (direct BL only) ==')
    for va, name in FUNCS:
        cs = callers.get(va, [])
        ws = [o for o in range(0, len(data) - 3, 4)
              if struct.unpack_from('<I', data, o)[0] == va]
        print(f'{va:08x} {name}: BL-callers={len(cs)}'
              f' {[hex(x) for x in cs[:6]]} word-refs={[hex(L.BASE + x) for x in ws[:6]]}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
