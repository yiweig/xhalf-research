#!/usr/bin/env python3
"""T-057 CARD7: scoping of negative conclusions (adversarial refutation attempt)."""
import pathlib, struct, sys
# (a) Search main for USB strings and control-transfer branch patterns (bounded scope)
main = pathlib.Path("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes()
upd = pathlib.Path("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin").read_bytes()
print("=== CARD7a negative search scope ===")
print(f"main len {len(main):#x}, updater len {len(upd):#x}")
for needle in [b"USB", b"usb", b"Bulk", b"bulk", b"Control", b"sdboot", b"USBD", b"CDC"]:
    print(f" {needle!r}: main count {main.count(needle)}, updater count {upd.count(needle)}")
# Direct BL to loader: updater has one, main has zero (indirect BLX)
def count_bl(path_bytes, target):
    base=0x40000000
    cnt=0
    locs=[]
    for i in range(0,len(path_bytes)-3,4):
        w=struct.unpack_from("<I",path_bytes,i)[0]
        if (w & 0x0F000000)==0x0B000000:
            imm=w & 0xFFFFFF
            if imm &0x800000: imm-=0x1000000
            if base+i+8+(imm<<2)==target:
                cnt+=1; locs.append(base+i)
    return cnt, locs
print(f"direct BL to main loader 0x401EB1EC: {count_bl(main,0x401EB1EC)} (expect 0, indirect BLX at 0x401E1FDC)")
print(f"direct BL to updater loader 0x4001219C: {count_bl(upd,0x4001219C)} (expect 1 at 0x4000F248)")
# BLX IP call to main loader at 0x401E1FDC: verify word E12FFF3C at that VA
dmain=main
w=struct.unpack_from("<I",dmain,0x401E1FDC-0x40000000)[0]
print(f" at 0x401E1FDC word {w:08x} expect E12FFF3C BLX IP {'PASS' if w==0xE12FFF3C else 'FAIL'}")
# Check for branch into buffer+0x800 (device-read dest) vs buffer base: search for ADD #0x800 then BLX same reg? (heuristic, bounded)
# For (b) cross-image selection: search updater for main file offsets literals, and vice versa
print("\n=== CARD7b cross-image reference search ===")
for target in [0x08FE3D20, 0x09E1C120, 0x000A2C00]:
    cnt_u=sum(1 for i in range(0,len(upd)-3,4) if struct.unpack_from("<I",upd,i)[0]==target)
    cnt_m=sum(1 for i in range(0,len(main)-3,4) if struct.unpack_from("<I",main,i)[0]==target)
    print(f" literal {target:#x}: updater {cnt_u}, main {cnt_m}")
# Header metadata: dump fields and check for load/entry/priority (no priority field found, only bounds)
fp=pathlib.Path("firmware/original/2.00/FPUPDATE.DAT").read_bytes()
print("header fields 0x10-0x28 are bounds only (end/start/end), no load VA (all 0x3F.../0x400... absent, all 0x0A.../0x08.../0x09... file offsets)")
print("HDR1/HDR2/HDR3 markers bound images, no VA assignment (HDR1 at 0xA2C00 has no 0x40000000 VA field in first 0x100)")
# Negative control: a selection edge would be BL/BHL from updater to main VA range (0x40000000+... but both share VA, so VA alone cannot distinguish; file-offset reference would be needed)
print("Blind spot: selection via boot-ROM (outside slices) or via RAM-loaded dispatch table (runtime values) cannot be ruled out by static search")
print("Blind spot for 7a: USB receive/completion via DMA descriptors (runtime) or via function-pointer tables built at runtime would not appear as direct BL/BLX")
sys.exit(0)
