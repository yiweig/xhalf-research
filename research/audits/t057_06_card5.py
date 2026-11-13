#!/usr/bin/env python3
"""T-057 CARD5: shared storage controller."""
import pathlib, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
md=Cs(CS_ARCH_ARM, CS_MODE_ARM+CS_MODE_LITTLE_ENDIAN)
def dis(path, va, n=40):
    d=pathlib.Path(path).read_bytes()
    off=va-0x40000000
    print(f"\n--- VA {va:#x} ---")
    for ins in md.disasm(d[off:off+n*4], va):
        b=struct.unpack_from("<I",ins.bytes,0)[0]
        extra=""
        if ((b>>16)&0xFFFF)==0xE59F:
            imm=b&0xFFF; tgt=ins.address+8+imm
            lit=struct.unpack_from("<I",d,tgt-0x40000000)[0]
            extra=f"; lit {lit:#x}"
        print(f" {ins.address:08x}: {b:08x} {ins.mnemonic:12} {ins.op_str}{extra}")
main="firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
# resolver 0x400CBF18
dis(main,0x400CBF18,30)
# init 0x400CE594
dis(main,0x400CE594,20)
# callers to 0x400C8D80 with 0 and 7
dis(main,0x400BD5F0,20)
# write dispatch 0x400CE5C0 area (BLX via +0x50) and read dispatch 0x400C72A4 (BLX R7)
dis(main,0x400CE5C0,50)
dis(main,0x400C72A4,50)
# Check copy source: init stores are LDR PC literals of function VAs, not LDR from instance
d=pathlib.Path(main).read_bytes()
base=0x40000000
print("\nInit copy source check:")
for va in [0x400CE594,0x400CE59C,0x400CE5A4]:
    w=struct.unpack_from("<I",d,va-base)[0]
    imm=w&0xFFF; tgt=va+8+imm
    lit=struct.unpack_from("<I",d,tgt-base)[0]
    print(f" {va:#x} LDR literal @{tgt:#x}={lit:#x} (function VA, not from instance+offset)")
print("Conclusion: init is literal function-VA store, NOT copy from instance 1 -> CARD5 example FAIL")
# Resolver distinct addresses
print("\nResolver mapping (0x400CBF18):")
print(" id 1 -> 0x40E696C0, id 7 -> 0x40E697E8, id 0 (BLO) -> 0x40E69768 distinct -> not same single object address")
print("Functions 0x400CE300/0x400CDE5C/0x400C72A4 each do BL 0x400CBF18(R0=1) at runtime -> shared fetch, not copy")
sys.exit(0)
