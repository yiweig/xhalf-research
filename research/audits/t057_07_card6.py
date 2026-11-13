#!/usr/bin/env python3
"""T-057 CARD6: memory attributes/CP15."""
import pathlib, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
md=Cs(CS_ARCH_ARM, CS_MODE_ARM+CS_MODE_LITTLE_ENDIAN)
def dis(path, va, n=50):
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
upd="firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
main="firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
# (a) TTBR 0x3F00404A
dis(upd,0x400005C8,20)
dis(main,0x400012D8,20)
# descriptor literal 0x3F015406
for path in [upd,main]:
    d=pathlib.Path(path).read_bytes()
    cnt=sum(1 for i in range(0,len(d)-3,4) if struct.unpack_from("<I",d,i)[0]==0x3F015406)
    print(f"{path} literal 0x3F015406 count {cnt}")
    # decode
    desc=0x3F015406
    print(f" phys {(desc>>20)<<20:#x} XN(bit4)={(desc>>4)&1} bits3:0={desc&0xF:#x}")
# (b) SCTLR 0x20C5187D TRE bit5
sctlr=0x20C5187D
print(f"\nSCTLR {sctlr:#x} TRE(bit5)={(sctlr>>5)&1} (1 => PRRR/NMRR remap active, descriptor bits alone insufficient)")
# (c) c6 writes are fault status, not MPU. Show context: c6 among c2,c3,c5,c10 writes in restore sequence
dis(main,0x40007EC0,80)
print("c6,c0,0/2 among TTBR/DACR/DFSR/PRRR restore -> fault status (IFSR), NOT MPU region (c6,c1)")
# (d) PRRR gating: secondary path at 0x40001494 TST #3 BNE, and trampoline BX
dis(main,0x40001494,70)
print("PRRR writers at 0x40007F34/40 reached via BX R4 from secondary loop (0x400014E0), not primary path (0x40000F7C)")
sys.exit(0)
