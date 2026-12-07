#!/usr/bin/env python3
"""T-350 sink census (read-only, hash-pinned). Prints every sink head,
FSIM-table consumer, string refs, and generic-draw entry. Exit 0 always
(analysis), but fails closed (exit 2) on slice hash mismatch."""
import sys, struct, json
sys.path.insert(0, 'scripts/analysis')
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
s = xhalf.load_slice('app')
VA0 = 0x40000000
def w(va): return s.read_u32(s.va_to_off(va))
md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
def dis(va, n=6):
    out = []
    for i in range(n):
        a = va + 4*i; wd = w(a)
        for ins in md.disasm(struct.pack('<I', wd), a):
            out.append(f"  {a:#010x} {wd:08X} {ins.mnemonic} {ins.op_str}")
    return "\n".join(out)
def cstr(va):
    off = s.va_to_off(va); b = s.read(off, 128)
    return b.split(b'\0')[0].decode('ascii', 'replace')

print("== STEP0 L1 descriptor 0x15406 bit decode ==")
d = 0x15406
print(f"  word {d:#07x} bits[1:0]={d&3:#x} XN(bit4)={(d>>4)&1} "
      f"TEX[14:12]={(d>>12)&7:#x} AP2(bit15)={(d>>15)&1} AP[1:0](bits11:10)={(d>>10)&3:#x} "
      f"C(bit3)={(d>>3)&1} B(bit2)={(d>>2)&1} S(bit10)={(d>>10)&1} nG(bit5)={(d>>5)&1}")
print("  AP[2:0] as T-218 writes it (AP2=bit15, AP[1:0]=bits11:10) =",
      ((d>>15)&1), ((d>>10)&3))
# fs table
print("\n== FSIM table 0x40B957C0 (14 entries) ==")
for i in range(14):
    p = w(0x40B957C0 + 4*i)
    print(f"  [{i}] {p:#010x} {cstr(p)!r}")
print("\n== literal_refs to 0x40B957C0 ==")
for h in s.literal_refs(0x40B957C0): print(" ", h)
print("\n== literal_refs to each table element (pool word == element VA) ==")
for i in range(14):
    el = w(0x40B957C0+4*i)
    for h in s.literal_refs(el): print(f"  elem{i} {el:#x}", h)
print("\n== raw aligned word == 0x40B957C0 anywhere ==")
blob = s.read(0, s.size)
cnt = 0
for off in range(0, len(blob)-3, 4):
    if struct.unpack_from('<I', blob, off)[0] == 0x40B957C0:
        print(f"  off {off:#x} VA {VA0+off:#x}"); cnt += 1
print(f"  total {cnt}")
print("\n== string refs containing FSIM ==")
for txt in ['FSIM', 'FILMMODE', 'PLAY_FSIM', 'PATORONE_FSIM']:
    hits = s.find_strings(txt)
    print(f" -- {txt}: {len(hits)} strings")
    for h in hits[:20]:
        print(f"    VA {h['va']:#x} {h['text'][:80]!r}")
        for r in s.literal_refs(h['va']): print(f"      litref site {r['va']:#x} rt={r['rt']} pool {r['pool_va']:#x}")
print("\n== sink heads (first 6 insns each) ==")
SID = {
 0x4043B580:'ViewOsdSubDrawFilmSimulatio', 0x40508FB0:'PlaybackOsdMainDrawIconFilmFilterType',
 0x405621D4:'FUN_405621D4 dispatcher', 0x404341C4:'FILMMODE main', 0x404336D0:'FILMMODE capnum',
 0x40433E98:'FILMMODE flash?', 0x40433EE4:'FILMMODE ?', 0x4043BA24:'FILMMODE alt',
 0x4042D784:'ViewOsdMainDrawIcon2in1Mode', 0x40232030:'View_Tup_Config', 0x4044ADB0:'ViewClearMainOSD',
 0x401FF348:'generic icon draw ?', 0x402294D4:'FUN_402294D4 FSIM preview',
 0x402298E0:'FUN_402298E0 FT1 drawer', 0x4022A5A4:'FilmFilterSubLcdDrawer',
 0x404323A4:'GetFilmImgRes PATORONE', 0x40561F64:'FUN_40561F64 display mapper',
 0x404E05DC:'FUN_404E05DC FSIM-preview caller', 0x4022A338:'FUN_4022A338',
 0x402CF61C:'broad FSIM 402CF61C', 0x404B876C:'broad FSIM 404B876C', 0x4066C888:'debug handler',
 0x402D75B0:'FSIM vocab 402D75B0',
}
for va, name in SID.items():
    print(f"\n-- {va:#010x} {name}: first word {w(va):08X}")
    print(dis(va, 6))
idx = xhalf.FunctionIndex()
print("\n== index records for sinks ==")
for va, name in SID.items():
    rec = idx.by_addr(va)
    if rec: print(f"  {va:#x} in {rec['va']:#x}..{rec['end_va']:#x} name={rec['name']!r} callers={len(rec['callers'])} {rec['callers'][:6]}")
    else: print(f"  {va:#x} NOT in index")
