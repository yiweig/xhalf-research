"""T-304 positive/negative controls for the scanners (in-memory copies only; nothing written).
 K1 CFG walker: plant 'b 0x400010e4' (epilogue) at 0x40000d04 in a copy -> the 'avoid card path' query
    from 0x40000c68 must now report a return exit (it reports none on the real bytes).
 K2 crypto scan: plant SHA-256 K0 word + AES S-box bytes in a copy of the slice -> both must be detected.
 K3 xref: plant a literal-pool load of 0x4008f105 at a NOP-free spot in a copy -> xref must report it.
 K4 gate: from 0x4001be58 (target of 'bne' at 0x4001bd54 taken when 0x4002b7fc returns !=0) the walker
    reaches only a return, i.e. no call to the 0x4001c77c getter / 'blx r0' callback."""
import sys, struct
sys.path.insert(0, "/Users/yiweigao/Code/scratch/xhalf-research/research/audits")
from t304_common import *
import t304_xref as X
from t304_cfg import walk
from t304_reach import crypto_scan
b0 = load(UPD, UPD_SHA, 666112)
def enc_b(src, dst): return 0xea000000 | (((dst - src - 8) >> 2) & 0xffffff)
# K1
b = bytearray(b0); struct.pack_into("<I", b, 0xd04, enc_b(0x40000d04, 0x400010e4)); b = bytes(b)
ins = X.build(b)
s, c, e = walk(b, ins, 0x400009c4, 0x400010ec, 0x40000c68, avoid={0x40000d0c})
print("K1 planted branch -> exits:", [x[0] for x in e], "PASS" if any(x[0] == "return" for x in e) else "FAIL")
ins0 = X.build(b0)
s, c, e = walk(b0, ins0, 0x400009c4, 0x400010ec, 0x40000c68, avoid={0x40000d0c})
print("K1 real bytes      -> exits:", [x[0] for x in e], "PASS" if not e else "FAIL")
# K2
b = bytearray(b0); struct.pack_into("<I", b, 0x9f000, 0x428a2f98); b[0x9f100:0x9f108] = b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5"
hits = crypto_scan(bytes(b), {}, [])
print("K2 planted crypto  ->", [(h[0], hex(h[1]), h[2]) for h in hits if h[0] != "string"], "PASS" if len([h for h in hits if h[0] != "string"]) == 2 else "FAIL")
print("K2 real bytes      ->", [h for h in crypto_scan(b0, {}, []) if h[0] != "string"])
# K3: overwrite literal 0x40001134 (used by ldr at 0x40000fe0) is real; plant new: ldr r0,[pc,#0] at 0x400001f0 + literal at 0x400001f8
b = bytearray(b0); struct.pack_into("<I", b, 0x1f0, 0xe59f0000); struct.pack_into("<I", b, 0x1f8, 0x4008f105); b = bytes(b)
ins = X.build(b); R = X.refs(b, ins)
found = [hex(a) for a, k, v in R if v == 0x4008f105]
print("K3 planted literal ->", found, "PASS" if "0x400001f0" in found else "FAIL")
# K4
s, c, e = walk(b0, ins0, 0x4001bd44, 0x4001be60, 0x4001be58)
print("K4 gate target 0x4001be58 -> reached", sorted(hex(x) for x in s), "calls", c, "exits", [x[0] for x in e],
      "PASS" if not c and [x[0] for x in e] == ["return"] else "FAIL")
w = w32(b0, 0x1bd54); print("   0x4001bd54 word %08x (bne, cond=%x) target %08x; 0x4001bd50 word %08x (subs r5,r0,#0)" % (w, w >> 28, 0x4001bd54 + 8 + 4 * (w & 0xffffff), w32(b0, 0x1bd50)))
