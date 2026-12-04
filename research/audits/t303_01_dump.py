#!/usr/bin/env python3 -I
"""T-303 step 1: hash-gate a slice (fail closed) and dump per-word Capstone 5.0.7 A32 and xhalf.py decode.
usage: t303_01_dump.py <APP|UPD> <outdir>  -> <outdir>/<slice>-capstone.txt  (va|word|text)  and <slice>-xhalf.txt (va|word|kind|fields)
Read-only on the repo. Capstone: one 4-byte disasm per word (no linear sweep), detail off."""
import hashlib, os, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
SL = {"APP": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", 14910464,
              "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", "app"),
      "UPD": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", 666112,
              "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976", "upd")}
BASE = 0x40000000

def load(name):
    rel, size, sha, _ = SL[name]
    d = open(os.path.join(ROOT, rel), "rb").read()
    if len(d) != size or hashlib.sha256(d).hexdigest() != sha:
        sys.exit("FAIL-CLOSED: %s size/hash mismatch" % name)
    return d

def xh_fields(dw):
    k = dw.kind
    if k in ("b", "bl", "blx_imm"):
        return "%s|cond=%x|target=%08x|link=%d|h=%s" % (k, dw.cond, dw.target, 1 if dw.link else 0, dw.h)
    if k == "ldr_literal":
        return "ldr_literal|cond=%x|rt=%d|pool=%08x" % (dw.cond, dw.rt, dw.pool_va)
    if k in ("movw", "movt"):
        return "%s|cond=%x|rd=%d|imm16=%04x" % (k, dw.cond, dw.rd, dw.imm16)
    return "unknown"

def main():
    name, out = sys.argv[1], sys.argv[2]
    data = load(name)
    import capstone, xhalf
    assert capstone.__version__ == "5.0.7", capstone.__version__
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    sl = xhalf.load_slice(SL[name][3])          # xhalf's own hash/size verification
    n = len(data) // 4
    with open(os.path.join(out, name + "-capstone.txt"), "w") as fc, open(os.path.join(out, name + "-xhalf.txt"), "w") as fx:
        for i in range(n):
            va = BASE + 4 * i
            b = data[4 * i:4 * i + 4]
            w = int.from_bytes(b, "little")
            r = list(md.disasm_lite(b, va))
            t = ("%s %s" % (r[0][2], r[0][3])).strip() if r else "<undefined>"
            fc.write("%x|%08x|%s\n" % (va, w, t))
            dw = sl.decode_word(va)
            assert dw.word == w
            fx.write("%x|%08x|%s\n" % (va, w, xh_fields(dw)))
    print(name, n, "words dumped")
if __name__ == "__main__":
    main()
