"""T-076: resolve every LDR-literal slot inside a function range, and print the
literal's own address/slot/value plus the first use. Read-only."""
import sys
import t076_lib as L


def main():
    data = L.load()
    lo = int(sys.argv[1], 0)
    hi = int(sys.argv[2], 0)
    print("range [0x%08X,0x%08X)" % (lo, hi))
    for i in range((hi - lo) // 4):
        va_ = lo + 4 * i
        wd = L.w(data, va_)
        if L.is_ldr_lit(wd):
            slot = L.ldr_lit_target(wd, va_)
            val = L.w(data, slot)
            rt = (wd >> 12) & 0xF
            tag = ""
            if 0x40000000 <= val < 0x50000000:
                tag = "  <VA/code-or-data>"
            elif 0x3F000000 <= val < 0x41000000:
                tag = "  <ram>"
            elif val < 0x40000000:
                tag = "  <small/const or MMIO>"
            print("  0x%08X  ldr r%-2d,=0x%08X   (slot 0x%08X)%s" % (va_, rt, val, slot, tag))


if __name__ == "__main__":
    main()
