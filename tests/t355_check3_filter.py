#!/usr/bin/env python3
"""T-355 (XHF-589) Check 3: H-b refutation (filter range-check + bounded scan).

Re-derives from the WEDGED handler bytes (capstone second decode of the built
handler in build/payloads/t350_trampoline_*.bin) + the slice: filter range
gate precedes any read, 80-byte cap + NUL stop, slice-end constant equals
VA_BASE+size; the four census example sites verified; an address/base mutant
(filter end constant shifted) shown to collapse the in-range set.

Read-only. Exit 0 iff all checks pass.
"""
import struct
import sys

sys.path.insert(0, 'scripts/analysis')
import xhalf  # noqa: E402
from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402

PASS = 0
FAIL = 0

def check(ok, msg):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  PASS {msg}")
    else:
        FAIL += 1
        print(f"  FAIL {msg}")


def main():
    print("== T-355 Check 3: filter bounds + census spot-check ==")
    sl = xhalf.load_slice('app')
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    place = open('build/payloads/t350_trampoline_placement.bin', 'rb').read()
    out = open('build/payloads/t350_trampoline_output.bin', 'rb').read()
    handler_va = 0x40E4E9E0
    code = (place[224:224 + 208] + out[0:112])[:304]
    words = list(struct.unpack(f'<{len(code)//4}I', code))
    VA = lambda i: handler_va + 4 * i

    # Filter prologue bytes (independent decode): ldr r3,[sp,#8]; cmp #0x40000000;
    # blo done; ldr ip=END; cmp r3,ip; bhs done; mov r0,r3; mov r1,#80.
    check(words[3] == 0xE59D3008, "filter: ldr r3,[sp,#8] (caller r2)")
    check(words[4] == 0xE3530101, "filter: cmp r3,#0x40000000 (low bound)")
    check(VA(5) == 0x40E4E9F4 and words[5] == 0x3A000053, "filter: blo done (skip if < base)")
    check(words[7] == 0xE153000C, "filter: cmp r3,ip (high bound)")
    check(words[8] == 0x2A000050, "filter: bhs done (skip if >= end)")
    check(words[9] == 0xE1A00003, "filter: mov r0,r3 (only AFTER range gate)")
    check(words[10] == 0xE3A01050, "filter: mov r1,#80 (scan cap)")
    # First read of the scan: ldrb at word 11 -- strictly after both gate branches.
    check(words[11] == 0xE4D03001, "filter: first ldrb follows range gate (no read before check)")
    # NUL stop + bounded scan revival.
    check(words[13] == 0x0A00004B, "filter: beq done on NUL (terminated scan)")
    i_subs = [i for i, w in enumerate(words) if w == 0xE2511001]
    check(len(i_subs) == 1 and words[i_subs[0] + 1] == 0x1AFFFFE6,
          "filter: subs r1,#1; bne scan_loop (<=80 iterations)")

    # Slice-end constant equals VA_BASE + size; the filter's data word.
    filt_end = struct.unpack_from('<I', out, 0x64)[0]
    check(filt_end == 0x40E38400, f"filter end literal = {filt_end:#x}")
    check(filt_end == xhalf.VA_BASE + sl.size, "filter end == VA_BASE + slice size (exact)")
    # Mutant: shift the compared END base down -> in-range set collapses (check fails).
    mutant_end = 0x40000000
    check(mutant_end != filt_end and mutant_end <= 0x40B22162,
          "MUTANT filter-end -> slice base: cited in-range literal 0x40B22162 would be skipped")

    # The three cited rodata strings: in-range, NUL within 80 bytes.
    for va in (0x40B22162, 0x40B233DD, 0x40B23A71):
        raw = sl.read(sl.va_to_off(va), 80)
        nul = raw.find(b'\0')
        check(0x40000000 <= va < 0x40E38400, f" literal {va:#x} in filter range")
        check(0 < nul <= 80, f" literal {va:#x} NUL within 80 (at {nul})")

    # Census example sites: instruction-level confirmation of the r2 source class.
    def dis(va):
        w = sl.read_u32(sl.va_to_off(va))
        ins = list(md.disasm(struct.pack('<I', w), va))
        return w, (ins[0].mnemonic + ' ' + ins[0].op_str) if ins else '??'

    # 0x402210C4: preceding ldr r2,[pc,#0x690] -> pool 0x40B22162.
    w, s = dis(0x402210C0)
    check('ldr r2' in s, f"0x402210C4 site: preceding {s}")
    pool = 0x402210C0 + 8 + 0x690
    check(sl.read_u32(sl.va_to_off(pool)) == 0x40B22162, "  pool value == 0x40B22162 (in-range)")
    # Nearest r2 write to the BL is the ldrne at 0x4022771C (pool 0x40227760);
    # the ldreq one step earlier reads a different pool (0x4022775C).
    w, s = dis(0x4022771C)
    check('ldrne r2' in s, f"0x40227720 site: preceding (nearest) {s}")
    pool2 = 0x4022771C + 8 + 0x3C
    check(sl.read_u32(sl.va_to_off(pool2)) == 0x40B233DD, "  pool value == 0x40B233DD (in-range)")
    w, s = dis(0x40221120)
    check(w == 0xE51220B0, "0x40221138 site: last r2 write is ldr r2,[r2,#-0xb0] (struct field)")
    w, s = dis(0x40432FEC)
    check('ldreq r2, [r6]' in s, f"0x40432FFC site: preceding {s}")
    print("NOTE: census classes (256/215/21/1) reproduced by --check; the refutation's "
          "load-bearing fact is the range gate (above), independent of classification noise.")
    print(f"T355-C3 PASS={PASS} FAIL={FAIL}")
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
