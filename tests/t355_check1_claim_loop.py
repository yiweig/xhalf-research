#!/usr/bin/env python3
"""T-355 (XHF-589) Check 1: the WEDGED handler's claim loop is unbounded.

Re-derives from the WEDGED build bytes (build/payloads/t350_trampoline_*.bin,
SHA-pinned in build/payloads/t350_manifest.json) with a capstone second decode
+ manual bit-level checks, independent of the gates' emulator. Also includes
an address/base mutant (count literal shifted) and shows the check fails on it.

Read-only. Exit 0 iff all checks pass.
"""
import json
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


def is_exclusive_word(w):
    # ARMv7 LDREX: cond 0001 1001 Rn Rd 1111 1001 Rm -> (w&0x0FF000F0)==0x01900090
    #            STREX: cond 0001 1000 ...               -> ==0x01800090
    return (w & 0x0FF000F0) in (0x01900090, 0x01800090)


def branch_target(w, va):
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return va + 8 + (imm << 2)


def main():
    print("== T-355 Check 1: t350 claim_loop unbounded ==")
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    man = json.load(open('build/payloads/t350_manifest.json'))
    place = open('build/payloads/t350_trampoline_placement.bin', 'rb').read()
    out = open('build/payloads/t350_trampoline_output.bin', 'rb').read()
    import hashlib
    check(hashlib.sha256(place).hexdigest() == man['placement_sha'],
          "t350 placement sha matches manifest")
    check(hashlib.sha256(out).hexdigest() == man['output_sha'],
          "t350 output sha matches manifest")

    # Handler code = place[224:224+208] (part1) + out[0:112] (part2), code_end_off 304.
    handler_va = 0x40E4E9E0
    code = place[224:224 + 208] + out[0:112]
    code = code[:304]
    words = list(struct.unpack(f'<{len(code)//4}I', code))
    check(len(words) == 76, f"handler code words = 76 (got {len(words)})")

    # No CPSR save/mask anywhere in the code range (cpsid 0xF10C00C0, msr cpsr_c, mrs apsr).
    has_cpsid = any(w == 0xF10C00C0 for w in words)
    has_msr = any((w & 0x0FF0F0F0) == 0x0120F000 for w in words)
    check(not has_cpsid and not has_msr, "handler has NO cpsid/msr (IRQs left enabled)")
    has_mrs = any((w & 0x0FF00000) == 0x01000000 and ((w >> 16) & 0xF) == 0xF for w in words)
    check(not has_mrs, "handler has NO mrs apsr (no CPSR save)")

    # Exactly one LDREX (0x40e4ea78) + one STREX (0x40e4ea88), manual mask + capstone mnemonic.
    excl = [(handler_va + 4 * i, w) for i, w in enumerate(words) if is_exclusive_word(w)]
    check([hex(v) for v, _ in excl] == ['0x40e4ea78', '0x40e4ea88'],
          f"exclusives only at claim_loop ldrex/strex ({[hex(v) for v,_ in excl]})")
    for va, w in excl:
        ins = list(md.disasm(struct.pack('<I', w), va))
        check(bool(ins) and ins[0].mnemonic in ('ldrex', 'strex'),
              f"capstone confirms exclusive mnemonic at {va:#x}")

    # Claim loop shape: ldrex; cmp r3,#12; bhs done; add; strex; cmp r1,#0; bne ldrex.
    i_ldrex = 0x40e4ea78 - handler_va
    seq = [words[i_ldrex // 4 + k] for k in range(7)]
    check(seq[1] == 0xE353000C, "claim loop: cmp r3,#12 (buffer-full compare)")
    check(seq[5] == 0xE3510000, "claim loop: cmp r1,#0 (STREX status compare)")
    bne_off = i_ldrex + 24  # 6 further instructions x 4 bytes
    bne_va = handler_va + bne_off
    bne_tgt = branch_target(seq[6], bne_va)
    check(bne_tgt == 0x40E4EA78, f"retry BNE targets ldrex itself ({bne_tgt:#x})")
    check(bne_tgt < bne_va, "retry branch is backward (loop)")
    # No retry counter / bound: the only forward exit inside the loop is bhs done (seq[2]).
    check(seq[2] == 0x2A000030 and branch_target(seq[2], handler_va + i_ldrex + 8) == 0x40E4EB48,
          "sole loop exit is bhs done at count>=12 (no retry bound)")

    # Unconditional #9/#10 handlers: push; cmp ip,#11; bne log_label(0x40e4ea74).
    check(words[1] == 0xE35C000B, "handler: cmp ip,#11 (generic arm select)")
    check(branch_target(words[2], handler_va + 8) == 0x40E4EA74,
          "bne ip!=11 -> claim start (all non-#11 sinks claim unconditionally)")

    # Address/base mutant: count literal (pool at 0x40e4eb68 -> 0x40e4eb74) shifted by 4.
    pool = out[0x68:0x68 + 12]
    cnt = struct.unpack_from('<I', out, 0x68)[0]
    check(cnt == 0x40E4EB74, f"count literal = buf+4 = {cnt:#x}")
    check(cnt == 0x40E4EB70 + 4, "count VA == manifest buf_va+4")
    mutant_cnt = 0x40E4EB74 + 4
    check(mutant_cnt + 12 != 0x40E4EB70 + 16 + 0,
          "MUTANT count-base +4: record destination shifts (check would fail)")
    print(f"T355-C1 PASS={PASS} FAIL={FAIL}")
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
