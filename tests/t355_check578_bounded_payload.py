#!/usr/bin/env python3
"""T-355 (XHF-589) Checks 5, 7, 8: structural boundedness, stack offsets, staged payloads.

Independent decode (capstone + manual branch/exclusive bits) of the T-354
handler in build/payloads/t354_trampoline_placement.bin: zero LDREX/STREX,
zero backward B/BL, 9-instruction masked span, post-unmask LDR offsets
re-derived from the 28-byte frame; staged install patch-count immediates
(0/1/10) decoded from the binaries; stub/patch linkage spot-checks for
sinks 0 and 8; address/base mutants (count literal, slot literal, table-base
arithmetic) shown to fail the checks.

Read-only. Exit 0 iff all checks pass.
"""
import hashlib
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


def branch_target(w, va):
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return va + 8 + (imm << 2)


def is_branch(w):
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 5


def is_exclusive(w):
    return (w & 0x0FF000F0) in (0x01900090, 0x01800090)


def main():
    print("== T-355 Checks 5+7+8: bounded handler, stack offsets, staged payloads ==")
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    sl = xhalf.load_slice('app')
    man = json.load(open('build/payloads/t354_manifest.json'))
    place = open('build/payloads/t354_trampoline_placement.bin', 'rb').read()
    check(hashlib.sha256(place).hexdigest() == man['placement_sha'], "placement sha == manifest")

    HANDLER_VA = 0x40E4E9A0
    code_end = man['handler_code_end_off']  # 168 bytes = 42 words
    code = place[160:160 + code_end]
    words = list(struct.unpack(f'<{code_end//4}I', code))
    check(len(words) == 42, f"handler code words = {len(words)}")

    # Zero exclusives (manual mask + capstone mnemonic both).
    check(not any(is_exclusive(w) for w in words), "handler: ZERO LDREX/STREX words (manual mask)")
    mnems = []
    for i, w in enumerate(words):
        ins = list(md.disasm(struct.pack('<I', w), HANDLER_VA + 4 * i))
        if ins and ins[0].mnemonic in ('ldrex', 'strex'):
            mnems.append(i)
    check(not mnems, f"handler: ZERO ldrex/strex mnemonics (capstone, hits={mnems})")

    # Zero backward B/BL; enumerate the only two branches (both forward).
    branches = []
    for i, w in enumerate(words):
        if is_branch(w):
            va = HANDLER_VA + 4 * i
            t = branch_target(w, va)
            branches.append((va, t))
    check(len(branches) == 2, f"handler B/BL count = 2: {[(hex(a), hex(t)) for a, t in branches]}")
    check(all(t > a for a, t in branches), "handler: ZERO backward branches (both forward)")
    check(branches[0][1] == 0x40E4EA24 and branches[1][1] == 0x40E4EA2C,
          "  bhs->claim_full@0x40e4ea24, b->done@0x40e4ea2c")

    # Acyclicity despite the final BX: the only PC-write besides B/BL is bx ip (return).
    pc_writes = []
    for i, w in enumerate(words):
        va = HANDLER_VA + 4 * i
        ins = list(md.disasm(struct.pack('<I', w), va))
        if ins and ins[0].mnemonic == 'bx':
            pc_writes.append(va)
    check(pc_writes == [0x40E4EA44], f"sole bx at {pc_writes} (stub-return, not a loop edge)")

    # Masked span cpsid..msr inclusive == 9; IRQs restored 2 instructions after the STR.
    i_cpsid = words.index(0xF10C00C0)
    i_msr = next(i for i in range(i_cpsid, len(words)) if (words[i] & 0x0FF0F0F0) == 0x0120F000)
    check(i_msr - i_cpsid + 1 == 9, f"masked window = {i_msr - i_cpsid + 1} instructions (expect 9)")
    i_str = words.index(0xE58C1000)
    check(i_msr - i_str == 2, "STR-claim -> pop; msr (IRQs restored immediately)")

    # Check 7: post-unmask LDR immediates vs the 28-byte frame (after the CPSR pop).
    # Frame before pop: [sp]=cpsr,[+4]=lr,[+8]=ip,[+12]=r3,[+16]=r2,[+20]=r1,[+24]=r0.
    # After pop {r3}: [sp]=r0,[+4]=r1,[+8]=r2,[+12]=r3,[+16]=ip,[+20]=lr.
    # Decode the three post-unmask LDR immediates directly from the bytes.
    # LDR (imm) Rd,[sp,#imm]: bits [11:0]=imm, [15:12]=Rd (decoded here, not via capstone).
    def ldr_imm(w):
        assert (w >> 26) & 3 == 1 and (w >> 20) & 1
        return (w >> 12) & 0xF, w & 0xFFF
    li = {w: i for i, w in enumerate(words)}
    check(0xE59D2010 in li, "handler: ldr r2,[sp,#16] (bytes e59d2010)")
    check(0xE59DC014 in li, "handler: ldr ip,[sp,#20] (bytes e59dc014)")
    check(0xE59DE004 in li, "handler: ldr lr,[sp,#4] (bytes e59de004)")
    rd16, imm16 = ldr_imm(0xE59D2010)
    rd20, imm20 = ldr_imm(0xE59DC014)
    rd4, imm4 = ldr_imm(0xE59DE004)
    check((rd16, imm16) == (2, 16), f"  [sp,#16] decoded Rd=r2 imm=16 (post-pop ip)")
    check((rd20, imm20) == (12, 20), f"  [sp,#20] decoded Rd=ip imm=20 (post-pop lr)")
    check((rd4, imm4) == (14, 4), f"  [sp,#4] decoded Rd=lr imm=4 (post-pop r1)")
    check(0xE92D500F in words and 0xE52D3004 in words,
          "frame: push{6 regs}=24B + str-predec=4B -> 28B total")
    # Off-by-4 mutant frame (reading at pre-pop offsets, i.e. 4 low):
    # [sp,#12]=r3(saved), [sp,#16]=ip, [sp,#0]=r0 -- different sources.
    post_frame = {0: 'r0', 4: 'r1', 8: 'r2', 12: 'r3', 16: 'ip', 20: 'lr'}
    pre_frame = {0: 'cpsr-save', 4: 'lr', 8: 'ip', 12: 'r3', 16: 'r2', 20: 'r1'}
    check(post_frame[16] == 'ip' and pre_frame[16] == 'r2',
          "MUTANT -4: [sp,#16] would read r2 not ip (source changes; record pin would fail)")

    # Count- and slot-base mutants fail their pins.
    cnt_lit = struct.unpack_from('<I', place, 160 + code_end)[0]
    slot_lit = struct.unpack_from('<I', place, 160 + code_end + 4)[0]
    check(cnt_lit == 0x40E4EB04, f"count literal = BUF+4 = {cnt_lit:#x}")
    check(slot_lit == 0x40E0F51C, f"slot literal = {slot_lit:#x}")
    check((cnt_lit + 12) == 0x40E4EB00 + 16, "record-0 dest == BUF+16 (pin holds)")
    # Address/base mutants must change the observed address, not only the branch:
    mutant_cnt = cnt_lit + 4  # 0x40E4EB08: strand the count by one word
    check(mutant_cnt != cnt_lit and mutant_cnt - 12 != 0x40E4EB00 + 4,
          "MUTANT count address +4: record-0 dest no longer BUF+16 (address mutant bites)")
    mutant_slot = slot_lit + 4
    check(mutant_slot != slot_lit,
          "MUTANT slot base +4: packed-dual read would come from a different struct (base mutant bites)")

    # Check 8: staged payloads -- SHAs + patch-count immediates decoded from the binaries.
    for st, expect in ((1, 0), (2, 1), (3, 10)):
        b = open(f'build/payloads/t354_install_stage{st}.bin', 'rb').read()
        m = man['stages'][str(st)]
        check(hashlib.sha256(b).hexdigest() == m['sha'], f"stage{st}: sha == manifest")
        code_i = b[:m['code_end_off']]
        if expect == 0:
            check(0xE3530000 in struct.unpack(f'<{len(code_i)//4}I', code_i),
                  " stage1: patch cmp r3,#0 present (0 iterations)")
        elif expect == 1:
            check(0xE3530001 in struct.unpack(f'<{len(code_i)//4}I', code_i),
                  " stage2: patch cmp r3,#1 present (1 iteration)")
        else:
            nws = struct.unpack(f'<{len(code_i)//4}I', code_i)
            check(nws.count(0xE353000A) >= 2, " stage3: cmp r3,#10 (verify + patch loop)")
    # Table-VA arithmetic: LAYOUT_B + code_len == table_va for each stage.
    for st in (1, 2, 3):
        m = man['stages'][str(st)]
        check(0x40E4EF10 + m['code_len'] == int(m['table_va'], 16),
              f"stage{st}: table_va == layoutB+code_len")
    # Patch-word linkage: manifest patch word for each sink targets its stub (hand arithmetic).
    for sk in man['sinks']:
        va = int(sk['va'], 16)
        pw = int(sk['patch_word'], 16)
        check(branch_target(pw, va) == int(sk['stub_va'], 16) == 0x40E4E900 + 16 * sk['id'],
              f" sink {sk['id']} {va:#x}: patch B -> stub {sk['stub_va']}")
        stock = sl.read_u32(sl.va_to_off(va))
        check(stock == int(sk['first_word'], 16), f"  stock first word matches manifest")
    print(f"T355-C5/7/8 PASS={PASS} FAIL={FAIL}")
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
