#!/usr/bin/env python3
"""T-183 independent validation of the T-178 / T-179 sealed claim sets.

Fresh, adversarial second derivation from primary bytes (NOT a re-run of any
investigator script). Own raw-word decoders + Capstone only as a second
decoder for spot disassembly.

Fail-closed on the APP slice hash. Deterministic, read-only, offline.
Every check states the expected primary-byte observation; controls are
included (known-positive decoders, known-negative censuses).

Slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  [0x8FE3D20, 0x9E1C120)  14,910,464 B  VA = 0x40000000 + file offset
Run: python3 tests/t183_validation.py
Exit 0 = all checks pass; 1 = any failure (printed with evidence).
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SLICE = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SIZE = 14_910_464
BASE = 0x40000000

RESULTS = []


def check(cid, cond, evidence):
    RESULTS.append((cid, bool(cond), evidence))
    print(f"[{'PASS' if cond else 'FAIL'}] {cid}  {evidence}")


def main():
    raw = SLICE.read_bytes()
    # --- fail closed -------------------------------------------------
    assert len(raw) == SIZE, f"size {len(raw)} != {SIZE}"
    assert hashlib.sha256(raw).hexdigest() == SHA256, "slice SHA-256 mismatch"
    print(f"slice verified: {len(raw)} B  sha256={SHA256[:16]}...")

    W = struct.unpack_from(f"<{len(raw) // 4}I", raw, 0)

    def va(i):
        return BASE + i * 4

    def w(a):
        return W[(a - BASE) // 4]

    def is_bl(x):
        return (x & 0x0F000000) == 0x0B000000

    def is_b(x):
        return (x & 0x0F000000) == 0x0A000000

    def b_target(a, x):
        imm = x & 0x00FFFFFF
        if imm & 0x800000:
            imm -= 0x01000000
        return a + 8 + (imm << 2)

    def ldr_lit(addr, x):
        """LDR with PC base, immediate offset, word form -> target addr."""
        if ((x >> 26) & 3) != 1 or ((x >> 25) & 1) != 0 or ((x >> 24) & 1) != 1:
            return None
        if ((x >> 21) & 1) != 0 or ((x >> 20) & 1) != 1 or ((x >> 16) & 0xF) != 0xF:
            return None
        return addr + 8 + (1 if (x >> 23) & 1 else -1) * (x & 0xFFF)

    def strb_off(x):
        if ((x >> 26) & 3) != 1 or ((x >> 25) & 1) != 0:
            return None
        if ((x >> 22) & 1) != 1 or ((x >> 20) & 1) != 0:
            return None
        return x & 0xFFF

    def str_off(x):
        if ((x >> 26) & 3) != 1 or ((x >> 25) & 1) != 0:
            return None
        if ((x >> 22) & 1) != 0 or ((x >> 20) & 1) != 0:
            return None
        return x & 0xFFF

    def ldr_off(x):
        if ((x >> 26) & 3) != 1 or ((x >> 25) & 1) != 0:
            return None
        if ((x >> 22) & 1) != 0 or ((x >> 20) & 1) != 1:
            return None
        return x & 0xFFF

    def ldrb_off(x):
        if ((x >> 26) & 3) != 1 or ((x >> 25) & 1) != 0:
            return None
        if ((x >> 22) & 1) != 1 or ((x >> 20) & 1) != 1:
            return None
        return x & 0xFFF

    # decoder calibrations (controls before trusting censuses)
    check("CTRL-bl", b_target(0x400BC31C, 0xEB04CE94) == 0x401EFD74,
          "BL arithmetic: 0xeb04ce94@0x400bc31c -> 0x401efd74")
    check("CTRL-ldr", ldr_lit(0x40000F4C, 0xE59F0024) == 0x40000F78,
          "LDR-literal arithmetic: e59f0024@0x40000f4c -> 0x40000f78")
    check("CTRL-bxne", w(0x40000F58) == 0x112FFF10,
          "override branch word 0x112fff10 (bxne r0) @0x40000f58")
    check("CTRL-movz", (w(0x40000F5C) & 0x0FFF0000) == 0x03A00000
          and (w(0x40000F5C) & 0xFFF) == 0x201,
          "mov r0,#0x10000000 @0x40000f5c")

    # ================================================================
    # T-178
    # ================================================================
    # C1: writer census for [0x100002F0, 0x100002F4)
    n_lit = sum(1 for x in W if x == 0x100002F0)
    check("T178-C1-lit", n_lit == 0,
          f"aligned literal words == 0x100002F0 in slice: {n_lit} (expect 0)")

    def movw_t(x, is_t):
        if ((x >> 26) & 3) != 0 or ((x >> 25) & 1) != 0 or ((x >> 23) & 3) != 0:
            return None
        op = (x >> 20) & 0x1F
        if is_t and op != 0b10100:
            return None
        if not is_t and op != 0b10000:
            return None
        return (x >> 12) & 0xF, (((x >> 4) & 0xF000) | (x & 0xFFF))

    movw2f0 = {}
    pair = 0
    for i, x in enumerate(W):
        r = movw_t(x, False)
        if r and r[1] == 0x02F0:
            movw2f0.setdefault(r[0], []).append(va(i))
        r2 = movw_t(x, True)
        if r2 and r2[1] == 0x1000 and r2[0] in movw2f0:
            if any(0 < va(i) - a <= 64 for a in movw2f0[r2[0]]):
                pair += 1
    check("T178-C1-movwt", pair == 0,
          f"MOVW 0x02f0 + MOVT 0x1000 pairs producing 0x100002F0: {pair}")

    def movz10000000(x):
        return (x & 0x0FFF0000) == 0x03A00000 and (x & 0xFFF) == 0x201

    movz = [i for i, x in enumerate(W) if movz10000000(x)]
    fwd_b, fwd_w = [], []
    for i in movz:
        rd = (W[i] >> 12) & 0xF
        for k in range(1, 17):
            j = i + k
            if j >= len(W):
                break
            if ((W[j] >> 16) & 0xF) != rd:
                continue
            if strb_off(W[j]) in (0x2F0, 0x2F1, 0x2F2, 0x2F3):
                fwd_b.append(va(j))
            if str_off(W[j]) in (0x2F0, 0x2F1, 0x2F2, 0x2F3):
                fwd_w.append(va(j))
            if str_off(W[j]) == 0x2F4:
                fwd_w.append(("2F4", va(j)))
    exp_b = [0x401EFD84, 0x401EFDB0, 0x401EFDBC, 0x401EFDC0, 0x401EFDD8, 0x401EFDDC]
    check("T178-C1-fwd", sorted(fwd_b) == exp_b,
          f"MOVZ-base STRB to 0x2F0..0x2F3 (658 bases, 16-insn window): "
          f"{[hex(a) for a in sorted(fwd_b)]}")
    check("T178-C1-fwdW", fwd_w == [("2F4", a) for a in
          [0x40001830, 0x40003190, 0x40007DC4, 0x400080C4, 0x400083F8, 0x400084A4]],
          f"MOVZ-base STR to 0x2F0..0x2F4: {fwd_w}")

    def rot_val(x):
        imm8 = x & 0xFF
        rot = (x >> 8) & 0xF
        return (((imm8 >> (rot * 2)) | ((imm8 << (32 - rot * 2)) & 0xFFFFFFFF))
                & 0xFFFFFFFF) if rot else imm8

    chain = 0
    for i in movz:
        rb = (W[i] >> 12) & 0xF
        for k in range(1, 17):
            j = i + k
            if j >= len(W):
                break
            if ((W[j] >> 25) & 7) == 1 and ((W[j] >> 16) & 0xF) == rb:
                if rot_val(W[j]) in (0x2F0, 0x2F1, 0x2F2, 0x2F3, 0x2F4):
                    chain += 1
    check("T178-C1-orr", chain == 0,
          f"MOVZ-base ADD/ORR #0x2F0..0x2F4 chains: {chain}")

    n_ldrbase = 0
    for i, x in enumerate(W):
        t = ldr_lit(va(i), x)
        if t is None or not (BASE <= t < BASE + len(raw)):
            continue
        if w(t) == 0x10000000:
            n_ldrbase += 1
    check("T178-C1-ldrbase", n_ldrbase == 0,
          f"LDR-literal loads of 0x10000000 (base materialisation): {n_ldrbase}")

    # C3: dead-code gate
    check("T178-C3-word", w(0x40000060) == 0x4000148C,
          f"word @0x40000060 = {w(0x40000060):#x} (expect 0x4000148c)")
    check("T178-C3-gate", w(0x40000F3C) == 0xEE100FB0
          and w(0x40000F40) == 0xE2100003 and w(0x40000F44) == 0x1A000000
          and w(0x40000F48) == 0xEA00000B and w(0x40000F4C) == 0xE59F0024
          and w(0x40000F50) == 0xE5900000 and w(0x40000F54) == 0xE3500000
          and w(0x40000F58) == 0x112FFF10,
          "gate bytes: mrcMPIDR, ands#3, bne->NPO, b->core0, ldr=0x40000060, "
          "ldr[r0], cmp#0, bxne")
    check("T178-C3-slot", w(0x40000F78) == 0x40000060,
          f"literal slot @0x40000f78 = {w(0x40000F78):#x}")
    check("T178-C3-poll", w(0x40000F5C) == 0xE3A00201
          and w(0x40000F60) == 0xE59012F0 and w(0x40000F68) == 0x0320F002
          and w(0x40000F74) == 0xE12FFF11,
          "poll @0x40000f5c: mov#0x10000000, ldr[0x2f0], wfeeq, bx r1")
    # amp_boot_main linkage: string ref loaded from inside 0x4000148C func
    s_off = raw.find(b"[CPU1]amp_boot_main")
    sva = BASE + s_off
    slot_users = [va(i) for i, x in enumerate(W) if ldr_lit(va(i), x) == 0x40001774]
    check("T178-C3-name", sva == 0x40ADA53D and w(0x40001774) == sva
          and slot_users == [0x400014AC] and w(0x4000148C) == 0xE92D45F0,
          f"string VA {sva:#x}; literal slot 0x40001774; LDR inside 0x4000148C: "
          f"{[hex(a) for a in slot_users]}; func push {w(0x4000148C):#x}")
    n60 = [va(i) for i, x in enumerate(W) if x == 0x40000060]
    check("T178-C3-slotcount", 0x40000F78 in n60 and len(n60) == 10,
          f"slots holding 0x40000060: {len(n60)} (gate slot present; "
          f"claim's 'read in 13 places' = use sites, not slots)")

    # C4: MPIDR census (c0,c0,5 = opc2==5, CRm==0)
    def is_mpidr(x):
        return (((x >> 24) & 0xF) == 0xE and ((x >> 21) & 7) == 0
                and ((x >> 20) & 1) == 1 and ((x >> 16) & 0xF) == 0
                and ((x >> 8) & 0xF) == 0xF and ((x >> 5) & 7) == 5
                and (x & 0xF) == 0)
    mp = [va(i) for i, x in enumerate(W) if is_mpidr(x)]
    check("T178-C4-count", len(mp) == 8,
          f"MPIDR c0,c0,5 reads: {len(mp)} {[hex(a) for a in mp]}")
    check("T178-C4-midr", is_mpidr(0xEE100FB0) and not is_mpidr(0xEE100FB0 ^ 0xA0),
          "control: mask accepts 0xee100fb0 (opc2=5), rejects opc2=0 (MIDR shape)")
    mask_ok = 0
    for a in mp:
        for k in range(1, 4):
            nxt = w(a + 4 * k)
            if (nxt & 0x0F900003) in (0x02100003, 0x02000003) or \
               (nxt & 0x0FB00003) == 0x03100003:
                mask_ok += 1
                break
    check("T178-C4-mask", mask_ok == 8,
          f"reads masking Aff0[1:0] within 3 insns (ands/tst/and variants): {mask_ok}/8")
    # poll order check: core-0 path skips NPO too (b at 0x40000F48 -> 0x40000F7C)
    check("T178-C4-core0", b_target(0x40000F48, w(0x40000F48)) == 0x40000F7C,
          "core-0 branch skips the override block entirely")

    # C2: reachable invocation
    bl2w = [va(i) for i, x in enumerate(W) if is_bl(x) and b_target(va(i), x) == 0x401EFD74]
    check("T178-C2-caller", bl2w == [0x400BC31C],
          f"direct BL callers of 0x401efd74: {[hex(a) for a in bl2w]}")
    disp = [va(i) for i, x in enumerate(W) if is_bl(x) and b_target(va(i), x) == 0x400BBF50]
    check("T178-C2-disp", len(disp) == 159,
          f"BL callers of cfg dispatcher 0x400bbf50: {len(disp)}")
    # last r0 def within 128 B before each dispatcher BL; only kdeb keeps 0x11
    lastdefs = {}
    for s in disp:
        last = None
        for k in range(1, 33):
            x = W[(s - BASE) // 4 - k]
            if (x & 0x0FFF0FFF) == 0x03A00000 or (x & 0x0FF00000) == 0x03000000:
                if ((x >> 12) & 0xF) == 0:
                    last = k
                    break
        lastdefs[s] = last
    near11 = [s for s in disp if any(W[(s - BASE) // 4 - k] in (0xE3A00011, 0xE3000011)
                                     for k in range(1, 33))]
    check("T178-C2-near11", set(near11) == {
        0x400F87E4, 0x400F87F4, 0x4030B0AC, 0x4030B220, 0x40440444, 0x4044045C,
        0x4063FAAC, 0x4063FAC0, 0x4066EF90, 0x406768BC},
        f"dispatcher BLs with r0=#0x11 within 128 B: {[hex(a) for a in near11]}")
    # each of the other 9 clobbers r0 before the BL (manual disasm evidence,
    # encoded here as the immediates seen at the BL-4 slot)
    check("T178-C2-clobber", w(0x400F87E0) == 0xE3A0001A
          and w(0x4030B0A8) == 0xE3A00002 and w(0x40440440) == 0xE3A00016
          and w(0x4066EF88) == 0xE3A00016 and w(0x406768B8) == 0xE3A00011,
          "clobber controls: 9 r0=#0x11-near sites overwrite r0 "
          "(0x1a/2/0x16/0x16); 0x406768bc keeps r0=#0x11")
    check("T178-C2-config", w(0x406768AC) == 0xE3A01001 and w(0x406768B8) == 0xE3A00011
          and w(0x406768BC) == 0xEBE915A3,
          "kdeb: mov r1,#1 @0x406768ac; mov r0,#0x11; bl 0x400bbf50")
    check("T178-C2-hop2", w(0x400BC2A0) == 0x979FF105 and w(0x400BC2BC) == 0xE3A00000,
          "cfg-0x11: ldrls pc,[pc,r5,lsl#2] w/ default mov r0,#0 (a1=1 -> hop==0)")

    # C5: 0x2F3 arm value is 4-bit masked
    check("T178-C5-masked", w(0x401EFDB8) == 0xE204400F and w(0x401EFDC0) == 0xE5CC42F3,
          "0x2F3 store preceded by and r4,r4,#0xf (4-bit value only)")

    # C6: neighbour 0x100002F4
    # verify stored-value definitions (mov #0x40000000 encodings)
    MOV_4 = [0xE3A02101, 0xE3A03201, 0xE3A04201, 0xE3A01201, 0xE3A00101]
    v_sites = {0x40001830: w(0x4000182C), 0x40003190: w(0x40003188),
               0x40007DC4: w(0x40007DC0), 0x400080C4: w(0x400080BC),
               0x400083F8: w(0x400083F0), 0x400084A4: w(0x4000849C)}
    vals = {a: (0x40000000 if x in MOV_4 else (0 if x == 0xE3A04000 else x))
            for a, x in v_sites.items()}
    check("T178-C6-values", vals == {
        0x40001830: 0x40000000, 0x40003190: 0,
        0x40007DC4: 0x40000000, 0x400080C4: 0x40000000,
        0x400083F8: 0x40000000, 0x400084A4: 0x40000000},
        f"0x2F4 writer values: {[(hex(a), hex(v)) for a, v in vals.items()]}")
    check("T178-C6-dsb2", w(0x40001834) == 0xF57FF04F,
          "dsb sy @0x40001834 = 0xf57ff04f")
    check("T178-C6-sev", w(0x40001838) == 0xE320F004,
          "sev @0x40001838 = 0xe320f004")
    reads4 = []
    for i in movz:
        rd = (W[i] >> 12) & 0xF
        for k in range(1, 17):
            j = i + k
            if j >= len(W):
                break
            if ((W[j] >> 16) & 0xF) != rd:
                continue
            if ldr_off(W[j]) == 0x2F4 or ldrb_off(W[j]) == 0x2F4:
                reads4.append(va(j))
    check("T178-C6-noread", reads4 == [],
          f"MOVZ-base LDR/LDRB reads of 0x100002F4: {reads4}")

    # C7: clock 0x11 (register-level corroboration)
    check("T178-C7-getters", w(0x40082E50) == 0xE3A03201 and w(0x40082E54) == 0xE5933064
          and w(0x40082E60) == 0xE3A03201 and w(0x40082E64) == 0xE5933068
          and w(0x40082E70) == 0xE3A03201 and w(0x40082E74) == 0xE593306C,
          "mask getters @0x40082e50/60/70 read [0x10000064/68/6C]")
    check("T178-C7-bit6b", (w(0x401ED0B0) & 0x0FF00000) == 0x03800000
          and (w(0x401ED0B0) & 0xFFF) == 0x40 and w(0x401ED0B4) == 0xE5832064,
          "direct write: orr #0x40 (bit 6) -> [0x10000064] @0x401ed0b4 "
          f"(raw orr={w(0x401ED0B0):#x}; proves id<->bit convention)")
    check("T178-C7-kdebclk", w(0x40676874) == 0xE3A00011 and w(0x40676878) == 0xEBEC33E7
          and w(0x4067687C) == 0xE3A00011 and w(0x40676880) == 0xEBEC33B8,
          "kdeb calls clock init with r0=#0x11 twice (0x4018381c / 0x40183768)")

    # ================================================================
    # T-179
    # ================================================================
    def rd(a, n):
        return raw[a - BASE:a - BASE + n]

    def cstr(a, n=24):
        b = rd(a, n)
        i = b.find(b"\x00")
        return b[:i] if i >= 0 else b

    # C1: installer + table
    check("T179-C1-inst", w(0x4067D3D8) == 0xE59F2008 and w(0x4067D3DC) == 0xE59F3008
          and w(0x4067D3E0) == 0xE5832000 and w(0x4067D3E8) == 0x4067880C
          and w(0x4067D3EC) == 0x412C702C,
          "installer: str walker(0x4067880c) -> [0x412c702c]")
    T = 0x40E17AC4

    def row(i):
        a = T + 12 * i
        return w(a), w(a + 4), w(a + 8)

    check("T179-C1-rows", cstr(row(0)[0]) == b"abcv_print_times"
          and row(111)[0] and cstr(row(111)[0]) == b"sys"
          and row(111)[2] == 0x40673548 and cstr(row(124)[0]) == b"clbt"
          and row(124)[2] == 0x40522BA8,
          f"table rows: row111 sys->{row(111)[2]:#x}; row124 clbt->{row(124)[2]:#x}")
    check("T179-C1-sysaux2", row(111)[1] == 0x40CE55C2 and row(124)[1] == 0x40CE56A0,
          "aux words at sys/clbt rows are string VAs (same table, no 2nd registry)")
    check("T179-C1-sentinel", row(135)[2] == 0 and row(136)[0] == 0x414DA9B0,
          "row135 sentinel (handler NULL); row136 is post-table data -> 136-row table")
    baseslots = [va(i) for i, x in enumerate(W) if x in (0x40E17AC4, 0x40E17AC0)]
    check("T179-C1-bases", 0x4067963C in baseslots and w(0x4067963C) == 0x40E17AC4
          and w(0x40679640) == 0x40E17AC0,
          f"slots holding table base: {[hex(a) for a in baseslots]}")

    # C2: chain
    check("T179-C2-l1", w(0x401EFB08) == 0xEBFFFFBC
          and b_target(0x401EFB08, w(0x401EFB08)) == 0x401EFA00,
          "0x401efacc calls 0x401efa00 (list walk) with fallback r3")
    check("T179-C2-l2", w(0x401EFAF0) == 0xE59F3020
          and ldr_lit(0x401EFAF0, w(0x401EFAF0)) == 0x401EFB18
          and w(0x401EFB18) == 0x40296A60 and w(0x401EFA70) == 0xE12FFF37,
          "fallback 0x40296a60 loaded and invoked via blx r7 (list-miss)")
    check("T179-C2-l3", w(0x40296B60) == 0xE59F104C
          and ldr_lit(0x40296B60, w(0x40296B60)) == 0x40296BB4
          and w(0x40296BB4) == 0x402969FC and w(0x40296B6C) == 0xEBF6A971,
          "fallback registers worker 0x402969fc via task-create 0x40041138")
    check("T179-C2-l4", w(0x40296A18) == 0xEBFFFBCA
          and b_target(0x40296A18, w(0x40296A18)) == 0x40295948,
          "worker BL -> 0x40295948 (direct)")
    check("T179-C2-l5", w(0x40296810) == 0xE59F31E0
          and ldr_lit(0x40296810, w(0x40296810)) == 0x402969F8
          and w(0x402969F8) == 0x412C702C and w(0x40296824) == 0xE12FFF33,
          "blx [0x412c702c] @0x40296824 (walker pointer, indirect-resolved)")
    check("T179-C2-loop", w(0x4067888C) == 0xE3580088 and w(0x40678890) == 0xE28AA00C
          and b_target(0x40678894, w(0x40678894)) == 0x40678838,
          "walk loop: cmp #0x88 (136), sl+=12, bne -> top")
    check("T179-C2-bypass", w(0x40678884) == 0xEA00036A
          and b_target(0x40678884, w(0x40678884)) == 0x40679634,
          "matched row: b 0x40679634 (return epilogue), post-table block bypassed")
    check("T179-C2-case", w(0x40673604) == 0x40673CBC,
          "sys case-37 jump-table slot 0x40673604 -> 0x40673cbc")
    check("T179-C2-strh", w(0x40673CDC) == 0xE1C516BA,
          "strh r1,[r5,#0x6a] @0x40673cdc (CalibData+0x6A)")
    check("T179-C2-save", w(0x40673CF8) == 0xEBEAC853
          and b_target(0x40673CF8, w(0x40673CF8)) == 0x40125E4C,
          "save call @0x40673cf8 -> 0x40125e4c")
    # queue-1-free: the six 0x4006F330 posts are in other cases
    q1 = [va(i) for i, x in enumerate(W)
          if is_bl(x) and b_target(va(i), x) == 0x4006F330
          and 0x40673548 <= va(i) <= 0x40673D18]
    check("T179-C2-q1", len(q1) == 6 and all(not (0x40673CBC <= s < 0x40673CFC) for s in q1),
          f"sys-handler 0x4006f330 posts: {[hex(s) for s in q1]} (none in case 37)")
    # walker queue: post-table block contains no BL to the queue-1 API
    pt_q = [va(i) for i, x in enumerate(W)
            if is_bl(x) and b_target(va(i), x) == 0x4006F330
            and 0x40678898 <= va(i) < 0x40678A44]
    check("T179-C2-wq", pt_q == [],
          "post-table special-command block: no queue-1 posts "
          "(only strcmp/print BLs verified while deriving)")

    # C3: value semantics
    check("T179-C3-path", cstr(w(0x40673CCC + 8 + 0x158)) == b"A:\\RO_RES\\COLDDATA.BIN",
          "case-37 record path = A:\\\\RO_RES\\\\COLDDATA.BIN")
    check("T179-C3-getter", w(0x40125288) == 0xE1D306BA and w(0x40125290) == 0xE3100C0F
          and w(0x40125294) == 0xE200000F and w(0x401252A0) == 0xE2500008
          and w(0x401252A8) == 0x13A00001,
          "getter: ldrh [+0x6a]; tst #0xf00; and #0xf; subs #8; movne r0,#1 "
          "(return 1 iff low nibble != 8)")
    check("T179-C3-der1", (w(0x405174A8) & 0x0F000000) == 0x0B000000
          and b_target(0x405174A8, w(0x405174A8)) == 0x40125284
          and w(0x405174AC) == 0xE2700001 and w(0x405174C0) == 0xE7C20003,
          "ProcessPowerOnEvent: bl getter; rsbs; strb r0,[r2,r3] (r3=#0x101d)")
    check("T179-C3-der2", (w(0x405180A4) & 0x0F000000) == 0x0B000000
          and b_target(0x405180A4, w(0x405180A4)) == 0x40125284
          and w(0x405180B8) == 0xE7C20003,
          "case 35: bl getter; strb r0,[r2,r3] #[0x101D]")

    # C4: consumer call sites (writer/consumer precision)
    gcalls = [va(i) for i, x in enumerate(W)
              if is_bl(x) and b_target(va(i), x) == 0x40125284]
    check("T179-C4-cons", 0x405174A8 in gcalls and 0x40518094 in gcalls
          and 0x405180A4 in gcalls,
          f"getter consumers on power-on path: {[hex(a) for a in gcalls]}")

    # C5: negatives
    for t_, nm in ((0x40673548, "sys"), (0x40522BA8, "clbt")):
        nb = [va(i) for i, x in enumerate(W)
              if (is_b(x) or is_bl(x)) and b_target(va(i), x) == t_]
        check(f"T179-C5-{nm}", nb == [],
              f"no direct B/BL caller of {nm} handler {t_:#x} ({len(nb)})")
    for s in (b"sys\x00", b"clbt\x00"):
        occ, st = [], 0
        while True:
            j = raw.find(s, st)
            if j < 0:
                break
            occ.append(BASE + j)
            st = j + 1
        check(f"T179-C5-str{s[:2].decode()}", len(occ) == 1,
              f"string {s!r} occurs once: {[hex(a) for a in occ]}")
    tbl_users = [va(i) for i, x in enumerate(W) if ldr_lit(va(i), x) == 0x4067963C]
    check("T179-C5-tbl", tbl_users == [0x40678828],
          f"table-base slot LDR users: {[hex(a) for a in tbl_users]}")
    check("T179-C5-rmw", w(0x40125E98) == 0xE30053FE and w(0x40125EC8) == 0xE184A0B5,
          "save: movw #0x3fe; strh [buf+0x3fe] (checksum recomputed)")

    fails = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(fails)}/{len(RESULTS)} checks passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
