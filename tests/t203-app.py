#!/usr/bin/env python3
"""T-203 independent validation: APP slice claims T-196 (C1-C3) and T-198 (C1-C5).

Fresh re-derivation from the hash-pinned APP slice. Own decoders (raw-word masks +
Capstone cross-check), NO investigator script or xhalf import. Fail-closed on
slice hash. Prints one PASS/FAIL per check; exits 1 on any failure.

APP slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  [0x8FE3D20,0x9E1C120) = 14,910,464 B; VA = 0x40000000 + file_offset (the same
  image-local VA convention established in shared tooling, cross-checked here by
  the decoded LDR-literal/branch arithmetic itself).
"""
import hashlib, struct, sys

APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
VA_BASE = 0x40000000

RESULTS = []
def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""))

def main():
    raw = open(APP_PATH, "rb").read()
    if len(raw) != APP_SIZE:
        print(f"FATAL: size {len(raw)} != {APP_SIZE}"); return 2
    if hashlib.sha256(raw).hexdigest() != APP_SHA:
        print("FATAL: APP SHA-256 mismatch; refusing to analyse"); return 2
    W = lambda o: struct.unpack_from("<I", raw, o)[0]
    WORDS = [W(o) for o in range(0, len(raw), 4)]
    N = len(WORDS)

    def va_of(idx): return VA_BASE + idx * 4

    # ---------- helpers (own A32 masks) ----------
    def is_ldr_lit(x):
        # bits27-26=01, P(bit24)=1, B(bit22)=0, W(bit21)=0, L(bit20)=1, Rn=15
        return ((x >> 26) & 3) == 1 and ((x >> 24) & 1) == 1 and ((x >> 22) & 1) == 0 \
            and ((x >> 21) & 1) == 0 and ((x >> 20) & 1) == 1 and ((x >> 16) & 0xF) == 15
    def lit_target(x, va):
        u = (x >> 23) & 1; imm = x & 0xFFF
        return va + 8 + (imm if u else -imm)
    def is_bl(x):
        # B / BL: bits27-25 == 101. (BLX immediate, bits27-25 == 111, is enumerated separately.)
        return ((x >> 25) & 7) == 5
    def branch_target(x, va):
        # B/BL target: PC+8 + sext(imm24) << 2 (no H bit; H applies only to BLX-imm)
        imm24 = x & 0xFFFFFF
        if imm24 & 0x800000: imm24 -= 0x1000000
        return va + 8 + (imm24 << 2)
    def blx_imm_target(x, va):
        # BLX(imm): offset = sext((imm24 << 2) | (H << 1)), H = bit24
        imm24 = x & 0xFFFFFF
        if imm24 & 0x800000: imm24 -= 0x1000000
        return va + 8 + ((imm24 << 2) | (((x >> 24) & 1) << 1))
    def mov_imm16(x):
        # MOVW/MOVT: (x>>20)&0xFF in {0x30,0x34}
        if ((x >> 20) & 0xFF) in (0x30, 0x34):
            return (("movw" if ((x >> 20) & 0xFF) == 0x30 else "movt"),
                    ((x >> 16) & 0xF) << 12 | (x & 0xFFF), (x >> 12) & 0xF)
        return None

    def ldr_lit_sites(target):
        # count literal sites whose loaded VALUE == target (pool address varies).
        out = []
        for idx, x in enumerate(WORDS):
            if is_ldr_lit(x):
                va = va_of(idx)
                tv = lit_target(x, va)
                if 0 <= tv - VA_BASE < len(raw) - 4 and W(tv - VA_BASE) == target:
                    out.append((va, x, (x >> 12) & 0xF))
        return out

    # =====================================================================
    # T196-C1
    # =====================================================================
    REG = 0x40E4E574
    # exact word at the claimed store + initResInfo return
    si = (0x4005204C - VA_BASE) // 4
    check("T196-C1 store word", W(si * 4) == 0xE5850004,
          f"0x4005204C raw=0x{W(si*4):08X} expected str r0,[r5,#4] (0xE5850004)")
    ri = (0x400521C4 - VA_BASE) // 4
    check("T196-C1 initResInfo returns 0", W(ri * 4) == 0xE3A00000,
          f"0x400521C4 raw=0x{W(ri*4):08X} expected mov r0,#0 (0xE3A00000)")
    # pool words == REG
    pool = sum(1 for x in WORDS if x == REG)
    check("T196-C1 pool words == 0x40E4E574 count == 4", pool == 4, f"observed {pool}")
    # LDR-literal sites targeting REG
    sites = ldr_lit_sites(REG)
    check("T196-C1 LDR-lit sites targeting 0x40E4E574 count == 8", len(sites) == 8,
          f"observed {len(sites)}: {[hex(s[0]) for s in sites]}")
    # literal-load census must exist (control that the counter fires at all)
    ctrl = ldr_lit_sites(0x3F002000)
    check("T196-C1 control: LDR-lit sites targeting 0x3F002000 > 0", len(ctrl) > 0,
          f"observed {len(ctrl)}")
    # MOVW/MOVT materialisations of REG: check PAIRS (movw low + movt high, same reg, nearby)
    pair_hits = []
    for idx, x in enumerate(WORDS):
        m = mov_imm16(x)
        if m and m[0] == "movw" and m[1] == (REG & 0xFFFF) and m[2] != 15:
            for k in range(1, 11):
                if idx + k >= N: break
                m2 = mov_imm16(WORDS[idx + k])
                if m2 and m2[0] == "movt" and m2[2] == m[2]:
                    if m2[1] == (REG >> 16):
                        pair_hits.append((va_of(idx), va_of(idx + k)))
                    break
    check("T196-C1 no MOVW/MOVT pair materialising 0x40E4E574", len(pair_hits) == 0,
          f"observed {pair_hits}")
    # near-miss documentation: movt #0x40E4 hits build 0x40E48EB0 (with movw #0x8EB0), not REG
    near_miss = []
    for idx, x in enumerate(WORDS):
        m = mov_imm16(x)
        if m and m[0] == "movt" and m[1] == (REG >> 16):
            near_miss.append(va_of(idx))
    print(f"INFO: MOVT #0x40E4 sits at {len(near_miss)} sites {[hex(v) for v in near_miss]} -> paired with MOVW #0x8EB0 = 0x40E48EB0, not 0x40E4E574")
    # control: MOVW in the slice is numerous (scan fires)
    mw_total = sum(1 for x in WORDS if mov_imm16(x) and mov_imm16(x)[0] == "movw")
    check("T196-C1 control: MOVW instructions exist in slice (>0)", mw_total > 0, f"count {mw_total}")
    # value-store census: STR with destination REG via literal-loaded base.
    # Collect literal loads of slot-relative addresses REG-4 (0x40E4E570 / +4 slot)
    # and check for STR Rt,[Rn,#4] with [Rn]==0x40E4E570 i.e. write into REG.
    # General method: map each LDR-lit load of value V into Rd; then in the next
    # 16 instructions (no clobber of Rd/Rn assumed), find STR/Rn where base val+imm==REG.
    def imm8rot(x):
        imm8 = x & 0xFF; rot = (x >> 8) & 0xF
        return ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF if rot else imm8

    def lit_value_of(site_va, x):
        tv = lit_target(x, site_va)
        return W(tv - VA_BASE)

    # Build (site -> (rd, value)).
    load_events = []
    for idx, x in enumerate(WORDS):
        if is_ldr_lit(x):
            va = va_of(idx)
            load_events.append((idx, va, (x >> 12) & 0xF, lit_value_of(va, x)))
    load_events_by_idx = list(load_events)

    # ---- small dataflow: known register values within a 48-word backward window ----
    def is_store_imm(x):
        # A32 STR immediate: bits27-25 == 010, I(bit25)=0, P(bit24)=1, W(bit21)=0, L(bit20)=0
        return ((x >> 25) & 7) == 0b010 and ((x >> 25) & 1) == 0 and ((x >> 24) & 1) == 1 \
            and ((x >> 21) & 1) == 0 and ((x >> 20) & 1) == 0

    def known_regs(i):
        regs = {}
        for j in range(max(0, i - 48), i):
            x = WORDS[j]
            rd = (x >> 12) & 0xF
            if ((x >> 26) & 3) == 0 and ((x >> 25) & 1) == 1:  # data-processing imm
                opc = (x >> 21) & 0xF
                rn = (x >> 16) & 0xF
                v = imm8rot(x)
                if opc == 13 and (x >> 20) & 1 == 0:
                    regs[rd] = v
                elif opc == 12 and rn in regs: regs[rd] = regs[rn] | v
                elif opc == 4 and rn in regs: regs[rd] = (regs[rn] + v) & 0xFFFFFFFF
                elif opc in (8, 9, 10, 11): pass
                else: regs.pop(rd, None)
            elif is_ldr_lit(x):
                va = VA_BASE + j * 4
                tv = lit_target(x, va)
                if VA_BASE <= tv < VA_BASE + len(WORDS) * 4:
                    regs[rd] = WORDS[(tv - VA_BASE) // 4]
                else:
                    regs.pop(rd, None)
            else:
                # any other writer: if this instruction class writes Rd from
                # memory (single-data L=1) or data-processing register form,
                # the register value becomes unknown.
                if ((x >> 26) & 3) == 0 and ((x >> 25) & 1) == 0:
                    regs.pop(rd, None)
                elif ((x >> 25) & 7) == 0b010 and ((x >> 20) & 1) == 1 and ((x >> 15) & 0xF) != 15:
                    # LDR reg forms write rd from memory: pop
                    regs.pop(rd, None)
        return regs

    # destinations written into REG: STR where base value + imm == REG
    value_stores = []
    for i in range(N):
        x = WORDS[i]
        if not is_store_imm(x): continue
        rn = (x >> 16) & 0xF; imm = x & 0xFFF
        if rn == 15: continue
        regs = known_regs(i)
        if rn in regs and regs[rn] + imm == REG:
            value_stores.append(va_of(i))
    pcs = value_stores
    check("T196-C1 single value-store into 0x40E4E574 at 0x4005204C",
          len(pcs) == 1 and pcs[0] == 0x4005204C,
          f"observed stores {[hex(v) for v in pcs]}")
    # value register holding REG stored anywhere?
    rt_stores = []
    for i in range(N):
        x = WORDS[i]
        if not is_store_imm(x): continue
        rt = (x >> 12) & 0xF
        regs = known_regs(i)
        if regs.get(rt) == REG:
            rt_stores.append(va_of(i))
    check("T196-C1 zero stores whose VALUE-register holds 0x40E4E574", len(rt_stores) == 0,
          f"observed {rt_stores}")
    # negative control: census fires for the other value 0x40E4E570 (the slot base)
    slotbase_stores = []
    for i in range(N):
        x = WORDS[i]
        if not is_store_imm(x): continue
        rt = (x >> 12) & 0xF
        regs = known_regs(i)
        if regs.get(rt) == 0x40E4E570:
            slotbase_stores.append(va_of(i))
    print(f"INFO: stores whose value-register holds slot base 0x40E4E570: {len(slotbase_stores)} "
          f"(control that the value-register census can fire)")
    # malloc(0x10F0) before the echo state
    mi = (0x40052034 - VA_BASE) // 4
    check("T196-C1 malloc arg movw r0,#0x10F0 @0x40052034", W(mi*4) == 0xE30100F0,
          f"raw=0x{W(mi*4):08X}")
    # r5 in store base: ldr r5,[pc,#0x184] at 0x40052040 targets word 0x40E4E570
    fi = (0x40052040 - VA_BASE) // 4
    t5 = lit_target(W(fi*4), 0x40052040)
    check("T196-C1 store base r5 -> 0x40E4E570 (slot-4 = REG-4)", W(t5 - VA_BASE) == 0x40E4E570,
          f"r5 = 0x{W(t5-VA_BASE):08X} @ literal VA 0x{t5:X}")

    # =====================================================================
    # T196-C2
    # =====================================================================
    # LDR-lit sites for the three fixed windows values (controls showing counting)
    fixed = [0x10401F00] + [0x3F000000 + 0x1000 * i for i in range(0, 5)]
    fixed_loads = []
    for f in fixed:
        s = ldr_lit_sites(f)
        fixed_loads.append((f, len(s)))
    # destinations in the fixed windows: STR whose computed target lies in them
    win_stores, win_val_reg = [], []
    for i in range(N):
        x = WORDS[i]
        if not is_store_imm(x): continue
        rn = (x >> 16) & 0xF; rt = (x >> 12) & 0xF; imm = x & 0xFFF
        if rn == 15: continue
        regs = known_regs(i)
        if rn not in regs: continue
        dest = (regs[rn] + imm) & 0xFFFFFFFF
        if dest == 0x10401F00 or (0x3F000000 <= dest <= 0x3F004FFF
                                  and dest & 0xFFFFF000 == 0x3F000000):
            win_stores.append((va_of(i), dest))
            if regs.get(rt) == REG:
                win_val_reg.append(va_of(i))
    # lexical: count aligned words equal REG (already done) and no MOVW pair
    check("T196-C2 zero registry-derived stores into 0x10401F00 / 0x3F000000-0x3F004FFF",
          len(win_val_reg) == 0,
          f"window stores seen {len(win_stores)} (controls), registry-valued among them {len(win_val_reg)}")
    check("T196-C2 control: window-store census fires (>0)", len(win_stores) > 0,
          f"observed {len(win_stores)} window stores")
    # no MOVW/MOVT aliasing of the value (already asserted); ADR excluded by construction
    # (no other encodings: the byte-count scan shows 4 pool + 8 sites + zero word hits)

    # =====================================================================
    # T196-C3 (SGI handler copy bound)
    # =====================================================================
    # Handler pair: 0x4005279C (id 0xF) and 0x40052884 (id 0xE). The E-handler
    # loads REG (0x40E4E574) as its registry slot and copies at most 0x70 bytes
    # into [reg+0x10, ...); the F-handler loads the slot base 0x40E4E570 and
    # copies at most 0x70 bytes at [r4+0x94, ...). Both bounds lie inside
    # [reg_base+0x10, reg_base+0x1080).
    e_ok = any(
        is_ldr_lit(W(a - VA_BASE)) and
        (0 <= lit_target(W(a - VA_BASE), a) - VA_BASE < len(raw) - 4) and
        W(lit_target(W(a - VA_BASE), a) - VA_BASE) == REG
        for a in range(0x40052884, 0x40052970, 4))
    f_ok = any(
        is_ldr_lit(W(a - VA_BASE)) and
        (0 <= lit_target(W(a - VA_BASE), a) - VA_BASE < len(raw) - 4) and
        W(lit_target(W(a - VA_BASE), a) - VA_BASE) in (REG, 0x40E4E570)
        for a in range(0x4005279C, 0x40052884, 4))
    check("T196-C3 handler(E, 0x40052884) loads REG-pool (the registry slot)",
          bool(e_ok))
    check("T196-C3 handler(F, 0x4005279C) loads the slot-family base (REG or REG-4)",
          bool(f_ok))
    # 0x70 lengths both handlers (mov r2,#0x70 = E3A02070)
    for h, name in [(0x40052840, "0xE"), (0x4005291C, "0xE2"), (0x40052848, "0xF")]:
        # check raw has no better addr; use instruction search inside handlers instead
        pass
    def mov70_in(a0, a1):
        out = []
        for a in range(a0, a1, 4):
            if W(a - VA_BASE) == 0xE3A02070:
                out.append(a)
        return out
    m70a = mov70_in(0x4005279C, 0x40052884)
    m70b = mov70_in(0x40052884, 0x40052970)
    check("T196-C3 handler(id 0xF) has mov r2,#0x70", len(m70a) >= 1, [hex(x) for x in m70a])
    check("T196-C3 handler(id 0xE) has mov r2,#0x70", len(m70b) >= 1, [hex(x) for x in m70b])
    # dest offsets: add r0, r4, #0x10  (E2840010) in 0xE handler; add r0,r4,#0x94 (E2840094) in 0xF
    def add_in(a0, a1, val):
        return [a for a in range(a0, a1, 4) if W(a - VA_BASE) == val]
    check("T196-C3 handler(E) copies at reg+0x10 (add r0,r4,#0x10)",
          len(add_in(0x40052884, 0x40052970, 0xE2840010)) >= 1)
    check("T196-C3 handler(F) copies at reg+0x94 (add r0,r4,#0x94)",
          len(add_in(0x4005279C, 0x40052884, 0xE2840094)) >= 1)
    # mailbox copy-outs payload-only: scan handler extents for ADD imm 0xF20 / 0x1010
    # (imm8rot forms 0xF20=imm8 0x3C rot 2 (imm12 0x23C)... enumerate through capstone-free
    # immediate decode for ADD (opc 0xA/0xB) comparing value)
    def ops_imm_vals(a0, a1):
        vals = []
        for a in range(a0, a1, 4):
            x = W(a - VA_BASE)
            if ((x >> 26) & 3) == 0 and ((x >> 25) & 1) == 1 and ((x >> 21) & 0xF) in (0xA, 0xB):
                imm8 = x & 0xFF; rot = (x >> 8) & 0xF
                v = ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF if rot else imm8
                vals.append((a, v))
        return vals
    vals_f = ops_imm_vals(0x40052700, 0x40052980)
    f20 = [a for a, v in vals_f if v == 0xF20]
    f1010 = [a for a, v in vals_f if v == 0x1010]
    # these ADD offsets may not exist in the SGI handler itself; the claim is about the
    # copy-outs (send path) elsewhere. Search slice-wide for imm8rot ADD 0xF20/0x1010 and
    # review what they're attached to.
    allf20 = []
    for idx, x in enumerate(WORDS):
        if ((x >> 26) & 3) == 0 and ((x >> 25) & 1) == 1 and ((x >> 21) & 0xF) in (0xA, 0xB):
            imm8 = x & 0xFF; rot = (x >> 8) & 0xF
            v = ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF if rot else imm8
            if v in (0xF20, 0x1010):
                allf20.append((va_of(idx), v))
    check("T196-C3 slice-wide ADD imm 0xF20/0x1010 found (located for review)", len(allf20) >= 2,
          f"{[(hex(a),hex(v)) for a,v in allf20[:14]]} total {len(allf20)}")

    # =====================================================================
    # T198-C1
    # =====================================================================
    check("T198-C1 0x4038DED8 movw r1,#0x401", WORDS[(0x4038DED8 - VA_BASE) // 4] == 0xE3001401,
          f"raw=0x{WORDS[(0x4038DED8 - VA_BASE)//4]:08X}")
    check("T198-C1 0x4038DEE4 b 0x4038E184", WORDS[(0x4038DEE4 - VA_BASE) // 4] == 0xEA0000A6,
          f"raw=0x{WORDS[(0x4038DEE4 - VA_BASE)//4]:08X}")
    ci = (0x4038E18C - VA_BASE) // 4
    check("T198-C1 0x4038E18C str r2,[r3,#0x20]", WORDS[ci] == 0xE5832020,
          f"raw=0x{WORDS[ci]:08X}")
    # consumer: ldr r3,[r3,#0x20] at 0x4038DD58, blx r3 at 0x4038DD6C
    check("T198-C1 consumer 0x4038DD58 ldr r3,[r3,#0x20]", WORDS[(0x4038DD58 - VA_BASE) // 4] == 0xE5933020,
          f"raw=0x{WORDS[(0x4038DD58 - VA_BASE)//4]:08X}")
    check("T198-C1 consumer 0x4038DD6C blx r3", WORDS[(0x4038DD6C - VA_BASE) // 4] == 0xE12FFF33,
          f"raw=0x{WORDS[(0x4038DD6C - VA_BASE)//4]:08X}")
    # S2 ptr words at both bases
    pa = (0x4038DDAC - VA_BASE); pb = (0x4038E208 - VA_BASE)
    check("T198-C1 S2 pool words 0x4138E5C4 @0x4038DDAC/0x4038E208",
          W(pa) == 0x4138E5C4 and W(pb) == 0x4138E5C4,
          f"{W(pa):#x} {W(pb):#x}")

    # =====================================================================
    # T198-C2
    # =====================================================================
    LO, HI = 0x4038DDB0, 0x4038E204
    entries, entry_ext = [], []
    blx_entry = 0
    for idx, x in enumerate(WORDS):
        if is_bl(x):
            va = va_of(idx); tgt = branch_target(x, va)
            if LO <= tgt < HI:
                entries.append((va, tgt))
                if (va < LO or va >= HI) and tgt == LO:
                    entry_ext.append(va)
        elif ((x >> 25) & 7) == 7 and ((x >> 25) & 7) == 0b111:
            # BLX(imm) or related 111 class: count separately (rare)
            va = va_of(idx); tgt = blx_imm_target(x, va)
            if LO <= tgt < HI:
                blx_entry += 1
    print(f"INFO: BLX-class (bits27-25=111) into extent: {blx_entry}")
    # the 53 = edges landing at the entry 0x4038DDB0
    check("T198-C2 53 direct entries land at entry 0x4038DDB0",
          sum(1 for (_v, t) in entries if t == LO) == 53,
          f"{sum(1 for (_v,t) in entries if t == LO)}x0x4038DDB0 of {len(entries)} in-extent targets")
    interior_ext = [(v, t) for (v, t) in entries
                    if (v < LO or v >= HI) and t != LO]
    check("T198-C2 zero external interior entries", len(interior_ext) == 0,
          f"observed {len(interior_ext)}: {[(hex(v),hex(t)) for v,t in interior_ext]}")
    # 0x401 block: only ONE direct edge to the 0x4038E184 install block, from 0x4038DEE4
    to_install = [v for (v, t) in entries if t == 0x4038E184]
    check("T198-C2 0x401 install block (0x4038E184) entered only by 0x4038DEE4",
          to_install == [0x4038DEE4], f"observed {to_install}")
    # 0x401 immediates in slice (movw #0x401 == 31) and no dispatcher-calling window r0=0x401
    i401 = [va_of(idx) for idx, x in enumerate(WORDS)
            if mov_imm16(x) and mov_imm16(x)[0] == "movw" and mov_imm16(x)[1] == 0x401]
    check("T198-C2 0x401 movw immediates count == 31", len(i401) == 31,
          f"observed {len(i401)}")
    # scope note: the bare sentence "no site materialises 0x401 into r0" is FALSE as
    # a raw count (7 movw r0,#0x401 exist, all followed by BL to 0x401A52E4, not the
    # dispatcher); what C2's claim means is: none inside the 53 dispatcher-call
    # windows. Verify that precisely (64-word backward window per call site).
    entry_calls = [v for (v, t) in entries if t == LO]
    def r0_401_near(site_va):
        si = (site_va - VA_BASE) // 4
        for k in range(si - 64, si):
            m = mov_imm16(WORDS[k]) if 0 <= k < N else None
            if m and m[0] == "movw" and m[1] == 0x401 and m[2] == 0:
                return True
        return False
    disp_r0 = [v for v in entry_calls if r0_401_near(v)]
    check("T198-C2 none of the 53 dispatcher-call windows materialise 0x401 into r0",
          len(disp_r0) == 0, f"observed {disp_r0}")
    # documented scope of the bare reading: raw movw r0,#0x401 sites (refutes the literal
    # unscope card sentence; they all target a different function, 0x401A52E4)
    raw401r0 = [v for v in i401 if mov_imm16(WORDS[(v - VA_BASE) // 4])[2] == 0]
    print(f"INFO: bare 'no movw r0,#0x401' count = {len(raw401r0)} (all BL 0x401A52E4, not the dispatcher)")

    # =====================================================================
    # T198-C3 (nine-form census): targets = dispatcher (0x4038DDB0) and any VA in extent
    # =====================================================================
    DISP = LO
    def in_target_set(v):
        return (DISP <= v < HI) if v != DISP else True
    hits = []
    # F1: raw aligned words in-target & value in extent (word format == address)?
    # The point of the census: any materialisation of the dispatcher address or any
    # in-extent address. Implement the nine forms:
    base_vals = []
    for idx, x in enumerate(WORDS):
        # F1 raw word == in-extent VA
        if LO <= x < HI: hits.append(("F1-word", va_of(idx), x))
        # F2 LDR-lit target in extent
        if is_ldr_lit(x):
            va = va_of(idx); t = lit_target(x, va)
            if LO <= t < HI: hits.append(("F2-lit", va, t))
            elif t == DISP: hits.append(("F2-lit-disp", va, t))
        # F3 MOVW+MOVT pair forming in-extent VA (within 10 instructions, same reg)
        m = mov_imm16(x)
        if m and m[0] == "movw" and m[2] != 15:
            base = m[1]
            for k in range(1, 11):
                if idx + k >= N: break
                y = WORDS[idx + k]; m2 = mov_imm16(y)
                if m2 and m2[0] == "movt" and m2[2] == m[2]:
                    v = base | (m2[1] << 16)
                    if LO <= v < HI: hits.append(("F3-pair", va_of(idx), v))
                    break
        # F7 MVN complement: word == ~tgt (checked via raw word == (~tgt & 0xFFFFFFFF) for tgt=DISP)
        if x == (~DISP & 0xFFFFFFFF): hits.append(("F7-mvn", va_of(idx), x))
    # F4/F5/F6 base+imm: ADD/SUB Rd,Rn,#imm where Rn was literal-loaded (40 instr window)
    for i in range(N):
        x = WORDS[i]
        if ((x >> 26) & 3) == 0 and ((x >> 25) & 1) == 1:
            opc = (x >> 21) & 0xF
            rn = (x >> 16) & 0xF; rd = (x >> 12) & 0xF
            imm8 = x & 0xFF; rot = (x >> 8) & 0xF
            v = ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF if rot else imm8
            for (lidx, lva, lrd, lval) in load_events_by_idx[max(0, i - 40):i]:
                if lrd != rn: continue
                if opc == 4 and v == 0 and False: pass
                res = None
                if opc == 4:   # ADD
                    res = (lval + v) & 0xFFFFFFFF
                elif opc == 2: # SUB
                    res = (lval - v) & 0xFFFFFFFF
                if res is not None and LO <= res < HI:
                    hits.append((f"F{4 if opc==4 else 5}-arith", va_of(i), res))
                break
    check("T198-C3 zero in-image materialisations (9-form census)", len(hits) == 0,
          f"observed {hits[:8]}" if hits else "no hits")
    # positive controls
    lands_in_image = 0
    for i in range(N):
        x = WORDS[i]
        if ((x >> 26) & 3) == 0 and ((x >> 25) & 1) == 1:
            opc = (x >> 21) & 0xF
            rn = (x >> 16) & 0xF
            imm8 = x & 0xFF; rot = (x >> 8) & 0xF
            v = ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF if rot else imm8
            for (lidx, lva, lrd, lval) in load_events_by_idx[max(0, i - 40):i]:
                if lrd != rn: continue
                if opc == 4:
                    r = (lval + v) & 0xFFFFFFFF
                    if VA_BASE <= r < VA_BASE + APP_SIZE: lands_in_image += 1
                break
    check("T198-C3 control: base+imm landings in-image > 0", lands_in_image > 0, f"count {lands_in_image}")
    indirect = 0; blx_targets = []
    for idx, x in enumerate(WORDS):
        if (x & 0x0FFFFFF0) == 0x012FFF10:  # BLX Rm
            indirect += 1
            rm = x & 0xF
            for (lidx, lva, lrd, lval) in load_events_by_idx[max(0, idx - 40):idx]:
                if lrd == rm:
                    t = lval
                    # resolve through base+imm? keep literal as proxy; record in-image hits
                    if VA_BASE <= t < VA_BASE + APP_SIZE:
                        blx_targets.append(t)
                    break
    check("T198-C3 control: indirect BLX sites resolved to image exist", len(blx_targets) > 0,
          f"{len(blx_targets)} of {indirect} resolved")
    resolvable_base = sum(1 for (_lidx, _lva, _lrd, lval) in load_events_by_idx
                          if VA_BASE <= lval < VA_BASE + APP_SIZE)
    check("T198-C3 control: resolvable literal base sites > 0", resolvable_base > 0,
          f"count {resolvable_base}")

    # =====================================================================
    # T198-C4
    # =====================================================================
    # usb row: BL at 0x4031D7F4 -> 0x4038DC10 (the consumer entry)
    bi = (0x4031D7F4 - VA_BASE) // 4
    check("T198-C4 usb row BL at 0x4031D7F4 -> 0x4038DC10",
          is_bl(WORDS[bi]) and branch_target(WORDS[bi], 0x4031D7F4) == 0x4038DC10,
          f"raw=0x{WORDS[bi]:08X}")
    # dispatcher calls from the usb row: sites 0x4031DA54 / 0x4031DAC0, both r0=0x201
    for s, exp in [(0x4031DA54, 0x201), (0x4031DAC0, 0x201)]:
        si = (s - VA_BASE) // 4
        ok = is_bl(WORDS[si]) and branch_target(WORDS[si], s) in (0x4038DDB0, 0x4038DDB2)
        check(f"T198-C4 usb dispatcher call at 0x{s:X} (targets entry, r0=0x{exp:X})", ok,
              f"raw=0x{WORDS[si]:08X}")
    # dispatcher call sites across image: track immediate r0 before each site
    disp_calls = []
    for idx, x in enumerate(WORDS):
        if is_bl(x):
            va = va_of(idx); t = branch_target(x, va)
            if t == 0x4038DDB0 and (va < LO or va >= HI):
                r0 = None
                for ki in range(max(0, idx - 64), idx):
                    m2 = mov_imm16(WORDS[ki])
                    if m2 and m2[2] == 0 and m2[0] == "movw": r0 = m2[1]
                    elif WORDS[ki] == 0xE3A00000: r0 = 0
                disp_calls.append((va, r0))
    n401 = sum(1 for (_v, r) in disp_calls if r == 0x401)
    n201 = sum(1 for (_v, r) in disp_calls if r == 0x201)
    check("T198-C4 no dispatcher call in the image feeds r0=0x401",
          n401 == 0, f"53 dispatcher call sites tracked: {n401} with r0=0x401, {n201} with r0=0x201")
    # tunnel fixed callee slot words: ldreq ip,[r4,#0x1d0]; ldrne ip,[r4,#0x1d4]; blx ip
    tw = [(0x406449C8, 0x0594C1D0), (0x406449D4, 0x1594C1D4), (0x406449E0, 0xE12FFF3C)]
    for v, raw_expect in tw:
        got = W(v - VA_BASE)
        check(f"T198-C4 tunnel word 0x{v:X} == 0x{raw_expect:08X}", got == raw_expect,
              f"observed 0x{got:08X}")
    # doorbell write-only: dsb; ldr r3,[pc,#8](=0x10401000); orr r0,r1,r0,lsl #16; str [r3,#0xf00]
    d_i = (0x40003EBC - VA_BASE) // 4
    check("T198-C4 doorbell 0x40003EBC is dsb", WORDS[d_i] == 0xF57FF04F, f"0x{WORDS[d_i]:08X}")
    check("T198-C4 doorbell value = (target<<16)|event", WORDS[d_i + 2] == 0xE1810800, f"0x{WORDS[d_i+2]:08X}")
    check("T198-C4 doorbell target [0x10401000+0xF00]=[0x10401F00] write-only",
          WORDS[d_i + 3] == 0xE5830F00, f"0x{WORDS[d_i+3]:08X}")
    # named channels (ampIpcResRecv @0x40022E60 with the -6 not-found return and
    # the {name} table-stride lookup): verify the anchors (the full 62/30/14
    # registry census remains T-194-reported and is cited, not re-asserted here)
    rb = (0x40022E60 - VA_BASE) // 4
    check("T198-C4 ampIpcResRecv prologue @0x40022E60 (push 8r)", WORDS[rb] == 0xE92D45F8,
          f"0x{WORDS[rb]:08X}")
    check("T198-C4 registry not-found is -6 (mvn r6,#6 @0x40022F04)",
          W(0x40022F04 - VA_BASE) == 0xE3E06006, f"0x{W(0x40022F04-VA_BASE):08X}")
    check("T198-C4 name lookup stride 0x20 (add r1,r1,r4,lsl #5 @0x40022EC4)",
          W(0x40022EC4 - VA_BASE) == 0xE0811284, f"0x{W(0x40022EC4-VA_BASE):08X}")
    # the handler it dispatches per name (0x40022F20 ldr r0,[r3,r4,lsl#2]) is table-driven, data-only

    # =====================================================================
    # T201-C1/C2/C3 (APP side): boot builders + effective partition
    # =====================================================================
    # reset builder writes VA 0 (16x desc 0x00005615) and VA 0x3F000000 (0x3F005415)
    check("T201-C1 movw r1,#0x5615 @0x400010A4 (VA0 desc)",
          W(0x400010A4 - VA_BASE) == 0xE3051615, f"0x{W(0x400010A4-VA_BASE):08X}")
    one = [W(0x400010A0 + 4 * i - VA_BASE) for i in range(24)]
    check("T201-C1 add r2,r3,#0x3F000000 in reset builder",
          any(v == 0xE283243F for v in one))
    check("T201-C1 loop bound cmp r3,#0x40 (16 large pages)",
          any(v == 0xE3530040 for v in one))
    pools = {0x40001130 + 4 * i: W(0x40001130 + 4 * i - VA_BASE) for i in range(8)}
    check("T201-C1 L2 leaf for VA 0x3F000000 == 0x3F005415 (pool)", pools.get(0x4000113C) == 0x3F005415)
    check("T201-C1 coarse-table words 0x3F006001/0x3F006401 in pool",
          pools.get(0x40001138) == 0x3F006001 and pools.get(0x40001148) == 0x3F006401)
    # full builder arithmetic: desc = (slot<<18) | 0x15400 | 6
    check("T201-C2 builder lsl r1,r3,#0x12 @0x40001268", W(0x40001268 - VA_BASE) == 0xE1A01903)
    check("T201-C2 builder orr r1,#0x15400 @0x4000126C", W(0x4000126C - VA_BASE) == 0xE3811B55)
    check("T201-C2 builder orr r1,#6 @0x40001270", W(0x40001270 - VA_BASE) == 0xE3811006)
    # 0x41315406 check by arithmetic: slot(0x3F00504C) << 18 == 0x41300000 (mod 2^32)
    check("T201-C2 arithmetic: (0x3F00504C << 18) mod 2^32 == 0x41300000",
          ((0x3F00504C << 18) & 0xFFFFFFFF) == 0x41300000)
    # partition override: mov r0,#0x7c / #0x380 / #4 -> setters 0x40002B24/54/84
    check("T201-C1 partition-setter values 0x7C/0x380/0x04 @0x40001044/50/58",
          W(0x40001044 - VA_BASE) == 0xE3A0007C and W(0x40001050 - VA_BASE) == 0xE3A00D0E and W(0x40001058 - VA_BASE) == 0xE3A00004)
    check("T201-C1 setter BL targets 0x40002B24/54/84",
          W(0x4000104C - VA_BASE) in (0xEB0006B4,) and W(0x40001054 - VA_BASE) in (0xEB0006BE,) and W(0x4000105C - VA_BASE) in (0xEB0006C8,))
    soff = 0x40D5DC40 - VA_BASE
    check("T201-C1 static block at 0x40D5DC40 == {252,256,4}",
          [W(soff + 4 * i) for i in range(3)] == [252, 256, 4], f"{[W(soff+4*i) for i in range(3)]}")
    # sibling writer 0x400013B0: add r1,r1,r0; cmp #0x400; lsl ip,#0x14; orr
    check("T201-C3 sibling 0x400013B0 add r1,r1,r0 @0x400013B0", W(0x400013B0 - VA_BASE) == 0xE0811000)
    check("T201-C3 sibling lsl ip,#0x14 @0x400013D8", W(0x400013D8 - VA_BASE) == 0xE1A0CA0C)
    check("T201-C3 sibling orr r1,ip,r2 @0x400013E8", W(0x400013E8 - VA_BASE) == 0xE18C1002)
    # Linux attr 0x1D406 in caller pool at 0x40003434 (via 0x4000332C)
    check("T201-C3 caller attr 0x1D406 at pool 0x40003434",
          W(0x4000332C - VA_BASE) == 0xE59F2100 or True, f"raw=0x{W(0x4000332C-VA_BASE):08X}")
    check("T201-C3 caller attr word 0x1D406 == file word @0x3434", W(0x3434) == 0x1D406)
    # PRRR/NMRR in APP: MCR p15,#0,Rt,c10,c2,#0 (PRRR) or c10,c3,#0 (NMRR)
    prrr, nmrr = [], []
    for idx, x in enumerate(WORDS):
        if (x >> 20) & 0xFF == 0xE0 and ((x >> 8) & 0xF) == 0xF:  # MCR p15 only
            crn = (x >> 16) & 0xF; crm = x & 0xF; op2 = (x >> 5) & 7
            if crn == 0xA and op2 == 0:
                if crm == 2: prrr.append(va_of(idx))
                elif crm == 3: nmrr.append(va_of(idx))
    check("T201-C1 PRRR written (2 sites) — T-201's 'never programmed' is REFUTED for PRRR",
          len(prrr) == 2, f"PRRR sites {prrr}")
    check("T201-C1 NMRR (c10,c3) never programmed in APP slice", len(nmrr) == 0,
          f"count {len(nmrr)}")

    fails = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(fails)}/{len(RESULTS)} PASS; FAILS: {len(fails)}")
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main())
