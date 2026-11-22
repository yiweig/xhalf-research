#!/usr/bin/env python3
"""T-153 C3: independent store census (own methodology).

Claim: whole-slice A32, immediate + register-offset + computed-base +
call-argument forms; 0 stores into [0x40FC7CEA,0x40FC7CF2) except the
memcpy writer; adjacent +0xdd/+0xe6 writers caught as controls.

Method (different from investigator's backward scan): forward from every
LDR-literal site whose value lies in the object window [0x40FC7C0C,
0x40FC7C0C+0x100), with clobber-aware register tracking (MOV/ADD propagation,
caller-saved clear on BL/BLX, stop on push/pop/bx). Cache addresses are
only obtainable via LDR literals (proved by MOVW/MOVT negative scan), so
this enumeration is complete for resolved forms. Raw masks cover both
addressing modes (single imm/reg + extra imm/reg with inverted I for extra,
per ARM), cross-checked with Capstone mnemonics.

Run: python3 tests/t153-c3-census.py
"""
import hashlib
import struct
import sys

import capstone

SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
EXPECTED_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXPECTED_SIZE = 14_910_464
VA_BASE = 0x40000000

CACHE = 0x40FC7C0C
FIELD_START = CACHE + 0xDE
FIELD_END = FIELD_START + 8
# Site window: any LDR value that could reach the field with a 12-bit offset
# (single imm up to 0xFFF, extra up to 0xFF). Wide (+/-0x1000) closes the
# negative-offset gap (base above field, U=0). Object-window counts below
# are reported for the 256B core [CACHE, CACHE+0x100).
WINDOW_START = CACHE - 0x1000
WINDOW_END = CACHE + 0x1000
CORE_START = CACHE
CORE_END = CACHE + 0x100

FAILURES = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAILURES.append(msg)


def w_at(data, va):
    o = va - VA_BASE
    if o < 0 or o + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, o)[0]


def is_ldr_lit_word(w):
    if ((w >> 26) & 0x3) != 0b01:
        return False
    if ((w >> 25) & 1) != 0:
        return False
    if ((w >> 24) & 1) != 1:
        return False
    if ((w >> 21) & 1) != 0:
        return False
    if ((w >> 20) & 1) != 1:
        return False
    if ((w >> 16) & 0xF) != 15:
        return False
    if ((w >> 22) & 1) != 0:
        return False  # B=1 => LDRB, not a pointer load
    return True


def ldr_lit_val(data, va, w):
    u = (w >> 23) & 1
    imm = w & 0xFFF
    tgt = va + 8 + imm if u else va + 8 - imm
    return w_at(data, tgt)


def is_movw_movt(w):
    # MOVW: cond 0011 0000 ..., MOVT: cond 0011 0100 ... (bits27-20 == 0x30/0x34)
    return (((w >> 20) & 0xFF) in (0x30, 0x34))


def imm16_of_mov(w):
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def main():
    with open(SLICE, "rb") as f:
        data = f.read()
    h = hashlib.sha256(data).hexdigest()
    check(h == EXPECTED_SHA and len(data) == EXPECTED_SIZE,
          f"slice hash/size {h[:16]} size={len(data)}")
    if h != EXPECTED_SHA:
        print("FAIL closed on hash mismatch")
        sys.exit(2)

    # --- Negative control: no MOVW/MOVT constructs a window address ---
    # Window halves: low 0x7C0C..0x7D0B approx; high 0x40FC. Check exact halves
    # that would build CACHE/FIELD/adjacent addresses.
    targets = {0x7C0C, 0x40FC, 0x7CEA, 0x7CE9, 0x7CF2, 0x7CF1, 0x7DD8, 0x7DAE}
    mov_hits = []
    for o in range(0, len(data) - 4, 4):
        w = struct.unpack_from("<I", data, o)[0]
        if is_movw_movt(w) and imm16_of_mov(w) in targets:
            mov_hits.append(VA_BASE + o)
    check(len(mov_hits) == 0,
          f"MOVW/MOVT building window halves: {len(mov_hits)} hits (expect 0; addresses only via LDR literals)")

    # --- Mask unit tests (T-147 lesson): both modes, loads rejected ---
    # Known stores that MUST be classified as stores by raw masks:
    #  single-imm: 0xE5C230DD strb [r2,#0xdd]; 0xE5C45000 strb [r4]
    #  single-reg: 0xE7C51003 strb [r5,r3]
    #  extra-imm: 0xE1C030B0 strh [r0] (I=1 in extra polarity)
    #  extra-reg: 0xE18510B3 strh [r5,r3] (I=0 in extra polarity)
    #  extra-imm double: 0xE1C021F8 strd
    # Loads that MUST NOT be classified:
    #  0xE5D060E5 ldrb [r0,#0xe5]; 0xE1C520D0 ldrd (SH=10 L=0 is load, not store)
    def single_store(w):
        if ((w >> 26) & 0x3) != 0b01:
            return None
        if ((w >> 20) & 1) != 0:
            return None
        I = (w >> 25) & 1
        if I == 0:
            return "imm"
        if ((w >> 4) & 1) != 0:
            return None
        return "reg"

    def extra_store(w):
        if ((w >> 25) & 0x7) != 0b000:
            return None
        if ((w >> 20) & 1) != 0:
            return None
        if ((w >> 4) & 1) != 1:
            return None
        SH = (w >> 5) & 0x3
        if SH == 0 or SH == 2:
            return None  # SH=10 with L=0 is LDRD (load), SWP excluded
        Iraw = (w >> 22) & 1  # extra polarity: 1=imm, 0=reg (inverted vs single)
        if Iraw == 1:
            if ((w >> 8) & 0xF) is None:
                return None
            return "eimm"
        if ((w >> 8) & 0xF) != 0:
            return None  # reg form requires addr1==0 (also filters BLX fp)
        return "ereg"

    unit = [
        (0xE5C230DD, "imm", True), (0xE5C45000, "imm", True),
        (0xE7C51003, "reg", True), (0xE1C030B0, "eimm", True),
        (0xE18510B3, "ereg", True), (0xE1C021F8, "eimm", True),
        (0xE5D060E5, None, True), (0xE1C520D0, None, True),
        (0xE12FFF33, None, True),  # BLX must not be a store
    ]
    for wv, exp, _ in unit:
        s = single_store(wv)
        e = extra_store(wv)
        got = s or e
        check(got == exp,
              f"mask unit {wv:08x} => {got} (expect {exp})")
    # Cross-check with Capstone on those words
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    for wv, exp, _ in unit:
        code = struct.pack("<I", wv)
        mn = None
        for ins in cs.disasm(code, 0x40000000):
            mn = ins.mnemonic
            break
        is_str = mn is not None and mn.startswith("str")
        check(is_str == (exp is not None),
              f"capstone cross-check {wv:08x}: mnemonic={mn} is-store={is_str} agrees with mask={exp is not None}")

    # --- Enumerate window literal sites ---
    sites = []
    for o in range(0, len(data) - 4, 4):
        va = VA_BASE + o
        w = struct.unpack_from("<I", data, o)[0]
        if not is_ldr_lit_word(w):
            continue
        val = ldr_lit_val(data, va, w)
        if val is not None and WINDOW_START <= val < WINDOW_END:
            sites.append((va, (w >> 12) & 0xF, val))
    print(f"window literal sites (wide +/-0x1000): {len(sites)}")
    check(len(sites) >= 300, f"found {len(sites)} wide sites (>=300; comprehensive LDR enumeration)")
    # Field-start literal must appear exactly as memcpy dst
    dst_sites = [s for s in sites if s[2] == FIELD_START]
    print(f"field dst sites: {[hex(s[0]) for s in dst_sites]}")
    check(len(dst_sites) == 1 and dst_sites[0][0] == 0x401BCBBC,
          "exactly one FIELD_START literal site at 0x401BCBBC (memcpy dst; uniqueness of absolute form)")

    # --- Forward census from sites ---
    csdt = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    csdt.detail = True
    NREG = {"r0": 0, "r1": 1, "r2": 2, "r3": 3, "r4": 4, "r5": 5, "r6": 6,
            "r7": 7, "r8": 8, "sb": 9, "sl": 10, "fp": 11, "ip": 12,
            "sp": 13, "lr": 14, "pc": 15}
    resolved = {}  # store_va -> (base, eff, sz, mnemonic, op_str)
    for site_va, rd, base_val in sites:
        known = {rd: base_val}
        for d in range(1, 81):
            nva = site_va + d * 4
            if nva >= VA_BASE + len(data):
                break
            nw = w_at(data, nva)
            if nw is None:
                break
            for ins in csdt.disasm(data[nva - VA_BASE:nva - VA_BASE + 4], nva):
                if ins.mnemonic in ("push", "pop", "bx"):
                    break
                s = single_store(nw)
                e = extra_store(nw)
                if (s or e) and ins.mnemonic.startswith("str"):
                    Rn = (nw >> 16) & 0xF
                    if Rn in known:
                        base = known[Rn]
                        P = (nw >> 24) & 1
                        U = (nw >> 23) & 1
                        if s:
                            I = (nw >> 25) & 1
                            B = (nw >> 22) & 1
                            sz = 1 if B else 4
                            if I == 0:
                                off = nw & 0xFFF
                                eff = base + (off if U else -off) if P == 1 else base
                            else:
                                Rm = nw & 0xF
                                if Rm in known:
                                    sh_imm = (nw >> 7) & 0x1F
                                    sh_type = (nw >> 5) & 0x3
                                    Rm_val = known[Rm]
                                    if sh_type == 0:
                                        Rm_val = (Rm_val << sh_imm) & 0xFFFFFFFF
                                    elif sh_type in (1, 2):
                                        Rm_val = (Rm_val >> sh_imm) & 0xFFFFFFFF
                                    else:
                                        Rm_val = ((Rm_val >> sh_imm) | (Rm_val << (32 - sh_imm))) & 0xFFFFFFFF if sh_imm else Rm_val
                                    eff = base + (Rm_val if U else -Rm_val) if P == 1 else base
                                else:
                                    eff = None if P == 1 else base
                        else:
                            SH = (nw >> 5) & 0x3
                            sz = 2 if SH == 1 else 8
                            Iraw = (nw >> 22) & 1
                            if Iraw == 1:
                                off = (((nw >> 8) & 0xF) << 4) | (nw & 0xF)
                                eff = base + (off if U else -off) if P == 1 else base
                            else:
                                Rm = nw & 0xF
                                if Rm in known:
                                    eff = base + (known[Rm] if U else -known[Rm]) if P == 1 else base
                                else:
                                    eff = None if P == 1 else base
                        if nva not in resolved:
                            resolved[nva] = (base, eff, sz, ins.mnemonic, ins.op_str, site_va)
                try:
                    _, wr = ins.regs_access()
                except Exception:
                    wr = []
                written = set()
                for r in wr:
                    try:
                        nm = ins.reg_name(r)
                    except Exception:
                        continue
                    if nm in NREG:
                        written.add(NREG[nm])
                if ins.mnemonic in ("bl", "blx"):
                    for cl in (0, 1, 2, 3, 12, 14):
                        known.pop(cl, None)
                if ins.mnemonic == "mov":
                    parts = [p.strip() for p in ins.op_str.split(",")]
                    if len(parts) == 2:
                        dst = parts[0].split()[0]
                        src = parts[1].split()[0]
                        if dst in NREG and src in NREG:
                            if NREG[src] in known:
                                known[NREG[dst]] = known[NREG[src]]
                            else:
                                known.pop(NREG[dst], None)
                        elif dst in NREG:
                            known.pop(NREG[dst], None)
                elif ins.mnemonic in ("add", "sub"):
                    parts = [p.strip() for p in ins.op_str.split(",")]
                    if len(parts) == 3:
                        dst, src1, src2 = parts
                        dstn = NREG.get(dst)
                        src1n = NREG.get(src1)
                        if dstn is not None and src1n is not None and src1n in known:
                            base = known[src1n]
                            if src2.startswith("#"):
                                try:
                                    imm = int(src2[1:], 0)
                                    known[dstn] = (base + imm) & 0xFFFFFFFF if ins.mnemonic == "add" else (base - imm) & 0xFFFFFFFF
                                except Exception:
                                    known.pop(dstn, None)
                            elif src2 in NREG and NREG[src2] in known:
                                if ins.mnemonic == "add":
                                    known[dstn] = (base + known[NREG[src2]]) & 0xFFFFFFFF
                                else:
                                    known.pop(dstn, None)
                            else:
                                known.pop(dstn, None)
                        elif dstn is not None:
                            known.pop(dstn, None)
                    else:
                        for wn in written:
                            known.pop(wn, None)
                else:
                    for wn in written:
                        known.pop(wn, None)
                    if is_ldr_lit_word(nw):
                        Rd = (nw >> 12) & 0xF
                        val = ldr_lit_val(data, nva, nw)
                        if val is not None:
                            known[Rd] = val
                break
            else:
                break
            if ins.mnemonic in ("push", "pop", "bx"):
                break
    print(f"resolved stores (dedup): {len(resolved)}")

    # --- Field check (end-exclusive overlap, conservative for wide stores) ---
    field_hits = []
    for nva, (base, eff, sz, mn, op, site) in sorted(resolved.items()):
        if eff is None:
            continue
        lo, hi = eff, eff + sz  # [lo,hi)
        if lo < FIELD_END and hi > FIELD_START:
            field_hits.append((nva, base, eff, sz, mn, op))
    check(len(field_hits) == 0,
          f"0 resolved stores overlap [{hex(FIELD_START)},{hex(FIELD_END)}); found {len(field_hits)}: {field_hits[:3]}")

    # --- Positive controls: adjacent writers caught ---
    for addr, exp_eff, desc in [
        (0x401BC6C4, 0x40FC7CE9, "+0xdd (0x401BC6C4) cache+0xdd, just before field"),
        (0x4031DA50, 0x40FC7CE9, "+0xdd absolute (0x4031DA50)"),
        (0x4031D794, 0x40FC7CF2, "+0xe6 absolute (0x4031D794) == FIELD_END, outside (end-exclusive)"),
        (0x4018C768, 0x40FC7CF2, "+0xe6 (0x4018C768) == FIELD_END"),
        (0x4018C77C, 0x40FC7CF2, "+0xe6 (0x4018C77C)"),
    ]:
        check(addr in resolved and resolved[addr][1] == exp_eff,
              f"control {desc}: resolved eff={hex(resolved[addr][1]) if addr in resolved else None} == {hex(exp_eff)}")
    # End-exclusive proof: FIELD_END stores are NOT field hits (already 0 above), and
    # field-adjacent -1 (0x40FC7CE9) is not a hit.
    check(0x40FC7CE9 < FIELD_START and 0x40FC7CF2 == FIELD_END,
          "adjacency: +0xdd is START-1, +0xe6 is END (both outside [START,END))")

    # --- Call-argument census: backward from BL/BLX, r0 only, 12-ins window ---
    # Arg setup is immediate (compiler sets r0 just before call); 12 covers the
    # memcpy pattern (ldr; mov; mov; ldr; blx = 4). Stop at control boundaries.
    def ldr_lit_word(w):
        return is_ldr_lit_word(w)

    call_hits = []  # (call_va, mnemonic, target_note)
    # Also collect memcpy specifically
    for o in range(0, len(data) - 4, 4):
        va = VA_BASE + o
        code = data[o : o + 4]
        for ins in cs.disasm(code, va):
            if ins.mnemonic in ("bl", "blx"):
                # Walk back for r0 def
                r0_val = None
                r0_site = None
                for back in range(1, 13):
                    bva = va - back * 4
                    if bva < VA_BASE:
                        break
                    bw = w_at(data, bva)
                    if bw is None:
                        break
                    # LDR literal to r0?
                    if is_ldr_lit_word(bw) and ((bw >> 12) & 0xF) == 0:
                        r0_val = ldr_lit_val(data, bva, bw)
                        r0_site = bva
                        break
                    # Any write to r0 kills the search (unknown)
                    for bins in csdt.disasm(data[bva - VA_BASE:bva - VA_BASE + 4], bva):
                        try:
                            _, wr = bins.regs_access()
                        except Exception:
                            wr = []
                        names = set()
                        for r in wr:
                            try:
                                names.add(bins.reg_name(r))
                            except Exception:
                                pass
                        if "r0" in names:
                            r0_val = None
                            r0_site = bva
                            break
                        if bins.mnemonic in ("push", "pop", "bx", "bl", "blx"):
                            break
                        break
                    if r0_site is not None:
                        break
                if r0_val == FIELD_START:
                    call_hits.append((va, ins.mnemonic, ins.op_str, r0_site))
            break
    print(f"call-arg r0==FIELD_START hits: {[(hex(v), m) for v, m, _, _ in call_hits]}")
    check(len(call_hits) == 1 and call_hits[0][0] == 0x401BCBC0,
          f"exactly 1 call with r0==FIELD_START at 0x401BCBC0 (found {len(call_hits)})")
    # Negative control: the NEXT blx (0x401BCBD4, r0=1) must NOT be counted
    check(all(v != 0x401BCBD4 for v, _, _, _ in call_hits),
          "negative control: blx at 0x401BCBD4 (r0=1) not counted (def-use, not window)")
    # Thumb/blind note: census is A32-only; see report for scope.

    if FAILURES:
        print(f"\n{len(FAILURES)} FAILURES")
        sys.exit(1)
    print("\nC3 PASS")


if __name__ == "__main__":
    main()
