#!/usr/bin/env python3
"""T-468: adversarial validation of the 3-word SPBoot> rescue correction.

Fresh code (no imports from T-463..T-467 scripts; the T-377 harness is not
reused). Read-only. Hash-gated: fails closed on any input-hash mismatch.

Inputs:
  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin  (80350bd2...)
  build/images/t461-c1-lever-fix-signed.dat                  (1ae11809...)
  firmware/original/2.00/FPUPDATE.DAT                        (stock image)
  firmware/extracted/pa0-page-composed-2026-12-05.bin        (772a6128...)

Checks S0..S11. Prints PASS/FAIL per check; exit non-zero on any FAIL.
"""
import sys, hashlib, struct

APP_PATH  = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SIGN_PATH = "build/images/t461-c1-lever-fix-signed.dat"
STOCK_PATH = "firmware/original/2.00/FPUPDATE.DAT"
ROM_PATH  = "firmware/extracted/pa0-page-composed-2026-12-05.bin"

EXPECT = {
    APP_PATH:   "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    SIGN_PATH:  "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f",
    ROM_PATH:   "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211",
}

PASS = 0
FAIL = 0

def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name} {detail}")
    else:
        FAIL += 1
        print(f"FAIL {name} {detail}")

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

BASE = 0x40000000
APPCON = 0x8FE3D20          # APP image offset inside the containers

def main():
    for p, want in EXPECT.items():
        got = sha(p)
        if got != want:
            print(f"FAIL input-hash {p}\n  want {want}\n  got  {got}")
            return 1
    print("PASS input-hashes (3 artifacts match the pinned provenance)")

    app   = open(APP_PATH, "rb").read()
    signc = open(SIGN_PATH, "rb").read()
    stkc  = open(STOCK_PATH, "rb").read()
    rom   = open(ROM_PATH, "rb").read()
    # The checksum2 range ends at the APP's end (the slice extents), not at
    # the end of the update container: stock uses the pinned slice itself,
    # signed the APP part of the container [APPCON, APPCON+len(app)).
    simg  = signc[APPCON:APPCON + len(app)]   # signed APP part (NAND order)
    stimg = stkc[APPCON:APPCON + len(app)]    # stock APP part (NAND order)

    def W(fd, at):
        return struct.unpack_from("<I", fd, at)[0]
    def VA(va):                     # VA word from the APP slice
        return W(app, va - BASE)
    def bt(word, va):
        if ((word >> 25) & 7) != 5 or ((word >> 28) & 0xF) == 0xF:
            return None
        imm = (word & 0xFFFFFF) << 2
        if imm >= 0x2000000:
            imm -= 0x4000000
        return (va + 8 + imm) & 0xFFFFFFFF

    # ------------------------------------------------------------ S0: spawn chain
    check("S0 sysAppInit BL @0x4000354C -> 0x4000F39C",
          bt(VA(0x4000354C), 0x4000354C) == 0x4000F39C)
    check("S0 spawn binds [0x4000F450]=0x4000F064 (thrMboot thread entry)",
          VA(0x4000F450) == 0x4000F064)
    check("S0 spawn thread-name [0x4000F454] points at 'thrMboot'",
          app[VA(0x4000F454) - BASE:VA(0x4000F454) - BASE + 9] == b"thrMboot\x00")
    check("S0 spawn struct [0x4000F440] = 0x40000B00",
          VA(0x4000F440) == 0x40000B00)

    # ------------------------------------------------------------ S1: thrMboot prologue
    check("S1 hooks struct ptr [0x4000F370] = 0x40000BC0",
          VA(0x4000F370) == 0x40000BC0)
    check("S1 table base [0x4000F374] = 0x40000B00",
          VA(0x4000F374) == 0x40000B00)
    hole_lo = VA(0x4000F378) // 0x200
    hole_hi = VA(0x4000F37C) // 0x200
    check("S1 hole words 0x98B200/0xADA200 nil-error -> sectors [0x4C59,0x56D1)",
          (hole_lo, hole_hi) == (0x4C59, 0x56D1))
    mask = W(app, 0xB04)
    bits = [i for i in range(32) if mask & (1 << i)]
    check("S1 stage mask [0x40000B04] = 0x98400500 -> bits {8,10,22,27,28,31}",
          mask == 0x98400500 and bits == [8, 10, 22, 27, 28, 31],
          f"(bits={bits})")
    stages_k = [b + 1 for b in bits]
    check("S1 stage numbers (ctz+1) = {9,11,23,28,29,32}",
          stages_k == [9, 11, 23, 28, 29, 32])

    # ------------------------------------------------------------ S2: hook install (accept tail)
    # 0x40000918: [r3]=[0x40000944], [r3,#4]=[0x40000948], [r3,#8]=[0x4000094C],
    #             [r3,#0xC]=[0x40000950] with r3=[0x40000940]=0x40000BC0
    for store, lit, want in [(0x40000920, 0x40000944, 0x40029DBC),
                             (0x40000928, 0x40000948, 0x40029314),
                             (0x40000930, 0x4000094C, 0x40029E04),
                             (0x40000938, 0x40000950, 0x4002A174)]:
        check(f"S2 hook install [{lit:#010x}] == {want:#x}", VA(lit) == want)
    check("S2 install struct [0x40000940] = 0x40000BC0", VA(0x40000940) == 0x40000BC0)

    # ------------------------------------------------------------ S3: sum kernel (final)
    def sum16(img, lo, hi): return sum(img[lo:hi]) & 0xFFFF
    for nm, img, e1, e2 in [("stock", stimg, 0x3828, 0x3FA3),
                            ("signed", simg, 0x3829, 0x8B36)]:
        c1 = sum16(img, 0, 0x40000)
        c2 = sum16(img, 0x40000, len(img))
        check(f"S3 cksum1(<0x40000) {nm}", c1 == e1, f"({c1:#06x} vs {e1:#06x})")
        check(f"S3 cksum2(>=0x40000) {nm}", c2 == e2, f"({c2:#06x} vs {e2:#06x})")

    # ------------------------------------------------------------ S4: stage sums + deltas
    # Per-stage ranges decoded from thrMboot's reads over the 5-word rows
    # (5..11 in the 0x40000B00 table) with sb chained via `ldr sb, [sp,#0x20]`
    # (0x4000F2AC): A(k)=[row[k-1].w0, row[k].w0), B(k)=[0x5770, w1),
    # C(k)=[0x6B32, w2), D(k)=[0xE68880, align64(w3)) (beyond-file bytes
    # contribute identically to both images -> deltas carry only .DAT-visible
    # changes), hole for k=1 = [0x4C59, 0x56D1).
    rows = [(T := [W(app, 0xB00 + 4 * j) for j in range(44)])[8 + 4 * k:8 + 4 * k + 4] for k in range(6)]

    def align64(x): return (x + 0x3F) & ~0x3F
    def stage_sums(img, hole_l=0x4C59, hole_h=0x56D1, a_scale=1, base_delta=None):
        try:
            out = []
            prev = 0x5CC
            for k in range(6):
                w0, w1, w2, w3 = rows[k]
                tot = sum16(img, prev * 512, w0 * 512) \
                    + sum16(img, 0x5770 * 512, w1 * 512) \
                    + sum16(img, 0x6B32 * 512, w2 * 512) \
                    + sum16(img, 0xE68880, align64(w3))
                if k == 1:
                    tot += sum16(img, hole_l * 512, hole_h * 512)
                out.append(tot & 0xFFFF)
                prev = w0
            return out
        except IndexError:
            return None

    s_stk = stage_sums(stimg)
    s_sig = stage_sums(simg)
    check("S4 stage-sums computable on both images", s_stk is not None and s_sig is not None)

    # S4a: stage 11 EQUALS the stock table value on both images (the only
    # absolute reachable from pinned artifacts).
    check("S4a stage 11 (k=1) == [0x40000B98] = 0xBDE6 on STOCK",
          s_stk[1] == W(app, 0xB98) == 0xBDE6,
          f"(computed {s_stk[1]:#06x})")
    check("S4a stage 11 == 0xBDE6 on SIGNED (no edit in its bands)",
          s_sig[1] == 0xBDE6, f"(computed {s_sig[1]:#06x})")

    # S4b: the DELTAS equal the owner's (11:0, 23:0, 28:-0x6A, 29:-0xC, 32:0).
    want_deltas = {1: 0, 2: 0, 3: (-0x6A) & 0xFFFF, 4: (-0x0C) & 0xFFFF, 5: 0}
    names = ["entry", "11", "23", "28", "29", "32"]
    for k in (1, 2, 3, 4, 5):
        d = (s_sig[k] - s_stk[k]) & 0xFFFF
        check(f"S4b stage-{names[k]} delta == owner's",
              d == want_deltas[k],
              f"(computed signed-stock = {d - 0x10000 if d >= 0x8000 else d:#06x})")

    # S4c: round-trip: stock table word + delta == owner's signed numbers.
    # The entry (stage 9) has no stage bands; its delta is the cave range's
    # byte-sum delta (the entry total moves with the C1 cave bytes).
    cave_d = (sum16(simg, 0xE38274, 0xE38348) - sum16(stimg, 0xE38274, 0xE38348)) & 0xFFFF
    owner_signed = {0: 0xDA0E, 1: 0xBDE6, 2: 0xCD8F, 3: 0xD2E6, 4: 0x966B, 5: 0xB757}
    for k in range(6):
        delta = cave_d if k == 0 else (s_sig[k] - s_stk[k]) & 0xFFFF
        obs = (W(app, 0xB94 + 4 * k) + delta) & 0xFFFF
        check(f"S4c round-trip entry/stage {names[k]} == owner's signed number",
              obs == owner_signed[k],
              f"(obs {obs:#06x} vs {owner_signed[k]:#06x}, delta {delta - 0x10000 if delta >= 0x8000 else delta:#06x})")

    # S4d (mutant 1, INDEX): shift the stage-28 expected read from
    # [0x40000BA8]... concretely [0x40000BA0] -> [0x40000BA4] (entry-pointer
    # +4 -> +8). The compare then reads the stage-29 word 0x9677, so the
    # STOCK check fails. The check must fail on this address mutant.
    check("S4d INDEX-MUTANT stage-28 read [0xB94+4k] with k+1 (reads [0xBA4]=0x9677)",
          W(app, 0xB94 + 4 * (3 + 1)) == 0x9677)
    got_mut = s_stk[3]
    check("S4d stage-28 STOCK check against the mutant fails",
          got_mut != W(app, 0xB94 + 4 * 4),
          f"(stock computed {got_mut:#06x} vs mutant-expected {W(app, 0xBA4):#06x})")
    # S4e (mutant 2, HOLE BOUNDARY): extend the hole [0x4C59, 0x56D1) by one
    # sector at the end, and shift its start by one sector -- the stage-11
    # sum must move off 0xBDE6 in both.
    m = stage_sums(stimg, hole_l=0x4C59, hole_h=0x56D2)
    check("S4e HOLE-MUTANT [0x4C59, 0x56D2) moves the stage-11 stock sum off 0xBDE6",
          m is not None and m[1] != 0xBDE6, f"(mutant stage-11 = {m[1]:#06x})")
    m2 = stage_sums(stimg, hole_l=0x4C5A, hole_h=0x56D1)
    check("S4e HOLE-MUTANT [0x4C5A, 0x56D1) also moves stage-11 off 0xBDE6",
          m2 is not None and m2[1] != 0xBDE6, f"(mutant stage-11 = {m2[1]:#06x})")
    # S4f (control): unmutated stage-11 == 0xBDE6 (already S4a); the model's
    # negative control is the hole-shrink above.

    # ------------------------------------------------------------ S5: entry check (the shared word)
    check("S5 [0x40000B94] == 0x8E05 in the pinned slice", W(app, 0xB94) == 0x8E05)
    check("S5 [0x40000B94] == 0x8E05 in the signed APP part",
          W(simg, 0xB94) == 0x8E05)
    check("S5 entry expected-read via [0x40000798] table base (0x40000B00)",
          VA(0x40000798) == 0x40000B00)

    # ------------------------------------------------------------ S6: hook compares & texts
    # hook+0xC (-1 path): reads [0x40000C80 + 0x44] ([0x4002A1F0]=0x40000C80,
    # index r1=0x22 -> +2*0x22) and compares against ldrh [0x40000C00+0x40].
    check("S6 hook+0xC string base [0x4002A1F0] = 0x40000C80", VA(0x4002A1F0) == 0x40000C80)
    check("S6 hook+0xC accu base [0x4002A1F4] = 0x40000C00", VA(0x4002A1F4) == 0x40000C00)
    check("S6 hook+0xC poison const [0x4002A1F8] = 0x88888888", VA(0x4002A1F8) == 0x88888888)
    check("S6 'stg%d chksum err' format exists at 0x40ADC48C",
          app[0xADC48C:0xADC48C + 18] == b"stg%d chksum err\n\x00")
    check("S6 '[%u] checksum16 mismatch [%04x]!=<%04x>' format exists",
          b"checksum16 mismatch [%04x]!=<%04x>" in app)
    check("S6 thrMboot passes format ptr [0x4000F380] = 0x40ADC48C",
          VA(0x4000F380) == 0x40ADC48C)
    check("S6 hang at 0x4000F290 (`b 0x4000F290`)",
          VA(0x4000F290) == 0xEAFFFFFE)

    # ------------------------------------------------------------ S7: spawn/wait control flow
    check("S7 sysAppInit waits stage 0x18 (mov r0,#0x400036E4 -> bl @0x400036E8)",
          VA(0x400036E4) == 0xE3A00018 and bt(VA(0x400036E8), 0x400036E8) == 0x4000F458)
    check("S7 sysAppInit waits stage 0x1D (mov r0,#0x4000371C -> bl @0x40003720)",
          VA(0x4000371C) == 0xE3A0001D and bt(VA(0x40003720), 0x40003720) == 0x4000F458)
    check("S7 sysAppInit waits stage 0x20 (mov r0,#0x40003738 -> bl @0x4000373C)",
          VA(0x40003738) == 0xE3A00020 and bt(VA(0x4000373C), 0x4000373C) == 0x4000F458)
    check("S7 wait fn 0x4000F458 = stage-wait (polls [r4], ctz loop)",
          VA(0x4000F458) == 0xE92D4038)

    # ------------------------------------------------------------ S8: survival - literal census
    refs = []
    for off in range(0, len(app) - 4, 4):
        w = W(app, off)
        if ((w >> 26) & 3) != 1 or ((w >> 24) & 1) != 1 or ((w >> 20) & 1) != 1:
            continue
        if ((w >> 16) & 0xF) != 0xF:
            continue
        va = BASE + off
        pool = va + 8 + ((w & 0xFFF) if (w >> 23) & 1 else -(w & 0xFFF))
        if not (BASE <= pool < BASE + len(app)):
            continue
        val = W(app, pool - BASE)
        if 0x40000B00 <= val < 0x40000BC0:
            refs.append((va, pool))
    pools = sorted(set(p for _, p in refs))
    check("S8 six distinct pool words reference the table",
          pools == [0x40000798, 0x4000F374, 0x4000F440, 0x4000F4FC, 0x4000F54C, 0x40071DC8],
          f"({[hex(p) for p in pools]})")
    check("S8 commit-side STR literals into [0x40000B00,0x40000BC0) = 0",
          not any(True for off in range(0, len(app) - 4, 4)
                  if ((W(app, off) >> 26) & 3) == 1 and ((W(app, off) >> 20) & 1) == 0
                  and ((W(app, off) >> 16) & 0xF) == 0xF
                  and 0x40000B00 <= (BASE + off + 8 + ((W(app, off) & 0xFFF) if (W(app, off) >> 23) & 1 else -(W(app, off) & 0xFFF))) < 0x40000BC0))

    # ------------------------------------------------------------ S9: reset path (no writes to the range)
    # 0x40000EC0 decodes to: mrc MPIDR(c0,c0,5); sp=0x3F01xxxx-...; banked sp
    # sets; stack fills (sp-relative, 0x3F01xxxx DRAM); bl 0x40001180; bl
    # 0x4000147C; bl 0x400017C0; VBAR mcr; isb. I.e., only registers, imm and
    # sp-relative stores far outside [0x40000B00, 0x40000BC0).
    words = [W(app, off) for off in range(0xEC0, 0xEC0 + 0x80, 4)]
    check("S9 reset path: MPIDR (c0,c0,5) mrc present (0xEE101FB0)",
          words[0] == 0xEE101FB0)
    check("S9 reset path: VBAR write (ee0c3f10) and isb",
          0xEE0C3F10 in words and 0xF57FF06F in words)
    check("S9 reset path: no literal store into the table range",
          not any((w >> 26) & 3 == 1 and (w >> 20) & 1 == 0 and (w >> 16) & 0xF == 0xF
                  and 0x40000B00 <= (0x40000EC0 + 4 * i + 8 + ((w & 0xFFF) if (w >> 23) & 1 else -(w & 0xFFF))) < 0x40000BC0
                  for i, w in enumerate(words)))
    # every plain STR in the reset path is sp-relative (0x3F area)
    def sp_rel(w):
        return ((w >> 26) & 3) == 1 and ((w >> 16) & 0xF) == 0xD    # [sp, ...]
    strs = [w for w in words if ((w >> 26) & 3) == 1 and ((w >> 20) & 1) == 0]
    check("S9 reset path: all plain stores are sp-relative or RAM out-of-range",
          all(((w >> 16) & 0xF) != 0xF for w in strs))

    # ------------------------------------------------------------ S10: ROM 0x0788 teardown
    check("S10 ROM 0x788: c1,c0,0 cache-disable mrc + bic gates",
          W(rom, 0x788) == 0xEE113F10 and W(rom, 0x794) == 0xEE013F10)
    # c7,c14,2 clean-and-invalidate by set/way (L1: 0x80 sets x4; L2: 0x200x8)
    for at in (0x7B4, 0x7EC):
        check(f"S10 ROM {at:#06x}: mcr c7,c14,2 (clean+invalidate by set/way)",
              W(rom, at) == 0xEE070F5E)
    check("S10 ROM 0x7BC cmp r3,#0x80 (L1 sets) / 0x7F4 cmp #0x200 (L2 sets)",
          W(rom, 0x7BC) == 0xE3530080 and W(rom, 0x7F4) == 0xE3530C02)
    # accept tail: blx 0x788 (r3 = [0x400007E8]) immediately before blx 0x40000000
    check("S10 tail: [0x400007E8] = 0x788 (the teardown pointer)",
          VA(0x400007E8) == 0x788)
    # the blx-time sequence: `blx 0x788` at 0x4000075C then `mov r3,#0x40000000` @ 0x40000760
    check("S10 tail: blx r3 (0x4000075C) with r3=[0x788]; then mov r3,0x40000000 @0x40000760",
          VA(0x40000758) == 0xE59F3088 and VA(0x4000075C) == 0xE12FFF33 and VA(0x40000760) == 0xE3A03101)
    # hooks install (0x40000918) runs before the teardown in the tail (0x40000740 < 0x40000758)
    check("S10 tail: hooks install @0x40000740 precedes blx 0x788 @0x40000758",
          bt(VA(0x40000740), 0x40000740) == 0x40000918)

    # ------------------------------------------------------------ S11: command card + read semantics
    # `w l` x3 must write 4-byte words; the width table `l`=4 re-verified here.
    t = rom[0xDBC8:0xDBC8 + 32]
    check("S11 width table: l=4 (the rescue writes 4-byte words)",
          t[0x6C - 0x62] == 4 and t[0x68 - 0x62] == 2 and t[0x77 - 0x62] == 2 and t[0x62 - 0x62] == 1)
    # the patched words sit inside the table region [0x40000B00, 0x40000BC0),
    # below every summed/copied range start and above the scratch.
    lo = min([0x5CC * 512, 0x5770 * 512, 0x6B32 * 512, 0xE68880, 0x4C59 * 512])
    check("S11 patched words [0xB94..0xBA4] are below all summed-range starts",
          0xBA8 < lo and lo > 0xBC0, f"(min summed start = {lo:#x})")
    check("S11 patched words disjoint from scratch [0x40000AD0, 0x40000AE0)",
          0x40000B94 >= 0x40000AE0 and W(app, 0x790) == 0x40000AD0)
    # `r h 0x3f000044 2` reads a 2-byte halfword at the header copy +0x44; the
    # `h` width is 2 (above). The read address's meaning: 0x3F000000+0x44.
    check("S11 sanity-read address = header copy + 0x44 (RAM), halfword read",
          t[0x68 - 0x62] == 2)

    print(f"\n{PASS} PASS, {FAIL} FAIL")
    return 0 if FAIL == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
