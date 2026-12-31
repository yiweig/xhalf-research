#!/usr/bin/env python3
"""T-480 (XHF-732) proving-edit design checks: Q1 data-only revert + Q2 display strings.

Deterministic, hash-pinned, read-only. Verifies the stock container, the APP
slice and scripts/images/flash_gate.py by SHA-256 (fail closed), re-derives the
thrMboot stage model and checksum1/2 ground truth from the slice bytes, then
asserts the Q1 gate bytes/callers/matrix and the Q2 candidate packages by
re-summing patched in-memory byte arrays. Prints PASS/FAIL lines and
"SUMMARY: N PASS, M FAIL"; exit 0 iff M == 0.

Run:  python3 -B scripts/disassembly/t480_proving_design.py
"""
import sys

sys.dont_write_bytecode = True

import hashlib
import importlib.util
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "analysis"))
sys.path.insert(0, str(ROOT / "scripts" / "images"))

import xhalf  # noqa: E402
import flash_gate as fg  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
STOCK_SIZE = 165_795_434
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
FG_SHA = "57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0"
APP_OFF = 0x08FE3D20
APP_SIZE = 0xE38400
VA0 = 0x40000000

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS {name} :: {detail}")
    else:
        FAIL += 1
        print(f"FAIL {name} :: {detail}")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def own_branch_target(word, va):
    """Independent A32 B/BL/BLX-imm target (does not call xhalf)."""
    if ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5:  # BLX imm
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
    elif ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5:  # B/BL
        imm26 = (word & 0xFFFFFF) << 2
    else:
        raise ValueError("not a branch")
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return (va + 8 + imm26) & 0xFFFFFFFF


def main():
    stock_path = ROOT / "firmware/original/2.00/FPUPDATE.DAT"
    slice_path = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
    fg_path = ROOT / "scripts/images/flash_gate.py"
    stock_sha = sha256_file(stock_path)
    check("stock_container_sha", stock_sha == STOCK_SHA and stock_path.stat().st_size == STOCK_SIZE,
          f"sha={stock_sha[:12]} size={stock_path.stat().st_size}")
    slice_sha = sha256_file(slice_path)
    check("app_slice_sha", slice_sha == APP_SHA, f"sha={slice_sha}")
    fg_sha = sha256_file(fg_path)
    check("flash_gate_sha", fg_sha == FG_SHA, f"sha={fg_sha}")
    import capstone
    check("capstone_version", capstone.__version__ == "5.0.7", capstone.__version__)

    app = xhalf.load_slice("app")
    blob = app.read(0, APP_SIZE)
    with open(stock_path, "rb") as f:
        f.seek(APP_OFF)
        cont_app = f.read(APP_SIZE)
    check("slice_eq_container_app", cont_app == blob, "APP slice == container [0x08FE3D20,+0xE38400)")

    def word_at_va(va):
        return struct.unpack_from("<I", blob, va - VA0)[0]

    def word_at_off(off):
        return struct.unpack_from("<I", blob, off)[0]

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

    def disasm(va0, va1):
        data = app.read(app.va_to_off(va0), va1 - va0)
        return list(md.disasm(data, va0))

    # ---- stage model ground truth -------------------------------------
    ranges = fg.stage_ranges(blob)
    check("stage_range_counts", [len(r) for r in ranges] == [6, 4, 3, 3, 3, 3],
          str([len(r) for r in ranges]))
    sums = fg.stage_sums(blob, ranges)
    exp = fg.expected_sums(blob)
    check("stock_stage_sums", sums == exp == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757],
          str([hex(x) for x in sums]))
    pieces = sorted((s * 0x200, e * 0x200) for st in ranges for s, e in st)
    tile_ok = pieces[0][0] == 0x20000 and pieces[-1][1] == APP_SIZE and all(
        pieces[i][1] == pieces[i + 1][0] for i in range(len(pieces) - 1))
    check("stage_tiling", tile_ok, f"{len(pieces)} pieces tile [0x20000,0xE38400)")
    c1 = sum(blob[:0x40000]) & 0xFFFF
    c2 = sum(blob[0x40000:]) & 0xFFFF
    check("stock_checksum12", (c1, c2) == (0x3828, 0x3FA3), f"c1={c1:#06x} c2={c2:#06x}")

    def band_of(off):
        for k, st in enumerate(fg.STAGES):
            for s, e in ranges[k]:
                if s * 0x200 <= off < e * 0x200:
                    return st
        return None

    def patched_sums(patches):
        b = bytearray(blob)
        for off, val in patches:
            b[off] = val
        ss = fg.stage_sums(bytes(b), ranges)
        return ss, sum(bytes(b)[:0x40000]) & 0xFFFF, sum(bytes(b)[0x40000:]) & 0xFFFF

    # ---- Q1: CurrVer / decision bytes ---------------------------------
    check("currver_words",
          word_at_va(0x40486090) == 0xE3A03002 and word_at_va(0x40486094) == 0xE3A02006
          and word_at_va(0x40486098) == 0xE3A06000,
          "mov r3,#2 / mov r2,#6 / mov r6,#0")
    check("currver_stores",
          word_at_va(0x404860A0) == 0xE5C43003 and word_at_va(0x404860A4) == 0xE5C42005
          and word_at_va(0x404860AC) == 0xE5C46004
          and word_at_va(0x404860A8) == 0xE58D2004 and word_at_va(0x404860B0) == 0xE58D6000,
          "strb r3,[r4,#3]; strb r2,[r4,#5]; str r2,[sp,#4]; strb r6,[r4,#4]; str r6,[sp]")
    fn = disasm(0x40485F08, 0x40486274)
    r5_reads = [i for i in fn if i.mnemonic.startswith("ldrb") and "[r4, #5]" in i.op_str]
    r5_writes = [i for i in fn if i.mnemonic.startswith("strb") and "[r4, #5]" in i.op_str]
    check("currver_rev_write_only_in_check",
          len(r5_reads) == 0 and len(r5_writes) == 1 and r5_writes[0].address == 0x404860A4,
          f"ldrb[r4,#5]={len(r5_reads)} strb[r4,#5]={len(r5_writes)}@[0x404860A4]")
    check("decision_words",
          word_at_va(0x40486224) == 0xE5D43009 and word_at_va(0x40486228) == 0xE3530006
          and word_at_va(0x4048622C) == 0x9A000006 and word_at_va(0x40486244) == 0xE3A00000
          and word_at_va(0x40486268) == 0xE3A00001,
          "ldrb r3,[r4,#9]; cmp r3,#6; bls Older; mov r0,#0 OK; mov r0,#1 Older")
    bt_ok = all(
        own_branch_target(word_at_va(va), va) == want == xhalf.branch_target(word_at_va(va), va)
        for va, want in [(0x40486200, 0x40486230), (0x4048620C, 0x4048624C),
                         (0x40486214, 0x40486230), (0x40486220, 0x40486230),
                         (0x4048622C, 0x4048624C)])
    check("decision_branch_targets", bt_ok, "own==lib==expected for 5 branches")
    # OK / OlderVer log label pool words
    ok_pool_va = 0x40486230 + 8 + 0x88
    older_pool_va = 0x40486254 + 8 + 0x68
    ok_lbl = word_at_va(ok_pool_va)
    older_lbl = word_at_va(older_pool_va)
    check("decision_log_labels", ok_lbl == 0x40BABF6D and older_lbl == 0x40BABFA3,
          f"OK={ok_lbl:#x} Older={older_lbl:#x} (pools {ok_pool_va:#x}/{older_pool_va:#x})")

    def decide(curr_major, new_major, new_minor, new_rev, thresh):
        """Mirror of the tree at 0x404861F8..0x4048622C. True == OK(return 0)."""
        if curr_major == 0:
            return True
        if new_major <= 1:
            return False
        if new_major != 2:
            return True
        if new_minor != 0:
            return True
        return new_rev > thresh

    rows = [
        ("stock_tree stockcand", decide(2, 2, 0, 6, 6), False),
        ("stock_tree modcand7", decide(2, 2, 0, 7, 6), True),
        ("V2only(=thresh6) stockcand", decide(2, 2, 0, 6, 6), False),
        ("V3only(thresh0) stockcand-unbumped", decide(2, 2, 0, 6, 0), True),
        ("V3only(thresh0) rev0cand", decide(2, 2, 0, 0, 0), False),
        ("V2V3(thresh0) stockcand", decide(2, 2, 0, 6, 0), True),
        ("major1 refuse", decide(2, 1, 9, 9, 6), False),
        ("major3 ok", decide(2, 3, 0, 0, 6), True),
        ("minor-nonzero ok", decide(2, 2, 1, 0, 6), True),
        ("currmajor0 shortcut", decide(0, 2, 0, 0, 6), True),
    ]
    for nm, got, want in rows:
        check(f"matrix:{nm}", got == want, f"OK={got} expect={want}")

    # ---- Q1: caller / reference census --------------------------------
    targets = [0x40485D00, 0x40485F08, 0x404862C8, 0x405ADE18, 0x405EFDDC]
    direct = {t: [] for t in targets}
    for off in range(0, APP_SIZE - 3, 4):
        w = word_at_off(off)
        va = VA0 + off
        try:
            t = own_branch_target(w, va)
        except ValueError:
            continue
        if t in direct:
            kind = "BLXimm" if ((w >> 28) & 0xF) == 0xF else ("BL" if (w >> 24) & 1 else "B")
            direct[t].append((va, kind))
    exp_direct = {
        0x40485D00: [(0x40486BE0, "BL"), (0x404990E0, "BL")],
        0x40485F08: [(0x40486B8C, "BL"), (0x40498ED0, "BL"), (0x40499048, "BL")],
        0x404862C8: [(0x40498E78, "BL")],
        0x405ADE18: [(0x40485E70, "BL"), (0x405AEE14, "BL"), (0x405AEE40, "BL")],
        0x405EFDDC: [],
    }
    for t in targets:
        check(f"direct_callers_{t:#x}", direct[t] == exp_direct[t],
              str([(hex(v), k) for v, k in direct[t]]))
    for t in targets:
        lits = app.literal_refs(t)
        aligned = sum(1 for off in range(0, APP_SIZE - 3, 4) if word_at_off(off) == t)
        unaligned = blob.count(struct.pack("<I", t)) - aligned
        exp_lits = 2 if t == 0x405EFDDC else 0
        exp_unal = 0
        check(f"refs_{t:#x}", len(lits) == exp_lits and aligned == exp_lits and unaligned == exp_unal,
              f"lits={len(lits)} aligned={aligned} unaligned_extra={unaligned}")
    # bounded MOVW/MOVT window census (same Rd, partner within next 4 insns)
    def mov16(w):
        if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3:
            return None
        op = (w >> 20) & 0xF
        if op not in (0x0, 0x4):
            return None
        rd = (w >> 12) & 0xF
        imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        return ("movw" if op == 0x0 else "movt", rd, imm16)

    mov_hits = []
    for off in range(0, APP_SIZE - 3, 4):
        m1 = mov16(word_at_off(off))
        if m1 is None:
            continue
        for k in range(1, 5):
            o2 = off + 4 * k
            if o2 + 4 > APP_SIZE:
                break
            m2 = mov16(word_at_off(o2))
            if m2 is None or m2[1] != m1[1] or m2[0] == m1[0]:
                continue
            if m1[0] == "movw":
                val = m1[2] | (m2[2] << 16)
            else:
                val = m2[2] | (m1[2] << 16)
            if val in targets:
                mov_hits.append((VA0 + off, val))
            break
    check("movw_movt_census", mov_hits == [], f"hits={mov_hits}")
    check("gate_words",
          word_at_va(0x40486B90) == 0xE2504000 and word_at_va(0x40486B94) == 0x0A00000B
          and word_at_va(0x40498F5C) == 0xE3560000 and word_at_va(0x40498F60) == 0x1A000009
          and word_at_va(0x40499058) == 0xE3560000 and word_at_va(0x40499060) == 0x1A00000B
          and word_at_va(0x40485E70) == 0xEB049FE8,
          "subs/beq + cmp/bne gates; worker tail bl 0x405ADE18")
    check("engine_blxreg_site",
          word_at_va(0x405F99F4) == 0xE59F30FC and word_at_va(0x405F9AF8) == 0x405EFDDC
          and word_at_va(0x405F99F8) == 0xE12FFF33,
          "ldr r3,=engine; blx r3 (only engine entry)")

    # ---- Q1: V1/V2/V3 metadata ----------------------------------------
    check("v1_byte", blob[0x9A0] == 0x36 and blob[0x984:0x9A1] == b"FFSD_BRN:KC36D10 v2.0x00.0x06",
          "rev char '6' at APP 0x9A0 / VA 0x400009A0 / container 0x08FE46C0")
    check("v2_v3_lsb_bytes", blob[0x486094] == 0x06 and blob[0x486228] == 0x06
          and blob[0x486095] == 0x20 and blob[0x486229] == 0x00,
          "V2 LSB@0x486094=06 (next byte 0x20); V3 LSB@0x486228=06 (next byte 0x00)")
    check("v1_v2_v3_bands", band_of(0x9A0) is None and band_of(0x486094) == 29 and band_of(0x486228) == 29,
          "V1 unsummed; V2/V3 in thrMboot stage 29 band A [0x3FFE00,0x66C000)")
    s2, a1, a2 = patched_sums([(0x486094, 0)])
    check("v2_stage_delta", s2 == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9671, 0xB757] and (a1, a2) == (0x3828, 0x3F9D),
          f"stage29 0x9677->0x{s2[4]:04x} (-6); c2 0x3fa3->0x{a2:04x}")
    s3, b1, b2 = patched_sums([(0x486228, 0)])
    check("v3_stage_delta", s3 == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9671, 0xB757] and (b1, b2) == (0x3828, 0x3F9D),
          f"stage29 0x9677->0x{s3[4]:04x} (-6); c2 0x3fa3->0x{b2:04x}")
    s23, d1, d2 = patched_sums([(0x486094, 0), (0x486228, 0)])
    sv, e1, e2 = patched_sums([(0x9A0, 0x37), (0x486094, 0), (0x486228, 0)])
    check("v2v3_v123_deltas", s23[4] == 0x966B and sv[4] == 0x966B and (d1, d2) == (0x3828, 0x3F97)
          and (e1, e2) == (0x3829, 0x3F97),
          f"V2+V3 stage29={s23[4]:#06x} c=({d1:#06x},{d2:#06x}); +V1 c1={e1:#06x}")
    def in_any(off, spans):
        return any(a <= off < b for a, b in spans)

    def fresh_word(off):
        w = off & ~3
        return blob[w:w + 4] == bytes(4)

    for nm, off in [("V1", 0x9A0), ("V2", 0x486094), ("V3", 0x486228)]:
        check(f"gate_rules_{nm}",
              not in_any(off, fg.MODEL_BASIS)
              and not in_any(off, [(s, e) for _, s, e in fg.OVERWRITTEN])
              and not fresh_word(off),
              "not MODEL_BASIS/OVERWRITTEN; stock word non-zero (fresh stays empty)")

    # ---- Q2: candidates ------------------------------------------------
    def fwd_draw_sites(site_va, targets_set, window=48):
        hits = []
        for j in range(1, window + 1):
            va = site_va + 4 * j
            off = va - VA0
            if off + 4 > APP_SIZE:
                break
            w = word_at_off(off)
            try:
                t = own_branch_target(w, va)
            except ValueError:
                continue
            if t in targets_set:
                hits.append((va, t))
        return hits

    check("helper_identities",
          word_at_va(0x401FECC4) == 0xE3A00001 and word_at_va(0x401FECC8) == 0xE12FFF1E
          and word_at_va(0x401FECDC) == 0xE3A00001
          and word_at_va(0x405845EC) == 0xE59D7020  # ldr r7,[sp,#0x20] string stack arg
          and word_at_va(0x40584648) == 0xEBF46A9D,  # bl 0x4029F0C4 inside draw helper
          "stubs 0x401FECC4/0x401FECDC = mov r0,#1;bx lr; draw helper reads stack string")
    check("draw_prim_calls",
          own_branch_target(word_at_va(0x40584648), 0x40584648) == 0x4029F0C4
          and own_branch_target(word_at_va(0x405857AC), 0x405857AC) == 0x405845E0
          and own_branch_target(word_at_va(0x40296310), 0x40296310) == 0x4029F0C4,
          "draw helper -> 0x4029F0C4; ERROR! site -> helper; Test123 site -> prim")
    cands = {}
    for nm, off, text, band in [("ERROR", 0xBDBFD3, b"ERROR!", 29), ("TEST123", 0xB30F83, b"Test123", 28)]:
        seg = blob[off:off + len(text) + 1]
        cands[nm] = (off, text)
        check(f"cand_{nm}_bytes", seg == text + b"\x00" and blob[off - 1] == 0
              and b"%" not in text and band_of(off) == band
              and not in_any(off, fg.MODEL_BASIS)
              and not in_any(off, [(s, e) for _, s, e in fg.OVERWRITTEN])
              and not (0xE37C00 <= off < 0xE68880),
              f"off={off:#x} VA={VA0+off:#x} band=stage{band} NUL-term/no-%/exclusions clean")
    err_lits = [x["va"] for x in app.literal_refs(VA0 + 0xBDBFD3)]
    tst_lits = [x["va"] for x in app.literal_refs(VA0 + 0xB30F83)]
    check("cand_ref_sites", err_lits == [0x40585768, 0x40585A18] and tst_lits == [0x402962DC],
          f"ERROR lits={[hex(x) for x in err_lits]} Test123 lits={[hex(x) for x in tst_lits]}")
    check("cand_draw_hits",
          fwd_draw_sites(0x40585768, {0x405845E0})[:1] == [(0x405857AC, 0x405845E0)]
          and fwd_draw_sites(0x402962DC, {0x4029F0C4})[:1] == [(0x40296310, 0x4029F0C4)],
          "ERROR! -> draw helper @+0x44; Test123 -> draw prim @+0x34")
    check("cand_strlen_centering",
          own_branch_target(word_at_va(0x4058577C), 0x4058577C) == 0x40008CAC
          and word_at_va(0x40585784) == 0xE0000095,
          "ERROR! site: bl strlen; mul r0,r5,r0 (x15 char-width centering)")

    # packages: P1 = ERROR! idx3 'O'->'Z'; P2 = P1 + Test123 idx0 'T'->'Z'
    p1 = [(0xBDBFD3 + 3, 0x5A)]
    p2 = p1 + [(0xB30F83, 0x5A)]
    sp1, q1, q2 = patched_sums(p1)
    sp2, r1c, r2c = patched_sums(p2)
    sv1, w1, w2 = patched_sums(p1 + [(0x9A0, 0x37)])
    sv2, x1, x2 = patched_sums(p2 + [(0x9A0, 0x37)])
    check("pkg_p1", sp1 == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9682, 0xB757] and (q1, q2) == (0x3828, 0x3FAE),
          f"stage29 0x9677->0x{sp1[4]:04x} (+0xB); c=({q1:#06x},{q2:#06x})")
    check("pkg_p2", sp2 == [0x8E05, 0xBDE6, 0xCD8F, 0xD356, 0x9682, 0xB757] and (r1c, r2c) == (0x3828, 0x3FB4),
          f"stage28 0xD350->0x{sp2[3]:04x} (+6), stage29=0x{sp2[4]:04x}; c=({r1c:#06x},{r2c:#06x})")
    check("pkg_with_v1", sv1[4] == 0x9682 and (w1, w2) == (0x3829, 0x3FAE)
          and sv2[3] == 0xD356 and sv2[4] == 0x9682 and (x1, x2) == (0x3829, 0x3FB4),
          "V1 adds cksum1 +1 only; stage sums unchanged by V1")
    for nm, off in [("P1byte", 0xBDBFD6), ("P2byte", 0xB30F83)]:
        check(f"pkg_fresh_{nm}", not fresh_word(off) and not in_any(off, fg.MODEL_BASIS)
              and not in_any(off, [(s, e) for _, s, e in fg.OVERWRITTEN]),
              "stock aligned word non-zero; outside MODEL_BASIS/OVERWRITTEN")

    print(f"SUMMARY: {PASS} PASS, {FAIL} FAIL")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
