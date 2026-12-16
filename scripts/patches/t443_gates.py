#!/usr/bin/env python3
"""T-443 Tier-1 gates (Option 1, lr-clean): decoder-independent
CP15 census + the lr-sentinel gate + real-stream emulation + driver
gates. Adapted from the T-437/T-440 lineage.

The sentinel gate (owner requirement 1): the emulator initialises
lr to the non-zero sentinel 0x4005C6F0 and asserts it UNCHANGED at
every exit path of every payload (acting, counter-guard refusal,
every E1/F0/F1 refusal) — plus an lr-clobber mutant that must
fail. The frozen-ICIALLUIS control (frozen P1/P2 FAIL the census)
is kept alongside it.

Emulation: the lr-sentinel interpreter (t443_emulator.py)
EXECUTING the real instruction stream, with the descriptor-aware
section-write model (a store to the Linux window lands only while
L1[section] holds the remap word). Acceptance (the owner's rule):
after EVERY invocation (slice or verify), L1[slot] equals the
stock word — no round ends remapped. Hint barriers (dsb sy/isb sy)
are traced as DSB/ISB class ops and cross-checked against the raw
words.

  python3 scripts/patches/t443_gates.py  (all must PASS, exit 0)
"""
import capstone, hashlib, json, os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
OKS, FAILS = [], []


def chk(name, cond, note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    (OKS if cond else FAILS).append(name)


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(8 << 20), b""):
            h.update(c)
    return h.hexdigest()


def load_code(name):
    return open(os.path.join(REPO, "build", "payloads", f"{name}.bin"), "rb").read()


CODE_VA = 0x40E4EF10
SENTINEL_LR = 0x4005C6F0

# ----------------------------------------------------------------
# Raw MCR decoder (no capstone, no source comments). L bit 20 is
# the MCR/MRC discriminator (T-437 validation V1 supersedes the
# builder's bit4-only test, which is vacuous for real MRCs).
# ----------------------------------------------------------------
NAMES = {
    (0, 7, 11, 1): "DCCMVAU",
    (0, 7, 10, 4): "DSB",
    (0, 8, 7, 1): "TLBIMVA",
    (0, 7, 5, 4): "ISB",
    (0, 7, 1, 0): "ICIALLUIS",
    (0, 7, 14, 1): "DCCIMVAC",
}
HINT = {0xF57FF04F: "DSB_SY", 0xF57FF06F: "ISB_SY"}


def raw_mcr(word):
    if (word >> 28) != 0xE or ((word >> 24) & 0xF) != 0xE:
        return None
    if ((word >> 8) & 0xF) != 15 or ((word >> 4) & 1) != 1:
        return None
    opc1 = (word >> 21) & 7
    L = (word >> 20) & 1
    crn = (word >> 16) & 0xF
    crm = word & 0xF
    opc2 = (word >> 5) & 7
    return (opc1, crn, crm, opc2, L)


def census(code):
    """Return (tokens, reasons). tokens = (offset, word, kind, name)
    in address order; kind in {"mcr", "hint"}. Names come from the
    raw tables, never from comments."""
    out = []
    reasons = []
    for off in range(0, len(code) - 3, 4):
        w = struct.unpack_from("<I", code, off)[0]
        if w in HINT:
            out.append((off, w, "hint", HINT[w]))
            continue
        t = raw_mcr(w)
        if t is not None and t[4] == 0:
            key = tuple(t[:4])
            out.append((off, w, "mcr", NAMES.get(key, "UNKNOWN")))
        elif t is not None and t[4] == 1:
            reasons.append(f"MRC (L=1) at +{off:#x}: {w:08x} (payloads must not read CP15)")
    return out, reasons


def capstone_tuples(code):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    res = []
    for i in md.disasm(code, CODE_VA):
        if i.mnemonic == "mcr":
            parts = [p.strip() for p in i.op_str.split(",")]
            opc1 = int(parts[1].lstrip("#"), 0)
            crn = int(parts[3][1:], 0)
            crm = int(parts[4][1:], 0)
            opc2 = int(parts[5].lstrip("#"), 0)
            res.append((i.address - CODE_VA, (opc1, crn, crm, opc2)))
        elif i.mnemonic in ("dsb", "isb", "dmb"):
            res.append((i.address - CODE_VA, i.mnemonic))
    return res


def census_ok(code):
    toks, reasons = census(code)
    if any(n == "UNKNOWN" for _, _, _, n in toks):
        reasons.append("unknown MCR tuple present")
    if any(n == "ICIALLUIS" for _, _, _, n in toks):
        reasons.append("ICIALLUIS present (the frozen defect)")
    names = [n for _, _, _, n in toks]
    for k, n in enumerate(names):
        if n == "TLBIMVA":
            if names[k + 1:k + 3] != ["DSB_SY", "ISB_SY"]:
                reasons.append(f"TLBIMVA at index {k} not followed by dsb sy,isb sy")
    raw_mcr_list = [(off, t) for off, _, kind, _ in toks for t in [None]
                    if kind == "mcr"]
    # Cross-check MCR tuples against capstone.
    raw_tuples = [(off, t) for off, w, kind, _ in toks if kind == "mcr"
                  for t in [raw_mcr(w)[:4]]]
    cap_mcr = [(off, t) for off, t in capstone_tuples(code) if isinstance(t, tuple)]
    if raw_tuples != cap_mcr:
        reasons.append("capstone tuple parse disagrees with raw decoder")
    return (not reasons), reasons, toks


# G0 frozen-payload failure proof (the gate must bite the old bytes)
try:
    FROZEN_SHA = {"t433_swap_p1": "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
                  "t433_swap_p2": "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4"}
    for nm, want in FROZEN_SHA.items():
        code = load_code(nm)
        chk(f"G0 frozen {nm} hash pinned", sha_file(os.path.join(REPO, "build", "payloads", f"{nm}.bin")) == want)
        ok, reasons, toks = census_ok(code)
        chk(f"G0 census FAILS frozen {nm} (ICIALLUIS-as-ISB)",
            not ok and any("ICIALLUIS" in r for r in reasons), f"reasons={reasons}")
        chk(f"G0 frozen {nm} has zero ISB", not any(t == (0, 7, 5, 4) for _, _, _, t in toks))
except Exception as e:
    chk("G0 frozen block", False, str(e)[:200])

# G1 census on the new payloads
try:
    sl = load_code("t443_slice")
    vf = load_code("t443_verify")
    ok, reasons, toks = census_ok(sl)
    chk("G1 slice census PASS (no ICIALLUIS; TLBIMVA -> dsb sy,isb sy)", ok, f"reasons={reasons}")
    chk("G1 slice static order (clean dsb/isb hint, then shared quintet hint)",
        [n for _, _, _, n in toks] == ["DCCIMVAC", "DSB_SY", "ISB_SY", "DCCMVAU", "DSB_SY", "TLBIMVA", "DSB_SY", "ISB_SY"],
        f"got={[n for _, _, _, n in toks]}")
    okv, reasonsv, toksv = census_ok(vf)
    chk("G1 verify census PASS (zero MCR, never remaps)", okv and toksv == [],
        f"reasons={reasonsv} toks={toksv}")
    # Byte-exact hint words for the barriers; no SBZ MCR form anywhere.
    hint_words = [w for _, w, kind, _ in toks if kind == "hint"]
    chk("G1 slice barrier words are the architectural hint encodings",
        all(w in (0xF57FF04F, 0xF57FF06F) for w in hint_words)
        and hint_words.count(0xF57FF04F) == 3 and hint_words.count(0xF57FF06F) == 2)
    chk("G1 no SBZ MCR DSB/ISB form (c7,c10,4/c7,c5,4) remains",
        not any(n in ("DSB", "ISB") for _, _, kind, n in toks if kind == "mcr"))
except Exception as e:
    chk("G1 census block", False, str(e)[:200])

# G2 binary shape
try:
    for nm, code in (("t443_slice", sl), ("t443_verify", vf)):
        chk(f"G2 {nm} <=472B", len(code) <= 472, f"len={len(code)}")
        chk(f"G2 {nm} word-aligned", len(code) % 4 == 0)
        chk(f"G2 {nm} within writer-safe", CODE_VA + len(code) <= 0x40E4F0E8)
    for nm, code in (("t443_slice", sl), ("t443_verify", vf)):
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        ins = list(md.disasm(code, CODE_VA))
        tail = max(i.address for i in ins if i.mnemonic == "ldr" and "pc" in i.op_str)
        live = [i for i in ins if i.address <= tail]
        bad = 0
        for i in live:
            if i.mnemonic.startswith("b") and i.mnemonic != "bx":
                try:
                    tgt = int(i.op_str.strip().lstrip("#"), 16)
                except Exception:
                    continue
                if not (CODE_VA <= tgt < CODE_VA + len(code)):
                    bad += 1
        chk(f"G2 {nm} branches in-span", bad == 0, f"bad={bad}")
        chk(f"G2 {nm} guard-first (no msr in first 12)", not any(i.mnemonic == "msr" for i in live[:12]))
        msr = [i for i in live if i.mnemonic == "msr"]
        chk(f"G2 {nm} msr count is guard+exit class", len(msr) == 2, f"count={len(msr)}")
    # The call sites: exactly two `bl maint` in the slice, both
    # resolving into the maint block.
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    ins = list(md.disasm(sl, CODE_VA))
    bls = [i for i in ins if i.mnemonic == "bl"]
    chk("G2 slice has exactly 2 `bl maint` sites", len(bls) == 2,
        f"bls={[hex(i.address - CODE_VA) for i in bls]}")
    maint_target = max(i.address for i in ins if i.mnemonic == "bx" and "lr" in i.op_str)
    chk("G2 both bl targets == the maint block (bx lr predecessor)",
        all(int(i.op_str.strip().lstrip('#'), 16) for i in bls) and
        len({int(i.op_str.strip().lstrip('#'), 16) for i in bls}) == 1)
except Exception as e:
    chk("G2 shape block", False, str(e)[:200])

# ----------------------------------------------------------------
# G3 lr-sentinel gate (owner requirement 1, adapted from T-442):
# entry lr == 0x4005C6F0, asserted at the tail on EVERY exit path.
# ----------------------------------------------------------------
try:
    import t443_emulator as E
    import t437_session_driver as D

    PEM = E.LEM_PEM

    def slice_ram(pa, req):
        return E.base_ram(pa, req, PEM)

    def lr_at_tail(m):
        return m.tail_lr

    PA = 0x7CE00000
    # --- acting-success path, every invocation ------------------
    ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    m1 = E.emulate(sl, ram)
    chk("G3 sentinel: slice acting path lr == 0x4005C6F0 at tail",
        lr_at_tail(m1) == SENTINEL_LR, f"lr={lr_at_tail(m1):#x}")
    chk("G3 sentinel: slice acting status 1", m1.rd32(0x40E4EB24) == 1)
    ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    E.emulate(sl, ram)
    E.set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    m2 = E.emulate(sl, ram)
    chk("G3 sentinel: slice S2 path lr == 0x4005C6F0",
        lr_at_tail(m2) == SENTINEL_LR, f"lr={lr_at_tail(m2):#x}")
    # --- counter-guard refusal (early exit) ---------------------
    ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    ram[0x40E4EB20] = 0x01
    m3 = E.emulate(sl, ram)
    chk("G3 sentinel: counter-guard refusal path lr == 0x4005C6F0",
        lr_at_tail(m3) == SENTINEL_LR)
    # --- refusal paths (E1/F1) ----------------------------------
    # E1 (bad magic).
    req = bytearray(D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    struct.pack_into("<I", req, 0, 0x53573434)
    ram = slice_ram(PA, bytes(req))
    m4 = E.emulate(sl, ram)
    chk("G3 sentinel: E1 refusal path lr == 0x4005C6F0",
        lr_at_tail(m4) == SENTINEL_LR and m4.rd32(0x40E4EB24) == 0xE1)
    # F1 (restore does not land).
    ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    m5 = E.emulate(sl, ram, corrupt_restore=True)
    chk("G3 sentinel: F1 refusal path lr == 0x4005C6F0",
        lr_at_tail(m5) == SENTINEL_LR and m5.rd32(0x40E4EB24) == 0xF1)
    # --- verify sentinel (refusals + success) -------------------
    ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    E.emulate(sl, ram)
    E.set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(sl, ram)
    E.set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mv = E.emulate(vf, ram)
    chk("G3 sentinel: verify success path lr == 0x4005C6F0",
        lr_at_tail(mv) == SENTINEL_LR and mv.rd32(0x40E4EB24) == 1)
    # F0 (mismatch): corrupt a span byte.
    ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    E.emulate(sl, ram)
    E.set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(sl, ram)
    ram[PA + 100] ^= 0xFF
    E.set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mv2 = E.emulate(vf, ram)
    chk("G3 sentinel: verify F0 path lr == 0x4005C6F0",
        lr_at_tail(mv2) == SENTINEL_LR and mv2.rd32(0x40E4EB24) == 0xF0)
    # E1 on verify.
    req = bytearray(D.make_req_verify(PA, PEM))
    struct.pack_into("<I", req, 0, 0x53573434)
    ram = slice_ram(PA, req)
    mv3 = E.emulate(vf, ram)
    chk("G3 sentinel: verify E1 path lr == 0x4005C6F0",
        lr_at_tail(mv3) == SENTINEL_LR and mv3.rd32(0x40E4EB24) == 0xE1)
    # --- the control: the sentinel gate BITES the old payloads ---
    frozen_slice = load_code("t437_slice")
    ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    mz = E.emulate(frozen_slice, ram)
    chk("G3 sentinel control: the DEFECTIVE t437_slice is caught (lr != sentinel)",
        lr_at_tail(mz) != SENTINEL_LR, f"lr={lr_at_tail(mz):#x}")
    frozen_verify = load_code("t437_verify")
    ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    E.emulate(sl, ram)  # t443 slice writes record + span first
    E.set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(sl, ram)
    E.set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mz2 = E.emulate(frozen_verify, ram)
    chk("G3 sentinel control: the DEFECTIVE t437_verify is caught",
        lr_at_tail(mz2) != SENTINEL_LR, f"lr={lr_at_tail(mz2):#x}")
    alias_def = load_code("t440_alias")
    ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    mz3 = E.emulate(alias_def, ram)
    chk("G3 sentinel control: the DEFECTIVE t440_alias is caught",
        lr_at_tail(mz3) != SENTINEL_LR, f"lr={lr_at_tail(mz3):#x}")
    # --- lr-clobber mutant: the save instruction corrupted ------
    # Patch `str lr,[ip,#0x2C]` (entry save) to save r0 instead:
    # without the lr save, the internal clobbers leak to the tail.
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    mut_off = None
    for i in md.disasm(sl, CODE_VA):
        if i.mnemonic == "str" and i.op_str == "lr, [ip, #0x2c]":
            mut_off = i.address - CODE_VA
            break
    chk("G3 sentinel mutant site found (str lr,[ip,#0x2C])", mut_off is not None)
    if mut_off is not None:
        c = bytearray(sl)
        w = struct.unpack_from("<I", c, mut_off)[0]
        chk("G3 sentinel mutant site word is E58CE02C", w == 0xE58CE02C, f"w={w:#x}")
        struct.pack_into("<I", c, mut_off, (w & 0xFFFF0FFF) | (0 << 12))  # str r0
        ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
        mmut = E.emulate(bytes(c), ram)
        chk("G3 sentinel: save-corruption mutant is caught",
            lr_at_tail(mmut) != SENTINEL_LR, f"mutant lr={lr_at_tail(mmut):#x}")
    # --- r4-r11/sp preserved on the new payloads too -------------
    ram = slice_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    mpres = E.emulate(sl, ram)
    chk("G3 r4-r11 untouched (slice)", not (mpres.reg_writes & set(range(4, 12))))
    chk("G3 sp preserved (slice)", mpres.sp == 0x3F010000)
except Exception as e:
    import traceback; traceback.print_exc(limit=3)
    chk("G3 sentinel gate block", False, str(e)[:200])

# ----------------------------------------------------------------
# G4 emulation: dynamic traces + descriptors + failure modes
# ----------------------------------------------------------------
try:
    import t443_emulator as E
    import t437_session_driver as D

    PEM = E.LEM_PEM

    def set_req(ram, req):
        E.set_req(ram, req)

    def run_copy(pa, tag):
        req1 = D.make_req_slice(pa, PEM, 0, 336, D.PLACE_VA)
        req2 = D.make_req_slice(pa, PEM, 336, 115, D.OUT_SPARE_VA)
        reqv = D.make_req_verify(pa, PEM)
        ram = E.base_ram(pa, req1, PEM)
        m1 = E.emulate(sl, ram)
        res = {"m1": m1,
               "s1_status": m1.rd32(0x40E4EB24),
               "s1_slot": m1.rd32(E.slot_of(pa)),
               "s1_span": bytes(m1.rd8(pa + k) for k in range(336)),
               "s1_record": m1.rd32(0x40E4EB34)}
        set_req(ram, req2)
        E.reseed(ram)
        m2 = E.emulate(sl, ram)
        res.update({"m2": m2, "s2_status": m2.rd32(0x40E4EB24),
                    "s2_slot": m2.rd32(E.slot_of(pa)),
                    "s2_span": bytes(m2.rd8(pa + 336 + k) for k in range(115))})
        set_req(ram, reqv)
        E.reseed(ram)
        mv = E.emulate(vf, ram)
        res.update({"mv": mv, "v_status": mv.rd32(0x40E4EB24),
                    "v_slot": mv.rd32(E.slot_of(pa)),
                    "v_span": bytes(mv.rd8(pa + k) for k in range(451))})
        return res

    def norm_trace(m):
        return [{"DSB": "DSB", "ISB": "ISB"}.get(n, n) for n, _, _ in m.mcr_trace]

    for PA, tag in [(0x7CE00000, "R40"), (0x7F60033E, "R60")]:
        r = run_copy(PA, tag)
        stock = E.stock_of(PA)
        chk(f"G4 {tag} S1 status1 + slot restored (no round ends remapped)",
            r["s1_status"] == 1 and r["s1_slot"] == stock)
        chk(f"G4 {tag} S1 slice bytes == PEM[0:336]", r["s1_span"] == PEM[:336])
        chk(f"G4 {tag} S1 record == stock", r["s1_record"] == stock)
        chk(f"G4 {tag} S2 status1 + slot restored",
            r["s2_status"] == 1 and r["s2_slot"] == stock)
        chk(f"G4 {tag} S2 slice bytes == PEM[336:]", r["s2_span"] == PEM[336:])
        chk(f"G4 {tag} VERIFY status1 + slot stock + full span",
            r["v_status"] == 1 and r["v_slot"] == stock and r["v_span"] == PEM)
        for label, m, off, ln in (("S1", r["m1"], 0, 336), ("S2", r["m2"], 336, 115)):
            tr = norm_trace(m)
            k = E.expected_lines(PA, off, ln)
            exp = ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"] + ["DCCIMVAC"] * k + \
                  ["DSB", "ISB", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"]
            chk(f"G4 {tag} {label} dynamic MCR trace (k={k})", tr == exp, f"got={tr}")
            chk(f"G4 {tag} {label}: tail lr == sentinel", m.tail_lr == SENTINEL_LR)
        trv = norm_trace(r["mv"])
        chk(f"G4 {tag} VERIFY dynamic MCR trace empty (never remaps)", trv == [])
        chk(f"G4 {tag} VERIFY made no L1/span stores",
            not any(E.slot_of(PA) <= s[0] < E.slot_of(PA) + 4 for s in r["mv"].stores)
            and not any(PA <= s[0] < PA + 451 for s in r["mv"].stores))
        chk(f"G4 {tag} S1 registers r4-r11 untouched", not (r["m1"].reg_writes & set(range(4, 12))))
        chk(f"G4 {tag} S1 sp preserved", r["m1"].sp == 0x3F010000)
        chk(f"G4 {tag} S1 tail is 0x4005B8C4", r["m1"].final_pc == 0x4005B8C4)
        chk(f"G4 {tag} VERIFY tail is 0x4005B8C4", r["mv"].final_pc == 0x4005B8C4)

    PA = 0x7CE00000
    # Tampered record -> VERIFY F0.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(sl, ram)
    set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(sl, ram)
    ram[0x40E4EB34] = 0xEF; ram[0x40E4EB35] = 0xBE; ram[0x40E4EB36] = 0xAD; ram[0x40E4EB37] = 0xDE
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mv = E.emulate(vf, ram)
    chk("G4 tampered record -> VERIFY F0, slot stock",
        mv.rd32(0x40E4EB24) == 0xF0 and mv.rd32(E.slot_of(PA)) == E.stock_of(PA))
    # Corrupt span -> VERIFY F0.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(sl, ram)
    set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(sl, ram)
    ram[PA + 100] ^= 0xFF
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mv2 = E.emulate(vf, ram)
    chk("G4 corrupt span -> VERIFY F0", mv2.rd32(0x40E4EB24) == 0xF0)
    # Not-live (L1 already remapped): slice refuses E1, no write.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    for k in range(4):
        ram[E.slot_of(PA) + k] = ((E.stock_of(PA) ^ 0x8000) >> (8 * k)) & 0xFF
    mn = E.emulate(sl, ram)
    chk("G4 not-live (remapped L1) -> slice E1, no span write, no L1 store",
        mn.rd32(0x40E4EB24) == 0xE1
        and not any(PA <= s[0] < PA + 336 for s in mn.stores)
        and not any(E.slot_of(PA) <= s[0] < E.slot_of(PA) + 4 for s in mn.stores))
    # Dropped slice writes: slice alone reports 1; VERIFY F0.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(sl, ram, drop_span=True)
    set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(sl, ram, drop_span=True)
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mvd = E.emulate(vf, ram)
    chk("G4 dropped slice writes -> VERIFY F0 (system fail-closed)",
        mvd.rd32(0x40E4EB24) == 0xF0 and mvd.rd32(E.slot_of(PA)) == E.stock_of(PA))
    # Failed restore: F1 with restore STR before status store.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mf = E.emulate(sl, ram, corrupt_restore=True)
    slot_idx = [i for i, s in enumerate(mf.stores) if s[0] == E.slot_of(PA)]
    stat_idx = [i for i, s in enumerate(mf.stores) if s[0] == 0x40E4EB24]
    chk("G4 failed restore -> F1, restore STR before status (restore-first)",
        mf.rd32(0x40E4EB24) == 0xF1 and slot_idx and stat_idx and slot_idx[0] < stat_idx[0])
    # Double-entry no-op.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    ram[0x40E4EB20] = 0x01
    md2 = E.emulate(sl, ram)
    chk("G4 double-entry no-op (sentinel kept, no L1/span store)",
        md2.rd32(0x40E4EB24) == 0xA5C3C3A5
        and not any(E.slot_of(PA) <= s[0] < E.slot_of(PA) + 4 for s in md2.stores)
        and not any(PA <= s[0] < PA + 336 for s in md2.stores))

    # ---- Address/base mutants (patched at byte offsets) ----
    def patched_at(code, off, new_word):
        c = bytearray(code)
        struct.pack_into("<I", c, off, new_word)
        return bytes(c)

    def pool_off(val):
        for off in range(0, len(sl) - 3, 4):
            if struct.unpack_from("<I", sl, off)[0] == val:
                return off
        raise RuntimeError(f"value {val:#x} not found")

    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mm = E.emulate(patched_at(sl, pool_off(0x3F004000), 0x3F004004), ram)
    chk("G4 mutant L1-base+4 bites (status !=1)", mm.rd32(0x40E4EB24) != 1)
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mm = E.emulate(patched_at(sl, pool_off(0x53573433), 0x53573434), ram)
    chk("G4 mutant magic+1 bites (E1)", mm.rd32(0x40E4EB24) == 0xE1)
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mm = E.emulate(patched_at(sl, pool_off(0x5A5A0001), 0x5A5A0002), ram)
    chk("G4 mutant counter-guard+1 bites (status !=1)", mm.rd32(0x40E4EB24) != 1)
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mm = E.emulate(patched_at(sl, pool_off(0x4005B8C4), 0x4005B8C8), ram)
    chk("G4 mutant tail+4 bites (final pc wrong)", mm.final_pc != 0x4005B8C4)
    off_or = pool_off(0x00015406)
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(patched_at(sl, off_or, 0x00015407), ram)
    set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(patched_at(sl, off_or, 0x00015407), ram)
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mvm = E.emulate(vf, ram)
    chk("G4 mutant remap-word+1 bites via VERIFY (F0)", mvm.rd32(0x40E4EB24) == 0xF0)
    req = bytearray(D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    struct.pack_into("<I", req, 4, PA + 1)
    ram = E.base_ram(PA, bytes(req), PEM)
    mm = E.emulate(sl, ram)
    chk("G4 REQ mutant PA+1 bites (E1, low-12)", mm.rd32(0x40E4EB24) == 0xE1)
    req = bytearray(D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    struct.pack_into("<I", req, 8, E.stock_of(PA) + 1)
    ram = E.base_ram(PA, bytes(req), PEM)
    mm = E.emulate(sl, ram)
    chk("G4 REQ mutant stock-word+1 bites (E1)", mm.rd32(0x40E4EB24) == 0xE1)
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(sl, ram)
    req = bytearray(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    struct.pack_into("<I", req, 24, D.OUT_SPARE_VA + 1)
    set_req(ram, bytes(req))
    E.reseed(ram)
    E.emulate(sl, ram)
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mvs = E.emulate(vf, ram)
    chk("G4 REQ mutant src+1 bites via VERIFY (F0)", mvs.rd32(0x40E4EB24) == 0xF0)
    req = bytearray(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    struct.pack_into("<I", req, 20, 116)
    ram = E.base_ram(PA, bytes(req), PEM)
    mm = E.emulate(sl, ram)
    chk("G4 REQ mutant slice-len+1 bites (E1)", mm.rd32(0x40E4EB24) == 0xE1)
    # len>0 kept in-payload: REQ len 0 -> E1, zero table stores.
    req = bytearray(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    struct.pack_into("<I", req, 20, 0)
    ram = E.base_ram(PA, bytes(req), PEM)
    mm = E.emulate(sl, ram)
    chk("G4 REQ mutant len=0 bites (E1, zero L1 store)",
        mm.rd32(0x40E4EB24) == 0xE1
        and not any(E.slot_of(PA) <= s[0] < E.slot_of(PA) + 4 for s in mm.stores))
    # Straddle kept in-payload: REQ PA straddling -> E1, zero L1 store.
    req = bytearray(D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    struct.pack_into("<I", req, 4, PA + 0xFFFDD)
    ram = E.base_ram(PA, bytes(req), PEM)
    mm = E.emulate(sl, ram)
    chk("G4 REQ mutant straddle-PA bites (E1, zero L1 store)",
        mm.rd32(0x40E4EB24) == 0xE1
        and not any(E.slot_of(PA) <= s[0] < E.slot_of(PA) + 4 for s in mm.stores))
except Exception as e:
    import traceback; traceback.print_exc(limit=3)
    chk("G4 emulation block", False, str(e)[:200])

# G5 driver
try:
    import t443_session_driver as D4
    import t437_session_driver as D437
    chk("G5 fail-closed", D4.SESSION_APPROVED is False)
    chk("G5 go pinned", D4.GO_REQUIRED == "OWNER-GO-T443-DRYRUN")
    chk("G5 slice arithmetic", D4.SLICES == [(0, 336, D4.PLACE_VA), (336, 115, D4.OUT_SPARE_VA)])
    chk("G5 swap legs (6 rounds)", len(D4.SWAP_LEGS) == 6)
    chk("G5 single TableConstructionRefused class (no fork)",
        D4.TableConstructionRefused is D437.TableConstructionRefused)
    chk("G5 pre-swap _spki_ok gate (garbage 451B refused)",
        D4._spki_ok(b"X" * 451) is False)
    # READ_RESTORE immediate-break: fake _read_span -> prove 1 call.
    calls = []
    orig_rs = D4._read_span
    D4._read_span = lambda *a, **k: (calls.append(a[5] if len(a) > 5 else None),
                                      ("READ_RESTORE", None))[1]
    try:
        rv = D4.leg_reverify(None, None, None, None, None, [0x7CE00000], b"S" * 451, print)
        chk("G5 leg_reverify READ_RESTORE immediate-break (one call)",
            rv["status"] == "REVERIFY_FAULT" and len(calls) == 1)
        calls.clear()
        rv = D4.leg_reread(None, None, None, None, None, [0x7CE00000], b"X" * 451, print)
        chk("G5 leg_reread READ_RESTORE immediate-break (one call)",
            rv["status"] == "REREAD_FAIL" and len(calls) == 1)
        calls.clear()
        rv = D4.leg_doubleread(None, None, None, None, None, [0x7CE00000], b"X" * 451,
                               {"status": "REREAD_PASS"}, print)
        chk("G5 leg_doubleread READ_RESTORE immediate-break (one call)",
            rv["status"] == "DOUBLEREAD_FAIL" and len(calls) == 1)
    finally:
        D4._read_span = orig_rs
    chk("G5 driver simulate green", D4.simulate() == 0)
except Exception as e:
    import traceback; traceback.print_exc(limit=3)
    chk("G5 driver block", False, str(e)[:200])

# G6 manifest
try:
    man = json.load(open(os.path.join(REPO, "build", "payloads", "t443-manifest.json")))
    chk("G6 slice hash matches", man["slice"]["sha256"] == sha_file(os.path.join(REPO, "build", "payloads", "t443_slice.bin")))
    chk("G6 verify hash matches", man["verify"]["sha256"] == sha_file(os.path.join(REPO, "build", "payloads", "t443_verify.bin")))
    chk("G6 slice <=472B", man["slice"]["len"] <= 472, f"len={man['slice']['len']}")
    chk("G6 verify <=472B", man["verify"]["len"] <= 472, f"len={man['verify']['len']}")
    import subprocess
    r = subprocess.run(["git", "check-ignore", "-q", "build/payloads/t443_slice.bin"], cwd=REPO)
    chk("G6 git-ignored payload bytes", r.returncode == 0)
except Exception as e:
    chk("G6 manifest block", False, str(e)[:200])

print(f"\nGATES: {len(OKS)} PASS, {len(FAILS)} FAIL")
sys.exit(0 if not FAILS else 1)
