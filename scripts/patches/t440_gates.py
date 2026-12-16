#!/usr/bin/env python3
"""T-440 Tier-1 gates (alias route): decoder-independent CP15 census,
decode-level no-STR-to-live-slot gate (requirement 3, layer i),
alias-translating emulation (requirement 3, layer ii), driver gates
and manifest pinning.

The census decodes every MCR word from the raw ARMv7 fields using the
L bit (bit 20) as the MCR/MRC discriminator (the T-437 builder's
bit4-only test is NOT used) and cross-checks the tuple against
capstone's parse. It MUST FAIL the frozen T-433 P1/P2
(ICIALLUIS (0,7,1,0) where the contract demands ISB) and MUST PASS
the alias payload + the reused verify payload.

Emulation: the alias-translating interpreter (t440_emulator.py)
EXECUTING the real instruction stream. Acceptance per the owner's
rule: after EVERY invocation (alias slices or verify), BOTH
L1[0x200] is zero (installed by no round) AND L1[live] equals the
stock word. Requirement 3 is enforced at three layers: (i) this
gate's static STR census (no STR targets a live slot address), (ii)
the emulation's store trace (live slots unchanged across every
invocation), (iii) the driver's per-round read-only invariant
(t440_session_driver's post-round live-slot read).

  python3 scripts/patches/t440_gates.py  (all must PASS, exit 0)
"""
import capstone, hashlib, json, os, re, struct, sys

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
SLOT_A_VA = 0x3F004800
ALIAS_BASE_UVA = 0x20000000
ALIAS_END_VA = 0x20100000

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
    out = []
    reasons = []
    for off in range(0, len(code) - 3, 4):
        w = struct.unpack_from("<I", code, off)[0]
        t = raw_mcr(w)
        if t is not None and t[4] == 0:
            key = tuple(t[:4])
            out.append((off, w, key, NAMES.get(key, "UNKNOWN")))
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
    return res


def census_ok(code):
    mcr, reasons = census(code)
    if any(n == "UNKNOWN" for _, _, _, n in mcr):
        reasons.append("unknown MCR tuple present")
    if any(n == "ICIALLUIS" for _, _, _, n in mcr):
        reasons.append("ICIALLUIS present (the frozen defect)")
    names = [n for _, _, _, n in mcr]
    for k, n in enumerate(names):
        if n == "TLBIMVA":
            if names[k + 1:k + 3] != ["DSB", "ISB"]:
                reasons.append(f"TLBIMVA at index {k} not followed by DSB,ISB")
    raw_list = [(off, t) for off, _, t, _ in mcr]
    if raw_list != capstone_tuples(code):
        reasons.append("capstone tuple parse disagrees with raw decoder")
    return (not reasons), reasons, mcr


# G0 frozen-payload failure proof (the gate must bite the old bytes)
try:
    FROZEN_SHA = {"t433_swap_p1": "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
                  "t433_swap_p2": "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4"}
    for nm, want in FROZEN_SHA.items():
        code = load_code(nm)
        chk(f"G0 frozen {nm} hash pinned", sha_file(os.path.join(REPO, "build", "payloads", f"{nm}.bin")) == want)
        ok, reasons, mcr = census_ok(code)
        chk(f"G0 census FAILS frozen {nm} (ICIALLUIS-as-ISB)",
            not ok and any("ICIALLUIS" in r for r in reasons), f"reasons={reasons}")
        chk(f"G0 frozen {nm} has zero ISB", not any(t == (0, 7, 5, 4) for _, _, t, _ in mcr))
except Exception as e:
    chk("G0 frozen block", False, str(e)[:200])

# G1 census on the alias + verify payloads
try:
    al = load_code("t440_alias")
    vf = load_code("t437_verify")
    ok, reasons, mcr = census_ok(al)
    chk("G1 alias census PASS (no ICIALLUIS, ISB after TLBIMVA)", ok, f"reasons={reasons}")
    chk("G1 alias static MCR order (clean DSB/ISB, then shared quintet ISB)",
        [n for _, _, _, n in mcr] == ["DCCIMVAC", "DSB", "ISB", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"],
        f"got={[n for _, _, _, n in mcr]}")
    okv, reasonsv, mcrv = census_ok(vf)
    chk("G1 verify census PASS (zero MCR, never remaps)", okv and mcrv == [],
        f"reasons={reasonsv} mcr={mcrv}")
except Exception as e:
    chk("G1 census block", False, str(e)[:200])

# ----------------------------------------------------------------
# Requirement 3, layer (i): decode-level STR census.
# Every STR/STRB in the alias code is classified by capstone +
# dataflow of its base register; assert no store targets a live
# slot's address. The only table stores are the two alias-slot
# stores (install + clear).
# ----------------------------------------------------------------
try:
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    insns = list(md.disasm(al, CODE_VA))
    by_addr = {i.address: i for i in insns}
    tail = max((i.address for i in insns if i.mnemonic == "ldr" and "pc" in i.op_str),
               default=None)
    chk("G0b tail-call present", tail is not None)
    live = [i for i in insns if i.address <= (tail or 0)]
    strs = [i for i in live if i.mnemonic in ("str", "strb")]
    # Classify by base operand text.
    OUT_RE = re.compile(r"\[ip(, #.*)?\]$", re.S)
    TABLE_RE = re.compile(r"\[r3\]$", re.S)
    # r3 is loaded from the SLOT literal (pool) at the gate and
    # reloaded at the clear; both are the alias slot. Verify by
    # checking the literal word at the pool EA of each `ldr r3`
    # instruction feeding a table store.
    def pool_word_at(insn):
        # ldr rN, [pc, #imm]: EA = VA+8+imm
        m = re.search(r"#(0x[0-9a-f]+)", insn.op_str)
        if not m or "[pc" not in insn.op_str:
            return None
        imm = int(m.group(1), 16)
        ea = insn.address + 8 + imm
        off = ea - CODE_VA
        if 0 <= off and off + 4 <= len(al):
            return struct.unpack_from("<I", al, off)[0]
        return None

    def reg_loaded_from_pool(reg):
        # most recent `ldr r3, [pc, ...]` before the store, whose
        # pool word is examined by the caller via pool_word_at
        return None

    # Find all ldr r3 literal-loads (alias slot address loads).
    slot_loads = []
    for i in live:
        if i.mnemonic == "ldr" and re.match(r"r3, \[pc", i.op_str):
            pw = pool_word_at(i)
            slot_loads.append((i.address, pw))
    chk("G0b alias slot literal 0x3F004800 loaded (pool word)", SLOT_A_VA in [pw for _, pw in slot_loads],
        f"slot_loads={[(hex(a), hex(p or 0)) for a, p in slot_loads]}")
    alias_stores = []
    unclassified = []
    for i in strs:
        op = i.op_str
        if OUT_RE.search(op):
            continue  # OUT-window store (status/record/cpsr/save args/stub scratch)
        if TABLE_RE.search(op):
            alias_stores.append(i)
            continue
        # strb dst (alias VA): strb lr, [r1], #1
        if i.mnemonic == "strb" and op.startswith("lr, [r1"):
            continue
        unclassified.append((i.address - CODE_VA, f"{i.mnemonic} {op}"))
    chk("G0b every STR/STRB classified (OUT / alias slot / alias-VA strb)", unclassified == [],
        f"unclassified={unclassified}")
    chk("G0b exactly two table stores (install + clear, both str r1,[r3])",
        len(alias_stores) == 2 and
        all(s.op_str == "r1, [r3]" for s in alias_stores),
        f"alias_stores={[hex(s.address - CODE_VA) for s in alias_stores]}")
    for s in alias_stores:
        prior = [a for a, pw in slot_loads if a < s.address and pw == SLOT_A_VA]
        chk(f"G0b table store @+{s.address - CODE_VA:#x} is fed by the alias-slot load",
            len(prior) >= 1)
    # The live-slot value is used only for READS: the store-base set
    # must never contain r2 (the live slot word's load register).
    chk("G0b no STR with [r2] base (live slot value is read-only)",
        not any(i.op_str.endswith("[r2]") for i in strs))
except Exception as e:
    import traceback; traceback.print_exc(limit=3)
    chk("G0b no-live-slot decode gate", False, str(e)[:200])

# G2 binary shape
try:
    for nm, code in (("t440_alias", al), ("t437_verify", vf)):
        chk(f"G2 {nm} <=472B", len(code) <= 472, f"len={len(code)}")
        chk(f"G2 {nm} word-aligned", len(code) % 4 == 0)
        chk(f"G2 {nm} within writer-safe", CODE_VA + len(code) <= 0x40E4F0E8)
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    ins = list(md.disasm(al, CODE_VA))
    tail = max(i.address for i in ins if i.mnemonic == "ldr" and "pc" in i.op_str)
    live = [i for i in ins if i.address <= tail]
    bad = 0
    for i in live:
        if i.mnemonic.startswith("b") and i.mnemonic != "bx":
            try:
                tgt = int(i.op_str.strip().lstrip("#"), 16)
            except Exception:
                continue
            if not (CODE_VA <= tgt < CODE_VA + len(al)):
                bad += 1
    chk("G2 t440_alias branches in-span", bad == 0, f"bad={bad}")
    chk("G2 t440_alias zero BL", not any(i.mnemonic == "bl" for i in live))
    chk("G2 t440_alias guard-first (no msr in first 12)", not any(i.mnemonic == "msr" for i in live[:12]))
    msr = [i for i in live if i.mnemonic == "msr"]
    chk("G2 t440_alias msr count is guard+exit class", len(msr) == 2, f"count={len(msr)}")
    # The alias consts exist as decoded fields: slot literal + mov imm.
    chk("G2 t440_alias AS mov-imm present (0x20000000 twice or more)",
        sum(1 for i in live if i.mnemonic == "mov" and i.op_str == "r2, #0x20000000") >= 2)
except Exception as e:
    chk("G2 shape block", False, str(e)[:200])

# ----------------------------------------------------------------
# G3 emulation (alias-translating interpreter, t440_emulator)
# ----------------------------------------------------------------
try:
    import t440_emulator as E
    import t437_session_driver as D

    PEM = E.LEM_PEM
    ALIAS_SHA = sha_file(os.path.join(REPO, "build", "payloads", "t440_alias.bin"))
    VERIFY_SHA = sha_file(os.path.join(REPO, "build", "payloads", "t437_verify.bin"))
    chk("G3 alias payload pin (sha256)", ALIAS_SHA == "e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249",
        ALIAS_SHA)
    chk("G3 verify payload unchanged (reused)", VERIFY_SHA == "1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda", VERIFY_SHA)

    def set_req(ram, req):
        E.set_req(ram, req)

    def run_copy(pa, tag):
        req1 = D.make_req_slice(pa, PEM, 0, 336, D.PLACE_VA)
        req2 = D.make_req_slice(pa, PEM, 336, 115, D.OUT_SPARE_VA)
        reqv = D.make_req_verify(pa, PEM)
        ram = E.base_ram(pa, req1, PEM)
        m1 = E.emulate(al_is_alias := al, ram)
        res = {"m1": m1,
               "s1_status": m1.rd32(0x40E4EB24),
               "s1_alias": m1.rd32(SLOT_A_VA),
               "s1_slot": m1.rd32(E.slot_of(pa)),
               "s1_span": bytes(m1.rd8(pa + k) for k in range(336)),
               "s1_record": m1.rd32(0x40E4EB34)}
        set_req(ram, req2)
        E.reseed(ram)
        m2 = E.emulate(al, ram)
        res.update({"m2": m2, "s2_status": m2.rd32(0x40E4EB24),
                    "s2_alias": m2.rd32(SLOT_A_VA),
                    "s2_slot": m2.rd32(E.slot_of(pa)),
                    "s2_span": bytes(m2.rd8(pa + 336 + k) for k in range(115))})
        set_req(ram, reqv)
        E.reseed(ram)
        mv = E.emulate(vf, ram)
        res.update({"mv": mv, "v_status": mv.rd32(0x40E4EB24),
                    "v_alias": mv.rd32(SLOT_A_VA),
                    "v_slot": mv.rd32(E.slot_of(pa)),
                    "v_span": bytes(mv.rd8(pa + k) for k in range(451))})
        return res

    def expected_lines(pa, off, length):
        return E.expected_lines(pa, off, length)

    def live_slot_addrs(pas):
        # All live Linux-window slot addresses from the held map.
        import json as _j
        m = _j.loads(open(os.path.join(REPO, "research", "captures", "l1-map-complete.json")).read())
        return {0x3F004000 + 4 * int(hx, 16) for hx in m
                if 0x780 <= int(hx, 16) <= 0x7FB}

    LIVE_SLOTS = live_slot_addrs((0x7CE00000, 0x7F60033E))

    for PA, tag in [(0x7CE00000, "R40"), (0x7F60033E, "R60")]:
        r = run_copy(PA, tag)
        stock = E.stock_of(PA)
        chk(f"G3 {tag} A1 status1 + alias cleared (0) + live slot stock",
            r["s1_status"] == 1 and r["s1_alias"] == 0 and r["s1_slot"] == stock)
        chk(f"G3 {tag} A1 slice bytes == PEM[0:336]", r["s1_span"] == PEM[:336])
        chk(f"G3 {tag} A1 record == stock", r["s1_record"] == stock)
        chk(f"G3 {tag} A2 status1 + alias cleared + live slot stock",
            r["s2_status"] == 1 and r["s2_alias"] == 0 and r["s2_slot"] == stock)
        chk(f"G3 {tag} A2 slice bytes == PEM[336:]", r["s2_span"] == PEM[336:])
        chk(f"G3 {tag} VERIFY status1 + alias 0 + live stock + full span",
            r["v_status"] == 1 and r["v_alias"] == 0 and r["v_slot"] == stock and r["v_span"] == PEM)
        # Dynamic MCR trace: install quintet, PoC k, clear quintet.
        for label, m, off, ln in (("A1", r["m1"], 0, 336), ("A2", r["m2"], 336, 115)):
            tr = [n for n, _, _ in m.mcr_trace]
            k = expected_lines(PA, off, ln)
            exp = ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"] + ["DCCIMVAC"] * k + \
                  ["DSB", "ISB", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"]
            chk(f"G3 {tag} {label} dynamic MCR trace (k={k})", tr == exp, f"got={tr}")
            ops = {}
            for n, t, v in m.mcr_trace:
                ops.setdefault(n, []).append(v)
            chk(f"G3 {tag} {label}: DCCMVAU operands all alias slot 0x3F004800",
                all(v == 0x3F004800 for v in ops.get("DCCMVAU", [])))
            chk(f"G3 {tag} {label}: TLBIMVA operands all alias base 0x20000000",
                all(v == 0x20000000 for v in ops.get("TLBIMVA", [])))
            dst = 0x20000000 + (PA & 0xFFFFF) + off
            first = dst & ~63
            chk(f"G3 {tag} {label}: PoC operands all alias-VA lines "
                f"(line-base {first:#x}, count {k})",
                ops.get("DCCIMVAC") == list(range(first, first + 64 * k, 64)))
            chk(f"G3 {tag} {label}: no live-VA write attempt",
                m.live_va_write_attempts == [])
            # Requirement 3, emulation layer: no store touches any
            # live Linux-window slot across the invocation.
            def _live_hit(s):
                return any(s[0] in range(ls, ls + 4) for ls in LIVE_SLOTS)
            chk(f"G3 {tag} {label}: live slots unchanged (no store to live slot)",
                not any(_live_hit(s) for s in m.stores))
            # The only table-range stores are the alias slot bytes.
            tab = [s for s in m.stores if 0x3F004000 <= s[0] < 0x3F008000]
            chk(f"G3 {tag} {label}: only alias-slot table stores",
                {s[0] for s in tab} == {0x3F004800, 0x3F004801, 0x3F004802, 0x3F004803})
        trv = [n for n, _, _ in r["mv"].mcr_trace]
        chk(f"G3 {tag} VERIFY dynamic MCR trace empty", trv == [])
        chk(f"G3 {tag} VERIFY made no L1/slot/span stores",
            not any(s[0] in LIVE_SLOTS for s in r["mv"].stores)
            and not any(s[0] == SLOT_A_VA for s in r["mv"].stores)
            and not any(PA <= s[0] < PA + 451 for s in r["mv"].stores))
        # Alias write destinations were physical (PA), through the alias VA.
        va1 = r["m1"].va_writes
        chk(f"G3 {tag} A1 336 bytes via alias VA land at PA..PA+336",
            len(va1) == 336 and
            all((p - PA) == (a - (0x20000000 + (PA & 0xFFFFF))) for a, p, _v in va1)
            and [p for _, p, _ in va1] == list(range(PA, PA + 336)))
        chk(f"G3 {tag} A1 registers r4-r11 untouched", not (r["m1"].reg_writes & set(range(4, 12))))
        chk(f"G3 {tag} A1 sp preserved", r["m1"].sp == 0x3F010000)
        chk(f"G3 {tag} A1 tail is 0x4005B8C4", r["m1"].final_pc == 0x4005B8C4)
        chk(f"G3 {tag} VERIFY tail is 0x4005B8C4", r["mv"].final_pc == 0x4005B8C4)

    PA = 0x7CE00000
    # Alias slot nonzero at entry -> E1, zero table stores, no span write.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    for k in range(4):
        ram[SLOT_A_VA + k] = ((0x7F615406) >> (8 * k)) & 0xFF
    mn = E.emulate(al, ram)
    chk("G3 alias-nonzero -> E1, no table store, no span write",
        mn.rd32(0x40E4EB24) == 0xE1
        and not any(s[0] == SLOT_A_VA for s in mn.stores)
        and not any(PA <= s[0] < PA + 336 for s in mn.stores))
    # Live slot not stock -> E1.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    for k in range(4):
        ram[E.slot_of(PA) + k] = ((E.stock_of(PA) ^ 0x8000) >> (8 * k)) & 0xFF
    mn2 = E.emulate(al, ram)
    chk("G3 live-slot-mismatch -> E1, no table write",
        mn2.rd32(0x40E4EB24) == 0xE1
        and not any(s[0] == SLOT_A_VA for s in mn2.stores))
    # Tampered record -> VERIFY F0.
    r = run_copy(PA, "R40")
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(al, ram)
    set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(al, ram)
    for k, b in enumerate((0xDEADBEEF).to_bytes(4, "little")):
        ram[0x40E4EB34 + k] = b
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mv = E.emulate(vf, ram)
    chk("G3 tampered record -> VERIFY F0, live stock",
        mv.rd32(0x40E4EB24) == 0xF0 and mv.rd32(E.slot_of(PA)) == E.stock_of(PA))
    # Corrupt span -> VERIFY F0.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(al, ram)
    set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(al, ram)
    ram[PA + 100] ^= 0xFF
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mv2 = E.emulate(vf, ram)
    chk("G3 corrupt span -> VERIFY F0", mv2.rd32(0x40E4EB24) == 0xF0)
    # Dropped alias writes -> alias status1, VERIFY F0 (system fail-closed).
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    md = E.emulate(al, ram, drop_span=True)
    set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(al, ram, drop_span=True)
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mvd = E.emulate(vf, ram)
    chk("G3 dropped slice writes -> VERIFY F0 (system fail-closed)",
        mvd.rd32(0x40E4EB24) == 0xF0 and mvd.rd32(E.slot_of(PA)) == E.stock_of(PA)
        and mvd.rd32(SLOT_A_VA) == 0)
    # Corrupt clear (clear STR does not land) -> F1, clear STR
    # precedes the status store.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mf = E.emulate(al, ram, corrupt_clear=True)
    slot_idx = [i for i, s in enumerate(mf.stores) if s[0] == SLOT_A_VA]
    stat_idx = [i for i, s in enumerate(mf.stores) if s[0] == 0x40E4EB24]
    chk("G3 corrupt clear -> F1 (read-back != 0), clear before status",
        mf.rd32(0x40E4EB24) == 0xF1 and mf.rd32(SLOT_A_VA) != 0
        and slot_idx and stat_idx and slot_idx[0] < stat_idx[0])
    # Double-entry no-op.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    ram[0x40E4EB20] = 0x01
    md2 = E.emulate(al, ram)
    chk("G3 double-entry no-op (sentinel kept, no table/span store)",
        md2.rd32(0x40E4EB24) == 0xA5C3C3A5
        and not any(s[0] == SLOT_A_VA for s in md2.stores)
        and not any(PA <= s[0] < PA + 336 for s in md2.stores))

    # ---- Address/base mutants (patched at byte offsets) ----
    def patched_at(code, off, new_word):
        c = bytearray(code)
        struct.pack_into("<I", c, off, new_word)
        return bytes(c)

    al_w = [struct.unpack_from("<I", al, i)[0] for i in range(0, len(al), 4)]
    # Offsets of the alias literal loads, mov-AS sites, pool words.
    def pool_off(val):
        body = 0x1b0
        for off in range(0, len(al) - 3, 4):
            if struct.unpack_from("<I", al, off)[0] == val:
                return off
        raise RuntimeError(f"value {val:#x} not found")

    ASMOV_OFFS = [i for i, w in enumerate(al_w) if w == 0xE3A02202]
    chk("G3 AS mov-imm sites are exactly 3 (install, write setup, clear)",
        ASMOV_OFFS == [i for i, w in enumerate(al_w) if w == 0xE3A02202] and len(ASMOV_OFFS) == 3,
        f"offs={[hex(4 * i) for i in ASMOV_OFFS]}")

    # SLOT literal +4: alias write drops, VERIFY F0 (system bite).
    off_slot = pool_off(0x3F004800)
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(patched_at(al, off_slot, 0x3F004804), ram)
    set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(patched_at(al, off_slot, 0x3F004804), ram)
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mvm = E.emulate(vf, ram)
    chk("G3 mutant alias-slot-literal+4 bites via VERIFY (F0)",
        mvm.rd32(0x40E4EB24) == 0xF0)
    # AS mov-imm at the WRITE-SETUP site (the only one that can
    # change where data lands) bites via VERIFY F0. (The install /
    # clear sites' AS only feed TLBIMVA, which has no observable in
    # the model; the write-setup site is the load-bearing one.)
    off_as = 4 * ASMOV_OFFS[1]
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(patched_at(al, off_as, 0xE3A02203), ram)      # 0x30000000
    set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(patched_at(al, off_as, 0xE3A02203), ram)
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mvm2 = E.emulate(vf, ram)
    chk("G3 mutant AS-mov write-setup site bites via VERIFY (F0)",
        mvm2.rd32(0x40E4EB24) == 0xF0)
    # L1 base +4 pool literal: live gate E1/bite.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mm = E.emulate(patched_at(al, pool_off(0x3F004000), 0x3F004004), ram)
    chk("G3 mutant L1-base+4 bites (status !=1)", mm.rd32(0x40E4EB24) != 1)
    # OUT base +4: status not 1.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mm = E.emulate(patched_at(al, pool_off(0x40E4EB00), 0x40E4EB04), ram)
    chk("G3 mutant OUT-base+4 bites (status !=1)", mm.rd32(0x40E4EB24) != 1)
    # Magic +1: E1.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mm = E.emulate(patched_at(al, pool_off(0x53573433), 0x53573434), ram)
    chk("G3 mutant magic+1 bites (E1)", mm.rd32(0x40E4EB24) == 0xE1)
    # Counter guard +1.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mm = E.emulate(patched_at(al, pool_off(0x5A5A0001), 0x5A5A0002), ram)
    chk("G3 mutant counter-guard+1 bites (status !=1)", mm.rd32(0x40E4EB24) != 1)
    # Tail +4.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    mm = E.emulate(patched_at(al, pool_off(0x4005B8C4), 0x4005B8C8), ram)
    chk("G3 mutant tail+4 bites (final pc wrong)", mm.final_pc != 0x4005B8C4)
    # Alias OR word +1: alias-word mismatch -> writes dropped -> VERIFY F0.
    off_or = pool_off(0x00015406)
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(patched_at(al, off_or, 0x00015407), ram)
    set_req(ram, D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    E.reseed(ram)
    E.emulate(patched_at(al, off_or, 0x00015407), ram)
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mvm3 = E.emulate(vf, ram)
    chk("G3 mutant alias-OR-word+1 bites via VERIFY (F0)", mvm3.rd32(0x40E4EB24) == 0xF0)
    # REQ mutants.
    req = bytearray(D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    struct.pack_into("<I", req, 4, PA + 1)
    ram = E.base_ram(PA, bytes(req), PEM)
    mm = E.emulate(al, ram)
    chk("G3 REQ mutant PA+1 bites (E1, low-12)", mm.rd32(0x40E4EB24) == 0xE1)
    req = bytearray(D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA))
    struct.pack_into("<I", req, 8, E.stock_of(PA) + 1)
    ram = E.base_ram(PA, bytes(req), PEM)
    mm = E.emulate(al, ram)
    chk("G3 REQ mutant stock-word+1 bites (E1)", mm.rd32(0x40E4EB24) == 0xE1)
    # REQ src +1 -> VERIFY F0.
    ram = E.base_ram(PA, D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA), PEM)
    E.emulate(al, ram)
    req = bytearray(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    struct.pack_into("<I", req, 24, D.OUT_SPARE_VA + 1)
    set_req(ram, bytes(req))
    E.reseed(ram)
    E.emulate(al, ram)
    set_req(ram, D.make_req_verify(PA, PEM))
    E.reseed(ram)
    mvs = E.emulate(vf, ram)
    chk("G3 REQ mutant src+1 bites via VERIFY (F0)", mvs.rd32(0x40E4EB24) == 0xF0)
    # REQ slice2 len 116 -> E1 (off+len > 451; payload keeps this check).
    req = bytearray(D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA))
    struct.pack_into("<I", req, 20, 116)
    ram = E.base_ram(PA, bytes(req), PEM)
    mm = E.emulate(al, ram)
    chk("G3 REQ mutant slice-len+1 bites (E1)", mm.rd32(0x40E4EB24) == 0xE1)
    # REQ len 0 with an otherwise-correct request -> the emulation
    # spins (the write loop counts down from 0); a 200k-step bound
    # observes non-termination, not a status. This is why the
    # in-payload len>0 check was dropped: the DRIVER refuses
    # length<=0 before any REQ is built (make_req_slice), so this
    # REQ cannot reach the camera. Gate asserts the driver refuses.
    import t440_session_driver as D4m
    try:
        D4m.make_req_slice(PA, PEM, 336, 0, D.OUT_SPARE_VA)
        chk("G3 REQ len=0 refused by the driver (compensating gate)", False)
    except ValueError:
        chk("G3 REQ len=0 refused by the driver (compensating gate)", True)
except Exception as e:
    import traceback; traceback.print_exc(limit=3)
    chk("G3 emulation block", False, str(e)[:200])

# G4 driver
try:
    import t440_session_driver as D4
    chk("G4 fail-closed", D4.SESSION_APPROVED is False)
    chk("G4 go pinned", D4.GO_REQUIRED == "OWNER-GO-T440-DRYRUN")
    chk("G4 alias constants",
        D4.ALIAS_IDX == 0x200 and D4.ALIAS_SLOT_VA == 0x3F004800
        and D4.ALIAS_BASE_VA == 0x20000000)
    chk("G4 slice arithmetic", D4.SLICES == [(0, 336, D4.PLACE_VA), (336, 115, D4.OUT_SPARE_VA)])
    chk("G4 swap legs (6 alias rounds)", len(D4.SWAP_LEGS) == 6)
    chk("G4 driver simulate green", D4.simulate() == 0)
    # Driver-side compensations for the two re-scoped payload checks.
    try:
        D4.make_req_slice(0x7CEFFF00, b"A" * 451, 0, 336, D4.PLACE_VA)
        chk("G4 driver refuses straddle PA (in-payload straddle dropped)", False)
    except ValueError:
        chk("G4 driver refuses straddle PA (in-payload straddle dropped)", True)
    try:
        D4.make_req_slice(0x7CE00000, b"A" * 451, 0, 0, D4.PLACE_VA)
        chk("G4 driver refuses zero-len slice (in-payload len>0 dropped)", False)
    except ValueError:
        chk("G4 driver refuses zero-len slice (in-payload len>0 dropped)", True)
except Exception as e:
    import traceback; traceback.print_exc(limit=3)
    chk("G4 driver block", False, str(e)[:200])

# G5 manifest
try:
    man = json.load(open(os.path.join(REPO, "build", "payloads", "t440-manifest.json")))
    chk("G5 alias hash matches", man["alias"]["sha256"] == sha_file(os.path.join(REPO, "build", "payloads", "t440_alias.bin")))
    chk("G5 alias <=472B", man["alias"]["len"] <= 472, f"len={man['alias']['len']}")
    chk("G5 verify hash matches (reused unchanged)", man["verify"]["sha256"] == sha_file(os.path.join(REPO, "build", "payloads", "t437_verify.bin")))
    chk("G5 frozen hashes recorded", man["superseded_frozen"]["t433_swap_p1.bin"] == FROZEN_SHA["t433_swap_p1"])
    import subprocess
    r = subprocess.run(["git", "check-ignore", "-q", "build/payloads/t440_alias.bin"], cwd=REPO)
    chk("G5 git-ignored payload bytes", r.returncode == 0)
except Exception as e:
    chk("G5 manifest block", False, str(e)[:200])

print(f"\nGATES: {len(OKS)} PASS, {len(FAILS)} FAIL")
sys.exit(0 if not FAILS else 1)
