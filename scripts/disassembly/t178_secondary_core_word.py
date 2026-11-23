#!/usr/bin/env python3
"""T-178 — writer/reader census of the 4-byte SoC window [0x100002F0,0x100002F4)
and classification of the APP's secondary-core entry read path.

Deterministic, bounded, read-only.  Fails closed (exit 2) on a slice size or
SHA-256 mismatch before decoding a single word.

Method
------
Part A — candidate generation by raw instruction masks over *every* aligned
32-bit word of the slice (no dependence on the function index, which covers
38.5 % of the slice):

  A1  single-data-transfer (LDR/STR/STRB/LDRB) with imm12 <= 0x2F3.
      An access to 0x100002F0..0x2F3 based at 0x10000000 needs
      base + imm == 0x100002F0..0x2F3, so imm <= 0x2F3; the same bound
      covers every base >= 0x10000000.
  A2  single-data-transfer with a register offset (I=1): every site.
  A3  data-processing-immediate with a rotated immediate in
      [0x10000000,0x10000300).  (Zero hits: no in-function base other than
      0x10000000 is materialised.)
  A4  MOVW/MOVT with the correct imm4:imm12 field equal to 0x2E0..0x2FF or
      0x100002E0..0x10000300.  (Zero meaningful hits.)
  A5  LDM/STM: every site (a multi-register store can cover the window).
  A6  LDR-literal pool words whose *value* is 0x100002F0 / 0x100002F4.

Part B — base resolution: bounded backward constant propagation of the base
register (and of the offset register for A2).  It walks back across
conditional branches (a definition often sits in a shared predecessor block)
but stops at true function boundaries (bx lr / pop {…,pc} / ldm sp!,{…,pc})
and at any non-constant definition of the register.  A single constant for
every reaching definition is required; otherwise the site is UNRESOLVED.

Part C — every confirmed site is re-derived independently by a CFG-walk
resolver that follows real predecessors (fall-through plus static branch
sources), and the two must agree.

Part D — targeted instruction-word assertions for the read path, the writer
body and the 0x100002F4 neighbour.

Exit 0 iff every check passes.
"""

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

BASE = 0x40000000
WIN_LO, WIN_HI = 0x100002F0, 0x100002F4          # half-open
CHECKS = []
MAXBACK = 96


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (("  -- " + detail) if detail else ""))


# ---------------------------------------------------------------------------
# 0. verify the slice
# ---------------------------------------------------------------------------
sl = xhalf.load_slice("app")
sl.verify()
blob = sl.read(0, sl.size)
N = sl.size // 4
W = struct.unpack_from("<%dI" % N, blob, 0)
print("# slice size %d B (0x%X)  sha256 %s" % (sl.size, sl.size, sl.sha256))
check("C0 slice size is 14,910,464 B (0xE38400)", sl.size == 14_910_464, "0x%X" % sl.size)
check("C0 slice sha256 is the chartered value",
      sl.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
      sl.sha256)


def rotimm(v):
    r = (v >> 8) & 0xF
    v &= 0xFF
    if r == 0:
        return v
    return ((v >> (2 * r)) | (v << (32 - 2 * r))) & 0xFFFFFFFF


def movw_imm(w):
    return ((w >> 4) & 0xF000) | (w & 0xFFF)


# ---------------------------------------------------------------------------
# 1. control-flow maps (raw masks)
# ---------------------------------------------------------------------------
br_src = {}
bl_src = {}
for i, w in enumerate(W):
    if (w >> 25) & 0x7 != 0x5:
        continue
    cond = w >> 28
    if cond == 0xF:
        kind = "blx"
    else:
        kind = "bl" if (w >> 24) & 1 else "b"
    va = BASE + 4 * i
    tgt = xhalf.branch_target(w, va)
    ti = (tgt - BASE) // 4
    if not (0 <= ti < N) or (tgt - BASE) & 3:
        continue
    (br_src if kind == "b" else bl_src).setdefault(ti, []).append(i)


def is_uncond_b(w):
    # cond == AL(0xE), bits 27:24 == 0b1010, bit 24 (link) == 0
    return (w & 0xFF000000) == 0xEA000000


def is_return(w):
    if (w & 0x0FFFFFFF) == 0x012FFF1E:                     # bx lr
        return True
    if (w & 0x0FFF0000) in (0x08BD0000, 0x08DD0000) and (w & 0x8000):   # pop/ldm .. pc
        return True
    if (w & 0x0FE00000) == 0x01A00000 and ((w >> 12) & 0xF) == 15:      # mov pc,..
        return True
    return False


def memop(w):
    """Classify a memory access (cond != 0xF). Returns dict or None."""
    if (w >> 28) in (0xF,):
        return None
    if (w & 0x0C000000) == 0x04000000:                     # single data transfer
        I = bool((w >> 25) & 1)
        if I and (w & 0x10):                               # media-instruction space
            return None
        return dict(kind="sdt", I=I, U=bool((w >> 23) & 1),
                    B=bool((w >> 22) & 1), L=bool((w >> 20) & 1),
                    P=bool((w >> 24) & 1), rn=(w >> 16) & 0xF, rt=(w >> 12) & 0xF,
                    imm=w & 0xFFF, rm=w & 0xF)
    if (w & 0x0E000000) == 0x08000000:                     # LDM/STM
        return dict(kind="stm", I=False, U=bool((w >> 23) & 1), B=False,
                    L=bool((w >> 20) & 1), P=bool((w >> 24) & 1),
                    rn=(w >> 16) & 0xF, rt=None, imm=0, rm=None,
                    rlist=w & 0xFFFF)
    return None


def define(w, reg):
    """What does w write to reg?

    None (no write) | ('const',v) | ('movw',v) | ('alias',r)
    | ('addsub',src,imm,sign) | ('ldrlit',w) | ('opaque',)
    """
    if (w >> 28) == 0xF:
        return None
    b2725 = (w >> 25) & 0x7
    rd = (w >> 12) & 0xF

    if b2725 == 1:                                    # data-processing immediate
        if (w & 0x0FF00000) == 0x03000000:            # MOVW
            return ("movw", movw_imm(w)) if rd == reg else None
        if (w & 0x0FF00000) == 0x03400000:            # MOVT
            return ("opaque",) if rd == reg else None
        opc = (w >> 21) & 0xF
        if opc in (0x8, 0x9, 0xA, 0xB):               # TST/TEQ/CMP/CMN: no Rd
            return None
        if rd != reg:
            return None
        if opc == 0xD:                                # MOV
            return ("const", rotimm(w & 0xFFF))
        if opc in (0x4, 0x2):                         # ADD / SUB
            return ("addsub", (w >> 16) & 0xF, rotimm(w & 0xFFF),
                    +1 if opc == 0x4 else -1)
        return ("opaque",)

    if b2725 == 0:                                    # misc / DP register
        if (w & 0x0E000000) != 0:
            return None
        if (w & 0x0FBF0FFF) == 0x010F0000:            # MRS
            return ("opaque",) if rd == reg else None
        if (w & 0x0FC000F0) == 0x00000090:            # MUL/MLA/UMULL/...
            d = (w >> 16) & 0xF
            lo = (w >> 12) & 0xF
            if (w >> 21) & 1:
                return ("opaque",) if reg in (lo, d) else None
            return ("opaque",) if d == reg else None
        if (w & 0x0E000090) == 0x00000090:            # halfword/dword/swap
            if (w >> 20) & 1 and rd == reg:
                return ("opaque",)
            return None
        if (w & 0x0C000000) == 0:                     # DP register
            opc = (w >> 21) & 0xF
            if opc in (0x8, 0x9, 0xA, 0xB):
                return None
            if rd != reg:
                return None
            if opc == 0xD:                            # MOV rd,rm
                return ("alias", w & 0xF)
            if opc in (0x4, 0x2):                     # ADD/SUB reg,reg,#shifted
                if (w & 0x10) == 0 and ((w >> 7) & 0x1F) == 0 and ((w >> 5) & 3) == 0:
                    sh = (w >> 7) & 0x1F
                    if sh <= 4:
                        return ("addsub", (w >> 16) & 0xF, 1 << sh,
                                +1 if opc == 0x4 else -1)
                return ("opaque",)
            return ("opaque",)
        return None

    if b2725 in (2, 3):                               # single data transfer
        if (w >> 20) & 1 and rd == reg:
            return ("ldrlit", w) if ((w >> 16) & 0xF) == 15 and not ((w >> 25) & 1) \
                else ("opaque",)
        return None

    if b2725 == 4:                                    # block transfer
        if (w >> 20) & 1 and ((w & 0xFFFF) & (1 << reg)):
            return ("opaque",)
        return None

    if b2725 == 7:                                    # coprocessor / MRC
        if (w & 0x0F000000) == 0x0E000000 and (w >> 20) & 1 and rd == reg and rd != 15:
            return ("opaque",)                        # MRC writes Rt
        return None
    return None


def const_linear(i, reg):
    """Bounded linear backward constant propagation of `reg` before index i.

    Crosses conditional branches.  Stops at a real function boundary, at an
    opaque definition, or after MAXBACK instructions.  Returns (value|None,
    reason, definition_site_or_None).
    """
    reg = reg
    j = i - 1
    steps = 0
    seen_alias = set()
    while j >= 0 and steps < MAXBACK:
        w = W[j]
        steps += 1
        if is_return(w):
            return None, "function-boundary", None
        d = define(w, reg)
        if d is None:
            j -= 1
            continue
        kind = d[0]
        if kind == "const":
            return d[1], "const", j
        if kind == "movw":
            # pair with an adjacent MOVT of the same Rd
            rd = (w >> 12) & 0xF
            for delta in (-1, 1, -2, 2, -3, 3):
                jj = j + delta
                if 0 <= jj < N:
                    q = W[jj]
                    if (q & 0x0FF00000) == 0x03400000 and ((q >> 12) & 0xF) == rd:
                        return (d[1] | (movw_imm(q) << 16)) & 0xFFFFFFFF, "movw+movt", j
            return None, "movw-without-movt", j
        if kind == "ldrlit":
            pool = (BASE + 4 * j) + 8 + ((w & 0xFFF) if (w >> 23) & 1 else -(w & 0xFFF))
            off = pool - BASE
            if 0 <= off <= sl.size - 4:
                return struct.unpack_from("<I", blob, off)[0], "ldr-literal", j
            return None, "literal-out-of-slice", j
        if kind == "alias":
            if (j, d[1]) in seen_alias:
                return None, "alias-cycle", j
            seen_alias.add((j, d[1]))
            reg = d[1]
            j -= 1
            continue
        if kind == "addsub":
            src, imm, sign = d[1], d[2], d[3]
            v, why, site = const_linear(j, src)
            if v is None:
                return None, "addsub-src-" + why, site
            return (v + sign * imm) & 0xFFFFFFFF, "addsub", j
        return None, "opaque-def", j
    return None, "not-found", None


def cfg_const(i, reg, budget=3000):
    """CFG-aware backward resolution.

    Worklist holds *instruction positions*; the definition reaching position p
    is W[p].  Predecessors of p are p-1 when W[p-1] can fall through, plus, for
    every static branch s whose target is p, the position s-1 (the value that
    reaches the branch).
    """
    stack = [i - 1]
    seen = set()
    found = set()
    unknown = False
    nvis = 0
    while stack:
        p = stack.pop()
        if (p, reg) in seen:
            continue
        seen.add((p, reg))
        nvis += 1
        if nvis > budget or p < 0:
            unknown = True
            continue
        d = define(W[p], reg)
        if d is None:
            preds = []
            if p > 0 and not is_uncond_b(W[p - 1]) and not is_return(W[p - 1]):
                preds.append(p - 1)
            for s in br_src.get(p, ()):
                if s > 0:
                    preds.append(s - 1)
            if not preds:
                unknown = True
            for q in preds:
                stack.append(q)
            continue
        kind = d[0]
        if kind == "const":
            found.add(d[1])
        elif kind == "movw":
            rd = (W[p] >> 12) & 0xF
            got = None
            for delta in (-1, 1, -2, 2, -3, 3):
                jj = p + delta
                if 0 <= jj < N and (W[jj] & 0x0FF00000) == 0x03400000 and ((W[jj] >> 12) & 0xF) == rd:
                    got = (d[1] | (movw_imm(W[jj]) << 16)) & 0xFFFFFFFF
            if got is None:
                unknown = True
            else:
                found.add(got)
        elif kind == "ldrlit":
            w = d[1]
            pool = (BASE + 4 * p) + 8 + ((w & 0xFFF) if (w >> 23) & 1 else -(w & 0xFFF))
            off = pool - BASE
            if 0 <= off <= sl.size - 4:
                found.add(struct.unpack_from("<I", blob, off)[0])
            else:
                unknown = True
        elif kind == "alias":
            stack.append(p - 1)          # value of the source register at p
            # re-enter with the aliased register at position p
            sub, _ = cfg_const_from(p, d[1], budget - nvis)
            if sub is None:
                unknown = True
            else:
                found.add(sub)
        elif kind == "addsub":
            sub, _ = cfg_const_from(p, d[1], budget - nvis)
            if sub is None:
                unknown = True
            else:
                found.add((sub + d[3] * d[2]) & 0xFFFFFFFF)
        else:
            unknown = True
    if len(found) == 1 and not unknown:
        return found.pop(), nvis
    return None, nvis


def cfg_const_from(p, reg, budget):
    """Resolve `reg` as it reaches position p (i.e. definition at W[p-1] ...)."""
    stack = [p - 1]
    seen = set()
    found = set()
    unknown = False
    nvis = 0
    while stack:
        q = stack.pop()
        if (q, reg) in seen:
            continue
        seen.add((q, reg))
        nvis += 1
        if nvis > budget or q < 0:
            unknown = True
            continue
        d = define(W[q], reg)
        if d is None:
            preds = []
            if q > 0 and not is_uncond_b(W[q - 1]) and not is_return(W[q - 1]):
                preds.append(q - 1)
            for s in br_src.get(q, ()):
                if s > 0:
                    preds.append(s - 1)
            if not preds:
                unknown = True
            for x in preds:
                stack.append(x)
            continue
        kind = d[0]
        if kind == "const":
            found.add(d[1])
        elif kind in ("movw", "ldrlit"):
            v, _ = cfg_const(q + 1, reg, budget - nvis)
            if v is None:
                unknown = True
            else:
                found.add(v)
        elif kind == "alias":
            v, _ = cfg_const_from(q, d[1], budget - nvis)
            if v is None:
                unknown = True
            else:
                found.add(v)
        elif kind == "addsub":
            v, _ = cfg_const_from(q, d[1], budget - nvis)
            if v is None:
                unknown = True
            else:
                found.add((v + d[3] * d[2]) & 0xFFFFFFFF)
        else:
            unknown = True
    if len(found) == 1 and not unknown:
        return found.pop(), nvis
    return None, nvis


# ---------------------------------------------------------------------------
# 2. Part A — candidates
# ---------------------------------------------------------------------------
cands = {}


def add_cand(i, w, kind, why, base, imm, size, load, roff=None):
    c = cands.get(i)
    if c is None:
        cands[i] = dict(i=i, w=w, kind=kind, why=[why], base=base, imm=imm,
                        size=size, load=load, roff=roff)
    else:
        c["why"].append(why)


for i, w in enumerate(W):
    if (w >> 28) == 0xF:
        continue
    if (w & 0x0C000000) == 0x04000000:                       # A1 / A2
        imm = w & 0xFFF
        size = 1 if (w >> 22) & 1 else 4
        load = bool((w >> 20) & 1)
        if (w >> 25) & 1:
            if w & 0x10:                                     # media space, not a load/store
                continue
            add_cand(i, w, "sdt-reg", "A2", (w >> 16) & 0xF, None, size, load,
                     roff=w & 0xF)
        elif imm <= 0x2F3:
            add_cand(i, w, "sdt", "A1", (w >> 16) & 0xF, imm, size, load)
    elif (w & 0x0E000000) == 0x08000000:                     # A5
        add_cand(i, w, "stm", "A5", (w >> 16) & 0xF, 0,
                 4 * bin(w & 0xFFFF).count("1"), bool((w >> 20) & 1))
    elif (w & 0x0E000000) == 0x02000000:                     # A3
        rv = rotimm(w & 0xFFF)
        if 0x10000000 <= rv < 0x10000300:
            add_cand(i, w, "dpimm", "A3", None, rv, 0, None)

print("\n# Part A candidate instructions: %d" % len(cands))
a3 = [i for i in cands if cands[i]["kind"] == "dpimm"]
print("# A3 hits (immediate base in [0x10000000,0x10000300)): %d" % len(a3))
for i in a3[:10]:
    print("  0x%08X 0x%08X imm=0x%X" % (BASE + 4 * i, W[i], cands[i]["imm"]))
check("A3 finds no in-function base in [0x10000200,0x10000300)",
      all(not (0x10000200 <= cands[i]["imm"] < 0x10000300) for i in a3),
      str([hex(cands[i]["imm"]) for i in a3 if 0x10000200 <= cands[i]["imm"] < 0x10000300][:8]))

# A4 MOVW/MOVT with correct imm field
a4 = []
for i, w in enumerate(W):
    if (w >> 28) == 0xF:
        continue
    if (w & 0x0FF00000) in (0x03000000, 0x03400000):
        v = movw_imm(w)
        if 0x2E0 <= v < 0x300 or 0x100002E0 <= v < 0x10000300:
            a4.append((i, w, v))
print("# A4 MOVW/MOVT imm in 0x2E0..0x2FF or 0x100002E0..0x100002FF: %d" % len(a4))
for i, w, v in a4[:12]:
    print("  0x%08X 0x%08X imm=0x%X" % (BASE + 4 * i, w, v))
check("A4 finds no MOVW/MOVT materialising 0x100002F0..0x100002F4",
      not [x for x in a4 if 0x100002E0 <= x[2] < 0x10000300],
      str([hex(x[2]) for x in a4 if 0x100002E0 <= x[2] < 0x10000300]))

# A6 literal pools
lit = {v: sl.literal_refs(v) for v in (WIN_LO, WIN_LO + 1, WIN_LO + 2, WIN_LO + 3, WIN_HI)}
check("A6 no literal-pool word equals 0x100002F0..0x100002F4",
      all(len(h) == 0 for h in lit.values()),
      str({hex(k): len(v) for k, v in lit.items()}))

# ---------------------------------------------------------------------------
# 3. Part B/C — resolve and classify
# ---------------------------------------------------------------------------
def reason_class(why):
    if "function-boundary" in why:
        return "function-boundary"
    if "opaque" in why:
        return "opaque-def"
    if "not-found" in why:
        return "not-found-in-window"
    if "movw-without-movt" in why:
        return "movw-without-movt"
    if why.startswith("base-"):
        return "reg-offset-base"
    if why.startswith("offset-"):
        return "reg-offset-offset"
    return why


confirmed = []
blind_reasons = {}
blind_sites = []
for i in sorted(cands):
    c = cands[i]
    if c["kind"] in ("dpimm",):
        continue
    va = BASE + 4 * i
    if c["kind"] == "stm":
        bv, why, site = const_linear(i, c["base"])
        if bv is None:
            rc = reason_class(why)
            blind_reasons[rc] = blind_reasons.get(rc, 0) + 1
            blind_sites.append((va, c, rc))
            continue
        n = bin(W[i] & 0xFFFF).count("1")
        addrs = [bv + k * 4 for k in range(n)]
        hit = [a for a in addrs if WIN_LO <= a < WIN_HI]
        if hit:
            confirmed.append((va, c, bv, hit[0], 4))
        continue
    if c["kind"] == "sdt-reg":
        bv, why1, _ = const_linear(i, c["base"])
        ov, why2, _ = const_linear(i, c["roff"])
        if bv is None or ov is None:
            rc = "reg-offset-base" if bv is None else "reg-offset-offset"
            blind_reasons[rc] = blind_reasons.get(rc, 0) + 1
            blind_sites.append((va, c, rc))
            continue
        ea = bv + ov if (W[i] >> 23) & 1 else bv - ov
    else:
        bv, why, site = const_linear(i, c["base"])
        if bv is None:
            rc = reason_class(why)
            blind_reasons[rc] = blind_reasons.get(rc, 0) + 1
            blind_sites.append((va, c, rc))
            continue
        ea = bv + c["imm"] if (W[i] >> 23) & 1 else bv - c["imm"]
    if ea < WIN_HI and ea + c["size"] > WIN_LO:
        confirmed.append((va, c, bv, ea, c["size"]))

print("\n# accesses intersecting [0x%X,0x%X): %d" % (WIN_LO, WIN_HI, len(confirmed)))
for va, c, bv, ea, size in sorted(confirmed, key=lambda t: t[0]):
    print("  0x%08X 0x%08X %-7s %-3s ea=[0x%X,0x%X) base=0x%X  %s" % (
        va, c["w"], c["kind"], "LDR" if c["load"] else "STR", ea, ea + size, bv,
        ",".join(sorted(set(c["why"])))))
print("# unresolved candidates: %d  by reason: %s" % (
    len(blind_sites), ", ".join("%s=%d" % kv for kv in sorted(blind_reasons.items()))))

# Part C — independent CFG-walk re-derivation of every confirmed site
print("\n# Part C — CFG-walk re-derivation of each confirmed site")
for va, c, bv, ea, size in sorted(confirmed, key=lambda t: t[0]):
    i = (va - BASE) // 4
    v, nvis = cfg_const(i, c["base"])
    check("CFG-walk agrees base=0x%X at 0x%08X" % (bv, va), v == bv,
          "cfg=%s visited=%d" % (hex(v) if v is not None else "None", nvis))

# ---------------------------------------------------------------------------
# 3b. Part C2 — forward census from every 0x10000000-family base materialisation
#     (independent direction: enumerate bases, then all accesses through them)
# ---------------------------------------------------------------------------
base_sites = []          # (index, reg, value)
for i, w in enumerate(W):
    if (w >> 28) == 0xF:
        continue
    if (w & 0x0E000000) == 0x02000000 and (w >> 25) & 1:
        rv = rotimm(w & 0xFFF)
        if 0x10000000 <= rv < 0x10000300 and ((w >> 12) & 0xF) != 15:
            base_sites.append((i, (w >> 12) & 0xF, rv))
    elif (w & 0x0E5F0000) == 0x041F0000:                 # LDR literal
        pool = (BASE + 4 * i) + 8 + ((w & 0xFFF) if (w >> 23) & 1 else -(w & 0xFFF))
        off = pool - BASE
        if 0 <= off <= sl.size - 4:
            val = struct.unpack_from("<I", blob, off)[0]
            if 0x10000000 <= val < 0x10000300 and ((w >> 12) & 0xF) != 15:
                base_sites.append((i, (w >> 12) & 0xF, val))
print("\n# Part C2 — base materialisations of [0x10000000,0x10000300): %d" % len(base_sites))

fwd = []
fwd_runtime_offset = []
for i, r, v in base_sites:
    cur = v
    for j in range(i + 1, min(i + 200, N)):
        w = W[j]
        if is_return(w):
            break
        m = memop(w)
        if m and m["rn"] == r:
            if m["kind"] == "stm":
                n = bin(m["rlist"]).count("1")
                addrs = [cur + k * 4 for k in range(n)]
                hit = [a for a in addrs if WIN_LO <= a < WIN_HI]
                if hit:
                    fwd.append(BASE + 4 * j)
            elif m["I"]:
                ov, _, _ = const_linear(j, m["rm"])
                if ov is None:
                    fwd_runtime_offset.append(BASE + 4 * j)
                else:
                    ea = cur + ov if m["U"] else cur - ov
                    size = 1 if m["B"] else 4
                    if ea < WIN_HI and ea + size > WIN_LO:
                        fwd.append(BASE + 4 * j)
            else:
                ea = cur + m["imm"] if m["U"] else cur - m["imm"]
                size = 1 if m["B"] else 4
                if ea < WIN_HI and ea + size > WIN_LO:
                    fwd.append(BASE + 4 * j)
        d = define(w, r)
        if d is not None:
            if d[0] == "addsub":
                b2, _, _ = const_linear(j, d[1])
                if b2 is None:
                    break
                cur = (b2 + d[3] * d[2]) & 0xFFFFFFFF
            elif d[0] == "const":
                cur = d[1]
            else:
                break
fwd = sorted(set(fwd))
fwd_runtime_offset = sorted(set(fwd_runtime_offset))
print("# forward-census window accesses: %s" % [hex(x) for x in fwd])
print("# 0x10000000-based accesses with a RUNTIME offset (residual blind spot): %d"
      % len(fwd_runtime_offset))
for x in fwd_runtime_offset[:20]:
    print("    0x%08X" % x)
check("forward census finds exactly the same window accesses as the backward one",
      fwd == sorted(set(va for va, c, bv, ea, size in confirmed)),
      "%s vs %s" % ([hex(x) for x in fwd],
                    [hex(x) for x in sorted(set(va for va, c, bv, ea, size in confirmed))]))

# ---------------------------------------------------------------------------
# 4. Part D — targeted words
# ---------------------------------------------------------------------------
def word(va):
    return sl.read_u32(va - BASE)


def btof(va):
    return xhalf.branch_target(word(va), va)


check("reset vector 0x40000000 == B 0x40000EC0", word(0x40000000) == 0xEA0003AE and btof(0x40000000) == 0x40000EC0,
      "0x%08X" % word(0x40000000))
check("reset_handler 0x40000EC0 reads MPIDR p15,c0,c0,5 into r1", word(0x40000EC0) == 0xEE101FB0)
check("reset_handler 0x40000F3C reads MPIDR p15,c0,c0,5 into r0", word(0x40000F3C) == 0xEE100FB0)
check("gate masks Aff0 (ands r0,r0,#3)", word(0x40000F40) == 0xE2100003)
check("non-zero Aff0 branches to 0x40000F4C", btof(0x40000F44) == 0x40000F4C)
check("Aff0 == 0 branches to 0x40000F7C", btof(0x40000F48) == 0x40000F7C)
check("0x40000F4C is LDR r0,[pc,#0x24] (override slot 0x40000060)", word(0x40000F4C) == 0xE59F0024)
check("0x40000F78 pool word == 0x40000060", word(0x40000F78) == 0x40000060)
check("0x40000F50 is LDR r0,[r0]", word(0x40000F50) == 0xE5900000)
check("0x40000F58 is BXNE r0", word(0x40000F58) == 0x112FFF10)
check("image word at 0x40000060 == 0x4000148C", word(0x40000060) == 0x4000148C,
      "0x%08X" % word(0x40000060))
check("0x40000F5C is MOV r0,#0x10000000", word(0x40000F5C) == 0xE3A00201)
check("0x40000F60 is LDR r1,[r0,#0x2f0]", word(0x40000F60) == 0xE59012F0)
check("0x40000F64 is CMP r1,#0", word(0x40000F64) == 0xE3510000)
check("0x40000F68 is WFEQ", word(0x40000F68) == 0x0320F002)
check("0x40000F6C is BEQ 0x40000F60", btof(0x40000F6C) == 0x40000F60)
check("0x40000F70 is SUB lr,pc,#0x1c -> lr = 0x40000F5C", word(0x40000F70) == 0xE24FE01C,
      "0x%X" % (0x40000F70 + 8 - 0x1C))
check("0x40000F74 is BX r1", word(0x40000F74) == 0xE12FFF11)

check("writer body 0x401EFD74 starts CMP r0,#0", word(0x401EFD74) == 0xE3500000)
check("0x401EFD7C MOVeq r3,#0x10000000", word(0x401EFD7C) == 0x03A03201)
check("0x401EFD84 STRBeq r0,[r3,#0x2f2]", word(0x401EFD84) == 0x05C302F2)
check("0x401EFD9C MOV ip,#0x10000000", word(0x401EFD9C) == 0xE3A0C201)
check("0x401EFDB0 STRB r0,[ip,#0x2f2]", word(0x401EFDB0) == 0xE5CC02F2)
check("0x401EFDB8 AND r4,r4,#0xf (a5 nibble)", word(0x401EFDB8) == 0xE204400F)
check("0x401EFDC0 STRB r4,[ip,#0x2f3]", word(0x401EFDC0) == 0xE5CC42F3)
check("0x401EFDCC MOV r0,#0x10000000", word(0x401EFDCC) == 0xE3A00201)
check("0x401EFDD8 STRB r1,[r0,#0x2f0]", word(0x401EFDD8) == 0xE5C012F0)
check("0x401EFDDC STRB r2,[r0,#0x2f1]", word(0x401EFDDC) == 0xE5C022F1)
check("0x401EFD74 has exactly one direct caller",
      [BASE + 4 * s for s in bl_src.get((0x401EFD74 - BASE) // 4, [])] == [0x400BC31C])

check("0x40001828 MOV r1,#0x10000000", word(0x40001828) == 0xE3A01201)
check("0x4000182C MOV r0,#0x40000000", word(0x4000182C) == 0xE3A00101)
check("0x40001830 STR r0,[r1,#0x2f4]", word(0x40001830) == 0xE58102F4)
check("0x40001834 DSB", word(0x40001834) == 0xF57FF04F)
check("0x40001838 SEV", word(0x40001838) == 0xE320F004)

writes = [va for va, c, bv, ea, size in confirmed if not c["load"]]
reads = [va for va, c, bv, ea, size in confirmed if c["load"]]
check("window writers are exactly the six STRB sites of 0x401EFD74",
      sorted(writes) == [0x401EFD84, 0x401EFDB0, 0x401EFDBC, 0x401EFDC0,
                         0x401EFDD8, 0x401EFDDC],
      str([hex(x) for x in sorted(writes)]))
check("window reader is exactly one word LDR at 0x40000F60",
      sorted(reads) == [0x40000F60], str([hex(x) for x in sorted(reads)]))
check("all confirmed accesses are inside the writer body or the gate",
      all(0x401EFD74 <= va < 0x401EFDF4 or va == 0x40000F60 for va in writes + reads),
      str([hex(x) for x in writes + reads]))

# negative controls: instructions whose imm12 is in the window range but whose base
# is not 0x10000000.  They must not appear as window accesses.
_conf = set(writes + reads)
check("negative control: 0x40007A5C (ldr r0,[pc,#0x2F0]) is a pool load, not a window access",
      0x40007A5C not in _conf and (word(0x40007A5C) & 0xFFF) == 0x2F0
      and ((word(0x40007A5C) >> 16) & 0xF) == 15)
check("negative control: 0x4001B6D8 / 0x4001B70C are SP-relative stores, not window accesses",
      0x4001B6D8 not in _conf and 0x4001B70C not in _conf
      and ((word(0x4001B6D8) >> 16) & 0xF) == 13 and ((word(0x4001B70C) >> 16) & 0xF) == 13)
check("negative control: 0x401ED0B4 writes 0x10000064 (clock gate), not the 0x2F0 window",
      0x401ED0B4 not in _conf and (word(0x401ED0B4) & 0xFFF) == 0x64)
check("secondary entry target has no direct branch site (reached only by bx)",
      bl_src.get((0x4000148C - BASE) // 4, []) == [] and
      br_src.get((0x4000148C - BASE) // 4, []) == [])
check("reset_handler reached only from vector word 0",
      [BASE + 4 * s for s in br_src.get((0x40000EC0 - BASE) // 4, [])] == [0x40000000])

# MPIDR field decode of the gate word (0xEE100FB0)
gw = word(0x40000F3C)
check("gate word decodes as MRC p15,0,r0,c0,c0,5 (opc1=0, CRn=c0, CRm=c0, opc2=5)",
      (gw >> 28) == 0xE and (gw >> 24) & 0xF == 0xE and (gw >> 20) & 1 == 1
      and (gw >> 21) & 0x7 == 0 and (gw >> 16) & 0xF == 0
      and (gw >> 12) & 0xF == 0 and (gw >> 8) & 0xF == 0xF
      and (gw >> 5) & 0x7 == 5 and (gw & 0xF) == 0,
      "0x%08X" % gw)

# every MPIDR read in the slice
mpidr = [BASE + 4 * i for i, w in enumerate(W)
         if (w & 0x0FF00FFF) == 0x0E100FB0]
print("\n# MPIDR (p15,c0,c0,5) reads in the slice: %s" % [hex(x) for x in mpidr])
check("all eight MPIDR reads use the same MPIDR&3 core-id idiom",
      set(mpidr) == {0x40000EC0, 0x40000F3C, 0x40001494, 0x40001518,
                     0x40002BB4, 0x40003270, 0x4000328C, 0x40004F60},
      str([hex(x) for x in mpidr]))
check("0x40002BB4 is a dedicated cpu_id() leaf: (MPIDR & 3); bx lr",
      word(0x40002BB4) == 0xEE100FB0 and word(0x40002BB8) == 0xE2000003
      and word(0x40002BBC) == 0xE12FFF1E)

# 0x100002F4 is write-only in this image
f4 = []
for i, w in enumerate(W):
    m = memop(w)
    if not m or m["rn"] == 15:
        continue
    if m["kind"] == "stm":
        continue
    bv, _, _ = const_linear(i, m["rn"])
    if bv is None:
        continue
    ea = bv + m["imm"] if m["U"] else bv - m["imm"]
    size = 1 if m["B"] else 4
    if ea < 0x100002F8 and ea + size > 0x100002F4:
        f4.append((BASE + 4 * i, m["L"]))
check("0x100002F4 is written six times and never read",
      sorted(f4, key=lambda t: t[0]) == [(0x40001830, False), (0x40003190, False),
                                         (0x40007DC4, False), (0x400080C4, False),
                                         (0x400083F8, False), (0x400084A4, False)],
      str([(hex(a), "L" if l else "S") for a, l in sorted(f4, key=lambda t: t[0])]))
check("all six 0x2F4 stores write either 0x40000000 (release) or 0 (park)",
      all(word(a - 8) in (0xE3A00101, 0xE3A04000) or word(a - 4) == 0xE3A00101
          or word(a - 4) == 0xE3A02101 or word(a - 8) == 0xE3A02101
          for a, _ in f4),
      str([hex(word(a - 8)) for a, _ in sorted(f4, key=lambda t: t[0])]))

# is the override slot itself ever written at runtime?
slot = []
for i, w in enumerate(W):
    m = memop(w)
    if not m or m["rn"] == 15:
        continue
    if m["kind"] == "stm":
        continue
    if m["I"]:
        continue
    if m["imm"] > 0x100:
        continue
    bv, _, _ = const_linear(i, m["rn"])
    if bv is None:
        continue
    ea = bv + m["imm"] if m["U"] else bv - m["imm"]
    size = 1 if m["B"] else 4
    if ea < 0x40000064 and ea + size > 0x40000060:
        slot.append((BASE + 4 * i, m["L"]))
check("no store anywhere in the slice targets the override slot 0x40000060",
      [x for x in slot if not x[1]] == [],
      str([(hex(a), "L" if l else "S") for a, l in slot]))
_slot_refs = sl.literal_refs(0x40000060)
check("the override slot 0x40000060 is only ever read: 13 literal refs, all loads, no store",
      len(_slot_refs) == 13 and all(h["va"] in
          (0x40000F4C, 0x40001060, 0x40003000, 0x4008D750, 0x4008D870, 0x4008D8AC,
           0x4008D9B4, 0x4008DA0C, 0x4008DABC, 0x4008DBC0, 0x4008DC70, 0x4008DCC8,
           0x4008DDEC) for h in _slot_refs)
      and word(0x40000F78) == 0x40000060,
      str([hex(h["va"]) for h in _slot_refs]))

npass = sum(1 for _, ok, _ in CHECKS if ok)
nfail = len(CHECKS) - npass
print("\n# %d PASS, %d FAIL" % (npass, nfail))
sys.exit(0 if nfail == 0 else 1)
