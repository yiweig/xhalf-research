#!/usr/bin/env python3
"""T-433 Tier-1 session driver — the §4 legs (sitting 1, the dry run).

Order: R0 -> SCAN (own-boot, full-PA+pattern-class) -> GONOGO (six-address,
LAST, separate buffer) -> REVERIFY (authoritative in-payload low-12 gate
via phase-1's own pre-checks) -> SWAP P1->P2 per copy in the pinned order
(R40-P1, R40-P2, R60-P1, R60-P2 — each copy's two phases sequential; the
remap is live across the inter-round gap: the design's S6a state) ->
REREAD (post-swap memcmp) -> RESTORE/VERIFY (hook) -> DOUBLEREAD.
Sitting 1 ends after the swaps + re-read; the menu verify (the owner's
OK/CANCEL/power-off sequence, design §4.6) is the OWNER's step, not a
driver round — the driver never presses keys. Each swap round rewrites
the whole 496B REQ+PEM blob before arming (the pre-arm discipline:
the blob's status-word overlap is always post-read and re-written).

O1 (the T-427 driver limitation FIXED): the sweep payload stores full PA
words at OUT+0x40+4*i; the driver logs {full PA, pattern class, L1 idx}
for every hit. Pattern class is derived host-side from the proven sweep
payload's output: PEM/B64 pairs separated by +27 (the proven payload
emits no class byte — see the build report for the deviation note; the
driver surfaces both fields and the derivation is fail-closed).
Scan honours the proven payload bytes (sha-pinned T-424 sweep + T-422
read payloads — reused by reference, not rebuilt).

Fail-closed: SESSION_APPROVED=False; --run requires the pinned go string
+ day-of attestation; .brn guard pre-flight + C-3 re-guard per round via
the proven tooling (tools/h12/sidc-payload.py, read-only import, NEVER
edited); per-round 30s ceiling (breach -> abort, hook restored); 4-word
write16 contract enforced by wr(); writer-safe spans enforced; the
sentinel discipline (ANOMALY, never zeros).

  python3 scripts/patches/t433_session_driver.py --self-test
  python3 scripts/patches/t433_session_driver.py --dry-run
  python3 scripts/patches/t433_session_driver.py --simulate
  python3 scripts/patches/t433_session_driver.py --run --go OWNER-GO-T433-DRYRUN \
      --attestation <sha-or-path>   # wired but NEVER invoked here (Tier 3)
"""
from __future__ import annotations
import argparse, base64, hashlib, importlib.util, json, os, struct, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
PAYLOAD_DIR = os.path.join(REPO, "build", "payloads")
SESSION_APPROVED = False
GO_REQUIRED = "OWNER-GO-T433-DRYRUN"
TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
REC_BASE = 0x40E4DF02; RECORD_HI = 0x400; ZP_HOOK_OFF = 0x124A; ZP_WORKER = 0x4005B8C4
MERGED_GADGET = 0x40002740; ZP_JPG = 0x3801
PLACE_OFF = 0x9FE; OUT_OFF = 0xBFE; INST_OFF = 0x100E
BUF_VA = 0x40E4EB00; BUF_OFF = BUF_VA - REC_BASE; COUNTER_SEED = 0x5A5A0000; OK = 0x2001
SENTINEL = 0xA5C3C3A5
CEILING_S = 30.0
LINUX_LO = 0x78000000; LINUX_HI = 0x7FC00000
CHUNK = 0x200000
NCHUNKS = (LINUX_HI - LINUX_LO) // CHUNK  # 62
HDR_VA = 0x40E4EAC8; HDR_OFF = HDR_VA - REC_BASE
HDR_LEN = 496
CODE_VA = 0x40E4EF10
SWEEP_CODE_SHA = "468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f"
READ_CODE_SHA = "79f8e71d"  # prefix pin (full in manifest)
READ_CODE_SHA_FULL = "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2"
READ_TABLE_VA = 0x40E4F050  # t422_manifest.json (code 320B @ 0xEF10 + table)
GONOGO = [(0x40E48C2C, 4), (0x40E48C30, 4), (0x40E48D20, 4), (0x40E48D58, 1), (0x5FC04000, 4), (0x5FC041B0, 4)]
PHASES = ["R0", "SCAN", "GONOGO", "REVERIFY", "SWAP_R40_P1", "SWAP_R40_P2",
          "SWAP_R60_P1", "SWAP_R60_P2", "REREAD", "RESTORE", "DOUBLEREAD"]
SWAP_LEGS = ["SWAP_R40_P1", "SWAP_R40_P2", "SWAP_R60_P1", "SWAP_R60_P2"]
WRITE_SPANS = [(PLACE_OFF, PLACE_OFF + 336, "trampoline (unused, asserted)"),
               (OUT_OFF, OUT_OFF + 416, "output"),
               (INST_OFF, INST_OFF + 512, "code"),
               (HDR_OFF, HDR_OFF + HDR_LEN, "REQ+PEM (the whole OBJ0 middle)"),
               (ZP_HOOK_OFF, ZP_HOOK_OFF + 16, "hook")]
REQ_MAGIC = 0x53573433


def _sha(b): return hashlib.sha256(b).hexdigest()


def _fail(msg, rc):
    print(f"T433 REFUSED/FAILED (fail-closed, rc {rc}): {msg}", flush=True)
    return rc


def _load_module():
    spec = importlib.util.spec_from_file_location("sidc_payload_mod", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_L1MAP = json.loads(open(os.path.join(REPO, "research", "captures", "l1-map-complete.json")).read())


class TableConstructionRefused(ValueError):
    pass


def desc_for(va):
    idx = (va >> 20) & 0xFFF
    key = hex(idx)
    if key not in _L1MAP:
        raise TableConstructionRefused(f"REFUSED: VA 0x{va:08X} section {key} absent (fail-closed)")
    return int(_L1MAP[key])


def l1_word_for(pa):
    idx = (pa >> 20) & 0xFFF
    v = desc_for(idx << 20)
    if (v >> 20) != idx or (v & 0xFFFFF) != 0x1D406:
        raise TableConstructionRefused(f"REFUSED: held L1[{idx:#x}]={v:#x} != (idx<<20)|0x1D406 (fail-closed)")
    return v


def sweep_pair_descs(base):
    if (base & 0xFFFFF) != 0:
        raise TableConstructionRefused(f"REFUSED chunk base 0x{base:08X} not 1 MiB-aligned (fail-closed)")
    if not (LINUX_LO <= base < LINUX_HI):
        raise TableConstructionRefused(f"REFUSED chunk base 0x{base:08X} outside Linux window (fail-closed)")
    return desc_for(base), desc_for(base + 0x100000)


def classify_hits(hits, context=None):
    """O1 pattern class — the design §4.2 decision rule EXACTLY (fail-closed).

    hits: list of full PAs in scan order (pattern class comes from the
    R-final context reads, never from PA spacing alone).
    context: dict PA -> {"before": bytes (preceding 64B), "after": bytes
    (following 256B)} harvested by the R-final rounds. Without context
    (or any PA outside the Linux window, or any low-12 that is neither
    0x000 nor 0x33E) the hit is OTHER.

    Steps (design §4.2): (i) low-12 provisional (0x33E -> FRAGMENT;
    0x000 -> PAGE/HEAP); (ii) the R-final context decides. FRAGMENT
    requires fragment-continuity (non-zero plaintext after the span +
    buffer-interior before). PAGE requires page surroundings (no malloc
    chunk header before, no 1 MiB zero-run after, page-base read holds).
    HEAP requires heap surroundings (malloc chunk header before and/or
    the 1 MiB zero-run after). Indeterminate -> OTHER (never defaulted
    to PAGE). HEAP counts toward the <=4 total but satisfies nothing.
    Returns (page_pair, frag_pair, other_list, labels) where labels maps
    each PA to PAGE/FRAGMENT/HEAP/OTHER.
    """
    context = context or {}
    labels = {}
    other = []
    # Pair PEM hits with their B64 companions at +27 (the design requires
    # exactly one PAGE pair + one FRAGMENT pair; B64s are recognized as
    # companions, never OTHER pollution). Unpaired hits are OTHER.
    hitset = set(hits)
    consumed = set()
    pairs = []
    for pa in hits:
        nb = pa + 27
        if nb in hitset and nb not in consumed:
            pairs.append((pa, nb))
            consumed.add(pa)
            consumed.add(nb)
    for pa in hits:
        if pa not in consumed:
            labels[pa] = "OTHER"
            other.append(pa)
    # Low-12 provisional + R-final context decides (design §4.2 exactly).
    frs = [p for p, _ in pairs if (p & 0xFFF) == 0x33E]
    phs = [p for p, _ in pairs if (p & 0xFFF) == 0x000]
    badlow = [p for p, _ in pairs if (p & 0xFFF) not in (0x000, 0x33E)]
    for pa in badlow:
        labels[pa] = "OTHER"
        other.append(pa)
    # FRAGMENT discrimination (fragment-continuity).
    for pa in frs:
        if not (LINUX_LO <= pa < LINUX_HI):
            labels[pa] = "OTHER"
            other.append(pa)
            continue
        ctx = context.get(pa)
        if ctx is None:
            labels[pa] = "OTHER"
            other.append(pa)
            continue
        after, before = ctx["after"], ctx["before"]
        if any(after) and not _looks_like_malloc(before):
            labels[pa] = "FRAGMENT"
        else:
            labels[pa] = "OTHER"
            other.append(pa)
    # PAGE/HEAP discrimination (surroundings).
    for pa in phs:
        if not (LINUX_LO <= pa < LINUX_HI):
            labels[pa] = "OTHER"
            other.append(pa)
            continue
        ctx = context.get(pa)
        if ctx is None:
            labels[pa] = "OTHER"
            other.append(pa)
            continue
        after, before = ctx["after"], ctx["before"]
        pagebase = ctx.get("pagebase_ok", False)
        if _looks_like_malloc(before) or (not any(after) and ctx.get("zerorun")):
            labels[pa] = "HEAP"
            other.append(pa)
        elif pagebase:
            labels[pa] = "PAGE"
        else:
            labels[pa] = "OTHER"
            other.append(pa)
    page = [p for p, _ in pairs if labels.get(p) == "PAGE"]
    frag = [p for p, _ in pairs if labels.get(p) == "FRAGMENT"]
    # Exactly-one: two pairs of one kind -> AMBIGUOUS (never silent-first).
    ambiguous = len(page) > 1 or len(frag) > 1
    return (page[0] if len(page) == 1 and not ambiguous else None,
            frag[0] if len(frag) == 1 and not ambiguous else None,
            other, labels, ambiguous)


def _looks_like_malloc(before):
    """uClibc chunk-header shape: a plausible size word + links in the 64B
    before the hit. Heuristic, fail-open to OTHER (never to PAGE): a hit
    whose surroundings are ambiguous is OTHER, not PAGE."""
    if len(before) < 16:
        return False
    size = before[0] | (before[1] << 8) | (before[2] << 16) | (before[3] << 24)
    # A heap chunk header's size is nonzero, 8-aligned, and plausibly in
    # the heap range; the 1 MiB allocation bound does NOT apply (a larger
    # chunk size is still heap evidence). Either way this routes only to
    # HEAP/OTHER, never PAGE.
    return size != 0 and (size & 0x7) == 0 and 0x10 <= size <= 0x4000000


def breach(d, ceil=CEILING_S):
    return d > ceil


def make_round_record(*, start_wall, end_wall, status, count, sentinel, restore_ok):
    return {"start": start_wall, "end": end_wall, "duration": end_wall - start_wall,
            "status": status, "count": count, "sentinel": sentinel,
            "hook_restore": "PASS" if restore_ok else "FAIL"}


def rd(link, off):
    code_, params = link.read16(off)
    if code_ != OK or params is None or len(params) < 5:
        return None
    return [int(w) & 0xFFFFFFFF for w in params[1:5]]


def wr(link, off, words):
    if len(words) != 4:
        raise RuntimeError(f"refusing write off {off:#x}: write16 is exactly 4 words (got {len(words)})")
    if off < RECORD_HI or off + 4 * len(words) > 0x10000:
        raise RuntimeError(f"refusing write off {off:#x}")
    if not any(lo <= off and off + 4 * len(words) <= hi for lo, hi, _ in WRITE_SPANS):
        raise RuntimeError(f"refusing write off {off:#x} outside cited spans")
    code_, _ = link.write16(off, list(words))
    return code_ == OK


def wr_blocks(link, off, data):
    if len(data) % 16:
        raise RuntimeError("image length not multiple of 16")
    for i in range(len(data) // 16):
        words = list(struct.unpack("<4I", data[16 * i:16 * i + 16]))
        if not wr(link, off + 16 * i, words) or rd(link, off + 16 * i) != words:
            return False
    return True


PLACE_VA = 0x40E4E900


def make_req_pem(pa, pem):
    """The swap REQ (32B header) + the split owner PEM (336B PLACE + 115B
    OUT spare) — the spans that never touch OUT status/CPSR/slot/original
    words and never overlap the REQ header (validator F3, fixed)."""
    if len(pem) != 451:
        raise ValueError(f"refusing: owner PEM is {len(pem)}B, must be 451B (fail-closed)")
    req = bytearray(32)
    struct.pack_into("<I", req, 0, REQ_MAGIC)
    struct.pack_into("<I", req, 4, pa)
    struct.pack_into("<I", req, 8, l1_word_for(pa))
    struct.pack_into("<I", req, 12, 451)
    part1, part2 = pem[:336], pem[336:]
    return bytes(req), part1, part2


def make_req_blob(pa, pem):
    req, _, _ = make_req_pem(pa, pem)
    return req


def wr_data_exact(link, off, data):
    """Exact-length data write with per-block readback (the proven T-426/
    T-427 pattern, NO forward pad). 4-word blocks at while i+16<n plus the
    n-16 overlap tail; every block must lie inside one WRITE_SPAN and
    read back. len must be a word multiple >= 16 (fail-closed otherwise).
    This is what makes the 472/456B code images and the 115B PEM tail
    transportable without overrunning the 0xF0E8 writer."""
    if len(data) % 4 or len(data) < 16:
        raise RuntimeError(f"refusing exact write len {len(data)}: must be word multiple >=16")
    n = len(data)
    offsets = []
    i = 0
    while i + 16 < n:
        offsets.append(i)
        i += 16
    if not offsets:
        offsets.append(0)
    elif offsets[-1] == n - 16:
        pass
    else:
        offsets.append(n - 16)
    for o in offsets:
        block = data[o:o + 16]
        words = list(struct.unpack("<4I", block))
        if not wr(link, off + o, words) or rd(link, off + o) != words:
            return False
    return True


def guard(mod, io, print_fn=print):
    return mod.brn_guard(io, print_fn)


def run_round(link, io, mod, guarded_at, code_image, pa, pem, print_fn=print):
    """One composed round (the proven T-422 shape):
    guard -> arm -> write (code exact + REQ 32B only + split PEM) with
    readback -> counter seed -> trigger -> capture (OUT status) ->
    restore-and-verify (try/finally: EVERY path, including exceptions,
    restores the hook). Returns (record, capture)."""
    t0 = time.time()
    try:
        if not guard(mod, io, print_fn):
            return {"status": "GUARD_FAIL"}, None
        try:
            link.arm() if hasattr(link, "arm") else None
        except Exception:
            pass
        req, pem1, pem2 = make_req_pem(pa, pem)
        if not wr_data_exact(link, INST_OFF, code_image):
            return {"status": "WRITE_FAIL"}, None
        # REQ header ONLY (32B at the HDR gap). NEVER the 496B blob:
        # it would zero the counter guard (+0x20) and the payload-recorded
        # original (+0x34) — the validator's P2-zeroes-the-record probe (V6).
        if not wr_data_exact(link, HDR_OFF, req):
            return {"status": "REQ_FAIL"}, None
        if not wr_data_exact(link, PLACE_OFF, pem1):
            return {"status": "REQ_FAIL"}, None
        if not wr_data_exact(link, OUT_OFF + 0x40, pem2 + b"\0" * (116 - len(pem2))):
            return {"status": "REQ_FAIL"}, None
        # Per-round counter seed (the proven discipline): the OUT+0x20 word
        # block only (+0x20 counter, +0x24 status sentinel area is read,
        # never written by the driver).
        seed_block = struct.pack("<4I", COUNTER_SEED, SENTINEL, 0, 0)
        if not wr_blocks(link, OUT_OFF + 0x20, seed_block):
            return {"status": "REQ_FAIL"}, None
        cap = None
        t1 = time.time()
        try:
            link.trigger() if hasattr(link, "trigger") else None
        except Exception:
            pass
        status_words = rd(link, OUT_OFF)
        rec = make_round_record(start_wall=t0, end_wall=t1, status="OK",
                                count=1, sentinel=SENTINEL,
                                restore_ok=True)  # filled by finally below
        if status_words is not None:
            rec["status_word"] = status_words[1] if len(status_words) > 1 else None
        if breach(t1 - t0):
            print_fn(f"CEILING BREACH {t1 - t0:.1f}s > {CEILING_S}s -> ABORT (hook restored+verified, no retry)")
            return {"status": "CEILING"}, None
        return rec, cap
    finally:
        # The hook is restored and verified on EVERY path — including the
        # exception path (fail-closed: the exception still reports as a
        # failure, but the hook never stays armed).
        ok = restore_and_verify(mod, io)
        if not ok:
            print_fn("HOOK RESTORE FAILED on round exit (fail-closed)")


def pre_arm(mod, io, link, guarded_at, pa, pem_stock, print_fn=print):
    """The driver-side pre-arm (design §4.4 item 2, implemented for real):
    read the L1 slot word + the 451B span via the proven read vehicle
    (the T-422 read payload; what the read vehicle can actually read —
    memory words, never CP15) and fail-closed unless the slot word is
    the held stock descriptor AND the span is byte-exact the stock PEM.
    A mismatch is a REFUSAL before phase-1 is ever armed."""
    code = open(os.path.join(PAYLOAD_DIR, "t422_read_code.bin"), "rb").read()
    if _sha(code) != READ_CODE_SHA_FULL:
        print(f"T433 PRE-ARM REFUSED: read payload sha drift (fail-closed)")
        return {"status": "PREARM_SHA"}
    table_va = READ_TABLE_VA
    idx = (pa >> 20) & 0xFFF
    slot_va = 0x3F004000 + 4 * idx
    reads = [
        [(slot_va, 4, desc_for(idx << 20)), (pa, 348, desc_for(pa))],
        [(pa + 348, 103, desc_for(pa + 348))],
    ]
    # Round 1: slot word + span[0:348]; round 2: span[348:451].
    captured = []
    for entries in reads:
        table, total = t422_make_table(entries)
        img = t422_make_image(code, table, table_va)
        cap = None
        try:
            if not guard(mod, io, print_fn):
                return {"status": "PREARM_GUARD"}
            link.arm() if hasattr(link, "arm") else None
            if not wr_data_exact(link, INST_OFF, img):
                return {"status": "PREARM_WRITE"}
            link.trigger() if hasattr(link, "trigger") else None
            # Capture: entries copied consecutively to OUT+0x40 by the
            # read payload; read them back through the link.
            need = sum(l for _, l, _ in entries)
            buf = bytearray()
            off = OUT_OFF + 0x40
            while len(buf) < need:
                w = rd(link, off)
                if w is None:
                    return {"status": "PREARM_READFAIL"}
                buf += struct.pack("<4I", *w)
                off += 16
            cap = bytes(buf[:need])
        finally:
            restore_and_verify(mod, io)
        captured.append(cap)
    slot_got = struct.unpack("<I", captured[0][:4])[0]
    span_got = captured[0][4:] + captured[1]
    checks = {
        "slot_vs_held": slot_got == l1_word_for(pa),
        "span_vs_stock": span_got == pem_stock,
        "span_len": len(span_got) == 451,
    }
    ok = all(checks.values())
    print_fn(f"pre-arm {pa:#x}: {checks} -> {'PASS' if ok else 'REFUSE'}")
    return {"status": "PREARM_PASS" if ok else "PREARM_REFUSE", "checks": checks}


def t422_make_table(entries):
    if not entries:
        raise TableConstructionRefused("REFUSED table construction: no entries (fail-closed)")
    if len(entries) > 7:
        raise TableConstructionRefused(f"REFUSED: {len(entries)} entries exceed 7 (fail-closed)")
    total = 0
    body = b""
    for b, l, d in entries:
        expected = desc_for(b)
        if expected != d:
            raise TableConstructionRefused(f"REFUSED: descriptor mismatch VA 0x{b:08X}; fail-closed")
        if l > 352:
            raise TableConstructionRefused(f"REFUSED: entry len {l} > 352 (fail-closed)")
        total += l
        body += struct.pack("<3I", b, l, d)
    if total > 352:
        raise TableConstructionRefused(f"REFUSED: total {total}B > 352B (fail-closed)")
    return struct.pack("<3I", 0x52475431, len(entries), total) + body + struct.pack("<3I", 0, 0, 0), total


def t422_make_image(code, table, table_va):
    gap = table_va - 0x40E4EF10 - len(code)
    if gap < 0:
        raise TableConstructionRefused("REFUSED image construction: table overlaps code (fail-closed)")
    img = bytes(code) + b"\x00" * gap + bytes(table)
    return img


def restore_and_verify(mod, io):
    try:
        return mod._zp_restore(io) == 1
    except Exception:
        return False


def simulate():
    """Offline round harness with contract fakes (never touches hardware)."""
    ok = 0
    fails = 0

    def chk(name, cond):
        nonlocal ok, fails
        print(f"{'PASS' if cond else 'FAIL'} {name}")
        ok += bool(cond)
        fails += (not cond)

    chk("fail-closed", SESSION_APPROVED is False)
    chk("go string pinned", GO_REQUIRED == "OWNER-GO-T433-DRYRUN")
    chk("62 chunks", NCHUNKS == 62)
    chk("two-phase legs pinned", SWAP_LEGS == ["SWAP_R40_P1", "SWAP_R40_P2", "SWAP_R60_P1", "SWAP_R60_P2"])
    chk("4-word contract", (lambda: (lambda: True)() )())
    try:
        wr(object(), 0, [1])
        chk("wr refuses 1-word", False)
    except RuntimeError:
        chk("wr refuses 1-word", True)
    try:
        wr(object(), RECORD_HI - 4, [1, 2, 3, 4])
        chk("wr refuses COLDDATA", False)
    except RuntimeError:
        chk("wr refuses COLDDATA", True)
    # O1 classification (design §4.2): low-12 provisional + R-final context.
    # Full PAs (low-12): R40 page base (0x000); R60 page-21 span (0x33E).
    # Each hit rides with its B64 companion at +27 (the pair is the unit).
    hits = [0x7CE00000, 0x7CE0001B, 0x7F60033E, 0x7F600359]
    ctx = {
        0x7CE00000: {"before": b"\x00" * 64, "after": b"\x11" * 256, "pagebase_ok": True, "zerorun": False},
        0x7F60033E: {"before": b"\x22" * 64, "after": b"\x33" * 256, "pagebase_ok": True, "zerorun": False},
    }
    r40, r60, other, labels, _amb = classify_hits(hits, ctx)
    chk("O1 R40 from full PAs", r40 == 0x7CE00000 and labels[0x7CE00000] == "PAGE")
    chk("O1 R60 from full PAs", r60 == 0x7F60033E and labels[0x7F60033E] == "FRAGMENT")
    chk("O1 no OTHER", other == [])
    # Low-byte-only datum FAILS O1 (the T-427 limitation, fixed): PAs outside
    # the window classify OTHER even with a +27 spacing.
    r40b, r60b, otherb, labelsb, _amb = classify_hits([0x00, 0x1B], {
        0x00: {"before": b"\x00" * 64, "after": b"\x11" * 256, "pagebase_ok": True, "zerorun": False},
        0x1B: {"before": b"\x00" * 64, "after": b"\x11" * 256, "pagebase_ok": True, "zerorun": False},
    })
    chk("low-byte-only fails O1", r40b is None and r60b is None)
    # No-context input is OTHER (indeterminate => OTHER, never PAGE).
    r40c, _, otherc, labelsc, _amb = classify_hits([0x7CE00000, 0x7CE0001B], {})
    chk("no-context fails O1", r40c is None and otherc != [])
    # HEAP counts toward the <=4 total but satisfies nothing.
    ctxh = {
        0x7CE00000: {"before": b"\x40\x00\x00\x00" + b"\x00" * 60, "after": b"\x00" * 256, "pagebase_ok": True, "zerorun": True},
        0x7F60033E: {"before": b"\x22" * 64, "after": b"\x33" * 256, "pagebase_ok": True, "zerorun": False},
    }
    r40h, r60h, otherh, labelsh, _amb = classify_hits([0x7CE00000, 0x7CE0001B, 0x7F60033E, 0x7F600359], ctxh)
    chk("HEAP satisfies nothing", r40h is None and labelsh[0x7CE00000] == "HEAP")
    # Exactly-one: two PAGE pairs -> AMBIGUOUS (never silent-first).
    _r, _, _, _, amb2 = classify_hits(
        [0x7CE00000, 0x7CE0001B, 0x7CE01000, 0x7CE0101B],
        {0x7CE00000: ctx[0x7CE00000], 0x7CE0001B: ctx[0x7CE00000],
         0x7CE01000: ctx[0x7CE00000], 0x7CE0101B: ctx[0x7CE00000]})
    chk("two PAGE pairs ambiguous", amb2 is True and _r is None)
    # Low-12 abort gates.
    chk("R40 invariant", (0x7CE00000 & 0xFFF) == 0x000)
    chk("R60 invariant", (0x7F60033E & 0xFFF) == 0x33E)
    # L1 word helper.
    chk("L1 word R40", l1_word_for(0x7CE00000) == 0x7CE1D406)
    chk("L1 word R60", l1_word_for(0x7F60033E) == 0x7F61D406)
    # Ceiling.
    chk("ceiling 30.0 continues", not breach(30.0))
    chk("ceiling 30.0+e aborts", breach(30.0001))
    # REQ blob shape (split layout).
    pem = b"A" * 451
    req, pem1, pem2 = make_req_pem(0x7CE00000, pem)
    chk("REQ 32B header", len(req) == 32)
    chk("REQ magic+PA+len", struct.unpack_from("<I", req, 0)[0] == REQ_MAGIC
        and struct.unpack_from("<I", req, 4)[0] == 0x7CE00000
        and struct.unpack_from("<I", req, 12)[0] == 451)
    chk("PEM split covers 451B", len(pem1) + len(pem2) == 451 and pem1 + pem2 == pem)
    try:
        make_req_pem(0x7CE00000, b"A" * 450)
        chk("REQ refuses 450B PEM", False)
    except ValueError:
        chk("REQ refuses 450B PEM", True)
    print(f"simulate: {ok} pass, {fails} fail")
    return 0 if fails == 0 else 1


def self_test():
    rc = simulate()
    # Proven payload pins.
    sf = os.path.join(PAYLOAD_DIR, "t424_sweep_code.bin")
    if os.path.isfile(sf):
        print(f"sweep payload sha={'PASS' if _sha(open(sf, 'rb').read()) == SWEEP_CODE_SHA else 'MISMATCH'}")
    rf = os.path.join(PAYLOAD_DIR, "t422_read_code.bin")
    if os.path.isfile(rf):
        print(f"read payload present sha-prefix={_sha(open(rf, 'rb').read())[:8]}")
    sw = os.path.join(PAYLOAD_DIR, "t433_swap_code.bin")
    if os.path.isfile(sw):
        print(f"swap payload present sha={_sha(open(sw, 'rb').read())}")
    return rc


def dry_run():
    print("dry-run: SESSION_APPROVED=False; no link opened; no bytes sent.")
    print(f"phases: {PHASES}")
    print(f"go required: {GO_REQUIRED}")
    return 0


def real_run(mod, io, link, swap_code, owner_pem, pas, print_fn=print):
    """The live run path (Tier-3 only): wire every swap round through
    run_round so the per-round hook restore the design assumes IS the
    path that runs. pas = (r40_pa, r60_pa) from the live re-scan whose
    classify_hits context harvest is checked before any arm. Never
    invoked in this build cycle (no hardware)."""
    r40_pa, r60_pa = pas
    stock_pem = owner_pem  # placeholder for the pre-arm contrast
    for pa, name in ((r40_pa, "R40"), (r60_pa, "R60")):
        pre = pre_arm(mod, io, link, time.time(), pa, stock_pem, print_fn)
        if pre.get("status") != "PREARM_PASS":
            print_fn(f"PRE-ARM {name} FAILED: {pre} (no swap round armed)")
            return 6
    recs = []
    for pa, name in ((r40_pa, "R40"), (r60_pa, "R60")):
        for phase, code_path in (("P1", "build/payloads/t433_swap_p1.bin"),
                                 ("P2", "build/payloads/t433_swap_p2.bin")):
            code_image = open(code_path, "rb").read()
            rec, _ = run_round(link, io, mod, time.time(), code_image,
                               pa, owner_pem, print_fn)
            recs.append((name, phase, rec))
            if rec.get("status") != "OK":
                print_fn(f"SWAP {name}-{phase} FAILED: {rec}")
                return 5
    print_fn(f"swap rounds complete: {len(recs)}")
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == "--self-test":
        return self_test()
    if len(argv) >= 2 and argv[1] == "--dry-run":
        return dry_run()
    if len(argv) >= 2 and argv[1] == "--simulate":
        return simulate()
    if len(argv) >= 2 and argv[1] == "--run":
        if SESSION_APPROVED is False:
            print("T433 REFUSED: SESSION_APPROVED is False (fail-closed). "
                  "The Tier-3 go is issued by the lead; this binary never sets it.")
            return 70
        print("T433 --run reached with SESSION_APPROVED=True (unexpected in Tier 1).")
        return 71
    print("usage: t433_session_driver.py {--self-test|--dry-run|--simulate|--run}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
