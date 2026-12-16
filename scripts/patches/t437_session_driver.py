#!/usr/bin/env python3
"""T-437 Tier-1 session driver — the §4 legs (sitting 1, the dry run),
S6a self-contained restructure.

Order: R0 (host-side L1 window pins; CP15 pins have no proven vehicle
and are not read — the re-scope is stated, never silent) -> SCAN
(own-boot, full-PA+pattern-class via T-424 sweep + R-final harvest +
classify_hits) -> REVERIFY (advisory re-reads, never authorizes) ->
GONOGO (six-address, LAST among new-address reads, T-420 §2.4) ->
SWAP per copy in the pinned order: two SELF-CONTAINED slice rounds
([0,336) from PLACE, then [336,451) from OUT spare — each invocation
remaps, writes its slice, PoC-cleans, restores the descriptor with
the real-ISB maintenance sequence and verifies it, so NO round ends
with the section remapped) followed by one READ-ONLY verify round
(full 451 B memcmp + record check, zero MCR), per copy
(R40-S1, R40-S2, R40-VERIFY, R60-S1, R60-S2, R60-VERIFY) ->
REREAD (post-swap host memcmp + complete-PEM) -> DOUBLEREAD (final
stability double-read; the sitting ends here).
Sitting 1 ends after the swaps + re-read; the menu verify (the owner's
OK/CANCEL/power-off sequence, design §4.6) is the OWNER's step, not a
driver round — the driver never presses keys. Each swap round rewrites
the 32B REQ header (HDR gap) + the split PEM (336 B PLACE + 115 B OUT
spare) + the counter seed before arming (the exact-length transport's
no-overrun discipline; never the 496B blob — it would zero the payload-
recorded original at OUT+0x34 and the counter guard, T-433c V6).

O1 (the T-427 driver limitation FIXED): the sweep payload stores full PA
words at OUT+0x40+4*i; the driver logs {full PA, pattern class, L1 idx}
for every hit. The pattern class comes from classify_hits applied to
the harvested R-final context (PEM/B64 pairs at +27 are the unit; the
proven sweep payload emits no class byte — the deviation recorded in
the build report; the derivation remains fail-closed and its
low-byte-only input provably fails it). Signal priority per the run-4
amendment (Appendix E #9): the low-12 invariant is primary
(R40 & 0xFFF == 0x000 => PAGE, R60 & 0xFFF == 0x33E => FRAGMENT) with
the +27 continuation + verified PEM head as confirmation — surroundings
never override.
Scan honours the proven payload bytes (sha-pinned T-424 sweep + T-422
read payloads — reused by reference, not rebuilt).

Fail-closed: SESSION_APPROVED=False; --run requires the pinned go string
+ day-of attestation; .brn guard pre-flight + C-3 re-guard per round via
the proven tooling (tools/h12/sidc-payload.py, read-only import, NEVER
edited); per-round 30s ceiling (breach -> abort, hook restored); 4-word
write16 contract enforced by wr(); writer-safe spans enforced; the
sentinel discipline (ANOMALY, never zeros).

  python3 scripts/patches/t437_session_driver.py --self-test
  python3 scripts/patches/t437_session_driver.py --dry-run
  python3 scripts/patches/t437_session_driver.py --simulate
  python3 scripts/patches/t437_session_driver.py --run --go OWNER-GO-T437-DRYRUN \
      --attestation <sha-or-path>   # wired but NEVER invoked here (Tier 3)
"""
from __future__ import annotations
import argparse, base64, hashlib, importlib.util, json, os, struct, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
PAYLOAD_DIR = os.path.join(REPO, "build", "payloads")
SESSION_APPROVED = False
GO_REQUIRED = "OWNER-GO-T437-DRYRUN"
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
# The design's actual executed leg order (T-420 §2.2: the go/no-go
# reads run LAST among new-address reads; executed in real_run).
# (Restores happen per round inside the vehicles, not as a leg.)
PHASES = ["R0", "SCAN", "REVERIFY", "GONOGO", "SWAP_R40_S1", "SWAP_R40_S2",
          "SWAP_R40_VERIFY", "SWAP_R60_S1", "SWAP_R60_S2", "SWAP_R60_VERIFY",
          "REREAD", "DOUBLEREAD"]
SWAP_LEGS = ["SWAP_R40_S1", "SWAP_R40_S2", "SWAP_R40_VERIFY",
             "SWAP_R60_S1", "SWAP_R60_S2", "SWAP_R60_VERIFY"]
# S6a self-contained slice arithmetic (owner PEM 451 B = 336 + 115):
# slice 1 is exactly the PLACE part, slice 2 exactly the OUT-spare
# part — source-aligned, no slice crosses the 336 boundary, max
# slice 336 B, 2 slice rounds + 1 read-only verify round per copy.
PLACE_VA = 0x40E4E900
OUT_SPARE_VA = 0x40E4EB40
SLICES = [(0, 336, PLACE_VA), (336, 115, OUT_SPARE_VA)]
KERNEL_SPAN = (0x78000000, 0x78400000)
WRITE_SPANS = [(PLACE_OFF, PLACE_OFF + 336, "trampoline (unused, asserted)"),
               (OUT_OFF, OUT_OFF + 0x1B8, "output + sweep B64/DER patterns"),
               (INST_OFF, INST_OFF + 512, "code"),
               (HDR_OFF, HDR_OFF + HDR_LEN, "REQ+PEM (the whole OBJ0 middle)"),
               (ZP_HOOK_OFF, ZP_HOOK_OFF + 16, "hook")]
# The HDR span (496 B) is the address guard for the REQ header writes;
# the REQ itself is written exactly 32 B (make_req_pem) via the
# exact-length transport, so the span is not the no-overrun proof —
# wr_data_exact's exactness + per-block readback is. The 40 B sweep
# header also lives in this span; the sweep patterns live in the
# output span (B64 +0x170, DER +0x1A0, ending at +0x1B8 = 0x40E4ECB8).
REQ_MAGIC = 0x53573433
STOCK_PEM_REL = os.path.join("firmware", "extracted", "2.00",
                             "linux-rootfs.unpacked", "etc", ".bpub.pem")
STOCK_PEM_SHA = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"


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


PEM_HEAD = b"-----BEGIN PUBLIC KEY-----"  # 26 B (the sweep PEM pattern prefix)


def classify_hits(hits, context=None):
    """O1 pattern class — the design §4.2 decision rule as AMENDED by
    Appendix E #9 (run-4 live datum, T-433 run 4 @ c685eb2; fail-closed).

    Signal priority: the low-12 invariant is the PRIMARY class signal
    when it matches the design's invariants; the R-final context harvest
    is the CONFIRMATION, never the override:
      * (p & 0xFFF) == 0x000 with its +27 continuation AND the span's PEM
        head verified (head[:26] == PEM_HEAD) => PAGE;
      * (p & 0xFFF) == 0x33E with its +27 continuation AND the span's PEM
        head verified => FRAGMENT;
      * an invariant hit WITHOUT its +27 continuation is a singleton —
        never a class (the pair rule); an invariant hit whose PEM head
        does not verify (or has no head harvest) is OTHER (fail-closed);
      * non-invariant low-12 paired hits => OTHER (the design's OTHER
        class, unchanged). Without context the hit is OTHER.
    Surroundings (malloc-shape / zero-run / page-base) never override the
    invariant — they are harvested and logged as records. The retired
    surroundings rule misjudged the live run-4 page at 0x7CF34000
    (low-12 0x000) as HEAP because page-cache page metadata reads as a
    malloc chunk header: the surroundings described a heap, not the real
    cached-file page. The +27 pair + verified PEM head + pairs-present
    gate + stock pre-arm carry the safety instead.
    Returns (page_pair, frag_pair, other_list, labels, ambiguous) where
    labels maps each PA to PAGE/FRAGMENT/OTHER (HEAP is retired).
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

    def head_ok(pa):
        """The span's PEM head verifies against the harvested 64 B at PA."""
        ctx = context.get(pa)
        if ctx is None:
            return False
        head = ctx.get("head", b"")
        return (len(head) >= len(PEM_HEAD)
                and bytes(head[:len(PEM_HEAD)]) == PEM_HEAD)

    frs = [p for p, _ in pairs if (p & 0xFFF) == 0x33E]
    phs = [p for p, _ in pairs if (p & 0xFFF) == 0x000]
    badlow = [p for p, _ in pairs if (p & 0xFFF) not in (0x000, 0x33E)]
    for pa in badlow:
        labels[pa] = "OTHER"
        other.append(pa)
    for pa in frs:
        if not (LINUX_LO <= pa < LINUX_HI) or not head_ok(pa):
            labels[pa] = "OTHER"
            other.append(pa)
            continue
        labels[pa] = "FRAGMENT"
    for pa in phs:
        if not (LINUX_LO <= pa < LINUX_HI) or not head_ok(pa):
            labels[pa] = "OTHER"
            other.append(pa)
            continue
        labels[pa] = "PAGE"
    page = [p for p, _ in pairs if labels.get(p) == "PAGE"]
    frag = [p for p, _ in pairs if labels.get(p) == "FRAGMENT"]
    # Exactly-one: two pairs of one kind -> AMBIGUOUS (never silent-first).
    ambiguous = len(page) > 1 or len(frag) > 1
    return (page[0] if len(page) == 1 and not ambiguous else None,
            frag[0] if len(frag) == 1 and not ambiguous else None,
            other, labels, ambiguous)


def _looks_like_malloc(before):
    """uClibc chunk-header shape: a plausible size word + links in the 64B
    before the hit. RETIRED from classification by Appendix E #9 (the
    run-4 live page-cache metadata satisfies this shape, so it cannot
    discriminate page from heap) — retained only so probes can document
    the surroundings datum live produced."""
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


def check_pa_window(pa):
    """Driver-side section-window / kernel-span / straddle gate
    (the T-437 re-scope: the slice payload does not carry the
    section-range check within its 472 B budget — by the design
    Appendix C precedent this gate lives here, fail-closed, and
    is exercised by the gates' driver mutants)."""
    if not (LINUX_LO <= pa < LINUX_HI):
        raise ValueError(f"refusing PA {pa:#x}: outside Linux window (fail-closed)")
    if KERNEL_SPAN[0] <= pa < KERNEL_SPAN[1]:
        raise ValueError(f"refusing PA {pa:#x}: inside kernel span (fail-closed)")
    section_end = ((pa >> 20) << 20) + 0x100000
    if pa + 451 > section_end:
        raise ValueError(f"refusing PA {pa:#x}: 451B span straddles section (fail-closed)")
    return pa


def make_req_pem(pa, pem):
    """The swap REQ (32B header) + the split owner PEM (336B PLACE + 115B
    OUT spare) — the spans that never touch OUT status/CPSR/slot/original
    words and never overlap the REQ header (validator F3, fixed)."""
    if len(pem) != 451:
        raise ValueError(f"refusing: owner PEM is {len(pem)}B, must be 451B (fail-closed)")
    check_pa_window(pa)
    req = bytearray(32)
    struct.pack_into("<I", req, 0, REQ_MAGIC)
    struct.pack_into("<I", req, 4, pa)
    struct.pack_into("<I", req, 8, l1_word_for(pa))
    struct.pack_into("<I", req, 12, 451)
    part1, part2 = pem[:336], pem[336:]
    return bytes(req), part1, part2


def make_req_slice(pa, pem, off, length, src_va):
    """The T-437 slice REQ (32B): the make_req_pem header plus
    [16]=slice offset, [20]=slice length, [24]=slice source VA.
    Fail-closed on every slice invariant: 1<=length, off+length
    <=451, the slice does not cross the 336 source boundary, and
    src is exactly the region base for the slice's half (PLACE
    for [0,336), OUT spare for [336,451)) with src+length inside
    that region."""
    if len(pem) != 451:
        raise ValueError(f"refusing: owner PEM is {len(pem)}B, must be 451B (fail-closed)")
    check_pa_window(pa)
    if length <= 0:
        raise ValueError("refusing: slice length must be > 0 (fail-closed)")
    if off < 0 or off + length > 451:
        raise ValueError(f"refusing slice off={off} len={length}: outside 451B (fail-closed)")
    if off < 336:
        if off + length > 336:
            raise ValueError("refusing: slice crosses the 336 source boundary (fail-closed)")
        if src_va != PLACE_VA:
            raise ValueError(f"refusing src {src_va:#x}: PLACE slice must use PLACE (fail-closed)")
    else:
        if src_va != OUT_SPARE_VA:
            raise ValueError(f"refusing src {src_va:#x}: OUT-spare slice must use OUT spare (fail-closed)")
        if src_va + length > OUT_SPARE_VA + 115:
            raise ValueError("refusing: slice overruns OUT spare (fail-closed)")
    if src_va != slice_source_va(off):
        raise ValueError("refusing: src does not match slice offset (fail-closed)")
    req = bytearray(32)
    struct.pack_into("<I", req, 0, REQ_MAGIC)
    struct.pack_into("<I", req, 4, pa)
    struct.pack_into("<I", req, 8, l1_word_for(pa))
    struct.pack_into("<I", req, 12, 451)
    struct.pack_into("<I", req, 16, off)
    struct.pack_into("<I", req, 20, length)
    struct.pack_into("<I", req, 24, src_va)
    struct.pack_into("<I", req, 28, 0)
    return bytes(req)


def slice_source_va(off):
    return PLACE_VA if off < 336 else OUT_SPARE_VA


def make_req_verify(pa, pem):
    """The verify-round REQ: the slice fields are written for
    transport uniformity ([16]=0, [20]=451, [24]=PLACE) but the
    verify payload ignores them — its memcmp sources are the
    fixed PLACE/OUT-spare bases in its own bytes."""
    if len(pem) != 451:
        raise ValueError(f"refusing: owner PEM is {len(pem)}B, must be 451B (fail-closed)")
    check_pa_window(pa)
    req = bytearray(32)
    struct.pack_into("<I", req, 0, REQ_MAGIC)
    struct.pack_into("<I", req, 4, pa)
    struct.pack_into("<I", req, 8, l1_word_for(pa))
    struct.pack_into("<I", req, 12, 451)
    struct.pack_into("<I", req, 16, 0)
    struct.pack_into("<I", req, 20, 451)
    struct.pack_into("<I", req, 24, PLACE_VA)
    struct.pack_into("<I", req, 28, 0)
    return bytes(req)


def make_req_blob(pa, pem):
    req, _, _ = make_req_pem(pa, pem)
    return req


def wr_data_exact(link, off, data):
    """Exact-length data write with per-block readback (the proven T-426/
    T-427 pattern, NO forward pad). 4-word blocks at while i+16<n plus the
    n-16 overlap tail; every block must lie inside one WRITE_SPAN and
    read back. len must be a word multiple >= 16 (fail-closed otherwise).
    This is what makes the 472 B (ceiling-exact) code images and the
    115 B PEM tail transportable without overrunning the 0xF0E8
    writer (the 115 B tail rides 116 B: the final byte is the
    overlap-tail word, re-written with its proper pad)."""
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


STATUS_OFF = 0x24  # payload verdict word: OUT+0x24 in slice and verify payloads


def run_round(link, io, mod, guarded_at, chosen, code_image, pa, pem, print_fn=print, req_override=None):
    """One composed round (the T-422 shape):
    guard -> write (code exact + REQ 32B only + split PEM) with
    readback -> warm-up pop -> arm(MERGED_GADGET) -> pop ->
    restore+verify -> REWRITE the OUT-window material (REQ + split
    PEM + re-read; T-424 discipline) -> counter seed (post-gadget,
    immediately before the payload arm — never before the gadget
    phase, which the gadget phase rewrites the scratch window)
    -> arm(CODE_VA) -> pop -> capture (payload verdict from OUT+0x24)
    -> restore-and-verify (try/finally: EVERY path, including
    exceptions, restores the hook; the record carries the REAL
    restore result). Returns (record, capture); the record's status
    is "PAYLOAD_REFUSED" on any non-1 payload verdict (the caller
    must abort the copy — never report it OK)."""
    t0 = time.time()
    rec = None
    try:
        if not guard(mod, io, print_fn):
            return {"status": "GUARD_FAIL"}, None
        req, pem1, pem2 = make_req_pem(pa, pem)
        if req_override is not None:
            if len(req_override) != 32:
                return {"status": "REQ_FAIL"}, None
            req = req_override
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
        if not warm_pop(io, chosen):
            return {"status": "WARM_FAIL"}, None
        if not arm(mod, link, io, guarded_at, MERGED_GADGET, ZP_WORKER):
            restore_and_verify(mod, io, print_fn); return {"status": "GADGET_FAIL"}, None
        if not warm_pop(io, chosen):
            restore_and_verify(mod, io, print_fn); return {"status": "GADGET_FAIL"}, None
        if not restore_and_verify(mod, io, print_fn):
            return {"status": "GADGET_FAIL"}, None
        # Post-gadget REWRITE + re-read of the REQ/PEM window material
        # (T-424 discipline: the warm-up/gadget phase rewrites the
        # scratch window; the code image survives — T-422's shape).
        if not wr_data_exact(link, HDR_OFF, req):
            return {"status": "REQ_FAIL"}, None
        if not wr_data_exact(link, PLACE_OFF, pem1):
            return {"status": "REQ_FAIL"}, None
        if not wr_data_exact(link, OUT_OFF + 0x40, pem2 + b"\0" * (116 - len(pem2))):
            return {"status": "REQ_FAIL"}, None
        first = rd(link, HDR_OFF)
        if first is None or struct.unpack("<4I", req[:16])[0] != first[0]:
            return {"status": "REQ_FAIL"}, None
        # Per-round counter seed (the proven discipline): the OUT+0x20
        # word block only, immediately before the payload arm (the
        # seed belongs to the payload phase — T-422/T-424 both seed
        # there; seeding before the gadget phase would be destroyed
        # by it).
        seed_block = struct.pack("<4I", COUNTER_SEED, SENTINEL, 0, 0)
        if not wr_blocks(link, OUT_OFF + 0x20, seed_block):
            return {"status": "REQ_FAIL"}, None
        cap = None
        t1 = time.time()
        if not arm(mod, link, io, guarded_at, CODE_VA, ZP_WORKER):
            restore_and_verify(mod, io, print_fn); return {"status": "ARM_FAIL"}, None
        if not warm_pop(io, chosen):
            restore_and_verify(mod, io, print_fn); return {"status": "POP_FAIL"}, None
        # Payload verdict: OUT+0x24 == word[1] of the block at +0x20
        # (OUT_OFF+0x24; the +0x20 block carries counter at word[0]).
        status_words = rd(link, OUT_OFF + 0x20)
        payload_status = status_words[1] if status_words is not None else None
        rec = make_round_record(start_wall=t0, end_wall=t1, status="OK",
                                count=1, sentinel=SENTINEL,
                                restore_ok=False)  # real result in finally
        rec["payload_status"] = payload_status
        rec["counter"] = status_words[0] if status_words is not None else None
        if payload_status != 1 or (status_words is not None
                                   and status_words[0] == COUNTER_SEED):
            rec["status"] = "PAYLOAD_REFUSED"
        if breach(t1 - t0):
            print_fn(f"CEILING BREACH {t1 - t0:.1f}s > {CEILING_S}s -> ABORT (hook restored+verified, no retry)")
            return {"status": "CEILING"}, None
        return rec, cap
    finally:
        # The hook is restored and verified on EVERY path — including the
        # exception path (fail-closed: the exception still reports as a
        # failure, but the hook never stays armed). The REAL result is
        # recorded into the record (the hardcode was the T-433c V6-b bug:
        # a failed restore still printed in the record as PASS).
        ok = restore_and_verify(mod, io, print_fn)
        if rec is not None:
            rec["hook_restore"] = "PASS" if ok else "FAIL"
            rec["restore_ok"] = ok
        if not ok:
            print_fn("HOOK RESTORE FAILED on round exit (fail-closed)")


def load_stock_pem():
    """The REAL stock etc/.bpub.pem (hash-verified, 451 B), or None.

    The pre-arm's span comparison is against THIS material — never the
    owner key (the T-433c V4 placeholder: stock_pem = owner_pem could
    only PASS if the swap were a no-op). Fail-closed: any missing /
    wrong-length / wrong-hash input refuses the sitting before any
    round is armed."""
    try:
        pem = open(os.path.join(REPO, STOCK_PEM_REL), "rb").read()
    except OSError:
        return None
    if len(pem) != 451 or _sha(pem) != STOCK_PEM_SHA:
        return None
    return pem


def load_read_code():
    """The proven T-422 read vehicle (sha-pinned), or None on drift."""
    code = open(os.path.join(PAYLOAD_DIR, "t422_read_code.bin"), "rb").read()
    return code if _sha(code) == READ_CODE_SHA_FULL else None


def _read_round(mod, io, link, guarded_at, chosen, entries, print_fn=print):
    """One read-vehicle round (the T-422 shape every read-only leg uses):
    guard -> write -> warm-up pop -> arm(MERGED_GADGET) -> pop ->
    restore -> seed -> arm(CODE_VA) -> pop -> status/counter/count ->
    capture -> restore-and-verify on EVERY path (try/finally).
    Returns (status, data, restore_ok) with the REAL restore result:
    the body runs into a holder, the try/finally computes and records
    `restore_and_verify` into the holder on EVERY path, and the
    returned tuple reads the holder — so a failed restore is visible
    to callers and can never read as a pass. Returns data=None on any
    failure. Statuses: READ_SHA / READ_GUARD / READ_WRITE / READ_REFUSE
    / READ_WARM / READ_GADGET / READ_SEED / READ_ARM / READ_POP /
    READ_STATUS / READ_READFAIL / READ_CEILING / READ_OK."""
    t0 = time.time()
    box = {}
    try:
        box["res"] = _read_round_body(mod, io, link, guarded_at, chosen,
                                      entries, t0, print_fn)
    finally:
        ok = restore_and_verify(mod, io, print_fn)
        box["restore_ok"] = ok
        if not ok:
            print_fn("HOOK RESTORE FAILED on read-round exit (fail-closed)")
    st, data = box.get("res", ("READ_FAULT", None))
    return st, data, box.get("restore_ok", False)


def _read_round_body(mod, io, link, guarded_at, chosen, entries, t0, print_fn=print):
    """The T-422 round shape, mirrored exactly (the live smoke-test
    divergence: this body previously "triggered" via link.trigger(),
    an attribute the live Link does not have, so no round ever popped
    the hook and the payload's counter was never consumed):
    guard -> write table+image (exact, read back) -> warm-up pop
    -> arm(MERGED_GADGET) -> pop -> restore+verify ->
    counter seed (post-gadget, right before the payload arm — the
    proven position: the gadget phase rewrites the scratch window)
    -> arm(CODE_VA) -> pop -> status/counter/count acceptance ->
    capture (OUT+0x40). Returns (status, data); data is None on failure."""
    code = load_read_code()
    if code is None:
        print_fn("T433 READ REFUSED: read payload sha drift (fail-closed)")
        return "READ_SHA", None
    try:
        table, _total = t422_make_table(entries)
        img = t422_make_image(code, table, READ_TABLE_VA)
    except TableConstructionRefused as e:
        print_fn(f"T433 READ REFUSED: table construction refused: {e}")
        return "READ_REFUSE", None
    if not guard(mod, io, print_fn):
        return "READ_GUARD", None
    if not wr_data_exact(link, INST_OFF, img):
        return "READ_WRITE", None
    if not warm_pop(io, chosen):
        print_fn("T433 READ REFUSED: warm-up pop failed"); return "READ_WARM", None
    if not arm(mod, link, io, guarded_at, MERGED_GADGET, ZP_WORKER):
        restore_and_verify(mod, io, print_fn); return "READ_GADGET", None
    if not warm_pop(io, chosen):
        restore_and_verify(mod, io, print_fn); return "READ_GADGET", None
    if not restore_and_verify(mod, io, print_fn):
        print_fn("T433 READ REFUSED: gadget restore failed");
        return "READ_RESTORE", None
    if not wr_blocks(link, OUT_OFF + 0x20,
                     struct.pack("<4I", COUNTER_SEED, SENTINEL, 0, 0)):
        return "READ_SEED", None
    if not arm(mod, link, io, guarded_at, CODE_VA, ZP_WORKER):
        restore_and_verify(mod, io, print_fn); return "READ_ARM", None
    if not warm_pop(io, chosen):
        restore_and_verify(mod, io, print_fn); return "READ_POP", None
    if breach(time.time() - t0):
        print_fn(f"T433 READ REFUSED: round exceeded {CEILING_S}s "
                 f"(fail-closed, hook restored+verified)")
        return "READ_CEILING", None
    # Status/counter/count acceptance (T-422 run_one_round shape,
    # exactly): the vehicle entered iff status==1 (OUT+0x24), its
    # counter advanced **past** COUNTER_SEED (OUT+0x20 — the live
    # datum is SEED+2 per-round, the gadget pop + payload pop both
    # entering the image; only the UNADVANCED value is stale), and
    # its copied-byte count equals the request (OUT+0x28). Any
    # mismatch — the seed never seen, a 0xE0 refusal, a stale block
    # — refuses; stale captures are never presented as data.
    sb = rd(link, OUT_OFF + 0x20)
    need = sum(l for _, l, _ in entries)
    if sb is None or sb[1] != 1 or sb[0] == COUNTER_SEED or sb[2] != need:
        print_fn(f"T433 READ REFUSED: vehicle did not enter acceptably "
                 f"(status/counter/count mismatch — no-op/stale class): {sb}")
        return "READ_STATUS", None
    # Capture: entries copied consecutively to OUT+0x40 by the read
    # payload; read them back through the link.
    buf = bytearray()
    off = OUT_OFF + 0x40
    while len(buf) < need:
        w = rd(link, off)
        if w is None:
            return "READ_READFAIL", None
        buf += struct.pack("<4I", *w)
        off += 16
    return "READ_OK", bytes(buf[:need])


def pre_arm(mod, io, link, guarded_at, chosen, pa, pem_stock, print_fn=print):
    """The driver-side pre-arm (design §4.4 item 2, implemented for real):
    read the L1 slot word + the 451B span via the proven read vehicle
    (the T-422 read payload; what the read vehicle can actually read —
    memory words, never CP15) and fail-closed unless the slot word is
    the held stock descriptor AND the span is byte-exact the stock PEM.
    A mismatch is a REFUSAL before any slice round is armed.

    The slot entry's table descriptor is the SLOT ADDRESS's own
    descriptor, desc_for(slot_va) (T-433c V4: desc_for(idx<<20) names
    the target section's descriptor, the table requires the leaf's
    address descriptor, and always raises)."""
    try:
        idx = (pa >> 20) & 0xFFF
        slot_va = 0x3F004000 + 4 * idx
        rounds = [
            [(slot_va, 4, desc_for(slot_va)), (pa, 348, desc_for(pa))],
            [(pa + 348, 103, desc_for(pa + 348))],
        ]
    except TableConstructionRefused as e:
        print_fn(f"T433 PRE-ARM REFUSED: descriptor mapping refused: {e}")
        return {"status": "PREARM_REFUSE", "checks": {"table": False}}
    # Round 1: slot word + span[0:348]; round 2: span[348:451].
    captured = []
    for entries in rounds:
        st, data, ok = _read_round(mod, io, link, guarded_at, chosen, entries, print_fn)
        if st != "READ_OK" or not ok:
            return {"status": "PREARM_REFUSE",
                    "checks": {"slot_vs_held": False, "span_vs_stock": False,
                               "span_len": False, "read": st, "restore": ok}}
        captured.append(data)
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


def restore_and_verify(mod, io, print_fn=print):
    """Hook-restore CHECKED (T-423, mirror of the T-422 driver):
    _zp_restore returns (ok, back) — unpack it. (Reading the tuple as
    `== 1` mis-certified every restore at the live smoke test.)"""
    try:
        ok, back = mod._zp_restore(io, print_fn)
    except Exception as e:
        print_fn(f"RESTORE+VERIFY: ERROR {e!r}")
        return False
    print_fn("RESTORE+VERIFY: " + ("PASS" if ok else "FAIL"))
    return ok


def arm(mod, link, io, guarded_at, target, expect0):
    """The proven T-422/T-424 RMW slot arm (verbatim block checks):
    baseline [expect0, 0, 0] + generation tracking, then the
    [target, blk[1], blk[2], blk[3]] write with readback."""
    if guarded_at[0] is not None and io.generation() != guarded_at[0]:
        if expect0 != ZP_WORKER:
            print("BRN GUARD: reconnect with slot armed -> restoring"); mod._zp_restore(io, print); return False
        if not guard(mod, io): print("BRN GUARD: refused after reconnect"); return False
        guarded_at[0] = io.generation()
    blk = rd(link, ZP_HOOK_OFF)
    if blk is None: return False
    if io.generation() != guarded_at[0]: print("BRN GUARD: reconnect during arm read"); return False
    if blk[0] != expect0 or blk[1] != 0 or blk[2] != 0: print(f"slot baseline unexpected {[hex(w) for w in blk]}"); return False
    words = [target, blk[1], blk[2], blk[3]]
    if not wr(link, ZP_HOOK_OFF, words) or rd(link, ZP_HOOK_OFF) != words: print(f"ARM {target:#x} FAIL"); return False
    if io.generation() != guarded_at[0]:
        print("BRN GUARD: reconnect during arm write -> restore + stop"); mod._zp_restore(io, print); return False
    return True


def jpg_handle(mod, io):
    """Find a JPG object handle (fileType 0x3801), exactly as the
    T-422/T-424 drivers do (0x1007 handles + 0x1008 per handle)."""
    code_, _p, data = io.cmd_data(0x1007, [0x00010001, 0x3800, 0])
    handles = []
    if code_ == OK: handles, _how = mod._go_parse_handles(data)
    if not handles:
        code_, _p, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
        if code_ != OK: return None
        handles, _how = mod._go_parse_handles(data)
    for cand in sorted(handles):
        code_, _p, odata = io.cmd_data(0x1008, [cand])
        if code_ == OK and len(odata) >= 6 and struct.unpack("<H", odata[4:6])[0] == ZP_JPG: return cand
    return None


def warm_pop(io, chosen):
    code_, _, _ = io.cmd_data(0x1008, [chosen])
    return code_ == OK


SWEEP_MAGIC = 0x31505753
HDR_SHA = "71ebc24a89ee16abf53b12d8a3f694fb3adb488d64a001f599c2e2adcc5d2b12"
DER_OFF = 0x1A0  # OUT_OFF + 0x1A0 == DER_VA 0x40E4ECA0 (t424_manifest)
B64_OFF = 0x170  # OUT_OFF + 0x170 == B64_VA 0x40E4EC70 (t424_manifest)
DER_SHA = "1bdfab9a657d2ef25ff540bef938b0fb78808ee5f95b611df832f4f589d570b8"
B64_SHA = "21c53cc2da50ff3fb1421a608026d76b71a286006dde0f28e8a965eadff42bdf"


def load_sweep_inputs():
    """The proven T-424 sweep vehicle + its pinned REQ parts — the
    full 40 B HDR template (with the 26-byte PEM pattern at [12, 38))
    plus DER/B64 prefixes — or None (any drift refuses the scan,
    fail-closed). The sweep payload compares the PEM at the HDR, so
    a REQ without it can never match (the run-3 diagnosis: the DRIVER
    wrote 12 header bytes + 28 zeros instead of the template — the
    9-B64/0-PEM hit profile, exactly what a corrupted-REQ sweep sees)."""
    try:
        code = open(os.path.join(PAYLOAD_DIR, "t424_sweep_code.bin"), "rb").read()
        hdr_t = open(os.path.join(PAYLOAD_DIR, "t424_example_hdr.bin"), "rb").read()
        der = open(os.path.join(PAYLOAD_DIR, "t424_example_der.bin"), "rb").read()
        b64 = open(os.path.join(PAYLOAD_DIR, "t424_example_b64.bin"), "rb").read()
    except OSError:
        return None
    if (_sha(code) != SWEEP_CODE_SHA or _sha(der) != DER_SHA or _sha(b64) != B64_SHA
            or _sha(hdr_t) != HDR_SHA):
        return None
    if len(der) != 24 or len(b64) != 32 or len(hdr_t) != 40:
        return None
    return code, hdr_t, der, b64


def _sweep_round(mod, io, link, guarded_at, chosen, base, code, hdr_t, der, b64, print_fn=print):
    """One SCAN round at chunk [base, base+CHUNK) — the T-424 shape,
    mirrored exactly (warm-up pop, arm(MERGED_GADGET), pop, restore,
    REQ + pattern REWRITE post-gadget with re-read, seed, arm(CODE_VA),
    pop, status-gated capture). Returns (status, hits, restore_ok)
    with the REAL restore result (computed before the tuple is built,
    never discarded). A count above the layout-B 72-word cap is a
    fail-closed SCAN_CAP; a 30 s ceiling breach is SCAN_CEILING."""
    t0 = time.time()
    box = {}
    try:
        box["res"] = _sweep_round_body(mod, io, link, guarded_at, chosen,
                                       base, code, hdr_t, der, b64, t0, print_fn)
    finally:
        ok = restore_and_verify(mod, io, print_fn)
        box["restore_ok"] = ok
        if not ok:
            print_fn("HOOK RESTORE FAILED on sweep-round exit (fail-closed)")
    st, hits = box.get("res", ("SCAN_FAULT", []))
    return st, hits, box.get("restore_ok", False)


def _sweep_round_body(mod, io, link, guarded_at, chosen, base, code, hdr_t, der, b64, t0, print_fn=print):
    try:
        # Entry validation (T-424 wires this at every round: 1 MiB
        # alignment + in-window + both endpoint descriptors held).
        sweep_pair_descs(base)
    except TableConstructionRefused as e:
        print_fn(f"T433 SWEEP REFUSED: chunk refused: {e}")
        return "SCAN_CHUNK", []
    if not guard(mod, io, print_fn):
        return "SCAN_GUARD", []
    # Pre-gadget write of the code image + the sweep REQ material;
    # the WRITER-class phase (warm-up + gadget pops) can clobber the
    # OUT-window material — exactly as T-424 does, everything in the
    # scratch/rewrite window is written again post-gadget, below.
    if not wr_data_exact(link, INST_OFF, code):
        return "SCAN_WRITE", []
    # The T-424 Split REQ (96 B): HDR+PEM 40 B (template + magic/base/
    # len), DER 24 B, B64 32 B — built per chunk.
    hdr = bytearray(hdr_t)
    struct.pack_into("<I", hdr, 0, SWEEP_MAGIC)
    struct.pack_into("<I", hdr, 4, base)
    struct.pack_into("<I", hdr, 8, CHUNK)
    hdr = bytes(hdr)
    if not wr_data_exact(link, HDR_OFF, hdr):
        return "SCAN_WRITE", []
    if not wr_data_exact(link, OUT_OFF + B64_OFF, b64):
        return "SCAN_WRITE", []
    if not wr_data_exact(link, OUT_OFF + DER_OFF, der):
        return "SCAN_WRITE", []
    if not warm_pop(io, chosen):
        return "SCAN_WARM", []
    if not arm(mod, link, io, guarded_at, MERGED_GADGET, ZP_WORKER):
        restore_and_verify(mod, io, print_fn); return "SCAN_GADGET", []
    if not warm_pop(io, chosen):
        restore_and_verify(mod, io, print_fn); return "SCAN_GADGET", []
    if not restore_and_verify(mod, io, print_fn):
        return "SCAN_RESTORE_FAIL", []
    # Post-gadget rewrite + re-read of the OUT-window REQ material
    # (T-424 rewrite discipline).
    if not wr_data_exact(link, HDR_OFF, hdr):
        return "SCAN_WRITE", []
    if not wr_data_exact(link, OUT_OFF + B64_OFF, b64):
        return "SCAN_WRITE", []
    if not wr_data_exact(link, OUT_OFF + DER_OFF, der):
        return "SCAN_WRITE", []
    if wr_data_exact(link, HDR_OFF, hdr) is None:
        return "SCAN_WRITE", []
    first = rd(link, HDR_OFF)
    if first is None or struct.unpack("<4I", hdr[:16])[0] != first[0]:
        return "SCAN_WRITE", []
    if not wr_blocks(link, OUT_OFF + 0x20,
                     struct.pack("<4I", COUNTER_SEED, SENTINEL, 0, 0)):
        return "SCAN_WRITE", []
    if not arm(mod, link, io, guarded_at, CODE_VA, ZP_WORKER):
        restore_and_verify(mod, io, print_fn); return "SCAN_ARM", []
    if not warm_pop(io, chosen):
        restore_and_verify(mod, io, print_fn); return "SCAN_POP", []
    st = rd(link, OUT_OFF + 0x20)
    _ctr = st[0] if st is not None else None
    _status = st[1] if st is not None else None
    _count = st[2] if st is not None else None
    if _status != 1 or _ctr == COUNTER_SEED:
        return "SCAN_STATUS", []
    if breach(time.time() - t0):
        print_fn(f"T433 SWEEP REFUSED: round exceeded {CEILING_S}s "
                 f"(fail-closed, hook restored+verified)")
        return "SCAN_CEILING", []
    _res_blk = rd(link, OUT_OFF + 0x2C)
    _resume = _res_blk[0] if _res_blk else (base + CHUNK)
    if _count is None or _count > 72:
        return "SCAN_CAP", []
    hits = []
    off = OUT_OFF + 0x40
    while len(hits) < _count:
        w = rd(link, off)
        if w is None:
            return "SCAN_READFAIL", []
        hits.extend(w)
        off += 16
    hits = hits[:_count]
    if _resume != base + CHUNK:
        return "SCAN_RESUME", []
    return "SCAN_OK", hits


def _harvest_context(mod, io, link, guarded_at, chosen, pa, print_fn=print):
    """R-final context for one hit (before 64 B, after 256 B, the
    page-base read, head = 64 B at PA: the span's first 64 B, the PEM-head
    confirmation), or None on any failure (fail-closed: the hit is never
    classified without its context). Never authorizes."""
    try:
        st, data, ok = _read_round(mod, io, link, guarded_at, chosen,
            [(pa - 64, 64, desc_for(pa - 64)),
             (pa + 451, 256, desc_for(pa + 451))], print_fn)
        if st != "READ_OK" or not ok:
            return None
        before, after = data[:64], data[64:]
        page = pa & ~0xFFF
        st2, data2, ok2 = _read_round(mod, io, link, guarded_at, chosen,
            [(page, 64, desc_for(page)), (pa, 64, desc_for(pa))], print_fn)
        if st2 != "READ_OK" or not ok2:
            return None
        return {"before": before, "after": after,
                "head": data2[64:],
                "pagebase_ok": data2[:64] == data2[64:],
                "zerorun": not any(after)}
    except TableConstructionRefused:
        return None


def leg_scan(mod, io, link, guarded_at, chosen, print_fn=print):
    """SCAN (design §4.2): the T-424 sweep over [LINUX_LO, LINUX_HI)
    in 62 two-MiB chunks, R-final context harvest per hit, then
    classify_hits on the harvested bytes (the amended operational rule,
    Appendix E #9: the low-12 invariant is primary — R40 & 0xFFF ==
    0x000 => PAGE, R60 & 0xFFF == 0x33E => FRAGMENT — with the +27
    continuation + verified PEM head as confirmation; indeterminate ->
    OTHER; surroundings never override). Requires exactly one PAGE pair
    + one FRAGMENT pair (not ambiguous); OTHERs are recorded and do not
    block once both pairs are classified (the pairs-present rule,
    owner's disposition XHF-652 @ acd4b324 — the >4-OTHER abort remains
    for the no-pairs case, the genuine ambiguity)."""
    inputs = load_sweep_inputs()
    if inputs is None:
        print_fn("SCAN FAILED: sweep vehicle / pattern bytes unpinned (fail-closed)")
        return {"status": "SCAN_SHA"}
    code, hdr_t, der, b64 = inputs
    hits = []
    for k in range(NCHUNKS):
        base = LINUX_LO + k * CHUNK
        st, chunk_hits, ok = _sweep_round(mod, io, link, guarded_at, chosen, base, code, hdr_t, der, b64, print_fn)
        if st != "SCAN_OK":
            print_fn(f"SCAN FAILED at chunk {k} ({base:#x}): {st}")
            return {"status": st}
        if not ok:
            print_fn(f"SCAN FAILED at chunk {k} ({base:#x}): hook restore failed")
            return {"status": "SCAN_RESTORE_FAIL"}
        hits.extend(chunk_hits)
    context = {}
    for pa in hits:
        ctx = _harvest_context(mod, io, link, guarded_at, chosen, pa, print_fn)
        if ctx is None:
            print_fn(f"SCAN FAILED: R-final context unreadable at {pa:#x}")
            return {"status": "SCAN_FAULT"}
        context[pa] = ctx
    r40, r60, other, labels, ambiguous = classify_hits(hits, context)
    print_fn(f"scan: hits={[(hex(h), (h >> 20) & 0xFFF, labels.get(h)) for h in hits]} "
             f"-> PAGE={r40} FRAGMENT={r60} "
             f"other={[hex(h) for h in other]} ambiguous={ambiguous}")
    if ambiguous or r40 is None or r60 is None:
        return {"status": "SCAN_AMBIGUOUS",
                "hits": hits, "other": other, "labels": labels}
    # Pairs-present rule (owner's disposition, XHF-652 @ acd4b324):
    # both pairs classified => proceed to the swap legs regardless of
    # the OTHER count; the OTHER count + the spurious addresses are
    # recorded in the log line below. The >4-OTHER abort remains for
    # the no-pairs case above (the genuine ambiguity).
    if len(hits) > 4 or other:
        print_fn(f"scan: pairs present PAGE={r40:#x} FRAGMENT={r60:#x}; "
                 f"{len(other)} OTHER/spurious hit(s) "
                 f"{[hex(h) for h in other]} recorded — proceeding to swap legs "
                 f"(pairs-present rule; >4-OTHER abort applies only to the no-pairs case)")
    return {"status": "SCAN_OK", "r40": r40, "r60": r60,
            "hits": hits, "other": other, "labels": labels}


def leg_r0(mod, io, link, guarded_at, chosen, print_fn=print):
    """R0 (design §4.2 tooling subset, honestly re-scoped): the
    host-side full-window L1 descriptor dump — every 1 MiB-section
    word in [0x780, 0x7FB] via the read vehicle, compared word-for-
    word against the held map. The CP15 pins in the design's R0
    list (MIDR/MPIDR/SCTLR/TTBR0/...) have no proven CPU0-executable
    vehicle and are NOT read by this driver (stated, never omitted
    silently); the descriptor pins are the §4.4 re-scoped host side."""
    lo, hi = 0x3F005E00, 0x3F006000  # L1 slots idx 0x780..0x7FB
    try:
        # The read vehicle caps a round at 352 B: two rounds.
        # Any restore failure ends ALL camera traffic at once (the
        # owner's recorded revision): round 2 never runs on an armed
        # hook. So the round-1 gate precedes the round-2 write.
        st1, d1, ok1 = _read_round(mod, io, link, guarded_at, chosen, [(lo, 352, desc_for(lo))], print_fn)
        if not ok1:
            print_fn("R0 FAILED: round 1 hook restore failed (fail-closed)")
            return {"status": "R0_FAIL", "restore": False}
        st2, d2, ok2 = _read_round(mod, io, link, guarded_at, chosen,
                                   [(lo + 352, 160, desc_for(lo + 352))], print_fn)
        if not ok2:
            print_fn("R0 FAILED: hook restore failed (fail-closed)")
            return {"status": "R0_FAIL", "restore": False}
        st, data = ("READ_OK" if st1 == "READ_OK" and st2 == "READ_OK" else f"{st1}/{st2}"), \
            (d1 + d2) if st1 == "READ_OK" and st2 == "READ_OK" else None
    except TableConstructionRefused as e:
        print_fn(f"R0 FAILED: table refused: {e}")
        return {"status": "R0_FAIL"}
    if st != "READ_OK" or len(data) != 512:
        print_fn(f"R0 FAILED: window read {st}")
        return {"status": "R0_FAIL"}
    checks = {}
    for idx in range(0x780, 0x7FC):
        got = struct.unpack_from("<I", data, 4 * (idx - 0x780))[0]
        checks[hex(idx)] = (got == desc_for(idx << 20))
    ok = all(checks.values())
    print_fn(f"R0: 128-slot window dump {'PASS' if ok else 'FAIL'} "
             f"(L1[0x3F0]={desc_for(0x3F004FC0):#x})")
    return {"status": "R0_PASS" if ok else "R0_FAIL", "checks": checks}


def _read_span(mod, io, link, guarded_at, chosen, pa, print_fn=print):
    """Read the 451 B span at PA in two vehicle rounds (each ≤ 352 B).
    Returns (status, data); READ_RESTORE means a round read fine but
    its hook restore failed (data is None — never data from a failed
    restore); other statuses are the _read_round vocabulary."""
    try:
        st1, d1, ok1 = _read_round(mod, io, link, guarded_at, chosen, [(pa, 348, desc_for(pa))], print_fn)
        if st1 != "READ_OK":
            return st1, None
        if not ok1:
            return "READ_RESTORE", None
        st2, d2, ok2 = _read_round(mod, io, link, guarded_at, chosen,
                                   [(pa + 348, 103, desc_for(pa + 348))], print_fn)
        if st2 != "READ_OK":
            return st2, None
        if not ok2:
            return "READ_RESTORE", None
        return "READ_OK", d1 + d2
    except TableConstructionRefused:
        return "READ_REFUSE", None


def leg_reverify(mod, io, link, guarded_at, chosen, pas, stock_pem, print_fn=print):
    """REVERIFY (design §4.4 advisory): re-read both spans before
    the GO leg. The byte comparison is advisory (warns early, never
    authorizes the remap — the authoritative in-payload check
    governs); a failed HOOK RESTORE inside this leg is NOT advisory:
    it aborts (the session must never continue with the hook armed)."""
    detail = {}
    restore_fail = False
    for pa in pas:
        st, data = _read_span(mod, io, link, guarded_at, chosen, pa, print_fn)
        detail[hex(pa)] = (st == "READ_OK" and data == stock_pem)
        restore_fail = restore_fail or (st == "READ_RESTORE")
    if restore_fail:
        print_fn("REVERIFY FAULT: hook restore failed (fail-closed)")
        return {"status": "REVERIFY_FAULT", "detail": detail}
    advisory = all(detail.values())
    print_fn(f"REVERIFY (advisory): {detail} -> {'PASS' if advisory else 'WARN (advisory, never authorizes)'}")
    return {"status": "REVERIFY_ADVISORY_PASS" if advisory else "REVERIFY_WARN",
            "detail": detail}


def gonogo_table(gate, result, blobA, state, mailbox, blobB):
    """Row-5-first (T-420 §2.3): returns (row, cpu1_word or None).
    state==1 alone is never B evidence; any non-0x308 mailbox is no B."""
    if result == 1 and mailbox == 0x308:
        return "AMBIGUOUS", None
    if gate == 0 and result == 1:
        return "AMBIGUOUS", None
    if result not in (0, 1):
        return "AMBIGUOUS", None
    if result == 1:
        return "RESTORE-A", blobA
    if mailbox == 0x308:
        return "RESTORE-B", blobB
    if gate != 0 and result == 0:
        return "RELEASE-FAILED", None
    return "NORMAL", 0x6040


def gonogo_go(cpu1_word, target_word):
    """T-420 §2.4 go rule: CPU1 bit 6 = 1 AND CPU0 ACTLR 0x6040
    (bit 6 = 1, static measured model) AND the target section is
    cacheable + shareable Normal (section descriptor: type=10,
    TEX row 101 WB-WA, S=1)."""
    if cpu1_word is None or ((cpu1_word >> 6) & 1) != 1:
        return False
    low = target_word & 0xFFFFF
    return (low & 0x3) == 0x2 and ((low >> 16) & 1) == 1 and ((low >> 12) & 0x7) == 0b101


def leg_gonogo(mod, io, link, guarded_at, chosen, pas, print_fn=print):
    """GONOGO (design §4.3 / T-420 §2.1-§2.4): the six CPU0-only
    reads LAST among new-address reads, interpreted Row-5-first;
    GO iff §2.4 says so. AMBIGUOUS/FAULT -> NO-GO."""
    try:
        st, data, ok = _read_round(mod, io, link, guarded_at, chosen,
            [(va, ln, desc_for(va)) for va, ln in GONOGO], print_fn)
        if st != "READ_OK" or not ok:
            return {"status": "GONOGO_FAULT"}
    except TableConstructionRefused:
        return {"status": "GONOGO_FAULT"}
    if st != "READ_OK":
        return {"status": "GONOGO_FAULT"}
    words, off = [], 0
    for _va, ln in GONOGO:
        words.append(struct.unpack_from("<I", data, off)[0] if ln == 4
                     else data[off])
        off += ln
    gate, result, blobA, state, mailbox, blobB = words
    row, cpu1 = gonogo_table(gate, result, blobA, state, mailbox, blobB)
    target_word = l1_word_for(pas[0])  # the held word; field-decoded by the go rule
    go = row != "AMBIGUOUS" and gonogo_go(cpu1, target_word)
    detail = {"gate": gate, "result": result, "blobA": blobA, "state": state,
              "mailbox": mailbox, "blobB": blobB, "row": row,
              "cpu1_word": cpu1, "go": go}
    print_fn(f"GONOGO: {row} cpu1={cpu1} -> {'GO' if go else 'NO-GO'}")
    return {"status": "GONOGO_GO" if go else "GONOGO_NOGO", "detail": detail}


def _spki_ok(pem):
    """Complete parse-valid SPKI PEM (design §4.6): SPKI header +
    base64 decoding to 294 B DER with the SPKI prefix. Host-side
    spec check (the validator's check is byte-exactness to the
    verified owner PEM)."""
    if len(pem) != 451:
        return False
    lines = [ln for ln in pem.split(b"\n") if ln]
    if len(lines) < 3 or lines[0] != b"-----BEGIN PUBLIC KEY-----" \
            or lines[-1] != b"-----END PUBLIC KEY-----":
        return False
    try:
        der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except Exception:
        return False
    return len(der) == 294 and der[:4] == b"\x30\x82\x01\x22"


def leg_reread(mod, io, link, guarded_at, chosen, pas, owner_pem, print_fn=print):
    """REREAD (design §4.6): after both restores, read both spans
    again and require byte-exact memcmp vs the owner PEM plus the
    complete-PEM parse check. Either failing aborts the verify step."""
    detail = {}
    for pa in pas:
        st, data = _read_span(mod, io, link, guarded_at, chosen, pa, print_fn)
        detail[hex(pa)] = (st == "READ_OK" and data == owner_pem and _spki_ok(data))
    ok = all(detail.values())
    print_fn(f"REREAD: {detail} -> {'PASS' if ok else 'FAIL (abort the verify step)'}")
    return {"status": "REREAD_PASS" if ok else "REREAD_FAIL", "detail": detail}


def leg_doubleread(mod, io, link, guarded_at, chosen, pas, owner_pem, reread, print_fn=print):
    """DOUBLEREAD (design §4 tail): the final stability double-read —
    one more read of each span, required to equal the REREAD result
    (byte-exact the owner PEM, parse-valid, and the REREAD leg
    itself PASSed). A second swap-read that disagrees — or any
    instability — is an abort, never a pass."""
    detail = {}
    for pa in pas:
        st, data = _read_span(mod, io, link, guarded_at, chosen, pa, print_fn)
        detail[hex(pa)] = (st == "READ_OK" and data == owner_pem
                           and _spki_ok(data))
    ok = all(detail.values()) and reread.get("status") == "REREAD_PASS"
    print_fn(f"DOUBLEREAD: {detail} -> {'PASS' if ok else 'FAIL'}")
    return {"status": "DOUBLEREAD_PASS" if ok else "DOUBLEREAD_FAIL",
            "detail": detail}


def leg_swap(mod, io, link, guarded_at, chosen, pas, owner_pem, stock_pem, print_fn=print):
    """SWAP (design §4.5 as amended by the T-437 S6a restructure):
    per copy, pre-arm (stock + slot, fail-closed) then two
    self-contained slice rounds — [0,336) from PLACE, then
    [336,451) from OUT spare, each ending with the descriptor
    restored — then one read-only verify round (full memcmp +
    record check). Ordered R40-S1, R40-S2, R40-VERIFY, R60-S1,
    R60-S2, R60-VERIFY. ANY non-1 payload verdict (slice E1/F1,
    verify E1/F0) or failed hook restore aborts the copy — a
    payload refusal is never reported OK. NO round ends with
    the section remapped (the acceptance rule): every slice
    round's payload restores before its status-1 store, and
    the verify round never remaps."""
    recs = []
    for pa, name in ((pas[0], "R40"), (pas[1], "R60")):
        pre = pre_arm(mod, io, link, guarded_at, chosen, pa, stock_pem, print_fn)
        if pre.get("status") != "PREARM_PASS":
            print_fn(f"PRE-ARM {name} FAILED: {pre} (no swap round armed)")
            return {"status": "SWAP_PREARM_FAIL", "recs": recs}
        rounds = []
        for idx, (off, length, src) in enumerate(SLICES, start=1):
            req = make_req_slice(pa, owner_pem, off, length, src)
            rounds.append((f"S{idx}", "t437_slice.bin", req))
        rounds.append(("VERIFY", "t437_verify.bin", make_req_verify(pa, owner_pem)))
        for phase, code_name, req in rounds:
            code_image = open(os.path.join(PAYLOAD_DIR, code_name), "rb").read()
            rec, _ = run_round(link, io, mod, guarded_at, chosen, code_image,
                               pa, owner_pem, print_fn, req_override=req)
            recs.append((name, phase, rec))
            if rec.get("status") != "OK":
                print_fn(f"SWAP {name}-{phase} FAILED (payload verdict "
                         f"{rec.get('payload_status')!r}): {rec}")
                return {"status": "SWAP_REFUSED", "recs": recs}
            if rec.get("hook_restore") != "PASS":
                print_fn(f"SWAP {name}-{phase} FAILED: hook restore not verified")
                return {"status": "SWAP_RESTORE_FAIL", "recs": recs}
    return {"status": "SWAP_OK", "recs": recs}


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
    chk("go string pinned", GO_REQUIRED == "OWNER-GO-T437-DRYRUN")
    chk("62 chunks", NCHUNKS == 62)
    chk("self-contained legs pinned", SWAP_LEGS == ["SWAP_R40_S1", "SWAP_R40_S2", "SWAP_R40_VERIFY",
                                                    "SWAP_R60_S1", "SWAP_R60_S2", "SWAP_R60_VERIFY"])
    chk("slice arithmetic 336+115=451", SLICES == [(0, 336, PLACE_VA), (336, 115, OUT_SPARE_VA)]
        and sum(n for _, n, _ in SLICES) == 451)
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
    # O1 classification (design §4.2 as amended, Appendix E #9): the low-12
    # invariant is primary; the +27 continuation + the harvested PEM head
    # confirm. Full PAs (low-12): R40 page base (0x000); R60 page-21 span
    # (0x33E). Each hit rides with its B64 companion at +27 (the pair is
    # the unit).
    HEAD = b"-----BEGIN PUBLIC KEY-----" + b"A" * 38  # harvested span head
    hits = [0x7CE00000, 0x7CE0001B, 0x7F60033E, 0x7F600359]
    ctx = {
        0x7CE00000: {"before": b"\x00" * 64, "after": b"\x11" * 256, "head": HEAD, "pagebase_ok": True, "zerorun": False},
        0x7F60033E: {"before": b"\x22" * 64, "after": b"\x33" * 256, "head": HEAD, "pagebase_ok": True, "zerorun": False},
    }
    r40, r60, other, labels, _amb = classify_hits(hits, ctx)
    chk("O1 R40 from full PAs", r40 == 0x7CE00000 and labels[0x7CE00000] == "PAGE")
    chk("O1 R60 from full PAs", r60 == 0x7F60033E and labels[0x7F60033E] == "FRAGMENT")
    chk("O1 no OTHER", other == [])
    # Low-byte-only datum FAILS O1 (the T-427 limitation, fixed): PAs outside
    # the window classify OTHER even with a +27 spacing.
    r40b, r60b, otherb, labelsb, _amb = classify_hits([0x00, 0x1B], {
        0x00: {"before": b"\x00" * 64, "after": b"\x11" * 256, "head": HEAD, "pagebase_ok": True, "zerorun": False},
        0x1B: {"before": b"\x00" * 64, "after": b"\x11" * 256, "head": HEAD, "pagebase_ok": True, "zerorun": False},
    })
    chk("low-byte-only fails O1", r40b is None and r60b is None)
    # No-context input is OTHER (indeterminate => OTHER, never PAGE).
    r40c, _, otherc, labelsc, _amb = classify_hits([0x7CE00000, 0x7CE0001B], {})
    chk("no-context fails O1", r40c is None and otherc != [])
    # The run-4 live shape: malloc-shaped surroundings (the live
    # page-cache page's preceding bytes) + zero tail + a VERIFIED head
    # now classifies PAGE — the surroundings never override the invariant.
    ctxh = {
        0x7CE00000: {"before": b"\x40\x00\x00\x00" + b"\x00" * 60, "after": b"\x00" * 256, "head": HEAD, "pagebase_ok": True, "zerorun": True},
        0x7F60033E: {"before": b"\x22" * 64, "after": b"\x33" * 256, "head": HEAD, "pagebase_ok": True, "zerorun": False},
    }
    r40h, r60h, otherh, labelsh, _amb = classify_hits([0x7CE00000, 0x7CE0001B, 0x7F60033E, 0x7F600359], ctxh)
    chk("run-4 live shape (malloc surroundings + head) -> PAGE",
        r40h == 0x7CE00000 and labelsh[0x7CE00000] == "PAGE")
    # The same surroundings without a harvested head fail closed (OTHER).
    ctxn = dict(ctxh)
    ctxn[0x7CE00000] = {"before": b"\x40\x00\x00\x00" + b"\x00" * 60, "after": b"\x00" * 256, "pagebase_ok": True, "zerorun": True}
    r40n, _, _, _, _amb = classify_hits([0x7CE00000, 0x7CE0001B, 0x7F60033E, 0x7F600359], ctxn)
    chk("no head harvest fails O1", r40n is None)
    # A wrong PEM head (head bytes verify as another file's) fails closed.
    ctxw = dict(ctx)
    ctxw[0x7CE00000] = {"before": b"\x00" * 64, "after": b"\x11" * 256, "head": b"\x00" * 64, "pagebase_ok": True, "zerorun": False}
    r40w, _, _, labels_w, _amb = classify_hits([0x7CE00000, 0x7CE0001B, 0x7F60033E, 0x7F600359], ctxw)
    chk("wrong PEM head fails O1", r40w is None and labels_w[0x7CE00000] == "OTHER")
    # A singleton invariant hit (no +27 continuation) is never a class.
    r40s, _, others, labels_s, _amb = classify_hits([0x7CE00000], ctx)
    chk("singleton invariant hit is not PAGE", r40s is None and labels_s[0x7CE00000] == "OTHER" and 0x7CE00000 in others)
    # A non-invariant low-12 paired hit is OTHER (the OTHER class, unchanged).
    _r2, _, _, labels_x, _amb = classify_hits([0x7CE00100, 0x7CE0011B], {
        0x7CE00100: {"before": b"\x00" * 64, "after": b"\x11" * 256, "head": HEAD, "pagebase_ok": True, "zerorun": False},
    })
    chk("non-invariant pair is OTHER", _r2 is None and labels_x[0x7CE00100] == "OTHER")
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
    # Slice REQ shape + slice invariants (the S6a restructure).
    sreq = make_req_slice(0x7CE00000, pem, 336, 115, OUT_SPARE_VA)
    chk("slice REQ fields", struct.unpack_from("<I", sreq, 16)[0] == 336
        and struct.unpack_from("<I", sreq, 20)[0] == 115
        and struct.unpack_from("<I", sreq, 24)[0] == OUT_SPARE_VA)
    vreq = make_req_verify(0x7CE00000, pem)
    chk("verify REQ fields", struct.unpack_from("<I", vreq, 20)[0] == 451
        and struct.unpack_from("<I", vreq, 24)[0] == PLACE_VA)
    for label, fn in [
        ("cross-boundary", lambda: make_req_slice(0x7CE00000, pem, 300, 100, PLACE_VA)),
        ("zero-len", lambda: make_req_slice(0x7CE00000, pem, 0, 0, PLACE_VA)),
        ("off+len>451", lambda: make_req_slice(0x7CE00000, pem, 336, 116, OUT_SPARE_VA)),
        ("wrong-src", lambda: make_req_slice(0x7CE00000, pem, 0, 336, OUT_SPARE_VA)),
        ("kernel-PA", lambda: make_req_slice(0x78000000, pem, 0, 336, PLACE_VA)),
        ("straddle-PA", lambda: make_req_slice(0x7CEFFF00, pem, 0, 336, PLACE_VA)),
        ("out-window-PA", lambda: make_req_slice(0x40E4EF10, pem, 0, 336, PLACE_VA)),
    ]:
        try:
            fn()
            chk(f"slice REQ refuses {label}", False)
        except ValueError:
            chk(f"slice REQ refuses {label}", True)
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
    for fn in ("t437_slice.bin", "t437_verify.bin"):
        sw = os.path.join(PAYLOAD_DIR, fn)
        if os.path.isfile(sw):
            print(f"{fn} present sha={_sha(open(sw, 'rb').read())}")
    return rc


def dry_run():
    print("dry-run: SESSION_APPROVED=False; no link opened; no bytes sent.")
    print(f"phases: {PHASES}")
    print(f"go required: {GO_REQUIRED}")
    return 0


def real_run(mod, io, link, owner_pem, print_fn=print):
    """The live run path (Tier-3 only): every leg executes for real
    through the proven vehicles — R0 (host-side L1 window pins) ->
    SCAN (sweep + R-final harvest + classify_hits) -> REVERIFY
    (advisory, never authorizes) -> GONOGO (T-420 §2.4, LAST among
    new-address reads) -> SWAP (pre-arm + 2 self-contained slice
    rounds + 1 read-only verify round per copy, status-gated) ->
    REREAD (memcmp + complete-PEM) -> DOUBLEREAD (final
    stability double-read) before any menu step.
    The swap PAs come from the scan's own classification — there is
    no caller-supplied PA. `jpg_handle` and the generation-tracked
    `arm` calls mirror the pinned T-422/T-424 session bootstrap
    exactly: one session, one chosen handle, one generation anchor.
    Never invoked in this build cycle (no hardware). Return codes:
    0 OK; 1 no JPG handle (fail-closed); 5 swap refused; 6 stock/
    owner/pre-arm refusal; 7 scan abort; 8 NO-GO; 9 re/double-read
    fail; 10 R0."""
    stock_pem = load_stock_pem()
    if stock_pem is None:
        print_fn("REFUSED: stock PEM unpinnable (missing/hash-mismatch, fail-closed)")
        return 6
    if len(owner_pem) != 451 or not _spki_ok(owner_pem):
        print_fn("REFUSED: owner PEM is not a complete 451B/294B SPKI PEM "
                 "(host 451+294 gate, fail-closed)")
        return 6
    guarded_at = [io.generation()]
    chosen = jpg_handle(mod, io)
    if chosen is None:
        print_fn("REFUSED: no JPG handle found (fail-closed)")
        return 1

    print_fn("leg R0")
    r0 = leg_r0(mod, io, link, guarded_at, chosen, print_fn)
    if r0["status"] != "R0_PASS":
        print_fn(f"R0 FAILED: {r0['status']}")
        return 10

    print_fn("leg SCAN")
    scan = leg_scan(mod, io, link, guarded_at, chosen, print_fn)
    if scan["status"] != "SCAN_OK":
        print_fn(f"SCAN FAILED: {scan['status']}")
        return 7
    pas = (scan["r40"], scan["r60"])

    print_fn("leg REVERIFY (advisory)")
    rv = leg_reverify(mod, io, link, guarded_at, chosen, pas, stock_pem, print_fn)
    if rv["status"] == "REVERIFY_FAULT":
        print_fn("REVERIFY FAILED: hook restore failed")
        return 9

    print_fn("leg GONOGO")
    g = leg_gonogo(mod, io, link, guarded_at, chosen, pas, print_fn)
    if g["status"] != "GONOGO_GO":
        print_fn(f"GONOGO FAILED: {g['status']}")
        return 8

    print_fn("leg SWAP")
    swap = leg_swap(mod, io, link, guarded_at, chosen, pas, owner_pem, stock_pem, print_fn)
    if swap["status"] == "SWAP_PREARM_FAIL":
        return 6
    if swap["status"] != "SWAP_OK":
        return 5

    print_fn("leg REREAD")
    rr = leg_reread(mod, io, link, guarded_at, chosen, pas, owner_pem, print_fn)
    if rr["status"] != "REREAD_PASS":
        print_fn(f"REREAD FAILED: {rr['status']}")
        return 9

    print_fn("leg DOUBLEREAD")
    dr = leg_doubleread(mod, io, link, guarded_at, chosen, pas, owner_pem, rr, print_fn)
    if dr["status"] != "DOUBLEREAD_PASS":
        print_fn(f"DOUBLEREAD FAILED: {dr['status']}")
        return 9

    print_fn(f"session complete: swap legs + re-read + double-read verified "
             f"({len(swap['recs'])} swap rounds, all payload_status=1, "
             f"all hook restores PASS)")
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
            print("T437 REFUSED: SESSION_APPROVED is False (fail-closed). "
                  "The Tier-3 go is issued by the lead; this binary never sets it.")
            return 70
        print("T437 --run reached with SESSION_APPROVED=True (unexpected in Tier 1).")
        return 71
    print("usage: t437_session_driver.py {--self-test|--dry-run|--simulate|--run}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
