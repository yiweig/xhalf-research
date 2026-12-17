#!/usr/bin/env python3
"""T-451 (XHF-697): the H12 resolver-round driver delta — FAIL-CLOSED.

The T-450 (XHF-696) read-target set instantiated on the UNCHANGED validated
T-367 payload (t367_read_code.bin f0f7174b..., 344 B, lr-clean per T-446 V1):
one invocation = ONE sitting under ONE go string OWNER-GO-T451-H12RESOLVE.
The round set per T-450 §5 (the brief's static pin list is §5's winners):
R1 static (view slot + OSD layer + P24 slot, 3 entries, 12 B), R2 static
(PB slot block, 1 entry, 16 B), R3 dependent node block 0x2C B at
P = *0x413B5B94 (only if gate 0 passes), R4 dependent PB block 0x60 B at
P = *[0x40E0F51C], R5 dependent P24 block 0xA0 B at P = *[0x40D65424].
Gate 0: view slot NULL/invalid -> the node round is SKIPPED, INCONCLUSIVE is
recorded for the node row, the remaining rounds proceed (T-450 §2).

Two sittings (the T-380 --sitting pattern, log header + output filename only
for the shared rounds): "baseline" (first, tethered statics + dependents as
available; in USB state the view slot is expected NULL so R3 skips) and
"post" (after the owner's UNPLUGGED lever press + replug; re-reads R1/R2,
runs gate 0 + R3/R4/R5, then GRADES the baseline-vs-post deltas of the P24
markers (+0x9D/+0x9B/+0x9A) and the PB parse state per T-450 §3, printing
the verdict L2 / SNAP2 / INCONCLUSIVE with the captured words).

Driver delta vs the validated T-380 lineage driver
(scripts/disassembly/t367_read_driver.py 632bff5b... @ c27ab7d):
  D-1 (restore gap fix, T-446 §2/T-450 §4 "carry or fix"): the gadget-arm and
      payload-arm failure returns now call restore_and_verify() before
      _fail() (the lineage returned without restoring; the hook could be
      left armed). Strictly more fail-closed; flagged for re-validation.
  D-2 (round set): R1/R2 statics extended to the T-450 targets; R3/R4/R5
      dependents generalize dependent_entry (P+0x60,16) to
      dependent_block(P, length) with IDENTICAL refusal semantics.
  D-3 (sittings): control|lever -> baseline|post; "post" takes the baseline
      snapshot (--baseline) for the §3 grading; missing baseline refuses
      before any traffic.
  D-4 (grading): grade() interprets the captures per T-450 §3 (L-1/S-1/X-1/
      N-0/G-1 + callback/layer corroboration) and prints the verdict; the
      lineage printed raw values for offline interpretation only.
Everything else is carried unchanged: the single TableConstructionRefused
class, TOOL_SHA, the .brn guard, WRITE_SPANS + wr() span checks, the payload
code-SHA pin vs t367_manifest.json, table_va from the manifest, counter seed
+ status/count clear, the acceptance triple (counter-advanced + status==1 +
count==total) per round, restore+verify each round, 16-B image multiple,
<=432 B span, desc_for/make_table/make_image NULL-hardened class.

    python3 scripts/patches/t451_session_driver.py --self-test
    python3 scripts/patches/t451_session_driver.py --simulate
    python3 scripts/patches/t451_session_driver.py --dry-run --sitting baseline
    python3 scripts/patches/t451_session_driver.py --run --go OWNER-GO-T451-H12RESOLVE --sitting baseline
    python3 scripts/patches/t451_session_driver.py --run --go OWNER-GO-T451-H12RESOLVE --sitting post
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, struct, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
PAYLOAD_DIR = os.path.join(REPO, "build", "payloads")
SESSION_APPROVED = False
GO_REQUIRED = "OWNER-GO-T451-H12RESOLVE"  # T-451 resolver round: proposed go, pinned to the UNCHANGED payload f0f7174b... + this driver (re-pin on any owner substitution, per the go-pinning rule)
VIEW_SLOT_VA = 0x413B5B94; LAYER_VA = 0x40D7BCF4; P24_SLOT_VA = 0x40D65424
PB_BASE_VA = 0x40E0F514; PB_BASE_LEN = 0x10; PB_PTR_OFF = 8
P24_PTR_OFF = 8  # R1 capture bytes [8:12] hold the P24 slot word
NODE_LEN = 0x2C; PB_LEN = 0x60; P24_LEN = 0xA0
L2_MARK_OFF = 0x9D; SNAP_MARK_OFF = 0x9B; SNAP_ZERO_OFF = 0x9A
GENERIC_CALLBACKS = {0x4059F110, 0x405A5454, 0x405A5878, 0x405A7E98, 0x4059F178}
MENU_CALLBACKS = {0x4022AAFC, 0x40208CB0}
SITTINGS = ("baseline", "post")  # shared rounds identical; "post" adds gate-0 grading vs the baseline snapshot
TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
REC_BASE = 0x40E4DF02; RECORD_HI = 0x400; ZP_HOOK_OFF = 0x124A; ZP_WORKER = 0x4005B8C4
MERGED_GADGET = 0x40002740; ZP_JPG = 0x3801
PLACE_OFF = 0x9FE; OUT_OFF = 0xBFE; INST_OFF = 0x100E
BUF_VA = 0x40E4EB00; BUF_OFF = BUF_VA - REC_BASE; COUNTER_SEED = 0x5A5A0000; OK = 0x2001
WRITE_SPANS = [(PLACE_OFF, PLACE_OFF + 336, "trampoline (unused this round, asserted)"),
               (OUT_OFF, OUT_OFF + 416, "output"), (INST_OFF, INST_OFF + 432, "read image (max, block-rounded 2026-12-08 per the T-368 delta: R9's padded image is exactly 432 B; the span limit was 428 and would refuse it)"),
               (ZP_HOOK_OFF, ZP_HOOK_OFF + 16, "hook")]
def _sha(b): return hashlib.sha256(b).hexdigest()
def _fail(msg, rc):
    print(f"T451 REFUSED/FAILED (fail-closed, rc {rc}): {msg}", flush=True); return rc
def _load_module():
    spec = importlib.util.spec_from_file_location("sidc_payload_mod", TOOL)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
_L1MAP = json.loads(open(os.path.join(REPO, "research", "captures", "l1-map-complete.json")).read())
class TableConstructionRefused(ValueError):
    """Fail-closed refusal: no table entry is built from an unmapped VA.
    Raised instead of KeyError so a NULL/invalid VA is reported as a readable
    refusal before any camera traffic, never as a host-side crash.
    """
def desc_for(va):
    if not isinstance(va, int) or isinstance(va, bool) or va < 0 or va > 0xFFFFFFFF:
        raise TableConstructionRefused(f"REFUSED table construction: VA {va!r} is not a 32-bit integer VA; no table entry built (fail-closed, before any camera traffic)")
    if va == 0:
        raise TableConstructionRefused("REFUSED table construction: NULL VA 0x00000000 has no L1 section (section index 0x0 absent from the held map research/captures/l1-map-complete.json); no table entry built (fail-closed, before any camera traffic)")
    idx = (va >> 20) & 0xFFF
    key = hex(idx)
    if key not in _L1MAP:
        raise TableConstructionRefused(f"REFUSED table construction: VA 0x{va:08X} section index {key} absent from the held L1 map research/captures/l1-map-complete.json; no table entry built (fail-closed, before any camera traffic)")
    return int(_L1MAP[key])
def make_table(entries):
    """Pack the payload table (header + entries + terminator), validating every VA.
    Every entry VA must be mapped in the held L1 map and its stored descriptor
    must equal desc_for(VA) (full-word checked); otherwise raise
    TableConstructionRefused. A NULL/invalid/unmapped VA is a readable
    fail-closed refusal, never a KeyError.
    """
    if not entries:
        raise TableConstructionRefused("REFUSED table construction: no entries (fail-closed, before any camera traffic)")
    if len(entries) > 3:
        raise TableConstructionRefused(f"REFUSED table construction: {len(entries)} entries exceed the payload 3-entry maximum (fail-closed, before any camera traffic)")
    total = 0
    for b, l, d in entries:
        expected = desc_for(b)
        if not isinstance(l, int) or isinstance(l, bool) or l <= 0:
            raise TableConstructionRefused(f"REFUSED table construction: entry VA 0x{b:08X} has invalid length {l!r} (fail-closed, before any camera traffic)")
        if not isinstance(d, int) or isinstance(d, bool) or expected != d:
            raise TableConstructionRefused(f"REFUSED table construction: descriptor mismatch for VA 0x{b:08X} (stored {d!r} != held 0x{expected:08X}); no table entry built (fail-closed, before any camera traffic)")
        total += l
    if total > 352:
        raise TableConstructionRefused(f"REFUSED table construction: {total}B exceeds the 352B per-round budget (fail-closed, before any camera traffic)")
    table = struct.pack("<3I", 0x52475431, len(entries), total)
    for b, l, d in entries: table += struct.pack("<3I", b, l, d)
    table += struct.pack("<3I", 0, 0, 0)
    return table, total
def make_image(code, table, table_va):
    """Pack code + gap + table at table_va and pad to a 16-B multiple.
    Refuses fail-closed if table_va overlaps the code or is not a 32-bit VA.
    """
    if not isinstance(table_va, int) or isinstance(table_va, bool) or table_va < 0 or table_va > 0xFFFFFFFF:
        raise TableConstructionRefused(f"REFUSED image construction: table_va {table_va!r} is not a 32-bit integer VA (fail-closed, before any camera traffic)")
    gap = table_va - 0x40E4EF10 - len(code)
    if gap < 0:
        raise TableConstructionRefused(f"REFUSED image construction: table_va 0x{table_va:08X} overlaps the code (gap {gap}) (fail-closed, before any camera traffic)")
    img = bytes(code) + b"\x00" * gap + bytes(table)
    img += b"\x00" * ((-len(img)) % 16)
    return img
def word_at(data, off, what):
    """Capture bytes -> little-endian word at off (refuses if short)."""
    if data is None or len(data) < off + 4:
        raise TableConstructionRefused(f"REFUSED dependent table construction: {what} capture is missing or shorter than {off + 4}B, so no slot-word P can be read (fail-closed, before any camera traffic)")
    return struct.unpack("<I", bytes(data[off:off + 4]))[0]
def dependent_block(p, length, what):
    """Dependent entry (P, length) from a runtime slot word P.

    P is validated before any deref is even declared: NULL, non-integer, not
    4-aligned, out of 32-bit range, a section absent from the held L1 map
    (for P or for the block), a block that would run past 2**32 or cross a
    1-MB L1 section boundary all raise TableConstructionRefused (fail-closed,
    before any camera traffic) -- never a KeyError, never a wild deref.
    Lengths per T-450 §5: node 0x2C, PB 0x60, P24 0xA0; all block bases are
    4-aligned whenever P is (no offset arithmetic, unlike the T-380 key-block).
    """
    if not isinstance(p, int) or isinstance(p, bool) or p < 0 or p > 0xFFFFFFFF:
        raise TableConstructionRefused(f"REFUSED dependent table construction ({what}): slot word P {p!r} is not a 32-bit integer VA; no entry built (fail-closed, before any camera traffic)")
    if p == 0:
        raise TableConstructionRefused(f"REFUSED dependent table construction ({what}): NULL slot word P 0x00000000; no entry built (fail-closed, before any camera traffic)")
    if p % 4 != 0:
        raise TableConstructionRefused(f"REFUSED dependent table construction ({what}): slot word P 0x{p:08X} is not 4-aligned; no entry built (fail-closed, before any camera traffic)")
    desc_for(p)  # P own L1 section must be present in the held map (raises if absent)
    va = p
    if va > 0xFFFFFFFF or va + length > 0x100000000:
        raise TableConstructionRefused(f"REFUSED dependent table construction ({what}): block VA 0x{va:08X} (+{length}) runs past the 32-bit address space; no entry built (fail-closed, before any camera traffic)")
    if (va >> 20) != ((va + length - 1) >> 20):
        raise TableConstructionRefused(f"REFUSED dependent table construction ({what}): block [0x{va:08X}, +{length}) crosses a 1-MB L1 section boundary; no entry built (fail-closed, before any camera traffic)")
    return (va, length, desc_for(va))
def base_snapshot_path(base_path):
    """Provenance path for a baseline snapshot bin (sibling JSON)."""
    if base_path.endswith(".bin"):
        return base_path[:-4] + "-provenance.json"
    return base_path + "-provenance.json"
def sitting_output_path(sitting):
    """build/t451-<sitting>.bin for a valid sitting tag; refuses otherwise."""
    if sitting not in SITTINGS:
        raise ValueError(f"REFUSED sitting tag {sitting!r}: must be one of {SITTINGS} (log header + output filename only; fail-closed, before any camera traffic)")
    return os.path.join(REPO, "build", f"t451-{sitting}.bin")
def sitting_provenance_path(sitting):
    """build/t451-<sitting>-provenance.json for a valid sitting tag."""
    if sitting not in SITTINGS:
        raise ValueError(f"REFUSED sitting tag {sitting!r}: must be one of {SITTINGS} (log header + output filename only; fail-closed, before any camera traffic)")
    return os.path.join(REPO, "build", f"t451-{sitting}-provenance.json")
def static_rounds():
    """The T-450 §5 statics: R1 (view slot + layer + P24 slot) and R2 (PB block)."""
    r1 = [(VIEW_SLOT_VA, 4, desc_for(VIEW_SLOT_VA)), (LAYER_VA, 4, desc_for(LAYER_VA)), (P24_SLOT_VA, 4, desc_for(P24_SLOT_VA))]
    r2 = [(PB_BASE_VA, PB_BASE_LEN, desc_for(PB_BASE_VA))]
    return r1, r2
def round_specs():
    """The five logical rounds in execution order (names + static/dependent kind).

    R1/R2 static (built before any traffic); R3 node / R4 PB / R5 P24 are
    dependent placeholders (None) built from the R1/R2 captures after those
    captures, before any traffic for that round.
    """
    r1, r2 = static_rounds()
    return [("R1", r1), ("R2", r2), ("R3", None), ("R4", None), ("R5", None)]
def load_baseline(base_path):
    """Baseline snapshot (bin + provenance) -> {round name: capture bytes}.

    Refuses (ValueError/TypeError/KeyError-free) if the files are missing or
    malformed; the caller maps that to a pre-traffic refusal.
    """
    prov = json.load(open(base_snapshot_path(base_path)))
    blob = open(base_path, "rb").read()
    caps = {}; off = 0
    for rnd in prov.get("rounds", []):
        name = rnd["round"]; total = sum(l for _b, l, _d in rnd["entries"])
        caps[name] = blob[off:off + total]; off += total
    if off > len(blob):
        raise ValueError(f"REFUSED baseline: snapshot {base_path} is shorter than its provenance declares (fail-closed, before any camera traffic)")
    return caps
# ---------------- T-450 §3 grading (driver-graded readout) ----------------
FAMILY_SET = (0x8000, 0x310, 0x500, 0x501, 0x502, 0x503)
PAIR_SET = {0x120, 0x200, 0x600, 0x700, 0x800, 0xA00, 0xB00}
def layer_row(layer):
    """T-450 §3.3 O-rows from the captured layer byte (bits 7:0 of the R1
    layer word). Returns (row, text, conflicts_with_L2). O-1/O-3 are
    non-discriminating corroboration; O-2 (0x13) conflicts with L-1
    markers -> INCONCLUSIVE."""
    if layer == 0x14:
        return ("O-1", "layer 0x14 — non-discriminating (static default; set by both FSIM paths); corroboration only", False)
    if layer == 0x13:
        return ("O-2", "layer 0x13 — last setter was an FT1/ViewOsdSubDraw pattern; NOT an L2 FSIM-draw positive", True)
    return ("O-3", f"layer {layer:#04x} — some other OSD draw last set the layer; non-discriminating (named follow-up: offline resolve among FUN_401FF9D4 callers; if L-1 markers=1, a subsequent draw may have changed it)", False)
def pb_parse_evidence(pb):
    """T-450 P-1/P-2: does the 0x60 B PB block show a still-photo MakerNote parse?"""
    if pb is None or len(pb) < 0x60:
        return False
    fam = pb[6] | (pb[7] << 8); bf = pb[0x5E] | (pb[0x5F] << 8)
    if fam in (0x310, 0x500, 0x501, 0x502, 0x503):
        return True
    if fam == 0x8000:
        return bf in PAIR_SET
    return False
def callback_row(cb):
    if cb in MENU_CALLBACKS:
        return ("C-1", "known menu/live-config film-drawer node (candidate B/C) — not the L2 direct call, not SNAP2-specific")
    if cb == 0x405621D4:
        return ("C-2", "PB-draw function in callback position — L2 draw-function family, NOT the L2 arm direct BL (no held installer)")
    if cb in GENERIC_CALLBACKS:
        return ("C-3", "generic view OSD callback — one-hop closure reaches no PB_Draw/FSIM drawer; INCONCLUSIVE for call-site")
    if cb == 0x4047B580:
        return ("C-4", "SetupMenu screen active — state did not remain review; INCONCLUSIVE for call-site")
    if 0x40000000 <= cb < 0x40E38400:
        return ("C-5", "unrecognised view callback — named offline closure follow-up; INCONCLUSIVE")
    return ("C-6", "not a live draw callback — INCONCLUSIVE/anomaly")
def grade(base_caps, post_caps, gate0_note=""):
    """T-450 §3 readout graded by the driver. Returns (verdict, lines).

    verdict is one of L2 / SNAP2 / INCONCLUSIVE; lines are the printed
    deltas + captured words + row assignments (with the PROVISIONAL qualifiers
    the spec demands when staleness cannot be excluded).
    """
    lines = []
    bP24 = base_caps.get("R5"); pP24 = post_caps.get("R5")
    bPB = base_caps.get("R4"); pPB = post_caps.get("R4")
    if gate0_note:
        lines.append(f"GATE-0: {gate0_note} (node row INCONCLUSIVE; P24/PB rows proceed)")
    if pP24 is None or len(pP24) < 0xA0:
        lines.append("G-0: post P24 block unavailable — INCONCLUSIVE (fail-closed; nothing sent for the refused round)")
        return "INCONCLUSIVE", lines
    p9d = pP24[L2_MARK_OFF]; p9b = pP24[SNAP_MARK_OFF]; p9a = pP24[SNAP_ZERO_OFF]
    b9d = bP24[L2_MARK_OFF] if bP24 is not None and len(bP24) >= 0xA0 else None
    b9b = bP24[SNAP_MARK_OFF] if bP24 is not None and len(bP24) >= 0xA0 else None
    b9a = bP24[SNAP_ZERO_OFF] if bP24 is not None and len(bP24) >= 0xA0 else None
    lines.append(f"DELTA P24 +0x9D (L2 arm): baseline={b9d if b9d is not None else 'n/a'} post={p9d}")
    lines.append(f"DELTA P24 +0x9B (SnapOneHold): baseline={b9b if b9b is not None else 'n/a'} post={p9b}")
    lines.append(f"DELTA P24 +0x9A (SnapOneHold): baseline={b9a if b9a is not None else 'n/a'} post={p9a}")
    r1 = post_caps.get("R1")
    layer = None
    if r1 is not None and len(r1) >= 12:
        lines.append(f"POST R1 raw: slot *[0x413B5B94]=0x{struct.unpack('<I', r1[0:4])[0]:08X} layer word=0x{struct.unpack('<I', r1[4:8])[0]:08X} (L={r1[4]:#04x}) P24slot=0x{struct.unpack('<I', r1[8:12])[0]:08X} (expected static 0x40E65D88; G-3)")
        layer = r1[4]
        orow, otext, _conf = layer_row(layer)
        lines.append(f"LAYER row {orow}: {otext}")
    if pPB is not None and len(pPB) >= 0x60:
        fam = pPB[6] | (pPB[7] << 8); bf = pPB[0x5E] | (pPB[0x5F] << 8)
        lines.append(f"POST PB fields: [+0x6 family]={fam:#06x} [+0x5E bitfield]={bf:#06x} [+0x48]={pPB[0x48]} parse_evidence={pb_parse_evidence(pPB)} (P-1/P-2)")
    r3 = post_caps.get("R3")
    if r3 is not None and len(r3) >= 0x2C:
        cb = struct.unpack("<I", r3[0x20:0x24])[0]
        row, txt = callback_row(cb)
        lines.append(f"POST callback [P+0x20]=0x{cb:08X} -> row {row}: {txt}")
    else:
        lines.append("POST callback: (node round skipped) — no C-row; G-1 stands")
    # §3.1 rows, in the spec's order
    if p9d != 0 and p9b == 1:
        lines.append("ROW X-1: +0x9D nonzero AND +0x9B==1 — both path markers present; INCONCLUSIVE (cannot order them)")
        return "INCONCLUSIVE", lines
    if p9b == 1 and p9a != 0 and p9d == 0:
        lines.append("ROW S-2: +0x9B==1 with +0x9A != 0 — unexpected (sole searched writer stores 0); INCONCLUSIVE")
        return "INCONCLUSIVE", lines
    if p9b == 1 and p9a == 0 and p9d == 0:
        fresh = (b9b == 0)
        lines.append(f"ROW S-1: +0x9B==1, +0x9A==0, +0x9D==0 -> SNAP2/ViewSnapOneHold supported (PROVISIONAL on message identity — supports the SnapOneHold state, not a direct message-word capture)"
                     + (" (fresh vs baseline +0x9B==0)" if fresh else ""))
        return "SNAP2", lines
    if p9d != 0 and p9b == 0:
        if layer == 0x13:
            lines.append("ROW O-2 CONFLICT: L-1-family markers (+0x9D nonzero) with layer 0x13 (an FT1-pattern draw last set the layer) — per T-450 §3.3 this conjunction is INCONCLUSIVE, not L2")
            return "INCONCLUSIVE", lines
        if pb_parse_evidence(pPB):
            if b9d == 0:
                lines.append("ROW L-1: +0x9D==1 (fresh vs baseline 0), +0x9B==0, PB parse evidenced -> L2 arm's direct draw context")
                return "L2", lines
            lines.append("ROW L-1 (stale possible): +0x9D==1, +0x9B==0, PB parse evidenced, but baseline +0x9D was not 0 -> L2-compatible (PROVISIONAL)")
            return "L2", lines
        lines.append("ROW L-2: +0x9D==1, +0x9B==0, PB parse NOT evidenced -> L2-compatible (PROVISIONAL); stale +0x9D not excluded")
        return "L2", lines
    if p9d == 0 and p9b == 0:
        lines.append("ROW N-0: neither path marker present -> INCONCLUSIVE (neither arm evidenced)")
        return "INCONCLUSIVE", lines
    lines.append("ROW D-0: any other combination -> INCONCLUSIVE by default (named offline follow-up)")
    return "INCONCLUSIVE", lines
def simulate() -> int:
    """Offline round-logic self-check with fake captures (never touches hardware)."""
    ok = 0; fails = []
    def chk(name, cond):
        nonlocal ok
        print(f"{'PASS' if cond else 'FAIL'} {name}")
        ok += bool(cond)
        if not cond: fails.append(name)
    def mk_p24(d, b, a):
        blk = bytearray(0xA0); blk[0x9D] = d; blk[0x9B] = b; blk[0x9A] = a; return bytes(blk)
    def mk_pb(fam, bf):
        blk = bytearray(0x60); blk[6] = fam & 0xFF; blk[7] = (fam >> 8) & 0xFF
        blk[0x5E] = bf & 0xFF; blk[0x5F] = (bf >> 8) & 0xFF; return bytes(blk)
    # L-1 fresh: baseline 9d=0, post 9d=1, pb parse evidenced
    v, _ = grade({"R5": mk_p24(0, 0, 0)}, {"R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
    chk("grade L-1 fresh -> L2", v == "L2")
    # L-1 stale: baseline 9d=1 too -> still L2-direction but PROVISIONAL (printed)
    v, ln = grade({"R5": mk_p24(1, 0, 0)}, {"R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
    chk("grade L-1 stale -> L2 (PROVISIONAL qualifier printed)", v == "L2" and any("PROVISIONAL" in x for x in ln))
    # S-1: snap markers, no L2
    v, _ = grade({"R5": mk_p24(0, 0, 0)}, {"R5": mk_p24(0, 1, 0), "R4": mk_pb(0, 0)})
    chk("grade S-1 -> SNAP2 (PROVISIONAL on message identity qualifier)", v == "SNAP2")
    # O-rows (T-450 §3.3): corroboration + the O-2 conflict rule
    for layer, want in ((0x14, "O-1"), (0x99, "O-3")):
        r1x = struct.pack("<III", 0, layer, 0)
        v, ln = grade({"R5": mk_p24(0, 0, 0)}, {"R1": r1x, "R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
        chk(f"grade {want} (layer {layer:#04x} + L-1) -> L2, row printed", v == "L2" and any(want in x for x in ln))
    r1o2 = struct.pack("<III", 0, 0x13, 0)
    v, ln = grade({"R5": mk_p24(0, 0, 0)}, {"R1": r1o2, "R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
    chk("grade O-2 (layer 0x13 + L-1 markers) -> INCONCLUSIVE (conflict)", v == "INCONCLUSIVE" and any("O-2" in x for x in ln))
    v, ln = grade({"R5": mk_p24(0, 0, 0)}, {"R1": r1o2, "R5": mk_p24(0, 1, 0), "R4": mk_pb(0, 0)})
    chk("grade O-2 does not flip S-1 (conflict covers L2-direction only)", v == "SNAP2")
    # X-1: both markers
    v, _ = grade({}, {"R5": mk_p24(1, 1, 0), "R4": mk_pb(0x8000, 0x200)})
    chk("grade X-1 both markers -> INCONCLUSIVE", v == "INCONCLUSIVE")
    # N-0: neither
    v, _ = grade({}, {"R5": mk_p24(0, 0, 0), "R4": mk_pb(0, 0)})
    chk("grade N-0 neither marker -> INCONCLUSIVE", v == "INCONCLUSIVE")
    # S-2: 9b=1 but 9a!=0
    v, _ = grade({}, {"R5": mk_p24(0, 1, 1), "R4": mk_pb(0, 0)})
    chk("grade S-2 (9a!=0) -> INCONCLUSIVE", v == "INCONCLUSIVE")
    # G-0: post P24 missing
    v, ln = grade({}, {"R4": mk_pb(0x8000, 0x200)}, gate0_note="INCONCLUSIVE (node round SKIPPED)")
    chk("grade G-0 missing post P24 -> INCONCLUSIVE (+ gate0 note carried)", v == "INCONCLUSIVE" and any("GATE-0" in x for x in ln))
    # gate-0 routing: dependent_block(NULL) refuses -> caller skips node, proceeds
    try:
        dependent_block(0, NODE_LEN, "node")
        chk("gate0 NULL slot refuses (skip decision source)", False)
    except TableConstructionRefused:
        chk("gate0 NULL slot refuses (skip decision source)", True)
    # callback row classification spot checks
    chk("callback C-1 (menu)", callback_row(0x4022AAFC)[0] == "C-1")
    chk("callback C-2 (PB family)", callback_row(0x405621D4)[0] == "C-2")
    chk("callback C-3 (generic)", callback_row(0x4059F110)[0] == "C-3")
    chk("callback C-4 (SetupMenu)", callback_row(0x4047B580)[0] == "C-4")
    chk("callback C-5 (other-in-slice)", callback_row(0x404A04F8)[0] == "C-5")
    chk("callback C-6 (non-code)", callback_row(0)[0] == "C-6")
    print(f"simulate: {ok} pass, {len(fails)} fail")
    return 0 if not fails else 1
def self_test() -> int:
    self_test_total = [0]
    fails = [0]
    def chk(name, cond):
        self_test_total[0] += 1
        print(("PASS " if cond else "FAIL ") + name)
        if not cond: fails[0] += 1
    chk("tool hash", _sha(open(TOOL, "rb").read()) == TOOL_SHA)
    chk("SESSION_APPROVED fail-closed", SESSION_APPROVED is False)
    chk("go string", GO_REQUIRED == "OWNER-GO-T451-H12RESOLVE")
    chk("offsets above no-write zone", all(o >= RECORD_HI for o in (PLACE_OFF, OUT_OFF, INST_OFF, ZP_HOOK_OFF, BUF_OFF)))
    chk("spans within window", all(lo >= RECORD_HI and hi <= 0x10000 for lo, hi, _ in WRITE_SPANS))
    specs = round_specs()
    chk("5 logical rounds (R1..R5)", [n for n, _ in specs] == ["R1", "R2", "R3", "R4", "R5"])
    r1, r2 = static_rounds()
    chk("R1 exact 3 static entries (slot/layer/p24slot)", r1 == [(VIEW_SLOT_VA, 4, desc_for(VIEW_SLOT_VA)), (LAYER_VA, 4, desc_for(LAYER_VA)), (P24_SLOT_VA, 4, desc_for(P24_SLOT_VA))])
    chk("R1 descriptors from held L1 map (0x41315406/0x40D15406/0x40D15406)",
        desc_for(VIEW_SLOT_VA) == 0x41315406 and desc_for(LAYER_VA) == 0x40D15406 and desc_for(P24_SLOT_VA) == 0x40D15406)
    chk("R2 exact 1 static entry (PB block 0x40E0F514 0x10)", r2 == [(PB_BASE_VA, PB_BASE_LEN, desc_for(PB_BASE_VA))] and desc_for(PB_BASE_VA) == 0x40E15406)
    chk("R3/R4/R5 are dependent placeholders (None)", specs[2][1] is None and specs[3][1] is None and specs[4][1] is None)
    chk("round lengths within limits (R1 12B, R2 16B; <=3 entries, <=352B)",
        len(r1) == 3 and sum(l for _, l, _ in r1) == 12 and len(r2) == 1 and sum(l for _, l, _ in r2) == 16)
    chk("dependent lengths per T-450 §5 (node 0x2C / PB 0x60 / P24 0xA0)",
        NODE_LEN == 0x2C and PB_LEN == 0x60 and P24_LEN == 0xA0)
    chk("dependent_block arithmetic (0x40E10000 + 0x60)", dependent_block(0x40E10000, PB_LEN, "PB") == (0x40E10000, PB_LEN, desc_for(0x40E10000)))
    chk("word_at reads little-endian at offset", word_at(struct.pack("<III", 1, 2, 3), 8, "P24") == 3)
    def _refuses_cleanly(fn, *args):
        try:
            fn(*args)
        except TableConstructionRefused as e:
            msg = str(e)
            return "REFUSED" in msg and "fail-closed" in msg and "before any camera traffic" in msg and len(msg) > 40
        except KeyError:
            return False
        except Exception:
            return False
        return False
    chk("desc_for(NULL 0x0) refuses fail-closed (never KeyError)", _refuses_cleanly(desc_for, 0))
    chk("desc_for(unmapped VA 0x20000000) refuses fail-closed (never KeyError)", _refuses_cleanly(desc_for, 0x20000000))
    chk("make_table refuses NULL entry fail-closed (never KeyError)", _refuses_cleanly(make_table, [(0, 4, 0)]))
    chk("make_table refuses >3 entries fail-closed", _refuses_cleanly(make_table, [(VIEW_SLOT_VA, 4, desc_for(VIEW_SLOT_VA))] * 4))
    chk("make_table refuses >352B total fail-closed", _refuses_cleanly(make_table, [(VIEW_SLOT_VA, 353, desc_for(VIEW_SLOT_VA))]))
    chk("make_table refuses descriptor mismatch fail-closed", _refuses_cleanly(make_table, [(VIEW_SLOT_VA, 4, 0)]))
    chk("dependent_block(NULL P) refuses fail-closed (never KeyError)", _refuses_cleanly(dependent_block, 0, NODE_LEN, "node"))
    chk("dependent_block(unmapped P 0x20000000) refuses fail-closed", _refuses_cleanly(dependent_block, 0x20000000, PB_LEN, "PB"))
    chk("dependent_block(aligned P absent section 0x20000004) refuses fail-closed", _refuses_cleanly(dependent_block, 0x20000004, P24_LEN, "P24"))
    chk("dependent_block(misaligned P 0x40E10001) refuses fail-closed", _refuses_cleanly(dependent_block, 0x40E10001, NODE_LEN, "node"))
    chk("dependent_block(block crossing section) refuses fail-closed", _refuses_cleanly(dependent_block, 0x40EFFFA4, PB_LEN, "PB"))
    chk("word_at short capture refuses fail-closed", _refuses_cleanly(word_at, b"\x01\x02", 8, "P24"))
    chk("sitting tags are baseline|post", SITTINGS == ("baseline", "post"))
    chk("sitting output paths build/t451-<sitting>.bin", sitting_output_path("baseline").endswith(os.path.join("build", "t451-baseline.bin")) and sitting_output_path("post").endswith(os.path.join("build", "t451-post.bin")))
    def _bad_sitting_refuses():
        try:
            sitting_output_path("lever")
        except ValueError as e:
            return "REFUSED" in str(e) and "fail-closed" in str(e)
        except KeyError:
            return False
        return False
    chk("invalid sitting tag refuses fail-closed (never KeyError)", _bad_sitting_refuses())
    chk("baseline provenance path derivation", base_snapshot_path("build/t451-baseline.bin") == "build/t451-baseline-provenance.json")
    man = json.loads(open(os.path.join(PAYLOAD_DIR, "t367_manifest.json")).read())
    code = open(os.path.join(PAYLOAD_DIR, "t367_read_code.bin"), "rb").read()
    chk("code SHA pinned (unchanged payload)", _sha(code) == man["code_sha"] and len(code) == man["code_len"] == 344)
    chk("image lengths are 16B multiples (wr_blocks class)", man["example_len"] % 16 == 0)
    chk("image fits block-rounded span", man["example_len"] <= 432)
    table, total = make_table(r1)
    chk("R1 table 60B (12 + 3*12 + 12) and total 12B", len(table) == 60 and total == 12)
    table2, total2 = make_table(r2)
    chk("R2 table 36B (12 + 1*12 + 12) and total 16B", len(table2) == 36 and total2 == 16)
    TABLE_VA = int(man["table_va"], 16)
    chk("code tail == table_va (no gap/overlap, table @ 0x40e4f068)", TABLE_VA == 0x40E4EF10 + len(code))
    img = make_image(code, table, TABLE_VA)
    chk("R1 image 416B (344 code + 60 table = 404, pad -> 416)", len(img) == 416)
    img2 = make_image(code, table2, TABLE_VA)
    chk("R2 image 384B (344 code + 36 table = 380, pad -> 384)", len(img2) == 384)
    chk("both round images are 16B multiples and <=432 span", len(img) % 16 == 0 and len(img) <= 432 and len(img2) % 16 == 0 and len(img2) <= 432)
    chk("image layout: code prefix + table at table_va", img[:len(code)] == bytes(code) and img[TABLE_VA - 0x40E4EF10:TABLE_VA - 0x40E4EF10 + len(table)] == table)
    print(f"self-test: {self_test_total[0] - fails[0]}/{self_test_total[0]} pass")
    return 0 if fails[0] == 0 else 1
def dry_run(sitting=None) -> int:
    tag = sitting if sitting in SITTINGS else "baseline|post"
    print(f"DRY (T-451 sitting={tag}): 1 sitting = 5 logical rounds (R1 static + R2 static + R3 node-dep + R4 PB-dep + R5 P24-dep)")
    print("     R1: entries [(0x413B5B94,4),(0x40D7BCF4,4),(0x40D65424,4)] total 12B; R2: [(0x40E0F514,0x10)] total 16B")
    print("     R3: P = word_at(R1,0) (view slot); entry (P,0x2C) — ONLY if gate 0 passes (NULL/invalid -> SKIPPED, INCONCLUSIVE recorded, R4/R5 proceed)")
    print("     R4: P = word_at(R2,8) = *[0x40E0F51C]; entry (P,0x60).  R5: P = word_at(R1,8) = *[0x40D65424]; entry (P,0xA0)")
    print("     dependent construction is after the source capture, before any traffic for that round; refusals are fail-closed")
    print("     baseline: R3 expected to skip (tethered USB slot NULL); post: gate-0 + R3/R4/R5 + §3 grading vs the baseline snapshot")
    print("     the driver prints raw deltas + captured words + the T-450 §3 verdict (L2 / SNAP2 / INCONCLUSIVE)")
    print("     the --sitting tag affects only the log header + build/t451-<sitting>.bin; the round set is identical per sitting")
    print("     table construction is NULL-hardened: desc_for refuses before any camera traffic if an L1 section is absent (never KeyError)")
    return 0
def real_run(mod, io, link, sitting, baseline_path, print_fn=print):
    """The live session body (shared by --run and the wrapper).

    Assumes the link is open; performs the .brn guard, then the sitting's
    rounds, then (post only) the §3 grading. Returns the session rc.
    Rounds: R1/R2 statics -> gate 0 + R3 (skipped on refusal) -> R4 -> R5.
    """
    global SESSION_APPROVED
    snap_path = sitting_output_path(sitting)
    prov_path = sitting_provenance_path(sitting)
    prov = {"sitting": sitting, "rounds": [], "gate0": "n/a"}
    caps = {}
    try:
        guarded_at = [io.generation()]
        def guard(): return mod.brn_guard(io, print_fn)
        if not guard():
            return _fail("the .brn guard refused; nothing written", 1)
        # JPG handle (the T-380 lineage finder)
        def jpg_handle():
            code_, _p, data = io.cmd_data(0x1007, [0x00010001, 0x3800, 0]); handles = []
            if code_ == OK: handles, _how = mod._go_parse_handles(data)
            if not handles:
                code_, _p, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
                if code_ != OK: return None
                handles, _how = mod._go_parse_handles(data)
            for cand in sorted(handles):
                code_, _p, odata = io.cmd_data(0x1008, [cand])
                if code_ == OK and len(odata) >= 6 and struct.unpack("<H", odata[4:6])[0] == ZP_JPG: return cand
            return None
        chosen = jpg_handle()
        if chosen is None:
            return _fail("no JPG handle", 3)
        # rd/wr/wr_blocks/read_data/arm/restore (the T-380 lineage, unchanged)
        def rd(off):
            code_, params = link.read16(off)
            if code_ != OK or params is None or len(params) < 5: return None
            return [int(w) & 0xFFFFFFFF for w in params[1:5]]
        def wr(off, words):
            if off < RECORD_HI or off + 4*len(words) > 0x10000: raise RuntimeError(f"refusing write off {off:#x}")
            if not any(lo <= off and off + 4*len(words) <= hi for lo, hi, _ in WRITE_SPANS):
                raise RuntimeError(f"refusing write off {off:#x} outside cited spans")
            code_, _ = link.write16(off, list(words)); return code_ == OK
        def wr_blocks(off, data):
            if len(data) % 16: raise RuntimeError("image length not multiple of 16")
            for i in range(len(data)//16):
                words = list(struct.unpack("<4I", data[16*i:16*i+16]))
                if not wr(off+16*i, words) or rd(off+16*i) != words: return False
            return True
        def read_data(nbytes):
            out = b""
            for i in range((nbytes+15)//16):
                blk = rd(BUF_OFF + 0x40 + 16*i)
                if blk is None: return None
                out += struct.pack("<4I", *blk)
            return out[:nbytes]
        ZP_OFF = mod.ZP_HOOK_OFF
        def arm(target, expect0):
            if io.generation() != guarded_at[0]:
                if expect0 != ZP_WORKER:
                    print_fn("BRN GUARD: reconnect with slot armed -> restoring"); mod._zp_restore(io, print_fn); return False
                if not guard(): print_fn("BRN GUARD: refused after reconnect"); return False
                guarded_at[0] = io.generation()
            blk = rd(ZP_OFF)
            if blk is None: return False
            if io.generation() != guarded_at[0]: print_fn("BRN GUARD: reconnect during arm read"); return False
            if blk[0] != expect0 or blk[1] != 0 or blk[2] != 0: print_fn(f"slot baseline unexpected {[hex(w) for w in blk]}"); return False
            words = [target, blk[1], blk[2], blk[3]]
            if not wr(ZP_OFF, words) or rd(ZP_OFF) != words: print_fn(f"ARM {target:#x} FAIL"); return False
            if io.generation() != guarded_at[0]:
                print_fn("BRN GUARD: reconnect during arm write -> restore + stop"); mod._zp_restore(io, print_fn); return False
            return True
        def restore_and_verify():
            ok, back = mod._zp_restore(io, print_fn)
            print_fn("RESTORE+VERIFY: " + ("PASS" if ok else "FAIL")); return ok
        man = json.loads(open(os.path.join(PAYLOAD_DIR, "t367_manifest.json")).read())
        code = open(os.path.join(PAYLOAD_DIR, "t367_read_code.bin"), "rb").read()
        if _sha(code) != man["code_sha"]:
            return _fail("read code SHA pin mismatch; nothing sent", 2)
        TABLE_VA = int(man["table_va"], 16)
        specs = round_specs()
        snap = open(snap_path, "wb")
        gate0_skipped = False
        rc = 0
        for name, entries in specs:
            if entries is None:
                # dependent construction from the source captures, BEFORE
                # any camera traffic for this round
                if name == "R3":
                    try:
                        p = word_at(caps.get("R1"), 0, "R1 view slot")
                        entries = [dependent_block(p, NODE_LEN, "node")]
                    except TableConstructionRefused as e:
                        gate0_skipped = True
                        prov["gate0"] = f"INCONCLUSIVE (node round SKIPPED: {e})"
                        print_fn(f"GATE-0 (INCONCLUSIVE, fail-closed): {e}")
                        print_fn("GATE-0: the node round is SKIPPED; INCONCLUSIVE recorded for the node row; R4/R5 proceed")
                        continue
                    print_fn(f"R3: view-slot P from R1 capture = 0x{p:08X}")
                elif name == "R4":
                    try:
                        p = word_at(caps.get("R2"), PB_PTR_OFF, "R2 PB slot")
                        entries = [dependent_block(p, PB_LEN, "PB")]
                    except TableConstructionRefused as e:
                        print_fn(f"R4 REFUSED (INCONCLUSIVE, fail-closed): {e}")
                        restore_and_verify()
                        snap.close(); json.dump(prov, open(prov_path, "w"), indent=1)
                        return 3
                    print_fn(f"R4: PB pointer from R2 capture = 0x{p:08X}")
                elif name == "R5":
                    try:
                        p = word_at(caps.get("R1"), P24_PTR_OFF, "R1 P24 slot")
                        entries = [dependent_block(p, P24_LEN, "P24")]
                    except TableConstructionRefused as e:
                        print_fn(f"R5 REFUSED (INCONCLUSIVE, fail-closed): {e}")
                        restore_and_verify()
                        snap.close(); json.dump(prov, open(prov_path, "w"), indent=1)
                        return 3
                    print_fn(f"R5: P24 pointer from R1 capture = 0x{p:08X}")
                else:
                    return _fail(f"internal: unknown dependent round {name}", 2)
            try:
                table, total = make_table(entries)
                img = make_image(code, table, TABLE_VA)
            except TableConstructionRefused as e:
                return _fail(f"{name} table construction refused before any write: {e}", 2)
            if len(img) > 432: return _fail(f"{name} image {len(img)}B exceeds span", 2)
            if not wr_blocks(INST_OFF, img): return _fail(f"{name} image write failed", 3)
            print_fn(f"{name}: wrote image {len(img)}B (entries {len(entries)}, {total}B) + readback PASS")
            code_, _p, _d = io.cmd_data(0x1008, [chosen])
            if code_ != OK: return _fail(f"{name} warm-up -> {code_:#06x}", 3)
            if not arm(MERGED_GADGET, ZP_WORKER):
                # D-1 (T-446 §2 gap fix): restore before returning (the lineage
                # returned without restoring; the hook could be left armed)
                restore_and_verify(); return _fail(f"{name} gadget arm failed", 1)
            code_, _p, _d = io.cmd_data(0x1008, [chosen])
            if code_ != OK: restore_and_verify(); return _fail(f"{name} gadget trigger -> {code_:#06x}", 3)
            if not restore_and_verify(): return _fail(f"{name} gadget restore failed", 1)
            blk = rd(BUF_OFF + 0x20)
            if blk is None: return _fail(f"{name} counter read failed", 3)
            seeded = [COUNTER_SEED, 0, 0, 0]
            if not wr(BUF_OFF + 0x20, seeded) or rd(BUF_OFF + 0x20) != seeded: return _fail(f"{name} seed failed", 3)
            if not arm(0x40E4EF10, ZP_WORKER):
                # D-1 (see above): restore before returning
                restore_and_verify(); return _fail(f"{name} payload arm failed", 1)
            code_, _p, _d = io.cmd_data(0x1008, [chosen])
            if code_ != OK: restore_and_verify(); return _fail(f"{name} payload trigger -> {code_:#06x}", 3)
            _st_blk = rd(BUF_OFF + 0x20)
            _ctr = _st_blk[0] if _st_blk is not None else None
            _status = _st_blk[1] if _st_blk is not None else None
            _count = _st_blk[2] if _st_blk is not None else None
            if _status != 1 or _ctr == COUNTER_SEED or _count != total:
                restore_and_verify()
                _st = "unreadable" if _status is None else f"{_status:#x}"
                _c = "?" if _ctr is None else f"{_ctr:#x}"
                _n = "?" if _count is None else f"{_count:#x}"
                print_fn(f"{name} REFUSED/STALE (status {_st}, counter {_c}, count {_n}) - stopping (INCONCLUSIVE)")
                if _st_blk is not None:
                    print_fn(f"  {name} block@+0x20: {[f'{w:#010x}' for w in _st_blk]}")
                snap.close(); json.dump(prov, open(prov_path, "w"), indent=1)
                return 3
            data = read_data(total)
            if data is None: restore_and_verify(); return _fail(f"{name} capture failed", 3)
            snap.write(data); snap.flush(); caps[name] = data
            if not restore_and_verify(): return _fail(f"{name} restore failed", 1)
            prov["rounds"].append({"round": name, "entries": [[hex(b), l, hex(d)] for b, l, d in entries], "status": 1, "sha": _sha(data)})
            print_fn(f"{name}: CAPTURED {total}B status=1 sha={_sha(data)[:16]}...")
            if name == "R1":
                print_fn(f"R1 raw (12B) = {data.hex()} -> slot=0x{word_at(data,0,'R1'):08X} layer word=0x{word_at(data,4,'R1'):08X} (L={data[4]:#04x}) P24slot=0x{word_at(data,8,'R1'):08X}")
            if name == "R2":
                print_fn(f"R2 raw (16B) = {data.hex()} -> PB pointer=0x{word_at(data,8,'R2'):08X}")
            if name == "R3":
                cb = struct.unpack("<I", data[0x20:0x24])[0]
                row, txt = callback_row(cb)
                print_fn(f"R3 raw (44B) = {data.hex()}")
                print_fn(f"R3: callback [P+0x20]=0x{cb:08X} -> row {row}: {txt}")
            if name == "R4":
                fam = data[6] | (data[7] << 8); bf = data[0x5E] | (data[0x5F] << 8)
                print_fn(f"R4 raw (96B) = {data.hex()}")
                print_fn(f"R4: family={fam:#06x} bitfield={bf:#06x} parse_evidence={pb_parse_evidence(data)}")
            if name == "R5":
                print_fn(f"R5 raw (160B) = {data.hex()}")
                print_fn(f"R5: +0x9D={data[0x9D]} +0x9B={data[0x9B]} +0x9A={data[0x9A]} (raw)")
        snap.close()
        json.dump(prov, open(prov_path, "w"), indent=1)
        print_fn(f"SNAPSHOT COMPLETE (sitting={sitting}): {len(prov['rounds'])} rounds, snapshot at {snap_path}")
        if sitting == "baseline":
            print_fn("BASELINE COMPLETE. OWNER STEP: unplug the camera, press the film lever (unplugged, battery), replug, then run the post sitting.")
        else:
            # the §3 grading against the baseline snapshot
            try:
                base_caps = load_baseline(baseline_path)
            except Exception as e:
                print_fn(f"GRADING REFUSED: baseline snapshot unreadable ({e}); raw captures stand, verdict INCONCLUSIVE (fail-closed)")
                print_fn("VERDICT: INCONCLUSIVE (G-0: baseline missing)")
                return 0
            gate0_note = prov["gate0"] if gate0_skipped else ""
            verdict, lines = grade(base_caps, caps, gate0_note)
            for ln in lines:
                print_fn(ln)
            print_fn(f"VERDICT: {verdict}")
            if gate0_skipped and verdict in ("L2", "SNAP2"):
                print_fn("NOTE: the node half is unavailable (gate 0); the verdict rests on the P24/PB rows only.")
        print_fn("REMINDER: power-cycle to clear. Nothing stays armed (hook restored each round).")
        return rc
    finally:
        SESSION_APPROVED = False
        try: link.close()
        except Exception: pass
def main() -> int:
    global SESSION_APPROVED
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", action="store_true"); ap.add_argument("--go", default="")
    ap.add_argument("--sitting", default=None, help="sitting tag: baseline|post (log header + output filename + round set)")
    ap.add_argument("--baseline", default=os.path.join(REPO, "build", "t451-baseline.bin"), help="baseline snapshot bin (post only; sibling -provenance.json)")
    ap.add_argument("--self-test", action="store_true"); ap.add_argument("--simulate", action="store_true"); ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if args.self_test: return self_test()
    if args.simulate: return simulate()
    if args.dry_run: return dry_run(args.sitting)
    if not args.run:
        print(__doc__); print("PLAN ONLY - no live run."); return 0
    if args.go != GO_REQUIRED: return _fail("--go does not match the snapshot go string; nothing sent", 2)
    if args.sitting not in SITTINGS:
        return _fail(f"--sitting must be one of {SITTINGS} (log tag + output filename + round set); nothing sent", 2)
    print(f"T451 sitting={args.sitting} (log tag + output filename; the round set is identical per sitting)")
    mod = _load_module()
    if _sha(open(TOOL, "rb").read()) != TOOL_SHA: return _fail("tool hash mismatch; nothing sent", 2)
    man = json.loads(open(os.path.join(PAYLOAD_DIR, "t367_manifest.json")).read())
    code = open(os.path.join(PAYLOAD_DIR, "t367_read_code.bin"), "rb").read()
    if _sha(code) != man["code_sha"]: return _fail("read code SHA pin mismatch; nothing sent", 2)
    # pre-traffic: statics must construct; post needs the baseline present
    try:
        round_specs()
    except TableConstructionRefused as e:
        return _fail(f"table construction refused before any camera traffic (nothing sent): {e}", 2)
    if args.sitting == "post":
        try:
            load_baseline(args.baseline)
        except Exception as e:
            return _fail(f"baseline snapshot unreadable/missing ({e}); run the baseline sitting first; nothing sent", 2)
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
    SESSION_APPROVED = True
    try:
        link.reconnect(f"the T-451 resolver sitting={args.sitting}: open a session")
        return real_run(mod, mod._ZpLinkIO(link), link, args.sitting, args.baseline)
    finally:
        SESSION_APPROVED = False

if __name__ == "__main__":
    sys.exit(main())
