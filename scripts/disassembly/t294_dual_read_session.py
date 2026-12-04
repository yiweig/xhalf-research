#!/usr/bin/env python3
"""T-294: the dual-read session — the F103 staged payload + the PA-0 invalidate
discriminator (the owner's go PENDING; nothing runs by default).

The plan (research/plans/2026-12-03-dual-read-session.md, the owner-approved
one-session shape): ONE fresh boot, experiment 2 FIRST (the smaller decisive
exposure), then experiment 1.

  round 0    the re-pin via the ORIGINAL mode-2 image (the live boot-state
             verification; src 0x3F006400 len 0x10 — the L2[0] word).
  exp 2      the m4i (the mode-4 C' PA-0 read + the six-line DCCIMVAC sweep):
             2 rounds of (mode=4, arg0=0, arg1=0x160). The captured 88 words vs
             the banked C' zeros decide H-c: still the same -> H-c ELIMINATED
             (the page is genuinely zero at steady state; the next discriminator
             is the owner-gated early-cold-boot read); different -> H-c live.
  exp 1      the m2 (unchanged, live-proven): 46 chunks over
             [0x3F000200, 0x3F004000) = the staged payload + the remainder of
             the gate-consumed 0x4000 block: 45 x 0x160 + one 0x20 tail.
             The offline aftermath: the payload's head vs the container's own
             DRAMPAR3V bytes, and the C4 +0x40 checksum recomputed from the
             assembled block against the captured 0x9732.

Every armed round: the P0 0x123A strict free-head check (saved_r1 == free_head),
the tool's n==2 contract, the read-back burst, restore+verify, no blind retries.
Stops (unchanged): any code != 0x2001; any verdict != PASS; any n != 2;
saved_r1 != the P0 free head; any restore-verify failure; any transport failure
-> stop, record, the owner decides. The camera ends the session stock.

--plan prints every op and sends nothing (the default). --run requires
--i-understand-this-is-owner-gated and the owner at the camera with the
exclusivity preconditions done (icdd SIGTERMed; no Image Capture/Photos).
"""
import argparse
import hashlib
import os
import struct
import subprocess
import sys
import time

FREE_HEAD_OFF = 0x123A
REPIN = (0x3F006400, 0x10)          # the L2[0] descriptor word via the m2
PAYLOAD_START = 0x3F000200
PAYLOAD_END = 0x3F004000
M4I_ROUNDS = 2
OUT_BIN = "research/captures/t294-dual-read-2026-12-03.bin"
HEADER_BIN = "research/captures/f100-discriminator-2026-12-03.bin"

# experiment 1: 45 x 0x160 + one 0x20 tail over [0x3F000200, 0x3F004000)
CHUNKS = []
_off = PAYLOAD_START
while _off + 0x160 <= PAYLOAD_END:
    CHUNKS.append((_off, 0x160))
    _off += 0x160
if _off < PAYLOAD_END:
    CHUNKS.append((_off, PAYLOAD_END - _off))
    _off = PAYLOAD_END
assert _off == PAYLOAD_END and len(CHUNKS) == 46
assert sum(ln for _, ln in CHUNKS) == PAYLOAD_END - PAYLOAD_START == 0x3E00


def load_tool():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "sidc_payload_mod", "tools/h12/sidc-payload.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def preflight(mod):
    """The S4 gate for BOTH images the session flies: the tool's own checks per
    selection + the audit and the instruction-level emulation of the new m4i."""
    # the driver is two levels deep (scripts/disassembly/) -> three dirnames
    repo = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    fails = []
    for sel, name in ((mod.use_m2_image, "m2"), (mod.use_m4i_image, "m4i")):
        sel()
        if mod._check_image_zeropop() != 0:
            fails.append(f"the tool's {name} image checks failed")
        # T-313 C-4: the widened in-process ABI gate on the image this driver flies
        viol = mod.abi_gate_current()
        if viol:
            fails.append(f"the {name} image writes a callee-saved register at "
                         f"word(s) {viol[:6]} (T-313 C-4)")
    for test in ("tests/t294-m4i-image-audit.py", "tests/t294-m4i-emulation.py",
                 "tests/t300-abi-gates.py"):      # T-307 D7: the standing ABI gate (m2 + m4i)
        path = os.path.join(repo, test)
        try:
            r = subprocess.run([sys.executable, "-I", path],
                               capture_output=True, text=True)
        except OSError as e:
            fails.append(f"{test} could not run: {e}")
            continue
        if r.returncode != 0:
            fails.append(f"{test} FAILED:\n" + (r.stdout or "")[-800:] +
                         (r.stderr or "")[-400:])
    if fails:
        print("T294 PREFLIGHT FAIL: " + "; ".join(fails), flush=True)
        return False
    print("T294 PREFLIGHT PASS: the m2 + m4i image checks, the m4i audit (55), "
          "the S4 emulation (33), and the ABI gates (13) all green", flush=True)
    return True


def plan_only(mod):
    print("# T-294 --plan (send nothing): the dual-read session")
    print(f"# round 0 (the re-pin, the m2): go_zeropop_run(mode=2, src={REPIN[0]:#010x}, len={REPIN[1]:#x})")
    print(f"# exp 2 FIRST: use_m4i_image; {M4I_ROUNDS} x go_zeropop_run(mode=4, arg0=0, arg1=0x160); "
          "the 88 words vs the banked C' zeros -> the H-c decision")
    print(f"# exp 1: use_m2_image; {len(CHUNKS)} chunks over [{PAYLOAD_START:#x},{PAYLOAD_END:#x}):")
    for i, (src, ln) in enumerate(CHUNKS[:3], 1):
        print(f"#   chunk {i}: src {src:#010x} len {ln:#x}")
    print(f"#   ... through chunk 46: src {CHUNKS[-1][0]:#010x} len {CHUNKS[-1][1]:#x}")
    print(f"# the aftermath: the capture -> {OUT_BIN}; the payload head vs the container's "
          "DRAMPAR3V bytes; the C4 +0x40 fold vs the captured 0x9732")
    print("# stops: any code != 0x2001; verdict != PASS; n != 2; saved_r1 != free_head; "
          "any restore-verify failure; any transport failure -> stop, record, the owner decides")
    return 0


def _p0(io):
    code, blk = io.read16(FREE_HEAD_OFF)
    if code != 0x2001 or not blk or len(blk) != 4:
        print(f"T294 ABORT: the 0x123A P0 read -> {code:#06x}", flush=True)
        return None
    return int(blk[0]) & 0xFFFFFFFF


def _round(mod, io, sel, name, mode, src, ln, data_parts=None, gstate=None):
    """One armed round: select, P0, run, the strict checks, the read-back burst."""
    sel()
    free_head = _p0(io)
    if free_head is None:
        return None
    gstate = gstate if gstate is not None else {"at": io.generation()}
    # T-313 C-3: go_zeropop_run re-runs this guard before an arm if the link
    # reconnected since ``gstate["at"]``.
    res = mod.go_zeropop_run(io, mode, src, ln, emit=print,
                             guard=lambda: _brn_guard(mod, io),
                             guard_generation=io.generation,
                             guarded_at=gstate["at"])
    if res.get("guard_gen") is not None:
        gstate["at"] = res["guard_gen"]
    st = res.get("state")
    saved_r1 = (int(st[1]) & 0xFFFFFFFF) if st else None
    v = res.get("verdict")
    sw = res.get("sweep") or {}
    print(f"T294 ROUND {name}: src {src:#010x} len {ln:#04x} verdict {v} "
          f"n {res.get('n')} free_head {free_head:#010x} saved_r1 "
          f"{saved_r1 if saved_r1 is None else format(saved_r1, '#010x')}", flush=True)
    if v != "PASS":
        print("T294 STOP: verdict " + str(v) + "; " + "; ".join(res.get("reasons", []))
              + (" — the tool's restore ran; stop, record, the owner decides"
                 if v != "FAIL_RESTORE" else
                 " — RESTORE UNVERIFIED: slot possibly armed — power-cycle the camera; "
                 "then stop, record, the owner decides"), flush=True)
        return None
    if saved_r1 != free_head:
        print("T294 STOP: the STRICT free-head check failed even though the verdict "
              "passed — abort attribution", flush=True)
        return None
    rb = []
    for i in range(mod.MR_OUT_BLOCKS):
        c, b = io.read16(mod.MR_OUT_OFF + 16 * i)
        if c != 0x2001 or not b or len(b) != 4:
            print(f"T294 ABORT: the read-back block {i} -> {c:#06x}", flush=True)
            return None
        rb.append([int(w) & 0xFFFFFFFF for w in b])
    flat = [w for blk in rb for w in blk]
    data_rb = flat[mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + ln // 4]
    sw_data = (sw.get("data") or [])[:ln // 4]
    match = "MATCHES" if data_rb == sw_data else "DIFFERS"
    print(f"T294 READBACK {name}: the read-back {match} the sweep's data", flush=True)
    time.sleep(0.5)
    if data_parts is not None:
        data_parts.append((src, data_rb))
    return data_rb



def _brn_guard(mod, io):
    """The standing .brn rule (the owner, 2026-12-03; AGENTS.md + runbook S61):
    the camera's SD card must NEVER hold a *.brn file. The first stage's card
    path defaults to "D:\\firmware.brn", and a .brn file goes to the card ISP
    (0x40001048 -> 0x4000FC70 -> 0x400172AC), which WRITES FLASH -- any boot
    that lands on the card path (a key gate tripped by accident, a :DEF_FW2
    failure, the 0x10004054 bit-7 force) would flash it. This guard enumerates
    the card store (GetObjectHandles 0x1007, all formats) and sweeps
    GetObjectInfo (0x1008) scanning for the UTF-16 extension '.brn'; it
    REFUSES on any hit or on an enumeration failure (fail-closed), before ANY
    arming. Stated blind spot: the camera's PTP listing is format-filtered and
    may not expose non-media files -- the session plan carries the owner's
    card-state attestation as the authoritative check; this guard is the
    driver-side backstop.  T-313 C-3: a USB reconnect during the sweep makes the
    enumeration a partial one -> REFUSE (fail-closed)."""
    gen0 = io.generation()
    code, _params, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
    if code != 0x2001:
        print(f"T294 BRN GUARD: GetObjectHandles 0x1007 -> {code:#06x} "
              f"(cannot enumerate the card store) -> REFUSING (fail-closed)",
              flush=True)
        return False
    handles, how = mod._go_parse_handles(data)
    if not handles:
        print(f"T294 BRN GUARD: GetObjectHandles returned no handles ({how}) "
              f"-> REFUSING (fail-closed: the card state cannot be verified)",
              flush=True)
        return False
    hits, unread = [], []
    needle = b".\x00b\x00r\x00n\x00"          # UTF-16LE '.brn'
    for cand in sorted(handles):
        c, _p, odata = io.cmd_data(0x1008, [cand])
        if c != 0x2001 or not odata:
            unread.append(hex(cand))       # T-307 D6: fail-closed -- never skip a handle
            continue
        if needle in odata.lower():
            hits.append(hex(cand))
    if hits:
        print(f"T294 BRN GUARD: REFUSING -- a '.brn' object is visible on the "
              f"card store (handles {hits}). The standing rule: NEVER a .brn "
              f"on the camera's card -- remove it before any session.",
              flush=True)
        return False
    if unread:
        print(f"T294 BRN GUARD: GetObjectInfo 0x1008 failed or returned no data for "
              f"handles {unread} -> REFUSING (fail-closed: the card state cannot be "
              f"verified)", flush=True)
        return False
    if io.generation() != gen0:
        print("T294 BRN GUARD: REFUSING (fail-closed) -- the USB link reconnected "
              "during the sweep; the card state was not verified in one session",
              flush=True)
        return False
    print(f"T294 BRN GUARD: PASS -- no '.brn' (UTF-16) among the {len(handles)} "
          f"enumerated card objects (best-effort: the PTP listing is "
          f"format-filtered; the session plan carries the owner's card-state "
          f"attestation)", flush=True)
    return True


def run_live(mod):
    if not preflight(mod):
        return 2
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset,
                    log_fn=print)
    io = mod._ZpLinkIO(link)
    prev_handlers = mod.install_termination_handlers()   # T-307 D3: SIGTERM/SIGHUP -> restore path
    try:
        link.reconnect("T-294: the dual-read session")
        if not _brn_guard(mod, io):
            print("T294 REFUSED: the standing .brn rule -- nothing armed, "
                  "the camera untouched; check the card and retry", flush=True)
            return 1
        gstate = {"at": io.generation()}     # T-313 C-3: the generation the guard certified
        mod.use_memread_layout_b()
        # ---- round 0: the re-pin (the m2) ----
        if _round(mod, io, mod.use_m2_image, "re-pin", 2, REPIN[0], REPIN[1],
                  gstate=gstate) is None:
            return 1
        # ---- experiment 2 FIRST: the m4i discriminator ----
        m4i_parts = []
        for k in range(M4I_ROUNDS):
            data = _round(mod, io, mod.use_m4i_image, f"m4i-{k + 1}", 4, 0, 0x160,
                          data_parts=m4i_parts, gstate=gstate)
            if data is None:
                return 1
        flat_m4i = m4i_parts[0][1]
        nz = [(i, w) for i, w in enumerate(flat_m4i) if w != 0]
        print(f"T294 EXP2 DECISION INPUT: the 88 PA-0 words after the sweep: "
              f"{88 - len(nz)}/88 zero; the non-zero words: "
              f"{[(hex(4 * i), hex(w)) for i, w in nz[:12]]}"
              + (" ..." if len(nz) > 12 else ""), flush=True)
        beyond = [w for i, w in enumerate(flat_m4i) if 4 * i >= 0x2C and w != 0]
        if not beyond:
            verdict = ("ALL ZERO -> H-c ELIMINATED (the steady-state page is genuinely "
                       "zero; the next discriminator is the owner-gated "
                       "early-cold-boot read)")
        else:
            verdict = ("NON-ZERO -> H-c LIVE (the C-prime read was stale-cache; the "
                       "PA-0 content is revealed in this capture)")
        print(f"T294 EXP2 VERDICT: the words beyond +0x2C are {verdict}", flush=True)
        # ---- experiment 1: the 46 m2 payload chunks ----
        parts = []
        for idx, (src, ln) in enumerate(CHUNKS, 1):
            data = _round(mod, io, mod.use_m2_image, f"payload-{idx}", 2, src, ln,
                          data_parts=parts, gstate=gstate)
            if data is None:
                return 1
        blob = b"".join(struct.pack("<I", w) for _, d in parts for w in d)
        assert len(blob) == PAYLOAD_END - PAYLOAD_START
        with open(OUT_BIN, "wb") as f:
            f.write(blob)
        print(f"T294 EXP1 CAPTURE: {OUT_BIN} ({len(blob):#x} B) "
              f"sha256 {hashlib.sha256(blob).hexdigest()}", flush=True)
        print(f"T294 EXP1 HEAD: the payload's first 8 words: "
              f"{[hex(w) for w in parts[0][1][:8]]}", flush=True)
        # ---- the offline C4 recompute (if yesterday's header capture is present) ----
        if os.path.exists(HEADER_BIN):
            hdr = open(HEADER_BIN, "rb").read()[0x14:0x214]      # the window snapshot
            block = bytearray(hdr + blob[:0x4000 - len(hdr)])
            block[0x40:0x42] = b"\x00\x00"                        # +0x40 zeroed
            block[0x4A:0x4C] = b"\x00\x00"                       # +0x4A zeroed
            bsum = sum(block) & 0xFFFFFFFF
            # the finalizer's byte-sum helper returns a UXTH-truncated 16-bit sum
            # (E6FF0072 uxth r0,r2 at 0x40057D60 -- the T-295 validation's fix,
            # runbook S59): the fold operates on S = bsum & 0xFFFF. The tail is
            # decoded at [0x400C76D4,0x400C76F0): uxtb r3,S; add r2,r3,S,lsr#8;
            # add r2,#0x100; and r2,#0xFF00; add S,r2,S; and S,#0xFF00; orr S,#0x32.
            # (The earlier 'FULL unmasked r0>>8' note was about the shift's input
            # being the full 16-bit value -- never about keeping bits above 15.)
            s16 = bsum & 0xFFFF
            r3 = s16 & 0xFF
            r2 = (r3 + (s16 >> 8) + 0x100) & 0xFF00
            fold40 = ((s16 + r2) & 0xFF00) | 0x32
            cap40 = struct.unpack_from("<I", hdr, 0x40)[0] & 0xFFFF
            print(f"T294 C4 RECOMPUTE: the byte-sum {bsum:#010x} (S16 {s16:#06x}); "
                  f"the +0x40 fold {fold40:#06x} vs the captured {cap40:#06x} -> "
                  f"{'MATCH' if fold40 == cap40 else 'DIFFERS (record; the offline analysis follows)'}",
                  flush=True)
        else:
            print("T294 C4 RECOMPUTE: skipped (yesterday's header .bin not found); "
                  "the offline analysis follows", flush=True)
        print("T294 COMPLETE: the camera ends the session stock; record the outcome",
              flush=True)
        return 0
    finally:
        mod.restore_termination_handlers(prev_handlers)
        try:
            io.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser(
        description="T-294 the dual-read session (owner-gated; --plan default)")
    ap.add_argument("--plan", action="store_true", help="print every op; send nothing")
    ap.add_argument("--run", action="store_true",
                    help="execute the live session (requires the gate flag)")
    ap.add_argument("--i-understand-this-is-owner-gated", action="store_true")
    args = ap.parse_args()
    mod = load_tool()
    mod.use_memread_layout_b()
    if args.run:
        if not args.i_understand_this_is_owner_gated:
            print("REFUSING: --run requires --i-understand-this-is-owner-gated")
            return 2
        return run_live(mod)
    return plan_only(mod)


if __name__ == "__main__":
    sys.exit(main())
