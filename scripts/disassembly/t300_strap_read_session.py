#!/usr/bin/env python3
"""T-300: the strap-block read session (the owner's plan-amended shape; the
session itself awaits the owner's explicit day-of go; nothing runs by default).

The plan (research/plans/2026-12-03-strap-block-read-session.md @ a9e6409 + the
final tweak): the four strap words, each at its native width, in the
PADDED-TRANSPORT form (the request len is the 4-aligned padded value; the m2s
reads exactly the ACTUAL native bytes -- the padding is NEVER read):

  round 0    the re-pin via the ORIGINAL mode-2 image (the live boot-state
             verification; src 0x3F006400 len 0x10 -- the L2[0] word).
  round 1a   (m2s, src 0x10004054, padded 4): ONE LDRH -- the boot-flags
             halfword. 0x10004056 is NEVER read (the owner's correction #1).
  round 1b   (m2s, src 0x100040B4, padded 16): SIXTEEN LDRB -- the key-gate
             descriptor (B4..B8) + the strap filename (B9..C3).
  round 2a   (m2s, src 0x10001300, padded 4): ONE LDR -- the gate value word.
  round 2b   (m2s, src 0x10001304, padded 4): ONE LDRB -- the gate's own
             auth-input byte (its wait-loop width). 0x10001305..08 NEVER read
             (the owner's final tweak).

THE STANDING .brn RULE (AGENTS.md + the S61 driver guard): the pre-flight
guard refuses to proceed if any *.brn object is visible on the card store --
nothing armed on refusal. The owner's card attestation is on the record
("I attest the card root is .brn-free", 2026-12-03).

The pre-declared decode (printed live, committed before the session):
  0x100040B9..C3 all-NUL  -> the DEFAULT card name D:\\firmware.brn (the .brn
                             ISP class; the T-297 row-6 route is NOT live).
  0x100040B9..C3 a string -> the strap name is LIVE (the H13 demonstration's
                             decisive datum -- record it exactly).
  0x100040B4..B8 zero     -> no key gate (the callback registered
                             unconditionally); non-zero -> the gate is ARMED.
  0x10004054 bit 7        -> the card-path skip force; [6:4] the boot source
                             (the boot-time RMW's own values); the unmasked
                             bits the pre-RMW state.
  0x10001300 == 0x88888888 -> the UPD's gate ran (the loader stub,
                             dest==0x40000000, auth passed).
             == 0x12345678 -> the APP's own gate copy ran (same handoff).
             == 0          -> no gate ever wrote -- inconsistent with every
                             measured boot (record; treat as an anomaly).
             else          -> record and STOP (no interpretation).
  0x10001304 != 0         -> the gate's auth arm 2 was satisfiable at boot;
             == 0         -> the auth passed via the 0x10401D18[6] arm.

Every armed round: the P0 0x123A strict free-head check (saved_r1 ==
free_head), the tool's n==2 contract, the read-back burst, restore+verify, no
blind retries. Stops (unchanged): any code != 0x2001; any verdict != PASS; any
n != 2; saved_r1 != the P0 free head; any restore-verify failure; any
transport failure -> stop, record, the owner decides. The camera ends the
session stock.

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
OUT_TXT = "research/captures/t300-strap-block-<date>.txt"

# the four strap entries (padded transport, the m2s's own table):
ENTRIES = ((0x10004054, 4, 2, "1a"), (0x100040B4, 16, 16, "1b"),
           (0x10001300, 4, 4, "2a"), (0x10001304, 4, 1, "2b"))
assert all(p % 4 == 0 for _, p, _, _ in ENTRIES)     # the head demands 4-aligned


def load_tool():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "sidc_payload_mod", "tools/h12/sidc-payload.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def preflight(mod):
    """The S4 gate for the images the session flies: the tool's own checks per
    selection + the m2s audit and the instruction-level emulation."""
    repo = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    fails = []
    for sel, name in ((mod.use_m2_image, "m2"), (mod.use_m2s_image, "m2s")):
        sel()
        mod.use_memread_layout_b()
        if mod._check_image_memread() != 0:
            fails.append(f"the tool's {name} image checks failed")
        # T-313 C-4: the widened in-process ABI gate on the image this driver flies
        viol = mod.abi_gate_current()
        if viol:
            fails.append(f"the {name} image writes a callee-saved register at "
                         f"word(s) {viol[:6]} (T-313 C-4)")
    for test in ("tests/t300-m2s-image-audit.py", "tests/t300-m2s-emulation.py",
                 "tests/t300-m2s-build-validation.py", "tests/t300-abi-gates.py"):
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
        print("T300 PREFLIGHT FAIL: " + "; ".join(fails), flush=True)
        return False
    print("T300 PREFLIGHT PASS: the m2 + m2s image checks, the m2s audit (56), "
          "the S4 emulation (66, with the ABI sentinels), the build validation, "
          "and the ABI gates (13) all green", flush=True)
    return True


def _brn_guard(mod, io):
    """The standing .brn rule (the owner, 2026-12-03; AGENTS.md + runbook S61):
    the camera's SD card must NEVER hold a *.brn file -- the first stage's card
    path defaults to D:\\firmware.brn and a .brn goes to the card ISP, which
    WRITES FLASH. This guard enumerates the card store and sweeps
    GetObjectInfo scanning for the UTF-16 '.brn' extension; it REFUSES on any
    hit or an enumeration failure (fail-closed), before ANY arming. Stated
    blind spot: the PTP listing is format-filtered; the session plan carries
    the owner's card-state attestation as the authoritative check.
    T-313 C-3: a USB reconnect during the sweep makes the enumeration a partial
    one (not taken in a single session) -> REFUSE (fail-closed)."""
    gen0 = io.generation()
    code, _params, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
    if code != 0x2001:
        print(f"T300 BRN GUARD: GetObjectHandles 0x1007 -> {code:#06x} "
              f"(cannot enumerate the card store) -> REFUSING (fail-closed)",
              flush=True)
        return False
    handles, how = mod._go_parse_handles(data)
    if not handles:
        print(f"T300 BRN GUARD: GetObjectHandles returned no handles ({how}) "
              f"-> REFUSING (fail-closed: the card state cannot be verified)",
              flush=True)
        return False
    hits, unread = [], []
    needle = b".\x00b\x00r\x00n\x00"
    for cand in sorted(handles):
        c, _p, odata = io.cmd_data(0x1008, [cand])
        if c != 0x2001 or not odata:
            unread.append(hex(cand))       # T-307 D6: fail-closed -- never skip a handle
            continue
        if needle in odata.lower():
            hits.append(hex(cand))
    if hits:
        print(f"T300 BRN GUARD: REFUSING -- a '.brn' object is visible on the "
              f"card store (handles {hits}). The standing rule: NEVER a .brn "
              f"on the camera's card -- remove it before any session.",
              flush=True)
        return False
    if unread:
        print(f"T300 BRN GUARD: GetObjectInfo 0x1008 failed or returned no data for "
              f"handles {unread} -> REFUSING (fail-closed: the card state cannot be "
              f"verified)", flush=True)
        return False
    if io.generation() != gen0:
        print("T300 BRN GUARD: REFUSING (fail-closed) -- the USB link reconnected "
              "during the sweep; the card state was not verified in one session",
              flush=True)
        return False
    print(f"T300 BRN GUARD: PASS -- no '.brn' (UTF-16) among the {len(handles)} "
          f"enumerated card objects (best-effort: the PTP listing is "
          f"format-filtered; the session plan carries the owner's card-state "
          f"attestation)", flush=True)
    return True


def plan_only(mod):
    print("# T-300 --plan (send nothing): the strap-block read session")
    print(f"# round 0 (the re-pin, the m2): go_zeropop_run(mode=2, src={REPIN[0]:#010x}, len={REPIN[1]:#x})")
    for src, pln, act, name in ENTRIES:
        print(f"# round {name} (the m2s): go_zeropop_run(mode=2, src={src:#010x}, "
              f"padded_len={pln:#x}) -- reads {act} native byte(s); the padding NEVER read")
    print("# the pre-declared decode: the filename (NUL => the default .brn name / a string => LIVE),")
    print("#   the key-gate descriptor, the 0x10004054 bit map, the 0x10001300 three-case, the 0x10001304 auth byte")
    print("# stops: any code != 0x2001; verdict != PASS; n != 2; saved_r1 != free_head; "
          "any restore-verify failure; any transport failure -> stop, record, the owner decides")
    print("# the standing .brn guard runs BEFORE any arming; the refusal sends nothing")
    return 0


def _p0(io):
    code, blk = io.read16(FREE_HEAD_OFF)
    if code != 0x2001 or not blk or len(blk) != 4:
        print(f"T300 ABORT: the 0x123A P0 read -> {code:#06x}", flush=True)
        return None
    return int(blk[0]) & 0xFFFFFFFF


def _round(mod, io, name, mode, src, ln, words_want=None, gstate=None):
    sel = mod.use_m2_image if name == "re-pin" else mod.use_m2s_image
    sel()
    mod.use_memread_layout_b()
    free_head = _p0(io)
    if free_head is None:
        return None
    gstate = gstate if gstate is not None else {"at": io.generation()}
    # T-313 C-3: go_zeropop_run re-runs this guard before an arm if the link
    # reconnected since ``gstate["at"]``; the guard callback keeps that value
    # current across rounds.
    res = mod.go_zeropop_run(io, mode, src, ln, emit=print,
                             guard=lambda: _brn_guard(mod, io),
                             guard_generation=io.generation,
                             guarded_at=gstate["at"])
    if res.get("guard_gen") is not None:
        gstate["at"] = res["guard_gen"]
    st = res.get("state")
    saved_r1 = (int(st[1]) & 0xFFFFFFFF) if st else None
    v = res.get("verdict")
    print(f"T300 ROUND {name}: src {src:#010x} len {ln:#04x} verdict {v} "
          f"n {res.get('n')} free_head {free_head:#010x} saved_r1 "
          f"{saved_r1 if saved_r1 is None else format(saved_r1, '#010x')}", flush=True)
    if v != "PASS":
        print("T300 STOP: verdict " + str(v) + "; " + "; ".join(res.get("reasons", []))
              + (" -- the tool's restore ran; stop, record, the owner decides"
                 if v != "FAIL_RESTORE" else
                 " -- RESTORE UNVERIFIED: slot possibly armed -- power-cycle the camera; "
                 "then stop, record, the owner decides"), flush=True)
        return None
    if saved_r1 != free_head:
        print("T300 STOP: the STRICT free-head check failed even though the verdict "
              "passed -- abort attribution", flush=True)
        return None
    rb = []
    for i in range(mod.MR_OUT_BLOCKS):
        c, b = io.read16(mod.MR_OUT_OFF + 16 * i)
        if c != 0x2001 or not b or len(b) != 4:
            print(f"T300 ABORT: the read-back block {i} -> {c:#06x}", flush=True)
            return None
        rb.append([int(w) & 0xFFFFFFFF for w in b])
    flat = [w for blk in rb for w in blk]
    data_rb = flat[mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + ln // 4]
    sw = res.get("sweep") or {}
    sw_data = (sw.get("data") or [])[:ln // 4]
    match = "MATCHES" if data_rb == sw_data else "DIFFERS"
    print(f"T300 READBACK {name}: the read-back {match} the sweep's data", flush=True)
    time.sleep(0.5)
    if words_want is not None:
        words_want.extend(data_rb)
    return data_rb


def _decode(captures):
    """The pre-declared decode, printed live. captures: {(src): [words]}."""
    lines = ["", "T300 THE PRE-DECLARED DECODE:"]
    # round 1a: the halfword at 0x10004054
    w54 = captures[0x10004054][0] if captures.get(0x10004054) else None
    if w54 is not None:
        hw = w54 & 0xFFFF
        lines.append(f"  0x10004054 (LDRH) = {hw:#06x}")
        lines.append(f"    bit 7 (the skip force): {'SET -> the card path forced' if hw & 0x80 else 'clear'}")
        lines.append(f"    the RMW-MASKED bits (masks 0x70/0x82/0x0C/0x04, union 0xFE): "
                     f"{hw & 0xFE:#06x} -- the boot-time RMW's own values")
        lines.append(f"    the UNMASKED bits (the complement of 0xFE): "
                     f"{hw & ~0xFE & 0xFFFF:#06x} -- bit 0 + bits 8..15, the pre-RMW state")
        lines.append("    (the APP's own accessors consume bits 0/1/2/9 -- the T-299 reader census)")
    # round 1b: the 16 bytes at 0x100040B4
    if captures.get(0x100040B4):
        raw = b"".join(int(w & 0xFFFFFFFF).to_bytes(4, "little")
                       for w in captures[0x100040B4])[:16]
        desc = raw[0:5]
        name = raw[5:16]
        # T-314 (XHF-530): the firmware reads the key gate at byte 0x100040B4
        # ONLY and the strap name at byte 0x100040B9 ONLY (single LDRBs;
        # T-311 claim set 2). The 5-byte ``desc`` and 11-byte ``name`` slices
        # above remain for the human-readable hex/name display, but the
        # DECISIONS below read the two single bytes -- never any() over the
        # wider slices.
        key_byte = raw[0:1]
        name_byte = raw[5:6]
        lines.append(f"  0x100040B4..B8 (the key-gate descriptor) = {desc.hex()}")
        lines.append(f"    -> {'no key gate (the callback registered unconditionally)' if not any(key_byte) else 'the key gate is ARMED'}")
        nul = name.split(b"\x00")[0]
        if not any(name_byte):
            # CORRECTION (2026-12-04, research lead, per the owner's item-D direction; Failure F107
            # / XHF-521, upheld by T-310 XHF-526): the historical line printed below carries the
            # OVERTURNED routing model -- with a blank strap name (this unit, T-300) the default
            # D:\firmware.brn goes to the generic boot loader 0x4000F270 (a VOLATILE boot, effects
            # UNKNOWN), NOT the card ISP; the ISP route needs a strap-supplied .brn name and can
            # reject a container after writing (F108 / XHF-522). The same overturned wording also
            # appears in this file's header docstring -- the same correction applies there. Kept
            # as the historical record; the corrected decode follows under T-314 (XHF-530).
            lines.append("  0x100040B9..C3 (the filename) = all NUL -> the DEFAULT card name D:\\\\firmware.brn")
            lines.append("    -> the T-297 row-6 automatic volatile route is NOT live on this camera")
            # T-314 (XHF-530): the corrected decode follows the historical
            # record above (F107 / XHF-521, upheld by T-310 / XHF-526).
            lines.append("    CORRECTION (T-314, XHF-530): with a blank strap name (B9=0) "
                         "the default D:\\\\firmware.brn is handed to the GENERIC boot "
                         "loader 0x4000F270 -- a VOLATILE boot whose effects are UNKNOWN -- "
                         "NOT the card ISP; the ISP route needs a strap-supplied .brn name "
                         "and can reject a container after writing (F108 / XHF-522)")
            lines.append("    -> the row-6 automatic volatile route is NOT live; the generic "
                         "loader 0x4000F270 is the route, not the .brn card ISP")
        else:
            lines.append(f"  0x100040B9..C3 (the filename) = {nul!r} -> THE STRAP NAME IS LIVE")
            lines.append("    -> the H13 card-boot demonstration's decisive datum -- record it exactly")
    # round 2a: the gate word
    w1300 = captures[0x10001300][0] if captures.get(0x10001300) else None
    if w1300 is not None:
        lines.append(f"  0x10001300 (LDR) = {w1300:#010x}")
        if w1300 == 0x88888888:
            lines.append("    -> the UPD's gate ran (the loader stub, dest==0x40000000, auth passed)")
        elif w1300 == 0x12345678:
            lines.append("    -> the APP's own gate copy ran (the same handoff semantics)")
        elif w1300 == 0:
            lines.append("    -> NO gate ever wrote -- inconsistent with every measured boot (ANOMALY: record)")
        else:
            lines.append("    -> ANY OTHER VALUE: record and STOP (no interpretation)")
    # round 2b: the auth byte
    if captures.get(0x10001304):
        raw = int(captures[0x10001304][0] & 0xFFFFFFFF).to_bytes(4, "little")[:1]
        lines.append(f"  0x10001304 (LDRB) = {raw[0]:#04x}")
        lines.append(f"    -> {'the auth arm 2 was satisfiable at boot' if raw[0] else 'the auth passed via the 0x10401D18[6] arm (or no gate ran)'}")
    return "\n".join(lines)


def run_live(mod):
    if not preflight(mod):
        return 2
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset,
                    log_fn=print)
    io = mod._ZpLinkIO(link)
    prev_handlers = mod.install_termination_handlers()   # T-307 D3: SIGTERM/SIGHUP -> restore path
    try:
        link.reconnect("T-300: the strap-block read session")
        if not _brn_guard(mod, io):
            print("T300 REFUSED: the standing .brn rule -- nothing armed, "
                  "the camera untouched; check the card and retry", flush=True)
            return 1
        gstate = {"at": io.generation()}     # T-313 C-3: the generation the guard certified
        mod.use_memread_layout_b()
        # ---- round 0: the re-pin ----
        if _round(mod, io, "re-pin", 2, REPIN[0], REPIN[1], gstate=gstate) is None:
            return 1
        # ---- the four strap rounds ----
        captures = {}
        for src, pln, act, name in ENTRIES:
            got = _round(mod, io, name, 2, src, pln, words_want=[], gstate=gstate)
            if got is None:
                return 1
            captures[src] = got
        # ---- the pre-declared decode, printed live ----
        txt = _decode(captures)
        print(txt, flush=True)
        stamp = time.strftime("%Y-%m-%d")
        out = OUT_TXT.replace("<date>", stamp)
        with open(out, "w") as f:
            f.write(f"# T-300 the strap-block capture -- {stamp} (the committed rendering; the decode follows)\n")
            for src, _, _, name in ENTRIES:
                ws = captures[src]
                f.write(f"round {name} src {src:#010x}: " +
                        " ".join(f"{w:08x}" for w in ws) + "\n")
            f.write(txt + "\n")
        print(f"T300 CAPTURE: {out}", flush=True)
        blob = b"".join(int(w & 0xFFFFFFFF).to_bytes(4, "little")
                        for src, _, _, _ in ENTRIES for w in captures[src])
        print(f"T300 CAPTURE SHA256: {hashlib.sha256(blob).hexdigest()}", flush=True)
        print("T300 COMPLETE: the camera ends the session stock; record the outcome",
              flush=True)
        return 0
    finally:
        mod.restore_termination_handlers(prev_handlers)
        try:
            io.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--i-understand-this-is-owner-gated", action="store_true")
    args, _unknown = ap.parse_known_args()
    mod = load_tool()
    mod.use_memread_layout_b()
    if args.plan or not args.run:
        return plan_only(mod)
    if not args.i_understand_this_is_owner_gated:
        print("T300 REFUSED: --run requires --i-understand-this-is-owner-gated "
              "(the owner's explicit day-of go)", flush=True)
        return 2
    return run_live(mod)


if __name__ == "__main__":
    sys.exit(main())
