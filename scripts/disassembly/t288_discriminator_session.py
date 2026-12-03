#!/usr/bin/env python3
"""T-288: the F100 discriminator session (the owner's go PENDING; nothing runs by default).

Decides whether the APP loader (a) wrote the resident block on the measured boot,
by reading the loader's own record through the mode-2 whitelist variant
(T-284 sections 4-5; the pre-declaration research/disassembly/T-288-predecl.json).

2026-12-02 (the external review): the m2w image is the FIXED variant (107
words / 428 B; the w45 ip-invariant count load + the w47 count store-back;
the committed w45 defect -- ldr ip,[ip,#0x38] -- caused the three live
crashes at the entry>1 payload trigger). run_live() refuses to arm unless
the S4 pre-flight passes: the tool's own image checks + the instruction-
level emulation gate tests/t288-emulation.py (every session request + a
non-matching request + the negative controls).

The session, one Link/_ZpLinkIO connection (the t272/t287 pattern):
  round 0  the ORIGINAL mode-2 image (use_m2_image): one window read
           (src=0x3F006400, len=0x10) -- the unchanged image's TTBR0/TTBCR/L2[0]
           pre-checks re-verify the boot state live, exactly as the T-287 rounds.
  rounds 1-5  the whitelist variant (use_m2w_image): the loader's own record,
           the owner's four ranges, chunked within single ranges:
           1: [0x40000AD0,+0x10)  the gate outputs AD0/AD4/AD8/ADC
           2: [0x40000C40,+0x04)  the ADC snapshot word
           3: [0x40000C80,+0x160) the staged-window snapshot, part 1
           4: [0x40000DE0,+0xA0)  the staged-window snapshot, part 2
           5: [0x40000E80,+0x24)  the second snapshot
Every armed round: the P0 0x123A strict free-head check (saved_r1 == free_head,
T-286 section 10), the tool's n==2 contract, restore+verify, no blind retries.

After the rounds: the PRE-DECLARED decision table, evaluated against
research/disassembly/T-288-predecl.json:
  1. runtime == static (all zeros) at all four ranges
       => the loader's snapshot/gate did NOT run this boot => (a) is NOT the
          measured-boot writer; REOPEN the writer question.
  2. runtime differs AND the window snapshot parses as a descriptor whose
     +0xC/+0x14/+0x1C reproduce AD0/AD4/AD8 with AD4 != 0
       => the gate ran on a real header => (a) CONFIRMED; T267-S1n flips.
  3. runtime differs AND the window snapshot == the APP blob's first 0x200 bytes
       => (b) -- the T-284 5.3 loophole is real.
  4. anything else => ANOMALY; stop and record.

Captures: research/captures/f100-discriminator-2026-12-02.bin (the 0x238
assembled bytes) + the SHA-256s printed for the runbook.

--plan prints every op and sends nothing (the default). --run requires
--i-understand-this-is-owner-gated and the owner at the camera with the
exclusivity preconditions done (quit Image Capture/Photos; SIGTERM icdd).
"""
import argparse
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import time

PREDECL = "research/disassembly/T-288-predecl.json"
OUT_BIN = "research/captures/f100-discriminator-2026-12-03.bin"

# (src, len) -- every chunk fits ONE whitelist range (the loop requires it)
CHUNKS = [
    ("gate_outputs", 0x40000AD0, 0x10),
    ("adc_snapshot", 0x40000C40, 0x04),
    ("window_snapshot_p1", 0x40000C80, 0x160),
    ("window_snapshot_p2", 0x40000DE0, 0xA0),
    ("second_snapshot", 0x40000E80, 0x24),
]
REPIN = (0x3F006400, 0x10)          # round 0: L2[0..3] via the ORIGINAL image
FREE_HEAD_OFF = 0x123A
STEADY_FREE_HEAD = 0x40E62CA0       # the T-287 boot's steady state (informational)


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "sidc_payload_mod", "tools/h12/sidc-payload.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def gate_parse(buf):
    """T-284 C4: the gate's arithmetic over a candidate 0x200-B snapshot."""
    w = struct.unpack_from("<9I", buf, 0)
    w0C, w14, w18, w1C, w20 = w[3], w[5], w[6], w[7], w[8]
    out = {}
    for tag, wx, wy in (("knob0", w14, w1C), ("knob1", w18, w20)):
        out[tag] = {"AD0": ((w0C * wx) & 0xFFFFFFFF) >> 9,
                    "AD4": ((wy + 0x1FF) & 0xFFFFFFFF) >> 9,
                    "AD8": w0C >> 9}
    return out


def evaluate(pre, blob_parts):
    """The pre-declared decision table. Returns (branch, detail)."""
    rt_gate = blob_parts["gate_outputs"]          # 0x10: AD0/AD4/AD8/ADC
    rt_adcw = blob_parts["adc_snapshot"]          # 0x4
    rt_window = blob_parts["window_snapshot"]     # 0x200
    rt_second = blob_parts["second_snapshot"]    # 0x24
    static = {k: bytes.fromhex(pre["ranges"][k]["hex"])
              for k in ("gate_outputs_AD0..ADC", "adc_snapshot",
                        "window_snapshot_0x200", "second_snapshot_0x24")}
    rt_all = {"gate_outputs_AD0..ADC": rt_gate, "adc_snapshot": rt_adcw,
              "window_snapshot_0x200": rt_window, "second_snapshot_0x24": rt_second}
    if all(rt_all[k] == static[k] for k in rt_all):
        return 1, ("runtime == static (all zeros) at all four ranges: the loader's "
                   "snapshot/gate did NOT run this boot => (a) is NOT the "
                   "measured-boot writer; REOPEN the writer question")
    # branch 2: gate-consistent descriptor
    ad0, ad4, ad8, adc = struct.unpack("<4I", rt_gate)
    for tag, p in gate_parse(rt_window).items():
        if (p["AD0"], p["AD4"], p["AD8"]) == (ad0, ad4, ad8) and ad4 != 0:
            return 2, (f"the window snapshot parses gate-consistent ({tag}): "
                       f"AD0/AD4/AD8 = {ad0:#x}/{ad4:#x}/{ad8:#x} (AD4 != 0) => the "
                       "gate ran on a real header => (a) CONFIRMED; T267-S1n flips")
    # branch 3: the blob head
    if hashlib.sha256(rt_window).hexdigest() == pre["blob_head"]["sha256"]:
        return 3, ("the window snapshot == the APP blob's first 0x200 bytes => (b): "
                   "the T-284 5.3 loophole is real (the staged header embeds the blob)")
    return 4, ("ANOMALY: the runtime differs from static but matches no pre-declared "
               "branch; stop and record -- no retry")


def plan_only(mod):
    print("# T-288 --plan (send nothing): the F100 discriminator session")
    print(f"# round 0 (re-pin, the ORIGINAL mode-2 image): go_zeropop_run(mode=2, "
          f"src={REPIN[0]:#010x}, len={REPIN[1]:#x}) -- the unchanged image's")
    print("#   TTBR0/TTBCR/L2[0] pre-checks re-verify the boot state live")
    for name, src, ln in CHUNKS:
        print(f"# round {name}: P0 read16(0x123A) -> strict saved_r1 == free_head; "
              f"go_zeropop_run(mode=2, src={src:#010x}, len={ln:#x}); n==2; restore+verify")
    print(f"# the assembled 0x238 bytes -> {OUT_BIN} + SHA-256; then the PRE-DECLARED")
    print("# decision table against research/disassembly/T-288-predecl.json:")
    print("#   1 runtime==static (zeros) => (a) refuted as the measured-boot writer; reopen")
    print("#   2 gate-consistent, AD4 != 0 => (a) CONFIRMED; T267-S1n flips")
    print("#   3 == the blob head => (b), the T-284 5.3 loophole")
    print("#   4 anything else => ANOMALY, stop and record")
    print("# aborts (no blind retries): any 0x1027 code != 0x2001; any verdict != PASS;")
    print("#           any n != 2; saved_r1 != the P0 free head; any restore-verify failure")
    return 0


def preflight_s4(mod):
    """The S4 gate (the 2026-12-02 external review): no live arm until the
    image's own checks AND the instruction-level emulation pass.  The
    structural audit passed the committed w45 defect (ldr ip instead of
    ldr r3) -- three live camera crashes; the emulation gate is mandatory
    for every new or patched payload image."""
    mod.use_memread_layout_b()
    mod.use_m2w_image()
    if mod._check_image_zeropop() != 0:
        print("T288 PREFLIGHT FAIL: the tool's m2w/k1-tail image checks failed",
              flush=True)
        return False
    # the driver is two levels deep (scripts/disassembly/) -> three dirnames
    gate = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "tests", "t288-emulation.py")
    try:
        r = subprocess.run([sys.executable, "-I", gate],
                           capture_output=True, text=True)
    except OSError as e:
        print(f"T288 PREFLIGHT FAIL: the emulation gate could not run: {e}",
              flush=True)
        return False
    if r.returncode != 0:
        print("T288 PREFLIGHT FAIL: the S4 emulation gate failed -- no arm:",
              flush=True)
        print((r.stdout or "")[-2000:], flush=True)
        print((r.stderr or "")[-2000:], flush=True)
        return False
    print("T288 PREFLIGHT PASS: the image checks + the S4 emulation gate green "
          "(every session request + the refusal + the negative controls)",
          flush=True)
    return True


def run_live(mod):
    if not preflight_s4(mod):
        return 2
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset,
                    log_fn=print)
    io = mod._ZpLinkIO(link)
    try:
        link.reconnect("T-288: the F100 discriminator session")
        # ---- round 0: the re-pin via the ORIGINAL image ----
        mod.use_memread_layout_b()
        mod.use_m2_image()
        code, blk = io.read16(FREE_HEAD_OFF)
        if code != 0x2001 or not blk or len(blk) != 4:
            print(f"T288 ABORT: the 0x123A P0 read -> {code:#06x}", flush=True)
            return 1
        free_head = int(blk[0]) & 0xFFFFFFFF
        res = mod.go_zeropop_run(io, 2, REPIN[0], REPIN[1], emit=print)
        v = res.get("verdict")
        st = res.get("state")
        saved_r1 = (int(st[1]) & 0xFFFFFFFF) if st else None
        print(f"T288 ROUND re-pin: verdict {v} n {res.get('n')} free_head "
              f"{free_head:#010x} saved_r1 {saved_r1 if saved_r1 is None else format(saved_r1, '#010x')}",
              flush=True)
        if v != "PASS":
            print("T288 STOP: the re-pin round verdict " + str(v) + "; "
                  + "; ".join(res.get("reasons", [])), flush=True)
            return 1
        if saved_r1 != free_head:
            print("T288 STOP: the strict free-head check failed at the re-pin round",
                  flush=True)
            return 1
        # ---- rounds 1-5: the whitelist variant ----
        mod.use_m2w_image()
        parts = {}
        for name, src, ln in CHUNKS:
            code, blk = io.read16(FREE_HEAD_OFF)
            if code != 0x2001 or not blk or len(blk) != 4:
                print(f"T288 ABORT: the 0x123A P0 read -> {code:#06x}", flush=True)
                return 1
            free_head = int(blk[0]) & 0xFFFFFFFF
            if free_head != STEADY_FREE_HEAD:
                print(f"T288 NOTE: the free head {free_head:#010x} differs from the "
                      f"T-287 steady state {STEADY_FREE_HEAD:#010x} (informational)",
                      flush=True)
            res = mod.go_zeropop_run(io, 2, src, ln, emit=print)
            st = res.get("state")
            saved_r1 = (int(st[1]) & 0xFFFFFFFF) if st else None
            v = res.get("verdict")
            sw = res.get("sweep") or {}
            print(f"T288 ROUND {name}: src {src:#010x} len {ln:#04x} verdict {v} "
                  f"n {res.get('n')} free_head {free_head:#010x} saved_r1 "
                  f"{saved_r1 if saved_r1 is None else format(saved_r1, '#010x')}",
                  flush=True)
            if v != "PASS":
                print("T288 STOP: verdict " + str(v) + "; " + "; ".join(res.get("reasons", []))
                      + " — the tool's restore ran; stop, record, the owner decides",
                      flush=True)
                return 1
            if saved_r1 != free_head:
                print("T288 STOP: the STRICT free-head check failed even though the "
                      "verdict passed — abort attribution", flush=True)
                return 1
            # the §46 wedge mitigation: the inter-round read-back burst (the
            # pattern of every non-wedging session: T-287's 11 rounds, the C'
            # sessions' 9) + an explicit settling pause after each round's P4.
            # The read-back also serves as the capture: the data extracted from
            # the output region directly, cross-checked against the sweep's view.
            rb = []
            for i in range(mod.MR_OUT_BLOCKS):
                c, b = io.read16(mod.MR_OUT_OFF + 16 * i)
                if c != 0x2001 or not b or len(b) != 4:
                    print(f"T288 ABORT: the read-back block {i} -> {c:#06x}", flush=True)
                    return 1
                rb.append([int(w) & 0xFFFFFFFF for w in b])
            flat = [w for blk in rb for w in blk]
            data_rb = flat[mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + ln // 4]
            sw_data = (sw.get("data") or [])[:ln // 4]
            print(f"T288 READBACK {name}: the read-back "
                  f"{'MATCHES' if data_rb == sw_data else 'DIFFERS'} the sweep's data",
                  flush=True)
            time.sleep(0.5)   # the settling pause before the next round
            data = data_rb
            parts[name if not name.endswith(("_p1", "_p2")) else
                  name.rsplit("_p", 1)[0]] = parts.get(
                      name.rsplit("_p", 1)[0], b"") + struct.pack(
                      f"<{len(data)}I", *data)
        blob = (parts["gate_outputs"] + parts["adc_snapshot"]
                + parts["window_snapshot"] + parts["second_snapshot"])
        with open(OUT_BIN, "wb") as fh:
            fh.write(blob)
        print(f"T288 capture saved {OUT_BIN} ({len(blob)} bytes) sha256 "
              f"{hashlib.sha256(blob).hexdigest()}", flush=True)
        # ---- the pre-declared decision table ----
        pre = json.load(open(PREDECL))
        branch, detail = evaluate(pre, parts)
        print(f"T288 DECISION-TABLE BRANCH {branch}: {detail}", flush=True)
        print("T288 COMPLETE: the camera ends the session stock; record the outcome",
              flush=True)
        return 0
    except Exception as exc:
        # the transport-failure class (the §46 USBTimeoutError lesson): stop
        # cleanly, record, never retry in-process. Nothing is armed at a plain
        # read; the last completed round's restore already verified.
        print(f"T288 STOP: a transport failure — {type(exc).__name__}: {exc}; "
              "stop, record, the owner decides (the T-279/§46 class)", flush=True)
        return 1
    finally:
        try:
            link.close_session()
        except Exception:
            pass
        link.close()


def main():
    ap = argparse.ArgumentParser(
        description="T-288 the F100 discriminator session (owner-gated; --plan default)")
    ap.add_argument("--plan", action="store_true", help="print every op; send nothing")
    ap.add_argument("--run", action="store_true",
                    help="execute the live session (requires the gate flag)")
    ap.add_argument("--i-understand-this-is-owner-gated", action="store_true")
    args = ap.parse_args()
    mod = load_tool()
    if args.run:
        if not args.i_understand_this_is_owner_gated:
            print("REFUSING: --run requires --i-understand-this-is-owner-gated")
            return 2
        return run_live(mod)
    return plan_only(mod)


if __name__ == "__main__":
    sys.exit(main())
