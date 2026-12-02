#!/usr/bin/env python3
"""T-287: the approved one-go live session (the owner's go received 2026-12-02; Linear T-287).

COLDDATA first, then B2' + the 0x3F00C518 read, then B1. Drives the tool's own
validated functions only (the t272 pattern): one Link/_ZpLinkIO session.

Phase 1 (protocol, no arming): 64 read-only 0x1027 Sends at window offsets
0x000..0x3F0 assembling the 0x400-byte COLDDATA record; the T-211 checks
(+4/+6/+8 == 2/0/6 and the +0x3FE mod-256 byte sum). Send #1 is solo-verified
before the rest (the drain rule; the T-279 lesson).

Phases 2-4 (armed zero-pop mode-2 bounded reads, chunks <= 0x160): B2'
[0x3F006000,0x3F006800) in 6 chunks; the T-284 second-snapshot source
[0x3F00C518,0x3F00C53C) in 1 chunk; B1 [0x3F0001E0,0x3F000674) in 4 chunks.
Every armed round: a P0 read16(0x123A) and the driver-level STRICT free-head
check (T-286 §10: saved_r1 == the P0 free-head read; a mismatch aborts
attribution even when n==2), the tool's own n==2 contract, and the tool's
restore+verify. No blind retries: any non-PASS verdict stops the session.

--plan prints every op and sends nothing (the default). --run requires
--i-understand-this-is-owner-gated and the owner at the camera with the
exclusivity preconditions done (quit Image Capture/Photos; SIGTERM icdd).

Captures: research/captures/colddata-backup-2026-12-02.bin,
b2p-window-tables-2026-12-02.bin, snap-3f00c518-2026-12-02.bin,
b1-block-tail-2026-12-02.bin (+ SHA-256s printed for the runbook §42).
"""
import argparse
import hashlib
import importlib.util
import struct
import sys

B2P = (0x3F006000, 0x3F006800)     # the reset builder's table + the live L2
SNAP = (0x3F00C518, 0x3F00C53C)    # T-284's second snapshot source
B1 = (0x3F0001E0, 0x3F000674)      # the resident block tail
FREE_HEAD_OFF = 0x123A             # the k=1 pool free/in-use head block
STEADY_FREE_HEAD = 0x40E62C70      # the §40 steady state (informational only)
M2_MODE = 2                        # the T-261 bounded-read mode

COLDDATA_BIN = "research/captures/colddata-backup-2026-12-02.bin"
B2P_BIN = "research/captures/b2p-window-tables-2026-12-02.bin"
SNAP_BIN = "research/captures/snap-3f00c518-2026-12-02.bin"
B1_BIN = "research/captures/b1-block-tail-2026-12-02.bin"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "sidc_payload_mod", "tools/h12/sidc-payload.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def chunk_list(lo, hi, cap):
    out = []
    off = lo
    while off < hi:
        ln = min(cap, hi - off)
        ln -= ln % 4
        out.append((off, ln))
        off += ln
    return out


def armed_plan(mod):
    return [("B2'", chunk_list(B2P[0], B2P[1], mod.MR2_MAXLEN), B2P_BIN),
            ("SNAP", chunk_list(SNAP[0], SNAP[1], mod.MR2_MAXLEN), SNAP_BIN),
            ("B1", chunk_list(B1[0], B1[1], mod.MR2_MAXLEN), B1_BIN)]


def validate(mod):
    problems = []
    for name, chs, _path in armed_plan(mod):
        for src, ln in chs:
            if ln % 4 or not (0 < ln <= mod.MR2_MAXLEN):
                problems.append(f"{name} chunk {src:#x}/{ln:#x}: invalid len")
            if not (mod.MR2_PAGE <= src
                    and src - mod.MR2_PAGE + ln <= mod.MR2_PAGE_LEN):
                problems.append(f"{name} chunk {src:#x}/{ln:#x}: outside the mode-2 page")
    return problems


def plan_only(mod):
    print("# T-287 --plan (send nothing): the approved one-go live session")
    print(f"# mode {M2_MODE} (T-261 bounded read); chunk cap {mod.MR2_MAXLEN:#x}; "
          f"page [{mod.MR2_PAGE:#010x}, +{mod.MR2_PAGE_LEN:#x})")
    for p in validate(mod):
        print("REFUSING: " + p)
        return 2
    print("# phase 1: 64 read-only 0x1027 Sends (no arming), offsets 0x000..0x3F0 step 0x10")
    print("#   send #1 solo-verified, then the remaining 63 at the same pacing (the drain rule)")
    print("#   assemble 0x400 bytes; T-211 checks: +4/+6/+8 == 2/0/6; +0x3FE == mod-256 byte sum")
    print(f"#   save {COLDDATA_BIN} + SHA-256")
    for name, chs, path in armed_plan(mod):
        print(f"# phase {name}: {len(chs)} armed round(s)")
        for i, (src, ln) in enumerate(chs):
            print(f"#   round {i}: P0 read16(0x123A) -> strict saved_r1 == free_head; "
                  f"go_zeropop_run(mode=2, src={src:#010x}, len={ln:#x}); n==2; restore+verify")
        print(f"#   save {path} + SHA-256")
    print("# aborts (no blind retries): any 0x1027 code != 0x2001; any verdict != PASS;")
    print("#           any n != 2; saved_r1 != the P0 free head; any restore-verify failure")
    print("# end: the camera stock and verified-restored; the runbook §42 records the session")
    return 0


def run_live(mod):
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset,
                    log_fn=print)
    io = mod._ZpLinkIO(link)
    try:
        link.reconnect("T-287: the approved one-go live session")
        # ---- phase 1: the COLDDATA backup (protocol only; no arming) ----
        rec = bytearray()
        for i, off in enumerate(range(0, 0x400, 0x10)):
            code, blk = link.read16(off)
            if code != 0x2001 or not blk or len(blk) != 4:
                print(f"T287 ABORT: the COLDDATA Send at {off:#06x} -> code {code:#06x}; "
                      "stop the session (the drain rule; no blind retry)", flush=True)
                return 1
            if i == 0:
                print(f"T287 COLDDATA send #1 solo-verified (code {code:#06x}); "
                      "proceeding at the same pacing", flush=True)
            rec += struct.pack("<4I", *[int(w) & 0xFFFFFFFF for w in blk])
        rec = bytes(rec)
        hw = struct.unpack_from("<3H", rec, 4)
        stored = struct.unpack_from("<H", rec, 0x3FE)[0]
        calc = sum(rec[0:0x3FE]) & 0xFF
        t211 = (len(rec) == 0x400, hw == (2, 0, 6), stored == calc)
        print(f"T287 COLDDATA: 0x400={t211[0]} +4/+6/+8={hw} (want 2/0/6)={t211[1]} "
              f"csum stored {stored:#04x} calc {calc:#04x} match={t211[2]}", flush=True)
        with open(COLDDATA_BIN, "wb") as fh:
            fh.write(rec)
        print(f"T287 COLDDATA saved {COLDDATA_BIN} sha256 "
              f"{hashlib.sha256(rec).hexdigest()}", flush=True)
        if not all(t211):
            print("T287 NOTE: a T-211 check differs (recorded honestly per the plan's "
                  "partial-outcome clause; the session continues)", flush=True)
        # ---- phases 2-4: the armed zero-pop rounds ----
        mod.use_memread_layout_b()
        mod.use_m2_image()
        for name, chs, path in armed_plan(mod):
            blob = bytearray()
            for i, (src, ln) in enumerate(chs):
                code, blk = link.read16(FREE_HEAD_OFF)
                if code != 0x2001 or not blk or len(blk) != 4:
                    print(f"T287 ABORT: the 0x123A P0 read -> {code:#06x}", flush=True)
                    return 1
                free_head = int(blk[0]) & 0xFFFFFFFF
                if free_head != STEADY_FREE_HEAD:
                    print(f"T287 NOTE: the free head {free_head:#010x} differs from the "
                          f"§40 steady state {STEADY_FREE_HEAD:#010x} (informational; the "
                          "strict contract is saved_r1 == free_head)", flush=True)
                res = mod.go_zeropop_run(io, M2_MODE, src, ln, emit=print)
                st = res.get("state")
                saved_r1 = (int(st[1]) & 0xFFFFFFFF) if st else None
                v = res.get("verdict")
                sw = res.get("sweep") or {}
                print(f"T287 ROUND {name} {i}: src {src:#010x} len {ln:#04x} "
                      f"verdict {v} n {res.get('n')} free_head {free_head:#010x} "
                      f"saved_r1 {saved_r1 if saved_r1 is None else format(saved_r1, '#010x')}",
                      flush=True)
                if v != "PASS":
                    print("T287 STOP: verdict " + str(v) + "; "
                          + "; ".join(res.get("reasons", []))
                          + " — the tool's restore ran; stop, record, the owner decides",
                          flush=True)
                    return 1
                if saved_r1 != free_head:
                    print("T287 STOP: the STRICT free-head check failed (T-286 §10: "
                          "saved_r1 != the P0 free head) even though the verdict passed — "
                          "abort attribution", flush=True)
                    return 1
                data = sw.get("data") or []
                blob += struct.pack(f"<{len(data)}I", *data)
            with open(path, "wb") as fh:
                fh.write(bytes(blob))
            print(f"T287 {name} saved {path} ({len(blob)} bytes) sha256 "
                  f"{hashlib.sha256(bytes(blob)).hexdigest()}", flush=True)
        print("T287 COMPLETE: all phases done; the camera ends the session stock; "
              "record the runbook §42", flush=True)
        return 0
    finally:
        try:
            link.close_session()
        except Exception:
            pass
        link.close()


def main():
    ap = argparse.ArgumentParser(
        description="T-287 the approved live session (owner-gated; --plan default)")
    ap.add_argument("--plan", action="store_true", help="print every op; send nothing")
    ap.add_argument("--run", action="store_true",
                    help="execute the live session (requires the gate flag)")
    ap.add_argument("--i-understand-this-is-owner-gated", action="store_true",
                    help="required with --run")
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
