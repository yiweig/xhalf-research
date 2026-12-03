#!/usr/bin/env python3
"""T-289c: the C' continuation rounds 2-4 (the owner's go; the handler bodies).

Three zero-pop rounds of the m4c continuation image (use_m4c_image): the
host-chosen start with the in-image page bound (start + the fixed 0x160
chunk <= 0x10000), the same mask/check/map/read/restore/verify sequence as
the validated mode-4 image, the same n==2 no-op guard. The chunks:

  round 2: [0x0160, 0x02C0)   the gap + the reset handler's head (0x200+)
  round 3: [0x02C0, 0x0420)   the reset handler's tail + UND/SWI/PABT/DABT
  round 4: [0x0420, 0x0580)   the reserved/IRQ/FIQ-common handlers (0x390/0x394/0x3B4)

Every round: the P0 0x123A strict free-head check (saved_r1 == free_head),
the tool's n==2 contract, restore+verify, no blind retries. The capture:
research/captures/cprime-continuation-capture-2026-12-02.txt (the combined
0x420 bytes + the per-round fields) + the SHA-256s printed.

--plan prints every op and sends nothing (the default). --run requires
--i-understand-this-is-owner-gated and the owner at the camera.
"""
import argparse
import hashlib
import importlib.util
import struct
import sys

OUT_TXT = "research/captures/cprime-continuation-capture-2026-12-02.txt"
FREE_HEAD_OFF = 0x123A
CHUNKS = [0x160, 0x2C0, 0x420]      # each + 0x160; all within [0, 0x10000)
LEN = 0x160


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "sidc_payload_mod", "tools/h12/sidc-payload.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def plan_only(mod):
    print("# T-289c --plan (send nothing): the C' continuation rounds 2-4")
    print(f"# the image: the m4c continuation ({mod.MR4C_IMAGE_LEN} B, sha "
          f"{mod.MR4C_IMAGE_SHA256[:16]}...) -- the host-chosen start with the")
    print("#   in-image page bound; the same map/read/restore as the validated mode-4")
    for i, src in enumerate(CHUNKS, start=2):
        print(f"# round {i}: P0 read16(0x123A) -> strict saved_r1 == free_head; "
              f"go_zeropop_run(mode=4, arg0={src:#06x}, arg1={LEN:#x}); n==2; "
              "restore+verify")
    print(f"# the combined capture -> {OUT_TXT} + SHA-256; then the read-backs of")
    print("#   the full output region per round + the handler decode summary")
    print("# aborts (no blind retries): any verdict not PASS; any n != 2;")
    print("#           saved_r1 != the P0 free head; any restore-verify failure")
    return 0


def run_live(mod):
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset,
                    log_fn=print)
    io = mod._ZpLinkIO(link)
    try:
        link.reconnect("T-289c: the C' continuation rounds 2-4 (the owner's go)")
        mod.use_memread_layout_b()
        mod.use_m4c_image()
        data_all = []
        for rnd, src in enumerate(CHUNKS, start=2):
            code, blk = io.read16(FREE_HEAD_OFF)
            if code != 0x2001 or not blk or len(blk) != 4:
                print(f"T289c ABORT: the 0x123A P0 read -> {code:#06x}", flush=True)
                return 1
            free_head = int(blk[0]) & 0xFFFFFFFF
            res = mod.go_zeropop_run(io, 4, src, LEN, emit=print)
            v = res.get("verdict")
            st = res.get("state")
            saved_r1 = (int(st[1]) & 0xFFFFFFFF) if st else None
            print(f"T289c ROUND {rnd}: src {src:#06x} verdict {v} n {res.get('n')} "
                  f"free_head {free_head:#010x} saved_r1 "
                  f"{saved_r1 if saved_r1 is None else format(saved_r1, '#010x')}",
                  flush=True)
            if v != "PASS":
                print("T289c STOP: verdict " + str(v) + "; "
                      + "; ".join(res.get("reasons", []))
                      + " — the tool's restore ran; stop, record, the owner decides",
                      flush=True)
                return 1
            if saved_r1 != free_head:
                print("T289c STOP: the STRICT free-head check failed — abort attribution",
                      flush=True)
                return 1
            # the read-only read-back of the full output region
            blocks = []
            for i in range(mod.MR_OUT_BLOCKS):
                c, b = io.read16(mod.MR_OUT_OFF + 16 * i)
                if c != 0x2001 or not b or len(b) != 4:
                    print(f"T289c ABORT: the read-back block {i} -> {c:#06x}", flush=True)
                    return 1
                blocks.append([int(w) & 0xFFFFFFFF for w in b])
            flat = [w for b in blocks for w in b]
            state = flat[mod.MR_RES_STATE_OFF // 4]
            count = flat[mod.MR_RES_COUNT_OFF // 4]
            obs_l1 = flat[mod.MR_RES_ARG0_OFF // 4]
            cpsr = flat[mod.MR_RES_ARG1_OFF // 4]
            l1_post = flat[15]
            data = flat[mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + 88]
            sum_calc = (sum(data)) & 0xFFFFFFFF
            print(f"T289c READBACK {rnd}: state {state:#x} count {count} "
                  f"sum match {sum_calc == flat[mod.MR_RES_SUM_OFF // 4]} "
                  f"obs_L1 {obs_l1:#010x} CPSR {cpsr:#010x} L1_post {l1_post:#010x}",
                  flush=True)
            print(f"T289c THE 88 WORDS of [{src:#06x}, {src + LEN:#06x}):", flush=True)
            for i in range(0, 88, 8):
                print("  " + " ".join(f"{src + 4 * (i + j):04x}:{w:08x}"
                                      for j, w in enumerate(data[i:i + 8])), flush=True)
            data_all.extend(data)
        # the combined capture + the render
        lines = ["# T-289c the C' continuation: the combined capture [0x0160, 0x0580)",
                 "# three rounds x 88 words, little-endian, VAs annotated", ""]
        for i in range(0, len(data_all), 8):
            base = CHUNKS[0] + 4 * i
            lines.append("  " + " ".join(f"{base + 4 * j:04x}:{w:08x}"
                                         for j, w in enumerate(data_all[i:i + 8])))
        text = "\n".join(lines) + "\n"
        with open(OUT_TXT, "w") as fh:
            fh.write(text)
        print(f"T289c capture saved {OUT_TXT} ({len(data_all) * 4} bytes) sha256 "
              f"{hashlib.sha256(text.encode()).hexdigest()}", flush=True)
        print("T289c COMPLETE: the camera ends the rounds stock; every L1[0] write "
              "restored and verified; record §45", flush=True)
        return 0
    finally:
        try:
            link.close_session()
        except Exception:
            pass
        link.close()


def main():
    ap = argparse.ArgumentParser(
        description="T-289c the C' continuation rounds (owner-gated)")
    ap.add_argument("--plan", action="store_true", help="print every op; send nothing")
    ap.add_argument("--run", action="store_true",
                    help="execute the rounds (requires the gate flag)")
    ap.add_argument("--i-understand-this-is-owner-gated", action="store_true")
    ap.add_argument("--srcs", type=str, default=None,
                    help="a comma-separated hex chunk-start list (default: the "
                         "rounds 2-4 handler-target chunks 0x160,0x2C0,0x420); "
                         "every chunk +0x160 must stay within [0, 0x10000)")
    ap.add_argument("--out", type=str, default=None,
                    help="the capture path (default: the rounds 2-4 file)")
    args = ap.parse_args()
    mod = load_tool()
    global CHUNKS, OUT_TXT
    if args.srcs:
        CHUNKS = [int(x, 16) for x in args.srcs.split(",") if x.strip()]
        for src in CHUNKS:
            if src + LEN > 0x10000:
                print(f"REFUSING: chunk {src:#x} + {LEN:#x} leaves the page")
                return 2
    if args.out:
        OUT_TXT = args.out
    if args.run:
        if not args.i_understand_this_is_owner_gated:
            print("REFUSING: --run requires --i-understand-this-is-owner-gated")
            return 2
        return run_live(mod)
    return plan_only(mod)


if __name__ == "__main__":
    sys.exit(main())
