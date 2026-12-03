#!/usr/bin/env python3
"""T-289: the C' first round driver (the owner's go 2026-12-02; one shot).

One zero-pop round of the validated mode-4 image (the T-289 design, the
T-290 independent validation PASS): go_zeropop_run(io, mode=4, arg0=0,
arg1=0x160) with use_m4_image() at layout B.  The payload masks IRQ+FIQ,
re-checks the measured MMU state and the dormant PA-0 L2, refuses if L1[0]
is not 0, maps L1[0]=0x3F006001 with the full maintenance sequence, copies
[0, 0x160) of PA 0 with a checksum, restores and verifies L1[0]=0, restores
the CPSR and tail-calls.  The n=2 second invocation is a no-op by
construction (the guard sits before cpsid).

After the round: the 26 output blocks are read back read-only (the full
result block including RES_OBS_L1 / RES_CPSR / RES_L1_POST and the 88
captured words), the payload's own checksum is re-verified, the basic
section-11 classification is printed, and the capture is saved.

--plan prints every op and sends nothing (the default).  --run requires
--i-understand-this-is-owner-gated and the owner at the camera with the
exclusivity preconditions done.
"""
import argparse
import hashlib
import importlib.util
import struct
import sys

OUT_TXT = "research/captures/cprime-round1-capture-2026-12-02.txt"
FREE_HEAD_OFF = 0x123A


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "sidc_payload_mod", "tools/h12/sidc-payload.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def vec_shaped(w):
    """Section 11: a B/BLX (0x0A/0x0B prefixed, imm) or an LDR-pc vector word."""
    return ((w & 0x0E000000) == 0x0A000000) or ((w & 0x0FFFF000) == 0x059FF000)


def classify(state, obs_l1, l1_post, data):
    if state in (0xE0, 0xE2, 0xE3, 0xE4, 0xE5):
        return "REFUSED", (f"state {state:#x} — the payload refused BEFORE any "
                           "table write; re-derive, do not retry")
    if state != 1:
        return "INCONCLUSIVE", (f"state {state:#x} — the payload ran but published "
                                "nothing; no retry")
    if obs_l1 != 0 or l1_post != 0:
        return "ANOMALY", (f"state 1 but the L1[0] fields disagree "
                           f"(obs {obs_l1:#010x}, post {l1_post:#010x}); stop")
    if len(data) == 88 and all(vec_shaped(w) for w in data[:8]):
        return "PASS", ("all eight words at PA 0x00..0x1C are B/BLX or LDR-pc "
                        "shaped — an A32 vector table at PA 0: ROM/SRAM confirmed")
    return "INCONCLUSIVE", ("state 1, fields clean, but the first eight words are "
                            "not all vector-shaped — the full section-11 "
                            "classifier (all-zero / all-0xFFFFFFFF / short-period / "
                            "6-7 of 8 / code-like) decides offline; report, no retry")


def render(flat, mod):
    lines = ["# T-289 C' first round: the full output-region read-back",
             f"# {mod.MR_OUT_BLOCKS} x 16-B blocks at window off {mod.MR_OUT_OFF:#06x} "
             f"(VA {mod.MR_OUT_VA:#010x}); little-endian words",
             ""]
    for i in range(0, len(flat), 4):
        va = mod.MR_OUT_VA + 4 * i
        lines.append(f"{va:#010x}  " + " ".join(f"{w:08x}" for w in flat[i:i + 4]))
    return "\n".join(lines) + "\n"


def plan_only(mod):
    print("# T-289 C' first round --plan (send nothing): ONE zero-pop round")
    print(f"# P0 read16(0x123A) -> strict saved_r1 == free_head; "
          "go_zeropop_run(mode=4, arg0=0, arg1=0x160); n==2;")
    print("#   restore+verify; then the 26-block read-only read-back of the output")
    print(f"#   region + the section-11 classification; the capture -> {OUT_TXT}")
    print("# the payload: cpsid if; TTBR0/TTBCR/DACR + the 16 x 0x00005615 L2 checks;")
    print("#   refuse if L1[0] != 0; L1[0]=0x3F006001 with STR->DCCMVAU->DSB->")
    print("#   TLBIMVA(0)->DSB->ISB; copy [0,0x160) with the checksum; the SAME")
    print("#   maintenance for the unmap + the verified read-back; CPSR restore;")
    print("#   tail-call. The second invocation is a NO-OP (the guard precedes cpsid).")
    print("# outcomes (pre-declared, section 11): PASS vectors / REFUSED (no table")
    print("#   write) / INCONCLUSIVE / FAIL (hang -> battery pull) / ANOMALY.")
    print("# aborts: any verdict not PASS/REFUSED; saved_r1 != free_head on a PASS;")
    print("#   any read failure. No blind retries.")
    return 0


def run_live(mod):
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset,
                    log_fn=print)
    io = mod._ZpLinkIO(link)
    try:
        link.reconnect("T-289: the C' first round (the owner's go)")
        mod.use_memread_layout_b()
        mod.use_m4_image()
        code, blk = io.read16(FREE_HEAD_OFF)
        if code != 0x2001 or not blk or len(blk) != 4:
            print(f"T289 ABORT: the 0x123A P0 read -> {code:#06x}", flush=True)
            return 1
        free_head = int(blk[0]) & 0xFFFFFFFF
        res = mod.go_zeropop_run(io, 4, mod.MR4_ARG0, mod.MR4_ARG1, emit=print)
        v = res.get("verdict")
        st = res.get("state")
        saved_r1 = (int(st[1]) & 0xFFFFFFFF) if st else None
        print(f"T289 C' ROUND: verdict {v} n {res.get('n')} free_head "
              f"{free_head:#010x} saved_r1 "
              f"{saved_r1 if saved_r1 is None else format(saved_r1, '#010x')}",
              flush=True)
        if v not in ("PASS", "REFUSED"):
            print("T289 STOP: verdict " + str(v) + "; " + "; ".join(res.get("reasons", []))
                  + " — the tool's restore ran; stop, record, the owner decides",
                  flush=True)
            return 1
        if v == "PASS" and saved_r1 != free_head:
            print("T289 STOP: the STRICT free-head check failed even though the "
                  "verdict passed — abort attribution", flush=True)
            return 1
        # the read-only read-back of the full output region
        blocks = []
        for i in range(mod.MR_OUT_BLOCKS):
            c, b = io.read16(mod.MR_OUT_OFF + 16 * i)
            if c != 0x2001 or not b or len(b) != 4:
                print(f"T289 ABORT: the output read-back block {i} -> {c:#06x}",
                      flush=True)
                return 1
            blocks.append([int(w) & 0xFFFFFFFF for w in b])
        flat = [w for b in blocks for w in b]
        state = flat[mod.MR_RES_STATE_OFF // 4]
        count = flat[mod.MR_RES_COUNT_OFF // 4]
        res_sum = flat[mod.MR_RES_SUM_OFF // 4]
        magic = flat[mod.MR_RES_MAGIC_OFF // 4]
        obs_l1 = flat[mod.MR_RES_ARG0_OFF // 4]
        cpsr = flat[mod.MR_RES_ARG1_OFF // 4]
        l1_post = flat[15]
        data = flat[mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + 88]
        sum_calc = (sum(data)) & 0xFFFFFFFF
        print(f"T289 READBACK: state {state:#x} count {count} sum {res_sum:#010x} "
              f"(calc {sum_calc:#010x} match {res_sum == sum_calc}) magic "
              f"{magic:#010x} obs_L1 {obs_l1:#010x} CPSR {cpsr:#010x} "
              f"L1_post {l1_post:#010x}", flush=True)
        print("T289 THE 88 WORDS OF PA 0 [0x0000, 0x0160):", flush=True)
        for i in range(0, 88, 8):
            print("  " + " ".join(f"{4 * (i + j):04x}:{w:08x}"
                                  for j, w in enumerate(data[i:i + 8])), flush=True)
        outcome, detail = classify(state, obs_l1, l1_post, data)
        print(f"T289 OUTCOME: {outcome} — {detail}", flush=True)
        with open(OUT_TXT, "w") as fh:
            fh.write(render(flat, mod))
        print(f"T289 capture saved {OUT_TXT} sha256 "
              f"{hashlib.sha256(render(flat, mod).encode()).hexdigest()}", flush=True)
        print("T289 COMPLETE: the camera ends the round stock; the L1[0] word is "
              "restored and verified (or the refusal made no write); record §44",
              flush=True)
        return 0
    finally:
        try:
            link.close_session()
        except Exception:
            pass
        link.close()


def main():
    ap = argparse.ArgumentParser(
        description="T-289 the C' first round (owner-gated; --plan default)")
    ap.add_argument("--plan", action="store_true", help="print every op; send nothing")
    ap.add_argument("--run", action="store_true",
                    help="execute the round (requires the gate flag)")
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
