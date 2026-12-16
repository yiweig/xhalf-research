#!/usr/bin/env python3
"""The T-433 live-sitting canonical wrapper (sitting 1 of the dry run).

Reconstruction of the sitting-occurrence script with the corrections
learned: pinned from repo files only (no card path); the
`link.reconnect(...)` step the earlier host stubs missed; fail-closed
pre-flight before any camera op; `real_run(mod, io, link, owner_pem)`
— NOT --run (the critic's E3) — and rc propagation.

  python3 scripts/patches/t433_live_wrapper.py <session-log-file>

Every pin mismatches → the process exits nonzero BEFORE the link
opens. Its own SHA is pinned by the plan.
"""
import hashlib, os, sys, time

REPO = "/Users/yiweigao/Code/scratch/xhalf-research"
os.chdir(REPO)
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


pins = {
    "build/payloads/t433_swap_p1.bin": "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
    "build/payloads/t433_swap_p2.bin": "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4",
    "scripts/patches/t433_session_driver.py": "e745c61a90483c10bd1e18003beae2f6d428ebb9113546212c60b90405829835",
    "scripts/patches/t433_candidate_build.py": "606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd",
    "build/images/t433-resigned-stock.dat": "866dbd8d6282f62ffb2de8c33daf83035d96583f5b307ca48d6d6d30da021d92",
    "tools/h12/sidc-payload.py": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
}

LOG = sys.argv[1] if len(sys.argv) > 1 else "research/sessions/logs/t433-session-live.log"


def log(line):
    print(line, flush=True)
    with open(os.path.join(REPO, LOG), "a") as f:
        f.write(line + "\n")


log("THE INVOCATION (stated in the log per the plan): the import path "
    "real_run(mod, io, link, owner_pem) — NOT --run (the critic's E3); "
    "the t433 driver @ 2bb75143…; the host kill 3600 s (the watchdog).")
for p, want in pins.items():
    got = sha(p)
    ok = "PASS" if got == want else "FAIL"
    log(f"PIN {ok}: {p} {got[:16]}…")
    if got != want:
        log("PRE-FLIGHT FAILED — ABORT, nothing sent.")
        sys.exit(2)
log("PRE-FLIGHT PASS — opening the link.")

import t433_session_driver as D

mod = D._load_module()
writer = mod._load_writer()
link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
io = mod._ZpLinkIO(link)
link.reconnect("the T-433 dry-run sitting (sitting 1): open a session")
owner_pem = open(os.path.join(REPO, "owner_pub.pem"), "rb").read()
log(f"owner_pub.pem: {len(owner_pem)} B (the 451 B gate)")
if len(owner_pem) != 451:
    log("PRE-FLIGHT FAILED — owner_pub.pem is not 451 B.")
    sys.exit(2)
t0 = time.time()
rc = D.real_run(mod, io, link, owner_pem)
log(f"real_run rc={rc} in {time.time() - t0:.1f}s")
sys.exit(rc)
