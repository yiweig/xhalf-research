#!/usr/bin/env python3
"""The T-443 live-sitting canonical wrapper (sitting 1 of the dry run,
Option 1, lr-clean).

Reconstruction of the sitting-occurrence script with the corrections
learned: pinned from repo files only (no card path); the
`link.reconnect(...)` step the earlier host stubs missed; fail-closed
pre-flight before any camera op; `real_run(mod, io, link, owner_pem)`
— NOT --run (the critic's E3) — and rc propagation.

The pre-flight pin set is COMPLETE (the Rev-2 requirement): the
slice/verify payloads, the driver AND the delegated T-437 driver it
imports (90330acd), the read/sweep/gadget vehicle pins from the
sit-recorded set, the candidate tooling + resigned stock, the
tool, and the MANDATORY owner_pub.pem SHA-256 pin (the
two-directional offline candidate verify does NOT substitute —
a replacement key passes it; the pin is what detects the
replacement). The driver's pre-link `_spki_ok(owner_pem)` check
is defense in depth for parse validity (the property rests on the
wrapper pin + the driver's check JOINTLY).

  python3 scripts/patches/t443_live_wrapper.py <session-log-file>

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
    "build/payloads/t443_slice.bin": "03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629",
    "build/payloads/t443_verify.bin": "7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada",
    "scripts/patches/t443_session_driver.py": "b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8",
    "scripts/patches/t437_session_driver.py": "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152",
    "build/payloads/t422_read_code.bin": "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2",
    "build/payloads/t424_sweep_code.bin": "468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f",
    "scripts/patches/t433_candidate_build.py": "606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd",
    "build/images/t433-resigned-stock.dat": "866dbd8d6282f62ffb2de8c33daf83035d96583f5b307ca48d6d6d30da021d92",
    "tools/h12/sidc-payload.py": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "owner_pub.pem": "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
}

LOG = sys.argv[1] if len(sys.argv) > 1 else "research/sessions/logs/t443-session-live.log"


def log(line):
    print(line, flush=True)
    with open(os.path.join(REPO, LOG), "a") as f:
        f.write(line + "\n")


log("THE INVOCATION (stated in the log per the plan): the import path "
    "real_run(mod, io, link, owner_pem) — NOT --run (the critic's E3); "
    "the t443 driver (pin above); the host kill 3600 s (the watchdog).")
for p, want in pins.items():
    if want.startswith("PENDING"):
        continue
    got = sha(p)
    ok = "PASS" if got == want else "FAIL"
    log(f"PIN {ok}: {p} {got[:16]}…")
    if got != want:
        log("PRE-FLIGHT FAILED — ABORT, nothing sent.")
        sys.exit(2)
log("PRE-FLIGHT PASS — opening the link.")

import t443_session_driver as D

mod = D._load_module()
writer = mod._load_writer()
link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
io = mod._ZpLinkIO(link)
link.reconnect("the T-443 dry-run sitting (sitting 1): open a session")
owner_pem = open(os.path.join(REPO, "owner_pub.pem"), "rb").read()
log(f"owner_pub.pem: {len(owner_pem)} B (the 451 B gate)")
if len(owner_pem) != 451:
    log("PRE-FLIGHT FAILED — owner_pub.pem is not 451 B.")
    sys.exit(2)
t0 = time.time()
rc = D.real_run(mod, io, link, owner_pem)
log(f"real_run rc={rc} in {time.time() - t0:.1f}s")
sys.exit(rc)
