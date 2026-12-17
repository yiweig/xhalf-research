#!/usr/bin/env python3
"""The T-457 RAM-test sitting canonical wrapper (C1 patch install +
read-back verify + owner steps).

Reconstruction of the sitting-occurrence script with the corrections
learned: pinned from repo files only (no card path); the
`link.reconnect(...)` step the earlier host stubs missed; fail-closed
pre-flight before any camera op; `D.real_run(mod, io, link)` — NOT
--run — and rc propagation.

The pre-flight pin set is COMPLETE (the Rev-2 requirement): the
patch payload (SHA pinned), the driver + wrapper-own pins below,
the tool, and the MANDATORY owner_pub.pem SHA-256 pin (the pin
proves the working copy is the owner's; the RAM-test round never
uses the key — there is no candidate verify to substitute, and the
joint pin discipline is carried so the pin set means the same
thing in every sitting). The wrapper's own SHA is pinned by the
plan/manifest, not self-enforced in code (the T-443 convention).

    python3 scripts/patches/t457_live_wrapper.py <session-log-file>

Every pin mismatches -> the process exits nonzero BEFORE the link
opens. Its own SHA is pinned by the plan.
"""
import hashlib, os, sys, time

REPO = "/Users/yiweigao/Code/scratch/xhalf-research"
os.chdir(REPO)
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


pins = {
    "build/payloads/t457_patch.bin": "ac48c1efea5eb11fc8158fad4ba75df55a3b4b02717a416a8e666893d08dcee0",
    "scripts/patches/t457_session_driver.py": "eb9c7242726aeb98062d6e0f291c2bfed5adc1c8e11e0cd92534433a45566b46",
    "tools/h12/sidc-payload.py": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "owner_pub.pem": "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
}

LOG = sys.argv[1] if len(sys.argv) > 1 else "research/sessions/logs/t457-session-live.log"


def log(line):
    print(line, flush=True)
    with open(os.path.join(REPO, LOG), "a") as f:
        f.write(line + "\n")


log("THE INVOCATION (stated in the log per the plan): the import path "
    "real_run(mod, io, link) — NOT --run; "
    "the t457 driver (pin above); the host kill 3600 s (the watchdog).")
for p, want in pins.items():
    got = sha(p)
    ok = "PASS" if got == want else "FAIL"
    log(f"PIN {ok}: {p} {got[:16]}…")
    if got != want:
        log("PRE-FLIGHT FAILED — ABORT, nothing sent.")
        sys.exit(2)
log("PRE-FLIGHT PASS — opening the link.")

import t457_session_driver as D

mod = D._load_module()
writer = mod._load_writer()
link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
io = mod._ZpLinkIO(link)
link.reconnect("the T-457 C1 RAM-test sitting: open a session")
t0 = time.time()
rc = D.real_run(mod, io, link)
log(f"real_run rc={rc} in {time.time() - t0:.1f}s")
sys.exit(rc)
