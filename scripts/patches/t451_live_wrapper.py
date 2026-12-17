#!/usr/bin/env python3
"""The T-451 live-sitting canonical wrapper (the H12 resolver round,
T-450 targets on the unchanged validated payload).

Reconstruction of the sitting-occurrence script with the corrections
learned: pinned from repo files only (no card path); the
`link.reconnect(...)` step the earlier host stubs missed; fail-closed
pre-flight before any camera op; `D.real_run(mod, io, link, sitting,
baseline_path)` — NOT --run — and rc propagation.

The pre-flight pin set is COMPLETE (the Rev-2 requirement): the
UNCHANGED read payload + its manifest, the T-451 driver, the tool, and
the MANDATORY owner_pub.pem SHA-256 pin (the pin proves the working
copy is the owner's; the read round never uses the key — there is no
candidate verify to substitute, and the joint pin discipline is carried
so the pin set means the same thing in every sitting). The wrapper's
own SHA is pinned by the plan/manifest, not self-enforced in code
(the T-443 convention).

    python3 scripts/patches/t451_live_wrapper.py <session-log-file> <baseline|post> [baseline-path]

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
    "build/payloads/t367_read_code.bin": "f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849",
    "build/payloads/t367_manifest.json": "b83c8c662317545945a35a646a91a727491047d18abdf254f203fadf7fd81622",
    "scripts/patches/t451_session_driver.py": "c93474a7b97c897214ce40b7975bb28520331c969122c14d3cd3b37fa0713a59",
    "tools/h12/sidc-payload.py": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "owner_pub.pem": "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
}

LOG = sys.argv[1] if len(sys.argv) > 1 else "research/sessions/logs/t451-session-live.log"
SITTING = sys.argv[2] if len(sys.argv) > 2 else None
BASELINE = sys.argv[3] if len(sys.argv) > 3 else os.path.join(REPO, "build", "t451-baseline.bin")


def log(line):
    print(line, flush=True)
    with open(os.path.join(REPO, LOG), "a") as f:
        f.write(line + "\n")


log("THE INVOCATION (stated in the log per the plan): the import path "
    "real_run(mod, io, link, sitting, baseline_path) — NOT --run; "
    "the t451 driver (pin above); the host kill 3600 s (the watchdog).")
for p, want in pins.items():
    got = sha(p)
    ok = "PASS" if got == want else "FAIL"
    log(f"PIN {ok}: {p} {got[:16]}…")
    if got != want:
        log("PRE-FLIGHT FAILED — ABORT, nothing sent.")
        sys.exit(2)
log("PRE-FLIGHT PASS — opening the link.")

if SITTING not in ("baseline", "post"):
    log("PRE-FLIGHT FAILED — sitting must be baseline|post.")
    sys.exit(2)

import t451_session_driver as D

mod = D._load_module()
writer = mod._load_writer()
link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
io = mod._ZpLinkIO(link)
link.reconnect("the T-451 resolver sitting=%s: open a session" % SITTING)
t0 = time.time()
rc = D.real_run(mod, io, link, SITTING, BASELINE)
log(f"real_run rc={rc} in {time.time() - t0:.1f}s")
sys.exit(rc)
