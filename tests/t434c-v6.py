#!/usr/bin/env python3
"""T-434c V6: re-run the suites myself (independent invocation).

Runs, via fresh subprocesses (no shared imports):
  tests/t434-session.py     (ALL scenarios incl. restore-negatives)
  tests/t434-counterproof.py (17/17)
  tests/t433-roundtrip.py
  scripts/patches/t433_session_driver.py --simulate (24/24)
  scripts/patches/t433_gates.py (75/75)
  tests/t434_fake.py self-check (transport + swap pair)
Each must exit 0 with its expected count string in the output.

  python3 tests/t434c-v6.py
"""
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
cases = [
    ("session ALL", ["tests/t434-session.py"], "t434-session ALL PASS"),
    ("counterproof 19/19", ["tests/t434-counterproof.py"], "counter-proof: 19 PASS, 0 FAIL"),
    ("round-trip", ["tests/t433-roundtrip.py"], "round-trip PASS"),
    ("simulate 28/28", ["scripts/patches/t433_session_driver.py", "--simulate"], "simulate: 28 pass, 0 fail"),
    ("gates 77/77", ["scripts/patches/t433_gates.py"], "GATES: 77 PASS, 0 FAIL"),
    ("fake self-check", ["tests/t434_fake.py"], "self-check PASS"),
]
fails = []
oks = 0
for name, argv, needle in cases:
    r = subprocess.run([sys.executable] + argv, capture_output=True, text=True, cwd=REPO)
    ok = r.returncode == 0 and needle in (r.stdout + r.stderr)
    print(f"{'PASS' if ok else 'FAIL'} {name} (rc={r.returncode})")
    if not ok:
        print("--- tail ---")
        print((r.stdout + r.stderr)[-2000:])
        fails.append(name)
    else:
        oks += 1
print(f"\nt434c-v6: {oks} PASS, {len(fails)} FAIL")
sys.exit(1 if fails else 0)
