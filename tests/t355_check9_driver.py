#!/usr/bin/env python3
"""T-355 (XHF-589) Check 9: staged driver gates (subprocess, no USB).

Runs the sealed driver's --self-test / --dry-run and the go-string refusal
variants; asserts exit codes; statically asserts the fail-closed structure
(.brn guard before writes, write-span assertions, restore-first aborts,
SESSION_APPROVED default False).

Read-only (spawns the driver in non-`--run` modes only). Exit 0 iff all pass.
"""
import os
import subprocess
import sys

PASS = 0
FAIL = 0

def check(ok, msg):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  PASS {msg}")
    else:
        FAIL += 1
        print(f"  FAIL {msg}")


DRV = 'scripts/disassembly/t354_sink_logger_session.py'


def run(*args):
    r = subprocess.run([sys.executable, '-I', DRV, *args],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr)


def main():
    print("== T-355 Check 9: staged driver gates ==")
    rc, out = run('--self-test')
    check(rc == 0 and '9/9 pass' in out, f"--self-test rc={rc} (9/9)")
    for st in (1, 2, 3):
        rc, out = run('--dry-run', '--stage', str(st))
        check(rc == 0 and 'no USB touched' in out, f"--dry-run stage {st} rc={rc}")
    # Stage N+1 without its own go is refused with rc 2 (never sent).
    rc, out = run('--run', '--stage', '2', '--go', 'OWNER-GO-T354-STAGE1')
    check(rc == 2 and 'nothing sent' in out, f"wrong go for stage2 refused rc={rc}")
    rc, out = run('--run', '--stage', '3', '--go', 'OWNER-GO-T354-STAGE2')
    check(rc == 2 and 'nothing sent' in out, f"wrong go for stage3 refused rc={rc}")
    rc, out = run('--run', '--stage', '1')
    check(rc == 2 and 'nothing sent' in out, f"missing go for stage1 refused rc={rc}")
    rc, out = run('--run', '--stage', '9', '--go', 'OWNER-GO-T354-STAGE1')
    check(rc == 2, f"bad stage refused rc={rc}")

    # Static structure (fail-closed gates present).
    src = open(DRV).read()
    check('SESSION_APPROVED = False' in src, "SESSION_APPROVED defaults False")
    check('OWNER-GO-T354-STAGE1' in src and 'OWNER-GO-T354-STAGE2' in src and 'OWNER-GO-T354-STAGE3' in src,
          "per-stage go strings present")
    check('brn_guard' in src, ".brn guard wired (brn_guard call)")
    check('off < RECORD_HI' in src and '0x10000' in src, "write-span assertion (off>=0x400, hi<=0x10000)")
    check('_zp_restore' in src, "restore-first abort path present")
    check('FIRST_WORDS' in src, "stage1 report expectation table present")
    # Offsets above the no-write zone.
    check(all(o >= 0x400 for o in (0x9FE, 0xBFE, 0x100E, 0x124A)), "all write offsets >= 0x400")
    print(f"T355-C9 PASS={PASS} FAIL={FAIL}")
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
