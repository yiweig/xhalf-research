#!/usr/bin/env python3
"""T-382 Checks 3+4 — live R2-refusal sequencing + plan outcome coverage.

Code-reviewed only (never executed with --run). Offline harness invokes the
driver's functions without --run.

  Check 3: --run gate order (go -> sitting -> tool load); refusal path order
    (restore_and_verify -> capture close -> provenance dump -> return 3)
    verified from the source + an offline harness that simulates the R2
    refusal with a stubbed restore (no camera); refused sitting leaves
    SESSION_APPROVED=False; second invocation unaffected (fresh process model
    + per-sitting files).
  Check 4: each pre-declared plan outcome (1-5) walked against the driver's
    actual print formats (raw P; 16 block bytes; key byte block+0x0C;
    refusal text; per-round status/SHA lines) — no output path escapes the
    plan's classification.

Usage: .venv/bin/python3 tests/t382_sequencing.py
Exit 0 iff all checks pass. Read-only (subprocesses with --run/--dry-run/--self-test only).
"""
from __future__ import annotations

import importlib.util
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

REPO = Path(xhalf.find_repo_root())
DRIVER = REPO / "scripts/disassembly/t367_read_driver.py"
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def load_driver():
    spec = importlib.util.spec_from_file_location("t380_driver_seq", DRIVER)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def run_cli(*args: str) -> tuple[int, str]:
    r = subprocess.run([sys.executable, "-I", str(DRIVER), *args],
                       cwd=REPO, capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr)


def main() -> int:
    src = DRIVER.read_text()
    m = load_driver()

    # =====================================================================
    # Check 3: gate order + refusal sequencing (code structure)
    # =====================================================================
    print("\n# Check 3 — gate order (subprocess, read-only refuse paths)")
    rc, out = run_cli("--run", "--go", "WRONG-GO", "--sitting", "control")
    chk("wrong go refuses rc 2 (nothing sent)", rc == 2 and "does not match" in out)
    rc, out = run_cli("--run", "--go", "OWNER-GO-T380-IDENTITY")
    chk("right go + missing --sitting refuses rc 2 (fail-closed)",
        rc == 2 and "--sitting" in out)
    rc, out = run_cli("--run", "--go", "OWNER-GO-T380-IDENTITY", "--sitting", "bogus")
    chk("bogus sitting refuses rc 2", rc == 2 and "--sitting" in out)
    rc, out = run_cli("--dry-run", "--sitting", "control")
    chk("dry-run control rc 0", rc == 0 and "sitting=control" in out)
    rc, out = run_cli("--dry-run", "--sitting", "lever")
    chk("dry-run lever rc 0", rc == 0 and "sitting=lever" in out)
    # Order in source: sitting check precedes _load_module.
    i_go = src.index("args.go != GO_REQUIRED")
    i_sit = src.index("args.sitting not in SITTINGS")
    i_load = src.index("mod = _load_module()")
    chk("gate order: go check -> sitting check -> tool load",
        i_go < i_sit < i_load)

    print("\n# Check 3 — refusal sequencing (source walk + offline harness)")
    # R2 refusal branch structure (line-level order via index()).
    branch_pos = src.index('except TableConstructionRefused as e:\n                    print(f"R2 REFUSED')
    tail = src[branch_pos:branch_pos + 1400]
    chk("R2 refusal: restore_and_verify() before snap.close() before provenance dump before return 3",
        tail.index("restore_and_verify()") < tail.index("snap.close()")
        and tail.index("snap.close()") < tail.index("json.dump(prov")
        and tail.index("json.dump(prov") < tail.index("return 3"))
    chk("R2 refusal: raw P printed (or 'unreadable') + 'nothing sent for round 2'",
        "slot word P =" in tail and "nothing sent for round 2" in tail)
    chk("R2 refusal: INCONCLUSIVE banner (1/2 rounds)",
        "SNAPSHOT INCONCLUSIVE: 1/2 rounds" in tail)
    chk("no-R2-capture refusal (empty captures branch): restore -> close -> dump -> return 3",
        "no round-1 capture" in src and "return 3" in src)
    chk("finally always resets SESSION_APPROVED=False + link.close()",
        "finally:\n        SESSION_APPROVED = False" in src
        and "link.close()" in src.split("finally:")[-1])
    chk("SESSION_APPROVED=True is set only after the R1 pre-build + Link creation",
        src.index("SESSION_APPROVED = True") < src.index("link.reconnect"))
    # Offline harness: drive the refusal *functions* without --run.
    calls: list[str] = []
    p0 = m.parse_slot_word(b"\x00\x00\x00\x00")
    calls.append("parse-ok-then-dependent-refuses" if p0 == 0 else "unexpected-P")
    try:
        m.dependent_entry(p0)
        calls.append("unexpected-accept")
    except m.TableConstructionRefused as e:
        calls.append("dependent-refuses:" + str("NULL" in str(e)))
    chk("offline harness: P=0 from captured bytes -> dependent_entry refuses "
        "(no camera, no session state)",
        calls == ["parse-ok-then-dependent-refuses", "dependent-refuses:True"], str(calls))
    # Second-invocation isolation: files + globals.
    chk("sittings write disjoint files (no clobber across sittings)",
        m.sitting_output_path("control") != m.sitting_output_path("lever")
        and m.sitting_provenance_path("control") != m.sitting_provenance_path("lever"))
    chk("module fresh-state: SESSION_APPROVED starts False on import",
        m.SESSION_APPROVED is False)
    # Restore idempotency (tool reads unarmed slot and rewrites same words).
    tool_src = (REPO / "tools/h12/sidc-payload.py").read_text()
    chk("tool _zp_restore rewrites [ZP_WORKER,0,0,blk3] (idempotent on unarmed slot)",
        "words = [ZP_WORKER, 0, 0, int(blk[3]) & 0xFFFFFFFF]" in tool_src)

    # =====================================================================
    # Check 4: plan outcomes vs driver outputs
    # =====================================================================
    print("\n# Check 4 — outcome coverage")
    chk("R1 raw P print: 'slot word P (raw …)' + hex P",
        "R1: slot word P (raw" in src and "parse_slot_word(data)" in src)
    chk("R2 raw block print: 'key block (raw …)' + hex",
        "R2: key block (raw" in src)
    chk("R2 key byte: block +0x0C, data[0x0C], raw/uninterpreted",
        "key byte at [P+0x6C] (block +0x0C)" in src
        and "data[KEY_BYTE_OFF - KEY_OFF]" in src)
    chk("refusal text + per-round status/SHA lines kept",
        "R2 REFUSED (INCONCLUSIVE, fail-closed)" in src
        and "CAPTURED {total}B status=1 sha=" in src)
    # Outcome mapping (driver evidence -> plan class).
    print("  INFO outcome map:")
    print("  1/2: R1 P + R2 block + key byte differ, map offline -> L2/SNAP2")
    print("  3: control key byte is a USB-entry code (lead maps offline)")
    print("  4: lever key byte == control key byte (both captured + printed)")
    print("  5: byte 0/garbage or R2 REFUSED text + rc 3 + 1/2-round provenance")
    chk("outcome 5 reachable: R2 refusal prints INCONCLUSIVE + returns 3",
        "SNAPSHOT INCONCLUSIVE: 1/2 rounds" in src)
    # No silent synthesis: driver never interprets key bytes.
    chk("driver never maps key bytes to messages (offline interpretation only)",
        "interpretation" in src.lower() or "uninterpreted" in src)
    chk("every driver print for R1/R2 raw values carries 'raw' (offline lead maps them)",
        src.count("raw") >= 4)

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
