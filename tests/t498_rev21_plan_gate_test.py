#!/usr/bin/env python3
"""Run the full T-495 S0 gate suite (31 tests) DIRECTLY on the Rev 2.1 plan file.

Does NOT edit frozen tests/t495_s0_gate_test.py: loads its module and sets its
PLAN_REL global (read inside main()) to the Rev 2.1 plan path, then runs m.main().
Also asserts all three ```sh blocks equal both parent 2d01372 blocks byte-for-byte
AND the three exact SHA-256 digests recorded by plan-critic R1.
"""
import hashlib
import importlib.util
from pathlib import Path
import re
import sys

REPO = Path(__file__).resolve().parents[1]
PARENT_REL = "research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md"
REV21_REL = "research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md"
EXPECTED_BLOCK_SHAS = [
    "8057cedc1fb303f479ebdedb9653aaf8640313bce7c4596ff10483dae67abbef",
    "8fb794189b7a109a3f7035f8761a484bafa82dc89bfaa7e36971d00aec8cce41",
    "3d19e0f3f52024d1a0fba2006e11e6831759d9a16c4ee6a8b35b0f68ee6c2880",
]


def blocks(text: str) -> list[str]:
    return re.findall(r"```sh\n(.*?)```", text, flags=re.S)


def main() -> int:
    parent_t = (REPO / PARENT_REL).read_text(encoding="utf-8")
    rev21_t = (REPO / REV21_REL).read_text(encoding="utf-8")
    b_p, b_r = blocks(parent_t), blocks(rev21_t)
    assert len(b_p) == len(b_r) == 3, (len(b_p), len(b_r))
    for i, (bp, br) in enumerate(zip(b_p, b_r)):
        assert bp == br, f"sh block {i} differs from parent 2d01372"
        sha = hashlib.sha256(br.encode()).hexdigest()
        assert sha == EXPECTED_BLOCK_SHAS[i], f"sh block {i} sha {sha} != {EXPECTED_BLOCK_SHAS[i]}"
        print(f"BLOCK {i} SHA-256 == {sha} (byte-identical to 2d01372)")
    s_a = parent_t[parent_t.index("### 2.1 Image pins"):parent_t.index("## 3. Pre-flight gates")]
    r_a = rev21_t[rev21_t.index("### 2.1 Image pins"):rev21_t.index("## 3. Pre-flight gates")]
    assert s_a == r_a, "§2.1–§2.3 pin section differs from 2d01372"
    assert '" + CARD_' not in rev21_t and "CARD_SCRIPT_SHA" not in rev21_t and "CARD_TEST_SHA" not in rev21_t, "unexpanded template/placeholder token in plan"
    assert "5c4b4b3e79fb06980e508a3aafaa3a548163b3d2b5acb4f2bcd8ace1d3726a08" in rev21_t, "card script full SHA missing"
    assert "4232153e0e5c697d8c473a2788286637bdf60f3176efe531ea434ed61a604e57" in rev21_t, "card test full SHA missing"
    print("Freeze checks: zero unexpanded placeholder tokens; both full card script/test SHAs present: PASS")
    print("§2.1–§2.3 pin tables byte-identical to 2d01372: True")

    spec = importlib.util.spec_from_file_location("t495_suite_on_rev21", REPO / "tests/t495_s0_gate_test.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.PLAN_REL = REV21_REL
    return m.main()


if __name__ == "__main__":
    sys.exit(main())
