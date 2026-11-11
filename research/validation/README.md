# Independent validation reports

Use one unique report per validation task, named `T-XXX.md` with the assigned task ID. The research lead records the path in `research/task-board.md` before delegation.

- The independent validator owns only its assigned report and uniquely named `tests/tXXX-*` scripts.
- Reports must include claim IDs, PASS / FAIL / INCONCLUSIVE outcomes, input hashes, commands, observed bytes/offsets, controls, assumptions, caveats, and any proposed corrections.
- The research lead reads the report, verifies the acceptance criteria, and alone updates the shared task board and findings.
- Never edit another agent's active report or overwrite uncommitted changes.
- The existing `findings/validation.md` is a **frozen historical archive**, not a place for future append operations.

This directory is intentionally isolated to make concurrent validation work safe to consolidate.
