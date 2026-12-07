# T-357 — telemetry rounds package (XHF-591)

**Status: ARTIFACTS ONLY — no camera, no live work.** Round A is built+gated;
Round B reuses the unchanged stage-2 artifacts with only a new polling mode.
The T-356 prediction table (XHF-590) governs interpretations — pre-declared,
no improvisation. Round B runs **only if Round A clears**.

**Artifacts:** 357a install `build/payloads/t357_install_357a.bin`
(408 B, SHA `0008fb05…`); trampoline `69d9ea0e…` + buffer `ae7e0344…`
unchanged from T-354; stage-2 install `d9dab854…` unchanged for Round B.
Manifest `build/payloads/t357_manifest.json`.
**Driver:** `scripts/disassembly/t357_telemetry.py` (one file, `--round a|b`).
Go strings: `OWNER-GO-T357A` / `OWNER-GO-T357B` (wrong-go refusal verified).
**Gates:** `scripts/patches/t357_gates.py` — **131 checks, 0 failures**
(full T-354 set re-run: trampoline/bounded/full/slot/hot gates unchanged
since trampoline artifacts are byte-identical, plus adapted install
emulation + driver-adjacent checks below).

## 357a build (mechanism test)

Stage-2 install template with exactly one change: the patch loop stores
the **stub displaced copy** (`ldr r1,[r2,#8]` — the sink's own original
word `0xE92D4070`) instead of the computed `b stub` word. Everything else
identical: same `STR` to APP text at `0x4043B580`, same per-line
`DCCMVAU` + `ICIALLU`, same verify loop (pre-write read vs stub copy),
same hook restore (index 0), same tail-call, plus the stage-1-style
report loop (10 sink reads into the buffer records' W0 — the sink word
is outside the `0x1027` window and cannot be polled directly; polls
observe the payload's read-back report + liveness reads).

**Emulation (gates):** all 10 sink words == stock after (identical write,
no branch); status=1; hook restored; CPSR/r0/r1 restored; report words
== stock 10/10; DCCMVAU covers sink0 line; corrupt-sink refusal; stage-2
image substituted writes the B word (gate distinguishes branch vs
identical); cap/slot-base/table-base mutants bite as in T-354.

## Polling engine (both rounds)

After install verification (status/counter/hook; counter expectation is
`seed+1` for self-restoring payloads — T-354 accounting note, driver
prints it as a NOTE, not a failure), poll read-only via `0x1027` every
`--interval` s (default 2) for `--duration` s (default 300, minimum 60):
- **Round A:** report rec0 W0 (`BUF+16`) + header/liveness block.
- **Round B:** buffer header (count at `BUF+4 = 0x40E4EB04` — T-356
  correction — + status), 12 records decoded per poll (per-word sentinel
  checks; H4 partial = W0 written, W1/W2 sentinel — decodes as a hit),
  and **placement + install code hashes** vs manifest. (The output span
  in the T-354 layout is the mutable buffer itself, so it is decoded,
  not hashed as code; the H-W window-reuse signature applies to the
  placement+install code spans.)
Every poll is **timestamped and flushed+fsynced to
`research/captures/t357-<round>-poll-<ts>.log`** so it survives a wedge.
Timeout/device-leave ⇒ wedge stop, log preserved, classification printed
per the T-356 table (Round A wedge ⇒ mechanism at fault; Round B:
count>0 partial ⇒ post-log fault, count=0 code-intact ⇒ pre-log fault,
code changed ⇒ window reuse, no wedge ⇒ no reproduction).

**Driver self-test 10/10** (tool hash, go strings, offsets/spans, count
offset `0x40E4EB04`, record decode, H4-partial decode, LIVE/HITS/WEDGE
classification) and both dry-runs clean; `--run` without/with wrong go
refuses rc 2 (verified). Fail-closed gates as in T-354: `.brn` guard
before + after replug (C-3 re-guard in `arm()`), span assertions on every
write, restore-first aborts, `SESSION_APPROVED=False` default.

## Handoff

- **Go strings:** `OWNER-GO-T357A`, `OWNER-GO-T357B` (B only if A clears).
- **357a payload SHA:** `0008fb05d708cdbb998db1bac26d0e55734727a91f2c047cb3be356564148f92` (408 B).
- **Poll schedule:** every 2 s for 300 s default (`--interval`/`--duration` flags); flushed per poll.
- **Validator should re-derive first:** (1) the 357a patch-loop store
  (`ldr r1,[r2,#8]` = stub displaced word, NOT a B computation — disassemble
  the variant around the patch loop); (2) the poll engine's flush +
  wedge classification (self-test + dry-run, no USB); (3) that Round B
  bytes are the unchanged stage-2 build `d9dab854…` (driver pins it).
- **Single best next check:** re-run `.venv/bin/python3
  scripts/patches/t357_gates.py` and `.venv/bin/python3
  scripts/disassembly/t357_telemetry.py --self-test`.

*No live work was performed. The lead owns validation sequencing and
Linear integration; nothing here is promoted.*
