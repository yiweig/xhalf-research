# T-355 Delta — the stage-1 `wr_blocks` RMW fix (b292c18) re-validated

**Validator:** independent-validator (T-355, delta follow-up).
**Date:** 2026-12-07. **Mode:** static, offline, read-only. No camera, no
Linear writes.

**Background.** At the owner's stage-1 go, the T-354 driver aborted
fail-closed before arming: `wr_blocks` refused the 420 B stage-1 install image
(`RuntimeError: image length not multiple of 16`) — after the
trampoline/buffer writes and the publish pop had completed and verified, but
before any install-image write, any arming of the install, or any patching.
Camera never armed/patched; hook slot at stock; benign published-trampoline
RAM only. T-355 check 9 had not covered image/transport integration (the
dry-run never loaded the real images through `wr_blocks`); that gap is the
subject of this delta.

**Fixed commit verified:** `b292c18` (`git diff 2ff0183..b292c18 --stat`
shows the driver hunk only; the payload image files are byte-identical —
stage1 `8bc80235…`, stage2 `d9dab854…`, stage3 `869d0e8c…`, placement
`69d9ea0e…`, buffer `ae7e0344…` all re-hashed from disk and matching T-355).
Driver diff vs the T-355-validated file is confined to `wr_blocks`
(+16/−2 lines): the go gates, `.brn` guard, span assertions, and
restore-first aborts are untouched.

## Delta verification (byte-for-byte)

1. **RMW logic — tail lands correctly, preservation does NOT hold in
   position (benign, contract-violating).** With `nfull = len//16`,
   `tail = off + 16*nfull`, `cur = rd(tail)`,
   `merged = data[16*nfull:] + cur_bytes`, the image's `rem` bytes land at
   block bytes `[0, rem)` ✓ (reproduced byte-exact in simulation for both
   rem values), but bytes `[rem, 16)` receive `cur_bytes[0:16-rem]` instead
   of `cur_bytes[rem:16]` — the pre-read trailing bytes are **shifted**,
   not written back unchanged. A position-preserving merge would be
   `data[16*nfull:] + cur_bytes[rem:]`. For stages 2/3 the affected bytes
   are `[0x1186,0x118E)` — span padding <i>past the end of the install
   image</i>, past the table/data region, never executed or read — so the
   functional impact is nil; but the fix's stated contract ("the block's
   bytes beyond the image length are ... written back UNCHANGED") is false
   as written, and the write/readback check cannot detect the shift (it
   compares the block against what was just written).
2. **Span check on the tail — stage 1 FAILS the cited span.** The tail write
   goes through the same `wr()` assertions (good — the checks still apply),
   but the stage-1 full 16-byte tail block `[0x11AE,0x11BE)` ends at
   `0x11BE`, **4 bytes past the install span hi `0x11BA`**
   (`INST_OFF + 428`). `wr()` therefore raises
   `RuntimeError("refusing write off 0x11ae outside cited spans")` for
   stage 1. The raise is uncaught in `wr_blocks` (only non-raising failures
   return `False`), so a stage-1 re-go aborts with a traceback — still
   <b>before any arming, patching, or hook touch</b> (fail-closed, camera-
   safe; 26 of 27 blocks would already be in RAM), but the install write
   still cannot complete. Stages 2/3 tails `[0x117E,0x118E)` end inside
   the span ✓ (`0x118E ≤ 0x11BA`).
3. **Arithmetic, all stages.** 420 B → 26 full blocks + 4-byte tail at
   `0x11AE`; 376 B → 23 full + 8-byte tail at `0x117E`. Both tail offsets
   satisfy `≥ 0x400` and `≤ 0x10000`; neither reaches the COLDDATA zone ✓.
   The other `wr_blocks` images (trampoline 336 B, buffer 304 B) are exact
   16-byte multiples — the original refusal never applied to them ✓.
4. **Driver re-runs.** `--self-test` 9/9 ✓; `--dry-run --stage 1/2/3` all
   clean, no USB ✓ (unchanged — these modes never exercised `wr_blocks`,
   which is how the gap escaped T-355 in the first place).
5. **Minimal complete fix (proposed, not applied — sealed files stay
   sealed):** (a) widen the install write span to the full layout-B span
   (`INST_OFF + 432 = 0x11BE`, so the rounded-up 420 B block is inside its
   own cited span), and (b) merge as `data[16*nfull:] + cur_bytes[rem:]`
   (position-preserving), then re-run `--self-test` + a stub `wr_blocks`
   image-through-memory test for the 420 B and 376 B cases before the next
   stage-1 re-go.

## Verdict: **NOT STANDING** (narrowly, and only for stage 1 as written)

The T-355 structural verdicts on the diagnosis (checks 1–4) and the payload
artifacts (checks 5–8, 10) are untouched by this delta and still stand. But
the delta does **not** restore stage-1 go-readiness: a stage-1 re-go would
abort again at the same install-write step (via the span assertion, still
fail-closed and pre-arm). The driver needs the two-line follow-up above
(span end + position-preserving merge) before the T-355 "sound for the
staged go decisions" verdict can stand unmodified. Stages 2/3's transport
tails would have passed; the sequence never reaches them because stage 1
stops it.

**2026-12-07 follow-up @ `d889d8d` — both prescribed lines applied verbatim**
(span `INST_OFF+428→+432`; merge `data[16*nfull:] + cur_bytes[rem:16]`,
no `[:16]` truncation — lengths sum to 16 exactly; nothing else changed):
re-simulated `wr_blocks` against the driver's span assertions — stages
1/2/3 all pass, image bytes land byte-exact, trailing bytes now preserved
<strong>in position</strong>, and the readback checks that exact block;
`--self-test` 9/9 and `--dry-run` 1/2/3 clean. **Verdict: STANDING** — the
T-355 package, delta included, is sound for the owner's stage-1 re-go
(span end equals the tail block end exactly, `[0x11AE,0x11BE)` within
`[0x100E,0x11BE)`).
