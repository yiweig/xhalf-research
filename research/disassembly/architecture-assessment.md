# Architecture assessment — X half firmware executables (T-012)

**Status:** in-place static evidence, no extraction, no REA, no execution.
**Detail, numbers and negative controls:** `research/disassembly/executable-candidates.md`.
**Tool log / reproduction:** `research/disassembly/tool-reproduction.md`.
**Script:** `scripts/disassembly/verify_exec_candidates.py` (SHA-256 `3442cb84…807f6a8`, deterministic).

Input: `firmware/original/2.00/FPUPDATE.DAT`, SHA-256 `3c1c6629…5d68`, verified before analysis.

## Verdict (this task's PASS/FAIL; promotion to `confirmed.md` awaits T-014)

| Question | Answer | Verdict |
|---|---|---|
| Is there an executable at `[0x200, 0xA2C00)`? | Yes — container-delimited image, hash `4bdcdb06…8976` | **PASS** (bytes + structure) |
| Is there an executable at `[0x8FE3D20, 0x9E1C120)`? | Yes — starts at header slot `0x1C`, ends at slot `0x24` = `SUNP BURN HDR 3`, hash `80350bd2…d923` | **PASS** (bytes + structure) |
| Instruction set | **ARM A32 (32-bit), little-endian** | **PASS** (strong; BE/Thumb-2/AArch64 fail numerically) |
| ARMv7 exactly? | Consistent; `MOVW/MOVT` ⇒ ≥ARMv6T2; ARMv8-A in A32 mode not excluded | **INCONCLUSIVE** (v7/v8-A not discriminated) |
| Load base | `0x40000000` at image start | **PASS** (strong, statistical: 6,352 / 5,493 in-image pointer literals vs 34 / 79 at the nearest control) |
| Absolute memory map | **Not established.** Only `sp = 0x3F010000` is a hard absolute constant | **UNKNOWN** |

## Why A32-LE (one line each)

- 7 `B` entries at each image base; all targets 4-aligned and in-range; word 0 lands exactly on the claimed
  reset (`0x40000340` in A, `0x40000EC0` in B) with the correct PC+8 bias.
- Reset handlers read CP15 MIDR and branch on its bits to size the stack, then write `CPSR`/`CPS` and banked
  `sp_irq/sp_fiq/sp_abt/sp_und` — only expressible in A32.
- Big-endian word 0 = `0xCE0000EA` = undefined CDP space; Thumb word 0 = `lsls`; AArch64 rejects the `MRC` word
  outright. All three lose the vector table and every privileged instruction.
- 6,352 (A) / 5,493 (B) `ldr`-literal values land inside the image at base `0x40000000`; 34 / 79 at `0x3F000000`;
  0–2 at arbitrary bases.

## What this does *not* say

- Nothing about ThreadX/AMP, RTOS identity, or any function's purpose (out of scope; T-015 material).
- Nothing about which image runs on which core, nor that both are resident simultaneously.
- No memory map beyond "image byte 0 ↔ `0x40000000` (assumed)".
- `ARM:LE:32:v7` is a *working* analysis setting, not a proven CPU revision.

## Empty deliverable, by design

`research/disassembly/function-index.md` does not exist: T-012's budget explicitly excludes function mapping, and
naming functions from vector tables alone would be speculation. The first bounded function question is queued in
§8 of `executable-candidates.md` and requires extraction approval.

## Next smallest experiment

Extract candidate B only (`[0x8FE3D20, 0x9E1C120)` → `firmware/extracted/2.00/`, hash `80350bd2…d923`), import
into REA as `ARM:LE:32:v7` at base `0x40000000`, and resolve the callees of the reset routine at `0x40000EC0`.
That is bounded, falsifiable, and tests the load-base assumption in the same step.

---

## T-015 update (2026-11-11) — after approved extraction and first REA pass

- Both candidates were extracted with verified provenance (`research/disassembly/extraction-manifest.md`);
  hashes match exactly.
- Candidate A: vector word 0 `b 0x40000340` and the reset entry decode coherently under REA
  `ARM:LE:32:v7` (12 basic blocks). Smoke test **PASS**.
- Candidate B: REA `ARM:LE:32:v7` decodes only the first 8 reset instructions; the banked-MSR block at
  `0x40000EE0` is undefined to Ghidra (both v7 and v8). Full 64-word decode supplied by Capstone 5.0.7
  and corroborated by Ghidra v8 forced per-word (59/64 words) + LLVM for the four MSRs.
- Direct reset callees: `0x40001180` (cache/TLB maintenance), `0x4000147C` (veneer to CP15 MMU setup at
  `0x4000143C`), `0x400017C0` (one-time MMIO init at `0x10402000`); all in-image.
- **H9a:** the pointer chain `[0x40000F78]=0x40000060 → [0x40000060]=0x4000148C → bxne` is coherent only at
  base `0x40000000` among the tested candidates, and the code writes `VBAR=0x40000000`. Base is now
  **supported by a dereference**, but remains **PROVISIONAL** as a physical claim.
- **H9b unchanged (UNKNOWN):** core version still v7VE-vs-v8-A; `ARM:LE:32:v7`/`v8` are decoder settings.
- **H9c untouched:** no ThreadX/AMP/core-role claim. The MMIO pointer poll + `wfe` is recorded as DETECTED
  only.
- `research/disassembly/function-index.md` now exists with six tentative entries (not names).

Details and negative evidence: `research/disassembly/rea-first-pass.md`.
