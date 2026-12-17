# T-457 — the C1 patch in RAM-test form: payload, session driver, gates (Tier 1)

> **Status: TIER-1 BUILD — NOTHING DEPLOYED. `SESSION_APPROVED=False` in the
> committed source; the driver refuses `--run` without the exact go string;
> no live work, no USB traffic, no Linear writes.** This is the patch payload
> that writes the signed-off 216 B patch (site word + 53-word cave) into the
> APP's RAM through the proven lr-clean S6a remap-write-restore class, with
> the read-back verification leg and the two-photo observation sitting
> shaped in the driver. It is ready for the independent validation; nothing
> here authorises a sitting.

**Task:** T-457 (Linear XHF-703, team XHF), patch-engineer, 2026-12-16.
**Inputs (hash-verified in gates):** the signed-off design
`research/patches/T-455-c1-design.md` @ `d9b91c0` (216 B patch, gate,
cave, §2.4 the two-photo protocol, §7 the chain); the T-443 payload/driver/
wrapper/gates discipline (S6a rounds, the `lr` discipline, pre-arm checks);
the T-451 resolver driver (owner-step segmentation, refusal sets); the APP
slice `80350bd2…d923` (read-only; patch bytes sourced from the validated
T-455 emulation, never hand-copied).

**Deliverables (all committed):**

| Artifact | Path | SHA-256 / size |
|---|---|---|
| Patch payload | `build/payloads/t457_patch.bin` (git-ignored bytes) | `ac48c1ef…`, 472 B (<= 472 writer-safe budget, at the ceiling) |
| Patch build manifest | `build/payloads/t457-manifest.json` (git-ignored) | payload/blob SHAs + round order |
| Patch builder | `scripts/patches/t457_swap_build.py` | deterministic, fail-closed |
| Session driver | `scripts/patches/t457_session_driver.py` (`eb9c7242…`) | `SESSION_APPROVED=False`, go `OWNER-GO-T457-RAMTEST` |
| Wrapper | `scripts/patches/t457_live_wrapper.py` (re-pinned at the T-458 fix commit) | full pin set, pre-link fail-closed |
| Emulator | `scripts/patches/t457_emulator.py` | sentinel-lr scenarios on the real bytes |
| Gates | `scripts/patches/t457_gates.py` | **50/50** (self-test 19/19) |

**Gates (all green, exit non-zero on any failure):** driver `--simulate`
**19/19**, gates **50/50**. Reproduce:
`.venv/bin/python3 scripts/patches/t457_swap_build.py` (build),
`.venv/bin/python3 scripts/patches/t457_session_driver.py --simulate`,
`.venv/bin/python3 scripts/patches/t457_gates.py`.

---

## 1. The payload and the round shape

- **One payload** (`t457_patch.s`, 472 B), the S6a round shape per section:
  remap → write → PoC clean → restore → DCCMVAU → `dsb sy` → TLBIMVA →
  `dsb sy` → `isb sy` → verify descriptor, with the `lr` discipline exactly
  as validated (entry `str lr,[ip,#0x2C]` + unified-exit `ldr lr,[ip,#0x2C]`;
  internal `lr` use is save/restored scratch; sentinel-proven on every path,
  §3). Two self-contained rounds: **R_CAVE** writes the 212 B cave slice
  (`PA 0x40E38274`, section `0x40E`, stock word `0x40E15406`) then **R_SITE**
  writes the 4 B trampoline (`PA 0x4020F76C`, section `0x402`, stock word
  `0x40215406`) — **cave first, trampoline last**, so the reroute is never
  armed while the cave is still zeros. No round ends remapped; every
  refusal is a payload status (`0xE1` pre-write, `0xF1` restore-verify).
- **In-payload gates (E1, pre-write):** magic, total 216, `len>0`,
  `off+len<=216`, low-12 `∈ {0x76C (site), 0x274 (cave)}`, slice straddle
  within the 1 MiB section, `L1[slot]==stock` (full word). The low-12 pins
  are the actual `PA & 0xFFF` values (an earlier `0xF76C` slip — low-16 vs
  low-12 — was caught by the emulator mid-build and fixed, see §4).
- **The stock-cave zero-check (step (i)'s fail-closed):** the pre-arm leg
  reads the 212 B cave span via the proven read vehicle; anything other
  than all-zero is **BLOCKED** — the cave is never written blind, never
  overwritten on a non-zero stock.
- **Read-back verification leg:** a read-only round reads the site word +
  all 53 cave words (216 B, 2 entries) and byte-compares against the pinned
  blob (`981bc750…`), reported in the log before the sitting proceeds to
  the owner's observation. A mismatch aborts the session (rc 9).

**Round driver essentials:** each leg = pre-arm (slot word vs held +
span vs stock, read-only vehicle) → one S6a patch round (payload SHA
pinned, fail-closed) → read-only live-slot invariant. Order is enforced
(`PATCH_CAVE` before `PATCH_SITE`).

## 2. The sitting's shape as built

One tethered sitting (the T-451 segmentation): guard + JPG handle →
**PATCH_CAVE** → **PATCH_SITE** → **VERIFY** (byte-exact) → the owner's
steps, printed and segmented: unplug (battery) → the design's §2.4
two-photo protocol (photo 1 sim A, photo 2 sim B, live selector on a third
value; lever-review the second; the pre-declared readings logged verbatim)
→ power-cycle to clear. Nothing is armed during the owner's actions; the
patch stays installed (RAM-only) for the observation and dies with the
power cycle. rc: 0 complete; 5 patch refused; 6 pre-arm/stock refusal
(incl. the cave-zero BLOCKED); 9 verify mismatch; 70/71 fail-closed refs.

## 3. The gates' results

- **G-BUILD:** payload SHA `ac48c1ef…` (472 B), blob `981bc750…` re-derived
  from the signed-off emulation (single byte source), exact diff shape
  (site word `0xEA30A2C0` + 53 words).
- **G-CENSUS:** zero ICIALLUIS; no SBZ MCR; maint order `DCCMVAU→DSB→TLBIMVA→DSB→ISB` present; the `lr` use census is exactly the 7-word set
  (`str` save, `mov` scratch, `add` scratch, `ldrb`/`strb` byte loop,
  `bx maint`, `ldr` restore) with **no `adr`-class scratch**; frozen
  `t433_swap_p1` still fails (2 ICIALLUIS sites) and frozen `t440_alias`
  lacks the unified save/restore (the defect bites).
- **G-EMU (sentinel interpreter on the real bytes):** acting site round
  (status 1, patched word landed, descriptor restored, tail `lr ==
  0x4005C6F0`, `sp` preserved) and acting cave round (all 212 bytes, same
  invariants); the counter-guard no-op; every E1 refusal (bad magic, wrong
  total, zero length, over-length, wrong low-12) with sentinel + no write;
  the F1 restore-verify refusal (synthetic `0x1D406`-class driver);
  address/base mutants (wrong-section stock word caught pre-write) and the
  `lr`-exit mutant (base `ip→sp` breaks the sentinel) — **all bite**.
- **G-ROUND:** leg order cave-before-site; the §4 refusal set (PA pin,
  lengths, sources); the cave-zero predicate semantics.
- **G-PIN:** wrapper pins == live hashes (payload, driver, tool,
  `owner_pub.pem` `14a06c83…`).

## 4. Deltas vs the proven T-443/T-451 patterns (reported per the stop condition)

1. **The payload's `dst` computation.** T-443 computes `dst = PA+off` (its
   "PA" is a file-offset base). T-457 pins each round's `PA` to the *exact
   target VA*, so the add is replaced by `mov r1,r1` — a one-word payload
   change. `off` is retained for the bounds/s Lice-identity checks and the
   absolute source (`src = PATCH_VA+off`); `len` carries the slice size.
   The emulator + mutants re-prove the write semantics (each byte lands at
   the exact target VA; the wrong-section mutant is caught pre-write).
2. **The low-12 pins** `{0x76C, 0x274}` replace `{0x000, 0x33E}` (tuned to
   these sections). An intermediate build used `0xF76C` (low-16 slip) — the
   emulator's acting round refused `0xE1` on it, the pin was corrected
   before any other artifact depended on it, and the payload+blob+manifest
   were rebuilt and re-pinned atomically.
3. **The verify leg reuses the T-422/T-451 read vehicle** (table-driven,
   descriptor full-word checked) instead of a dedicated verify payload —
   the class that has never wedged — byte-comparing the pinned blob
   host-side. The patch blob is sourced by re-deriving from the signed-off
   T-455 emulation in both the builder and the driver (single source; the
   SHA is pinned in both).

## 5. The safety story (stated as required)

- **RAM-only:** nothing is flashed; the update path, the first stage (UPD
  bytes) and the NAND reserved-block header are untouched. A power cycle
  restores the stock site word (`0xEAFFE716`) and the zero cave bytes.
- **The write class is the same proven one** from the swap sittings
  (self-contained rounds, no round ends remapped, restore+verify per
  round, the `lr` discipline on every exit path, the wedge protocol
  standing: any wedge stops the session with round+phase recorded).
- **What the patch preserves:** every non-`0x2050` draw, the live shooting
  view (`0x2010`), the live-slot descriptors (restored+verified per round),
  and every behaviour of the stock fallback paths.
- **Failure modes if the sitting misbehaves:** a cave/site write failure
  aborts (rc 5) with the hook restored; a verify mismatch aborts the
  observation (rc 9); the cave-zero pre-arm failure is BLOCKED (rc 6) with
  nothing written. All recoveries are power-cycle (stock RAM restored)
  or the stock update path — no other state persists.

## 6. Handoff

**Artifacts:** payload `build/payloads/t457_patch.bin` (`ac48c1ef…`,
472 B) + `t457-manifest.json`; `scripts/patches/t457_{swap_build,
emulator, gates, session_driver, live_wrapper}.py`; blob `981bc750…`.
**Gates:** simulate 19/19, gates 50/50 (sentinel on every path, E1/F1
refusals, frozen controls biting, mutants biting, cave-zero predicate).
**Sitting:** `PATCH_CAVE` → `PATCH_SITE` → `VERIFY` → owner steps (one
tethered sitting, patch left installed for the two-photo observation,
power cycle to clear).
**Single best next step:** the independent validation (bytes, sentinel,
round shape, refusal set, pin chain), then the plan-critic, then the
owner's Tier-3 go on the exact payload/driver/wrapper/bLOB pins.

---

*Tier-1 build only. The lead owns canonical grades and the Linear record.*

**Post-validation fix (T-458 V3):** the `PATCH_CAVE` leg passed `off=0`
where `check_patch_pa` requires `CAVE_OFF=4` (uncought `ValueError` after
the cave pre-arm; fail-closed but unrunnable). Fixed to `CAVE_OFF` — one
argument; payload/blob/rounds unchanged; re-pinned (driver `eb9c7242…`).
