# T-402 — Flash-readiness RE-REVIEW: the new candidate `a6a2b62c…` (mod 2.00.07 under the owner's scheme)

**Task:** T-402 (Linear `XHF-638`; T-377 chain, XHF-612), independent-validator
(executor gate). **Date:** 2026-12-13. **Mode:** offline, read-only on
firmware; no camera/USB; no Linear write; no modification of existing files.
Deploying is the owner's step.

**Candidate (one image only; the revert is the genuine stock file):**
`build/images/t402-auto-power-off-on-candidate.dat`, 165,795,434 B,
**SHA-256 `a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557`**
(re-hashed here). Stock re-hashed (`3c1c6629…5d68`). The candidate's bytes
stay out of git — this report carries hashes/ranges only.

**Scheme (validated re-confirmation on XHF-612, 2026-12-13, carried as
premise):** with the mod running (CurrVer immediates `(2,0,0)`), the genuine
stock (`2,0,6`) is strictly newer → rollback installs; the mod (`2,0,7`)
installs over stock (`2,0,6`) and over its own (`2,0,0`).

**Validator script (this task, new):** `tests/t402_flashreadiness.py`
(26 checks — self-contained; imports the T-377 harness only as a live
subprocess for the executed legs). Reproduce:
`.venv/bin/python3 tests/t402_flashreadiness.py` (read-only).

---

## 0. Verdict summary

| Check | Verdict |
|---|---|
| **1. Re-derivation targets** | **PASS** — exactly 5 runs/7 bytes; FFSD + CurrVer read-backs; gate matrix on actual bytes; sums 0; protected regions identical |
| **2. Executed verifier (core)** | **PASS** — stock == mod across every image-driven leg (incl. the summed leg `r7=0xDEFaf5`); negative control bites (in-range `r7 → 0xDEFBA2`; blob-region flip correctly inert) |
| **3. Failure mode** | **PASS** — boot loop stated (T-336): `reboot → [0x1000003C]=1` / `can't recovery → assert`; neither H13 nor a menu reflash covers it; the executed verdict is the gate |
| **4. Readiness (exact hash)** | **READY WITH CONDITIONS** — conditions are the plan's gates (§4), with the accept bound carried as owner-accepted |

---

## 1. Check 1 — Re-derivation targets — PASS

- **Diff (own scan):** mod differs from stock in exactly
  `[0x1FC,0x1FE)` (`c0 63 → 81 61`, correction `0x03B263C0 → 0x03B26181`),
  `[0x8FE46C0,0x8FE46C1)` (`36→37`, FFSD rev digit → `(2,0,7)`),
  `[0x9469DB4,0x9469DB5)` + `[0x9469F48,0x9469F49)` (`06→00`, the
  `mov`/`cmp` CurrVer immediates → `(2,0,0)` — words `0xE3A02000` /
  `0xE3530000`), `[0x9BC0A94,0x9BC0A96)` (`1f 01 → 69 03`, the OFF→ON edit).
  Byte positions re-counted with `cmp -l` (7 positions, octal-verified),
  matching the declared map. Builder's self-test (17/17, incl. the retired
  `V2/V3 = 07` scheme rejection) re-run: exit 0.
- **Read-backs:** FFSD parses `(2,0,7)` with a single `FFSD_BRN:` occurrence
  in the `0x1EFF` window; CurrVer immediates decode `(2,0,0)`; stock's decode
  `(2,0,6)` for the running-build baseline.
- **Gate matrix (T-393's tree on the actual immediates; rows = running
  CurrVer, columns = new FFSD):** stock(6)→mod(7) **OK**; mod(0)→stock(6)
  **OK (rollback)**; mod(0)→mod(7) reflash **OK**; stock→stock **OlderVer
  (the live-observed refusal)** — the one-way ladder matches the asserted
  scheme.
- **Sums:** own implementation (zero-padded tail): stock 0, mod 0;
  `0x1FC = 0x03B26181` matches the delta from the 7 changed bytes.
- **Protected regions byte-identical:** UPD, HDR1, HDR2, HDR3, trailer,
  header `[0,0x1FC)`.
- **Region exclusion:** all version/edit bytes are outside the fixed regions
  (`[0x40E37C00,0x40E38274)`, `[0x1F0,0x200)`) *and* outside the executed
  loop's read range (`[0x40020000,0x40040000)`, §2).

## 2. Check 2 — Executed verifier — PASS

The identical instruction-level harness (T-377, captured NAND header),
4 images (stock, new mod with all four APP diffs, 2 flips):

- stock == mod: same path, same `AD` values, same loop reads, **same
  accumulator (`r7 = 0xDEFaf5`)**, same ROM-leg entry (`blx ip = 0x00004E34`).
- **Negative control bites:** one byte flipped inside the executed loop
  range moves the ROM-entry accumulator (`→ 0xDEFBA2`).
- **Coverage boundary documented:** a flip inside the boot-blob fixed region
  (`[0x40E37C00,0x40E38274)`) correctly moves nothing — that region is
  outside the executed sum (same leg the edit bytes are outside).
- **ROM-leg bound (owner-accepted, dated):** the final accept uses ROM
  returns (`cmp r0,r1`-ward), which read device flash at service time.
  Images cannot supply them; the completeness argument (unmodified first
  stage; updater-maintained header checksum; APP-bytes-only changes at
  stock size; identical-input daily boots through the same leg) is carried
  forward as the accepted residual (T-391); the executed-leg identity +
  biting control are the evidence within that bound.

## 3. Checks 3–4 — Failure mode + readiness — PASS / READY WITH CONDITIONS

Boot loop restated as above (§3 of the T-377 review, unchanged). Checklist:

- Round-trip: PASS (builder's F117 proofs; stock SHA re-verified here).
- Diff maps: PASS (§1). Verifier executed + control: PASS (§2).
- Protected regions: PASS. Version read-backs: PASS. OFF→ON census premises:
  PASS (spot-checked; single-owner/never-boot/never-update per the census).
- Recovery: **the genuine stock file itself is the revert** — update-path
  separation and the menu ladder preserved by construction (the revert's
  bytes are stock's, hash-verified on the card at the plan's step).

**Plain verdict:** `a6a2b62c…` is **READY WITH CONDITIONS** for the owner's
Tier-3 flash decision — the conditions being the plan's own gates (the
gating owner check per its pre-declared outcomes; the card attestation),
with the ROM-leg bound carried as the owner-accepted residual. The one-way
ladder (stock→mod OK, mod→stock rollback OK, mod→mod reflash OK, equal
refuse) is byte-proven on these exact hashes.

*Offline, read-only. Report defects; do not fix. The lead owns canonical grades and the Linear record.*
