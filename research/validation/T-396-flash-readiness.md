# T-396 — Flash-readiness RE-REVIEW: the version-space images (mod 2.00.07 + revert 2.00.08)

**Task:** T-396 (Linear `XHF-632`), independent-validator (executor gate).
**Date:** 2026-12-11. **Mode:** offline, read-only on firmware; no
camera/USB; no Linear write; no modification of existing files. The lead
records; deploying is the owner's step.

**The ROM-leg bound is ACCEPTED as the owner's dated decision** (2026-12-11):
the first stage is unmodified (verified §2), the updater maintains the header
checksum, the changes are APP bytes only with sizes unchanged, and stock
boots through the same leg daily with identical inputs. This review states
it as the accepted residual — it does not re-litigate it. The
executed-verifier requirement still stands in full.

**Images reviewed (both git-ignored, not committed — hashes/ranges only):**

| Image | Size (B) | SHA-256 (re-hashed here) |
|---|---|---|
| Stock 2.00 | 165,795,434 | `3c1c6629…5d68` |
| Mod 2.00.07 | 165,795,434 | **`55528d6ff1acd4625d14ba7a471b7430d3decd5f0dc74b17c661b23683e98bca`** |
| Revert 2.00.08 | 165,795,434 | **`2e6e6d6cabd95537de7306659b840d2d162cc8e8ef95300f4c3347621499f469`** |

**Validator script (this task, new):** `tests/t396_images.py` (40 checks —
self-contained; it reuses `tests/t377_verifier_emulation.py` only as a live
subprocess for the executed-leg identity). Reproduce:
`.venv/bin/python3 tests/t396_images.py` (read-only; candidate kept in
memory).

---

## 0. Verdict summary

| Check | Verdict |
|---|---|
| **1. Six re-derivation targets** | **PASS** — diff maps, FFSD parses, CurrVer words, decision matrix, sums, protected regions, verifier-region exclusion |
| **2. Executed verifier (both hashes)** | **PASS** — stock == mod == revert on every image-driven leg (ROM-entry `r7=0xDEFaf5`); negative control bites |
| **3. Failure mode (boot loop)** | **PASS** — stated (§3): mismatch ⇒ `reboot → [0x1000003C]=1` / `can't recovery → assert`; neither H13 nor a menu reflash covers it |
| **4. Readiness (both hashes)** | **READY WITH CONDITIONS** — the conditions are the plan's gates (§4), with the ROM-leg bound carried as the owner-accepted residual |

---

## 1. Check 1 — Six re-derivation targets — PASS

**(a) `cmp -l` / own scan:** mod == exactly 5 runs (7 bytes):
`[0x1FC,0x1FE)` (`c0 63 → 73 61`), `[0x8FE46C0,0x8FE46C1)` (`36→37`),
`[0x9469DB4,0x9469DB5)` (`06→07`), `[0x9469F48,0x9469F49)` (`06→07`),
`[0x9BC0A94,0x9BC0A96)` (`1f 01 → 69 03`). Revert == exactly 4 runs (4 bytes):
`[0x1FC,0x1FD)` (`c0→ba`) + the same three version bytes (`36→38`, `06→08`,
`06→08`). No other byte differs in either image.

**(b) FFSD parse:** header word `0x1C → APP base 0x8FE3D20`; the `0x1EFF`
window contains `FFSD_BRN:` **exactly once** per image; nibble-parses read
`(2,0,6)` stock / **`(2,0,7)` mod / `(2,0,8)` revert** (strings
`v2.0x00.0x07` / `v2.0x00.0x08` at `+0x984`).

**(c) CurrVer words + decision matrix:** the instruction words at
`0x40486094` (`mov r2,#rev`) and `0x40486228` (`cmp r3,#rev`) decode
independently in each image's APP bytes: rev **6** stock, **7** mod, **8**
revert. Re-derived gate (T-393's tree on the actual immediates):

| running → new | verdict |
|---|---|
| stock(6) → mod(7) | **OK** |
| stock(6) → revert(8) | **OK** |
| mod(7) → revert(8) | **OK** |
| mod → mod, revert → revert (equal) | OlderVer (refused) |
| revert → mod / revert → stock (downgrades) | OlderVer (refused) |

The one-way ladder is as designed: each rung passes forward, equals refuse.

**(d) Additive sums (own implementation, zero-padded tail):**
`sum([0, 0x09E1D16A)) == 0` for **all three** images;
`0x1FC` = `0x03B263C0` stock / `0x03B26173` mod / `0x03B263BA` revert.
The corrections are exact: each version-byte delta (`−3` for mod's −3 net,
`−6` for revert's two −3 steps… netting the recorded word deltas) is
accounted for by the word change (the 2-byte `0x09BC0A94` edit contributes
`+0x24A`, recovered in the word).

**(e) Protected regions byte-identical in BOTH images:** UPD, HDR1, HDR2,
HDR3, trailer, header `[0,0x1FC)` — all six equal stock (byte scan).

**(f) Verifier-region exclusion:** every version/edit byte (APP offsets
`0x9A0`, `0x6094`, `0x6228`, `0xBDCD74`) lies outside the fixed regions
`[0x40E37C00,0x40E38274)` and `[0x1F0,0x200)` **and** outside the executed
loop's read range `[0x40020000,0x40040000)` (see §2).

---

## 2. Check 2 — Executed verifier (both hashes) — PASS

The same instruction-level harness as the T-377 review, driven over **four**
in-memory images (stock, mod incl. *all four* APP diffs, revert incl. all
three version diffs, mutant = mod + one byte flipped at `VA 0x40030000`,
inside the executed loop range), captured NAND header:

- mod == revert == stock: same path, same `AD` values, same loop reads,
  same **ROM-entry accumulator `r7 = 0xDEFaf5`**, same ROM-leg trap
  (`blx ip = 0x00004E34`). The version/FFSD/CurrVer diffs touch no
  image-driven checksum input.
- **Negative control bites:** the in-range flipped byte moves the ROM-entry
  accumulator (`0xDEFaf5 → 0xDEFBA2`). The image-driven leg differentiates
  bytes; the candidates do not move it.
- **ROM-leg bound (owner-accepted, dated):** the final accept uses ROM
  returns (`cmp r0,r1`-ward), which read device flash at service time.
  The images cannot supply them, and the review does not pretend otherwise:
  the completeness argument (unmodified first stage; updater-maintained
  header checksum; APP-bytes-only changes at stock size; identical-input
  daily boots through the same leg) is the basis the owner accepted. Under
  that accepted bound, the verdict needs no ROM data beyond the captured
  header state, which this emulation supplied.

---

## 3. Check 3 — Failure mode (boot loop) — PASS (statement)

A verifier mismatch at APP load (the one-fill state diverging) takes the
failure path: `"reboot" → [0x1000003C]=1` or `"can't recovery" → assert`,
**no APP init this boot** (T-336 §5; the two basic blocks re-confirmed).
**Neither H13 nor a menu reflash covers that loop** (H13 rescues a
first-stage load failure, not an APP the verifier rejects; the menu that
would reflash it is unreachable inside a boot loop). That is why the
executed-verifier verdict is the gate: a statically undecided accept/
reject is a boot-loop gamble. (See the accepted bound in §2/§5.)

---

## 4. Check 5 — Readiness: **READY WITH CONDITIONS** (both hashes)

Checklist for both exact hashes (`55528d6f…`, `2e6e6d6c…`):

- Round-trip proof: PASS (builder's F117 proofs; stock SHA re-verified here).
- Diff maps: PASS (§1a). Verifier executed + negative control: PASS (§2).
- Protected regions: PASS. Version read-backs: PASS (`(2,0,7)` / `(2,0,8)`,
  single-occurrence, decision matrix OK up the ladder). OFF→ON census:
  PASS (array/drawer/one BL, T-377 record, spot-checked). Update-path
  separation: prior checks stand (PROVISIONAL stays as stated).
  Recovery: stock reflash via the ladder's forward arm is preserved; H13
  remains the never-expected backup.

**Plain verdict:** both `55528d6f…` (mod 2.00.07) and `2e6e6d6c…`
(revert 2.00.08) are **READY WITH CONDITIONS** for the owner's
Tier-3 flash decision. The conditions (not begun by this review): **(i)**
the owner's version-space hand check on the ladder (stock→mod pass,
mod→revert pass, and the revert's equal-refusal does not silently swallow
the mod's revert — the ladder math is proven, the device behaviour is the
plan's gate); **(ii)** the plan's remaining gates. The **ROM-leg bound**
stands as the owner-accepted residual, with the failure mode of §3 as its
stake.

*Offline, read-only. Report defects; do not fix. The lead owns canonical grades and the Linear record.*
