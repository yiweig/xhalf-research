# T-462 — Flash-readiness review on the EXACT signed hash `1ae11809…`

**Task:** T-462 (Linear XHF-709, team XHF). Read-only on Linear;
this report promotes nothing and licenses no deployment.
**Date:** 2026-12-16. **Validator:** independent validator
(this session). **Review object:** `build/images/t461-c1-lever-
fix-signed.dat` — **only this hash, nothing else**.

**Reproduce:**
```
python3 tests/t461-readiness.py  # 24 pass, 0 fail
```

## Verdict: FLASH-READY (with the corrections in §6)

The exact signed bytes re-derive cleanly, the executed
verifier behaves identically to stock on those bytes, the
protected regions are untouched, and the recovery story is the
validated two-file cycle with the genuine-stock revert. The
one boot-loop worst case is the owner-accepted risk headline,
carried verbatim — it is **not** "neither recovers" for the
*verified* path: a verifier-reject at boot is recoverable by
nothing, which is precisely why this executed-verifier review
on the exact hash is the gate. Nothing here is a deployment
instruction; deploying is the owner's step.

## Inputs (hash-verified, fail-closed)

| Input | SHA-256 / size |
|---|---|
| Signed candidate `build/images/t461-c1-lever-fix-signed.dat` | `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f`, 165,795,434 B |
| Unsigned `build/images/t461-c1-lever-fix-candidate.dat` | `59d66541a6966a6be20fae6f5e460dd019836db2fc43f6b96994cd3b5b558db0` |
| Stock `firmware/original/2.00/FPUPDATE.DAT` (read-only) | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| Owner signature `build/images/t461-V.bin` (256 B) | `f5e446fdd316c0e5c384a381bba3593508a147e127b0a8b0c16e1da9326af742` |
| Signed-data blob `build/images/t461-signed-data.bin` | `1a787cb8b8bdcbf0fa138b8117b757421e354aa28eaaac92cb6743bd9670c5de` |
| Executed-verifier harness `tests/t377_verifier_emulation.py` | `6254cfb4f95e3bb70b1a325b96a4bfa856e67bc8d50130d998f158c780f97836` |

## 1. V1 — Hash + provenance diff chain — PASS

Independent mmap byte-compares on the working-tree files:

- **Signed vs unsigned: exactly 1 run / 256 B** at
  `[0x09E1D16A, 0x09E1D26A)` (= `[T, T+0x100)`), the V slot;
  the 256 B equal the owner's `t461-V.bin` byte-for-byte.
- **Unsigned vs stock: exactly 35 runs / 180 B**, every run
  inside the sanctioned ranges: correction word
  `[0x1FC,0x200)` (4 B), FFSD rev digit `0x8FE46C0` (1 B),
  two CurrVer immediate bytes, site word (3 B — one byte
  coincides), cave span `[0x9E1BF94, 0x9E1C068)` with
  **170 changed bytes** (42 cave bytes coincide with stock
  zeros). **No other changed byte anywhere in the file.**
- Signed vs stock total = 436 B (180 + 256), as declared.

## 2. V2 — Executed verifier on the signed bytes — PASS

Own re-run of the pinned `0x40000338` harness (capstone-
decoded execution of the image's own words) over the APP
parts extracted from the containers (`[0x8FE3D20, 0x9E1C120)`):

- **Stock == unsigned == signed** on verdict, ROM-entry log
  (`r7 = 0xDEFAF5`) and visited set. (Unsigned == signed APP
  parts byte-identical — the signature lives only in the
  trailer, outside the APP part, so no signed APP can say
  anything the unsigned one didn't.)
- **In-range flip control diverges and bites:** flipping a
  byte at APP offset `0x30000` (covered region) on the signed
  APP moves the accumulator `0xDEFAF5 → 0xDEFBA2`. The
  harness is not vacuous.
- **Region math verified, not quoted:** additive-sum domain
  is `[0, T)` with `T = u32@0x10 = 0x09E1D16A`; the V slot
  starts *at* `T` — outside the domain by construction.
  Word-sum + tail recomputed over `[0,T)` = **0 for all three
  images** (stock/unsigned/signed), and `0x1FC = 0x02989A2CB`
  in the mod images (stock `0x03B263C0`).
- **One boundary prose correction:** the builder manifest's
  "site/cave flips hold" does not reproduce for the cave as
  a general statement — flipping the first cave byte moves
  the accumulator (`→ 0xDEFB74`): the cave **is** inside a
  covered sum region (which is exactly why the recomputed
  sums include the patch bytes and the executed run is the
  load-bearing evidence). The site-byte flip is inert
  (`r7` unchanged). The verdict equality above is what the
  review relies on; the "holds" wording for the cave should
  not be quoted.

## 3. V3 — Protected regions + recovery — PASS

- **Untouched (signed-vs-stock span compares):** UPD
  `[0x200,0xA2C00)`, HDR1, HDR3, trailer header
  `[T+0x100,T+0x500)`, header `[0,0x1FC)` — byte-identical.
  First stage + NAND reserved-block header never touched
  (H13 recovery's precondition: loader-time state intact).
- **Two-file cycle + genuine-stock revert reachable:** gate
  matrix re-derived in the builder's manifest (stock×stock
  refuse; stock×mod install; mod×stock install = rollback;
  mod×mod install); the update-menu path that runs it is the
  same path closed for exclusivity in T-459 (verified +
  validated @ `5d83111`) — during an update action the
  patched code is unreachable and gate-false, so the *revert
  flash itself* cannot be affected by C1.
- **Boot-loop worst case (T-402 risk headline, carried
  verbatim):** *a verifier-reject boot loop is recoverable by
  NONE of: a power cycle, a battery pull, a menu reflash, or
  H13.* Mitigation, owner-accepted 2026-12-12/13: the
  executed-verifier review **on this exact hash** (§2 above —
  verdict/log/visited identical to stock with a biting
  negative control) plus the ROM-leg bound. This residual
  lives with the deployment decision; it is not hidden by
  this review.

## 4. V4 — Rollout story — PASS (each step + failure named)

Per the T-402 flash plan Rev 4 + the T-443/T-455 records, the
sitting-2 plan will carry: **fresh power-on** (nothing armed;
hook at baseline) → **re-prime** (refusal screen — any
failure stops before the swap) → **T-443 key-swap on the
install sitting's own boot** (machinery proven by the eighth
sitting: lr-clean payloads, pinned driver/wrapper, restore-
verified every round; fail → stop, camera stock) → **confirm
screen** (owner's key passes the gate — the T-443 sitting's
terminus datum) → **OK as the designed action** (O-VIOL
handling inverted for the intended install: full battery,
never-touch, the ~5-minute window) → **post-install boot** →
**bound two-photo freshness verification** on the installed
mod (T-455 §2.4: photo A `0x8000`-family, photo B
`0x500`-family, live config a third value; lever-review the
*second*; readings pre-declared — second's sim = fix works,
first's = falsified, ghosting check on the patched draw) →
**genuine-stock `2.00.06` revert held open** (byte-identical
file, its own go scope, update path exclusivity closed in
T-459 as validated). Every step's failure mode and recovery
are named in those records; no step is invented here.

## 5. V5 — Readiness verdict — FLASH-READY on `1ae11809…`

On the exact signed hash, with the corrections below:

## 6. Corrections list

1. **Quote the readiness verdict only for `1ae11809…`.** Any
   byte change (including re-splice with a new signature)
   voids it; the review must be re-run on the new hash.
2. **Do not quote the boundary "cave holds" prose** (§2):
   cave-region flips bite (covered sum); site flips are
   inert. The load-bearing evidence is the executed verdict
   equality, not boundary inertness.
3. The go request must carry verbatim: the boot-loop headline
   (§3), the shared-screen scope up for the owner's explicit
   accept/reject (T-455 §2 — post-capture previews and
   `F4000035` transitions also reroute, benign/cosmetic-stale
   as assessed), and X125's checklist (image route: all four
   harness items N/A or closed — code in the builder's §9;
   verify none is resurrected by the session driver's
   live-slot use of the t443 delegate).
4. Two-photo readings must be the pre-declared T-455 §2.4
   table incl. the first's-sim falsifier and the ghosting
   check — not a post-hoc reading.

**Single best next step:** the merged sitting-2 plan
(T-443 key-swap + install + two-photo verification + stock
revert, with §6 corrections folded) → plan-critic → the
owner's Tier-3 go on the exact pins. No live work until then.
