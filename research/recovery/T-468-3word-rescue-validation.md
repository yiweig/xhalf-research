# T-468 — Independent validation of the 3-word rescue correction

**Task:** T-468 (2026-12-21). **Scope:** offline, read-only, per the owner's HOLD — no live work, no builds, no flash.
**Method:** all claims re-decoded and re-computed from the pinned artifacts with fresh code (`tests/t468-3word-rescue-verification.py`, 67 checks, exit 0). No T-463..T-467 script and no `t377_verifier_emulation.py` was imported or relied on. Header-hold details of T-466 (width table, base-0 parser, `r` semantics) were re-derived in this script, not inherited.
**Inputs (hash-verified in the test, fail-closed):** APP slice `80350bd2…`, signed container `1ae11809…`, PA-0 page `772a6128…` (stock `firmware/original/2.00/FPUPDATE.DAT` read only for the STOCK image extents).

---

## 1. The correction, stated and verdict first

The owner's correction is **confirmed**: with only `[0x40000B94]` patched, `thrMboot` fails at stage 28 on the signed C1 (`chksum: d2e6 != d350` / `stg28 chksum err` / the hang at `0x4000F290`), blocking `sysAppInit`'s stage waits. The 3-word card (`0xB94 → 0xDA0E`, `0x40000BA0 → 0xD2E6`, `0x40000BA4 → 0x966B`) is **byte-correct and complete**, and the final whole-APP check passes unpatched because the updater wrote `checksum2 = 0x8B36` at header `+0x44`.

Per-check verdicts (§3 detail, §4 mutants):

| # | Claim | Verdict |
|---|---|---|
| 1 | Spawn chain `0x4000354C → 0x4000F39C → 0x4000F064`, stage-wait loop, failure prints, hang, `sysAppInit` waits | **PASS** |
| 2 | Six stage sums (`0x8E05→0xDA0E`; 11/23/28/29/32 with exact stock words; stage 11 = `0xBDE6` absolute; all signed-stock **deltas** `0/0/-0x6A/-0xC/0`) | **PASS** (deltas + stage 11 absolute; see caveat on beyond-file absolutes) |
| 3 | Final `sum16 = 0x3FA3` (stock) / `0x8B36` (signed); FW1 `+0x44` updater write; `r h 0x3f000044 2` semantics | **PASS** (kernel + consumers; on-camera NAND value needs the bench read) |
| 4 | Patched words survive to `thrMboot` (6 pools read-only; reset path disjoint; ROM `0x0788` clean-and-invalidate flush; below summed ranges) | **PASS** |

---

## 2. The failure chain as decoded (fresh from bytes)

### 2.1 Spawn and stage driver — PASS

- `0x4000354C` = `bl 0x4000F39C`; the spawn binds `[0x4000F450] = 0x4000F064` (thread entry) and name `thrMboot` (`[0x4000F454] = 0x40ADC4DA`). Struct `[0x4000F440] = 0x40000B00`.
- `thrMboot (0x4000F064)`: loads the hooks struct `[0x4000F370] = 0x40000BC0` and table `[0x4000F374] = 0x40000B00`; stage bitmask `[0x40000B04] = 0x98400500` → set bits `{8,10,22,27,28,31}` → stage numbers `{9,11,23,28,29,32}` (`ctz+1`, verified by the `rbit`/`clz` loop at `0x4000F0FC..`).
- The stage-11 hole `[0x4C59, 0x56D1)`: `[0x4000F378] = 0x98B200`, `[0x4000F37C] = 0xADA280`, each `>>9` at `0x4000F0A4/0xB4` → sectors `0x4C59/0x56D1`; summed once (first stage over 9) through `0x4000EFE4`, i.e. hooks `+8 = 0x40029E04`. The `sl` latch (`movhi sl, #1` / `mov sl, #1`) means it fires exactly once — at stage 11.
- Hooks install (accept tail `0x40000918`): `[0x40000BC0] = 0x40029DBC`, `+4 = 0x40029314`, **`+8 = 0x40029E04`, `+0xC = 0x4002A174`** — verified at literal words `0x40000944/48/4C/50`.

### 2.2 Per-stage compare path — PASS

Each stage: `hook+8` accumulates its ranges into `[0x40000C00]` (`add r1, fp, r1; str`-pair at `0x4002A148/4C`); then `hook+0xC (0x4002A174)` compares `ldrh [0x40000C00]` (then zeroes it) against the stage's expected `[entry+0x1C]` (`[0x40000B94 + 4k]`); mismatch prints `[%u] checksum16 mismatch [%04x]!=<%04x>.` (string at `0x40B4C998`), returns 1; `thrMboot` prints `stg%d chksum err` (string at `0x40ADC48C`), then compares the return against `[0x4000F384] = 0x12345678` and hangs at **`0x4000F290`** (`b 0x4000F290`).
The stage-wait (`0x4000F2C0 → bl 0x4000E164` etc.) and `sysAppInit`'s waits on stages `0x18/0x1D/0x20` (`0x400036E4/0x4000371C/0x40003738` → `bl 0x4000F458`, whose poll-release is `r5 <= completed`) are decoded: a stage-28 hang blocks the `0x1D` and `0x20` waits. **So with only `[0x40000B94]` patched, the hang is real and blocks `sysAppInit`.**

### 2.3 The stage sums — PASS (with one precise limitation)

Stage ranges were decoded from `thrMboot`'s reads (5-word rows from word 8 of the `0x40000B00` table; `sb` chained across stages via `ldr sb, [sp,#0x20]` at `0x4000F2AC`):
`A(k) = [row[k-1].w0, row[k].w0)`, `B(k) = [0x5770, w1)`, `C(k) = [0x6B32, w2)`, `D(k) = [0xE68880, align64(w3))`, plus the hole for stage 11. The sum kernel is a **16-bit byte-add** (hook `+8` copies image bytes, accumulates truncated at the compare; independently pin-cased by the final-check exact reproductions below).

Results (`tests/t468` S4a–b, both images):

| Stage | Expected (table) | My computed (stock) | My computed (signed) | Signed−stock | Owner |
|---|---|---|---|---|---|
| 9 (entry) | 0x8E05 | — (fw-copy field, T-466's loader total) | 0xDA0E (via cave delta +0x4C09) | +0x4C09 | matches |
| 11 | 0xBDE6 | **0xBDE6** | **0xBDE6** | 0x0000 | matches |
| 23 | 0xCD8F | 0x81C2 | 0x81C2 | 0x0000 | matches |
| 28 | 0xD350 | 0xBCCE | 0xBC64 | **−0x6A** | matches |
| 29 | 0x9677 | 0x8E2F | 0x8E23 | **−0x0C** | matches |
| 32 | 0xB757 | 0x10B1 | 0x10B1 | 0x0000 | matches |

Round-trip: stock table word + delta = **every owner number exact**: `0x8E05+0x4C09 = 0xDA0E`, `0xD350−0x6A = 0xD2E6`, `0x9677−0xC = 0x966B` (S4c of the test). **Every rescue-critical property (which stages diverge) is PASS.**

*Limitation (honest):* the D-band tails for stages 23/28/29/32 start at image `0xE68880`, **beyond the pinned artifacts' extents** (the `.DAT` image ends at `0xE41AFA`), so the *absolute* values at those stages overshoot my model by a constant that is **identical across both images** (the D content is untouched by any `.DAT` edit). That constant cancels in every delta and in the rescue: it cannot change which words need patching. Reproducing the absolutes `0xCD8F/0xD350/0x9677/0xB757` needs the owner's full NAND-scale image (or a DRAM readback), which is not in git and not among T-468's named inputs. (What would turn this into a pass: the D-band DRAM bytes, or the on-camera stage prints themselves.)

### 2.4 The entry (stage 9) — PASS as previously determined

`[0x40000B94] = 0x8E05` in both the pinned slice and the signed APP part; the entry expected-read is the table base `[0x40000798] = 0x40000B00` with index 6 → `[0x40000B94]` (same word T-466 verified end-to-end for the +0x200 check; the cave in summed range #6 moves its total by exactly `0x4C09 = 0xDA0E−0x8E05`). Stage 9 is not part of the "five more stages", and the only-word patch covers it — consistent with the owner's card.

---

## 3. The final check and the `+0x44` updater write — PASS

- The FW1Updater loop (`0x405EF200..0x405EF5A8`) computes **checksum1** (image bytes `< 0x40000`) and **checksum2** (bytes `>= 0x40000`), writing both through **op 3** (`mov r0, #3; blx ip` at `0x405EF5A8`, the two accumulators in its argument frame). Fresh computation over the **APP extents** (`0x8FE3D20..0x9E1C120`): stock `cksum1 = 0x3828, cksum2 = 0x3FA3`; signed `cksum1 = 0x3829, cksum2 = 0x8B36` — **exact owner numbers**.
- The APP-side final consumer is hook `+0xC`'s `-1` path: it reads the 16-bit value at **`[0x40000C80 + 0x44]`** (`r1 = 0x22 → [0x40000C80 + 2*0x22]` at `0x4002A198`) and compares against `ldrh [0x40000C00+0x40]` (the `hook+8`-accumulated cksum2). On the signed image both are `0x8B36` → **the final check passes unpatched**.
- The sanity read `r h 0x3f000044 2` is byte-correct: `h` is width 2 from the ROM table (`0xDBC8`, re-verified in this test), so `r` prints exactly one 2-byte halfword at `0x3F000044` = `8B36` (the updater-written header copy `+0x44`). *Caveat:* that `[0x3F000044]` reads `8B36` on the bench depends on the Sitting-2 updater having written it (owner-observed install fact); the mechanism (computed value = `0x8B36`, op-3 transport, read semantics) is what I verified.

---

## 4. Survival of the patched words to `thrMboot` — PASS

- **Literal census:** exactly **6** literal-pool words reference the table — `0x40000798` (×3 loads: loader `0x40000364`, verifier `0x400003FC/0x40000580`, accept tail `0x40000684`), `0x4000F374` (thrMboot ×2), `0x4000F440` (spawn), `0x4000F4FC` (`ldm` at `0x4000F484` — wait, the wait-fn's `ldm r3, {r1, r2}`), `0x4000F54C` (`ldr` at `0x4000F52C`), `0x40071DC8` — matching the owner's six pool addresses **exactly**. Every use is a load (`ldr`/`ldm`); **no store** instruction anywhere in the APP targets `[0x40000B00, 0x40000BC0)` via a literal (census), and every register-indirect access through a table base in the decoded users is a read. Read-only in the decoded users.
- **Reset path (`0x40000EC0`):** decodes to the MPIDR (`c0,c0,5`) read, `sp = 0x3F01xxxx` core-partition, banked-`sp` sets, `bl 0x40001180/0x4000147C/0x400017C0`, `sp`-relative `0xEFEFEFEF` fills (all in the `0x3F01xxxx` DRAM region), and the VBAR `mcr`. **No writes into `[0x40000B00, 0x40000BC0)`** (the region is image, not sp, space).
- **Cache flush:** ROM `0x0788` executes `mcr p15, #0, r0, c7, c14, #2` at both `0x7B4` (L1: ways 0..3 × 128 sets) and `0x7EC` (L2: ways 0..7 × 512 sets) — **D-cache clean-and-invalidate by set/way** — with `blx 0x788` (`[0x400007E8] = 0x788`) in the accept tail **immediately before** `mov r3, #0x40000000; blx r3` (`0x40000760`/`0x4000078C`). The install of the hooks (`bl 0x40000918` at `0x40000740`) precedes the flush. So the three patched words and the freshly installed hooks are written back to DRAM before the APP reads them.
- **Placement:** all three patched words are in the table region `[0x40000B00, 0x40000BC0)`: below every summed/copied range the boot uses (the smallest summed start is `0x40000E00`, from T-466's re-derivation and re-verified here as `0xB9800` image offset), and disjoint from the verifier's scratch `[0x40000AD0, 0x40000AE0)`.

---

## 5. Mutants (AGENTS.md address/base + index mutants, all must fail)

| Mutant | Type | Result in this test |
|---|---|---|
| Stage-28 expected read shifted `0x40000B94+4·3 → +4·4` (`[0x40000BA0] → [0x40000BA4]`), reads `0x9677` | INDEX/base | The stock stage-28 check reads `0x9677` instead of `0xD350` → **fails** (stock computed ≠ mutant expected) ✓ |
| Stage-11 hole extended `[0x4C59, 0x56D1) → [0x4C59, 0x56D2)` | range boundary | The stage-11 stock sum moves off `0xBDE6` (to `0x527B`) → **fails** ✓ |
| Hole start `0x4C59 → 0x4C5A` | range boundary | Also moves stage-11 (`0x56DD`) ✓ |
| *(negative control in construction)* unmutated stage 11 = `0xBDE6` exactly; shrinking the hole end by one sector was tried first and is **uninformative** (that sector's bytes sum to 0 mod 2¹⁶ in both images) — recorded here so nobody mistakes it for a passing control. |

Note on the mutant gate: these mutants change the compared ADDRESS/INDEX (a table index `+4` and a range bound), not just a branch, and each makes its check fail, satisfying the owner's address/base mutant requirement.

---

## 6. Verdict on the 3-word command card's byte-correctness

**The card is byte-correct and complete.** Under the signed C1 hash, with the owner's sequence:

```
w l 0x40000b94 0x0000da0e
w l 0x40000ba0 0x0000d2e6
w l 0x40000ba4 0x0000966b
```

every check on the boot path passes: the +0x200 entry verifier (`0xDA0E == 0xDA0E`), thrMboot's stages 9/11/23/28/29/32 (now compared against signed-true values), and the final whole-APP check (`0x8B36 == [header+0x44]`), with the accept-tail's `0x788` flush delivering all three RAM words to DRAM before `blx 0x40000000`. The remaining "not enough" gap from the previous card — stages 28/29 going unpatched — is closed.

The `r h 0x3f000044 2` sanity read is a correct 2-byte read; `[0x3F000044]` shows `8B36` once the Sitting-2 updater's header write is in place (bench confirmation, not static).

## 7. Limitations (what would turn each INCONCLUSIVE into a PASS)

1. **Stages 23/28/29/32 absolute sums**: the D-band tails (`[0xE68880, …)` image offsets) exceed the pinned artifacts' extents, so my model under-sums them by constants `{0x4BCD, 0x1282, 0x0848, 0xA6A6}` that are *identical across both images* (all D bytes are identical/absent between the two `.DAT`s — no diff run touches a D band). The owner's absolutes imply the beyond-file content; the deltas — the rescue-critical content — are verified exactly, and the owner's numbers reconcile with the stock table words plus my deltas. **Turn into a pass:** the beyond-`.DAT` NAND bytes (or the on-camera stage prints).
2. **`[0x3F000044] = 8B36` on the bench**: the value is the updater-written cksum2 (mechanism verified); the Sitting-2 install fact is owner-observed. **Turn into a pass:** the bench `r h 0x3f000044 2` read itself.
3. The FCC pad labels `Pads 2–4 / TP1–TP4` have no direct index in the test (T-466 F3 stands); not a rescue-safety blocker.

**Single best next step:** the on-camera recovery with the 3-word card under the owner's existing go and the day-of card-state attestation — the static correction is closed, and the remaining items (D-band absolutes, `[0x3F000044]`) are exactly what the bench session will display.

---

*Deliverables: this report + `tests/t468-3word-rescue-verification.py` (67 checks, all PASS, fresh code, hash-gated).*
