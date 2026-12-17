# T-461 (XHF-708) — the Tier-1 C1 mod image build on the T-402 two-file scheme

**Task:** T-461 (Linear `XHF-708`, team XHF) · **Owner:** image-builder · **Date:** 2026-12-17
**Mode:** offline, Tier-1 build only. **NOTHING DEPLOYED** — no card copy, no camera, no USB,
no live round, no flash, no signature produced, nothing in `firmware/` written.
`firmware/original/` was opened read-only and re-hashed after the run (unchanged); the image
and signed-data bytes were written only into the git-ignored `build/images/` tree. No
Linear/Notion write.

**Builder:** `.venv/bin/python3 scripts/images/t461_build_c1_mod.py` → exit 0
(image + signed-data + manifest + all checks).
**Self-test:** `.venv/bin/python3 scripts/images/t461_build_c1_mod.py --self-test` → **22
gates** (19 fail-closed mutants + clean-build control + determinism + the executed-verifier
control), exit 0.
**Determinism:** the full build was run twice; both runs produced byte-identical image,
signed-data and manifest (same SHA-256s).
**STOP POINT:** the build produces the unsigned mod image + the signed-data blob + the
owner's exact signing command, and stops there. Nothing signs, splices, verifies a signature,
deploys or flashes.

> **Post-signature update (2026-12-17) — SIGNED.** The owner signed with his private key;
> his 256 B `build/images/t461-V.bin` (SHA-256 `f5e446fd…f742`) was received and spliced at
> `[T, T+0x100)` (`scripts/images/t461_splice_signed.py`). **The signed C1 candidate is
> `build/images/t461-c1-lever-fix-signed.dat`, SHA-256 `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f`**
> — the exact hash the flash-readiness review and every go pin. See §13; the unsigned
> sections below stand unchanged as provenance.

---

## 0. Verdict

| # | Deliverable | Verdict | Where |
|---|---|---|---|
| 1 | Stock 2.00 `FPUPDATE.DAT` round-trips byte-for-byte from its 11 parts (F117 proof, fresh **and** in-memory) — run **first**, before any modified image | **PASS** — both `3c1c6629…5d68` | §2 |
| 2 | **Unsigned C1 mod image** = stock + the validated 216 B C1 blob + V1 `'6'→'7'` + V2/V3 `06→00` + the recomputed `0x1FC` | **PASS** — `59d66541…8db0`, 165,795,434 B | §3, §6 |
| 3 | The diff map is **EXACTLY 35 runs / 180 changed bytes**, each in one of 6 declared classes | **PASS** — no other changed byte (`cmp -l` agrees: 180 positions) | §6 |
| 4 | Protected regions byte-identical (UPD, HDR1, HDR2, HDR3, trailer; header below `0x1FC`); the header's only differing bytes are the sanctioned `0x1FC` 4-byte word; UPD + NAND reserved-block header untouched | **PASS** | §5 |
| 5 | Candidate's FFSD_BRN parses **(2,0,7)**; running-APP CurrVer decodes **(2,0,0)**; two-file cycle matrix on the actual bytes | **PASS** — words `0xE3A02000` / `0xE3530000`; four rows OK/refuse | §8 |
| 6 | APP backdoor verifier sums recomputed over the built image (container additive sum; executed loop sum; 0x674 blob sum; entry pad; first-stage 16-bit load sum recorded) | **PASS** — container sum `0`; loop sum `0xDEFAF5` stock==cand; blob sum `0x2B64F` stock==cand | §7 |
| 7 | Executed verifier `0x40000338` emulated over the built APP — identical on every image-driven leg vs stock; in-range flipped-byte control diverges and bites (T-402 pattern @ `21504b3`) | **PASS** — stock==mod (verdict/log/visited); in-loop flip `r7 0xDEFAF5→0xDEFBA2`; blob/cave/site flips hold | §7 |
| 8 | Failure X125 harness checklist carried and dispositioned (prearm descriptor; live-slot RO; I-cache invalidation; unpinned imports; plus the primary CodeSentry defect) | **PASS** — all N/A or closed on the image route | §9 |
| 9 | **STOP at the owner's signing command** — the unsigned image + the signed-data blob + the exact `openssl` line; the splice, signed hash, flash-readiness, validation, sitting-2 plan and Tier-3 go all await his signature | **PASS** | §10 |
| 10 | **SIGNED candidate (post-signature splice)** — the owner's 256 B `V` spliced at `[T,T+0x100)`; two-directional verify (owner key OK; throwaway wrong key refused; torn V refused); post-splice verifier/readback re-check | **PASS** — signed `1ae11809…782f` | §10, §13 |

**Artifacts**

| Artifact | Path | Size | SHA-256 |
|---|---|---:|---|
| **Unsigned C1 mod candidate** (git-ignored, not committed) | `build/images/t461-c1-lever-fix-candidate.dat` | 165,795,434 B | `59d66541a6966a6be20fae6f5e460dd019836db2fc43f6b96994cd3b5b558db0` |
| **SIGNED C1 candidate** (git-ignored, not committed) | `build/images/t461-c1-lever-fix-signed.dat` | 165,795,434 B | `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f` |
| **Owner signature V** (git-ignored, not committed) | `build/images/t461-V.bin` | 256 B | `f5e446fdd316c0e5c384a381bba3593508a147e127b0a8b0c16e1da9326af742` |
| **Signed-data blob** (git-ignored, not committed) | `build/images/t461-signed-data.bin` | 165,795,178 B | `1a787cb8b8bdcbf0fa138b8117b757421e354aa28eaaac92cb6743bd9670c5de` |
| Build manifest (committed, hashes/provenance only) | `research/images/t461-build-manifest.json` | — | `5d5219578b8804589d9e7a4ce481c0ec624c95ddae10b409ac9ad08b34f1318f` |
| Signed manifest (committed, hashes/provenance only) | `research/images/t461-signed-manifest.json` | — | `0fae61cdb9e26ab2ef0dbccd207dbced12c239251b0f53d91fb1c339dd38edab` |
| Builder (committed) | `scripts/images/t461_build_c1_mod.py` | — | `483641674abca1ad21b0b8973be8785ed7f18c5c003411bc457e1aff2fd0e36a` |
| Splicer (committed) | `scripts/images/t461_splice_signed.py` | — | `bd5af441e4c9e5d3f4f7e0068b0058c1f7acbb6cb162d36f9b0cd3748d208fbc` |

**The revert is not a build.** Under the owner's two-file scheme (T-402 Rev 4) the true
rollback is the **genuine stock file itself**: `firmware/original/2.00/FPUPDATE.DAT`,
165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`.

---

## 1. Inputs and provenance (pinned and re-verified in-run)

| Input | Size | SHA-256 | Check |
|---|---:|---|---|
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | size + `SHA256SUMS` line + recomputed digest, all equal; re-hashed after the run, unchanged |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (UPD) | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | recomputed, equals checkpoint 3 §6.3 pin; equals container P1 |
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (APP) | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed, equals checkpoint 3 §6.3 pin; container P7 byte-equal to the slice (stock) |
| `scripts/images/t396_build_both.py` (T-396 machinery) | — | `06475b5d35a9f393051b1cfa48a1c016702f5e652b3ad106488f2c8fc0555a8e` | pinned in the builder and re-verified at load; mismatch = STOP |
| `scripts/patches/t455_c1_emulation.py` (the C1 blob's single byte source) | — | `f18d4e22dc2d92161d9ce8cfccd452e7652f127d51742f1034b531afbfe7f158` | pinned and re-verified at load |
| `scripts/images/t339_roundtrip.py` (F117 script) | — | `b63c85329f7f9b9839ab280bfbe29d460e1477626fbe76d9b3ecd05c28d64826` | pinned and re-verified before the fresh re-run |
| `tests/t377_verifier_emulation.py` (executed-verifier harness) | — | `6254cfb4f95e3bb70b1a325b96a4bfa856e67bc8d50130d998f158c780f97836` | pinned and re-verified at load |
| `scripts/analysis/xhalf.py` (shared analysis module) | — | `aace83714471dea11c6872cfe0b6923eeb512ef1557758f53ba9eaa3f957d885` | pinned and re-verified at load |

**The C1 blob (never retyped):** re-derived in-run from the pinned T-455 emulation
(`assemble_patch_fixups()`, called twice and compared) as the site word + 53 cave words:
**216 B, SHA-256 `981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591`**
(== the T-457 manifest `patch_blob`); site word `0xEA30A2C0` (`b 0x40E38274`); cave BL word
47 `→ 0x405621D4` (PB_DrawFilmSimuFilter); cave B word 52 `→ 0x402093CC` (stock tail).
Cave SHA-256 `fc8a51b8729b31d0add2abbac8994c81befd4a9a5d1fce72ca6e7c9ca8f1cc90`.

Tools: repo venv CPython; the builder is stdlib + the pinned harnesses (capstone via
`t377_verifier_emulation.py`). VA convention `VA = 0x40000000 + APP file offset` (PROVISIONAL
repository mapping; no claim here depends on a physical address). All ranges end-exclusive.

**Carried inputs (references read, not re-executed):** the owner's directive (XHF-652
comments, 2026-12-17: retire the RAM-test route, go straight to the flashed Sitting-2 path);
the gating closure T-459 @ `105e24d` and its independent validation T-460 @ `5d83111`
(update-menu exclusivity CLOSED); the signed-off C1 design `research/patches/T-455-c1-design.md`
@ `d9b91c0` (T-456 validation `research/validation/T-455.md`); the T-402 flash plan Rev 4
(`research/plans/2026-12-13-t402-flash-plan-rev4.md`); the T-402 flash-readiness
(`research/validation/T-402-flash-readiness.md` @ `21504b3`); Failure X125 (`XHF-705`);
T-119/T-122 (the official update path: the 32-bit additive container sum; backup →
Firmware1 → Firmware2 with no rollback).

---

## 2. The F117 stock round-trip — PASS (run first, before any modified image)

Two independent proofs fired in the same run, before `build_image()` was called:

1. **In-memory re-derivation.** The builder decomposes the stock container into its 11 parts
   (P0 header, P1 UPD, P2 HDR1, P3 HDR2, P4 volume A, P5 volume B, P6 Linux raw image, P7
   APP, P8 HDR3, P9 DRAMPAR3V, P10 trailer), asserts they tile `[0, 165,795,434)` exactly,
   reassembles them, and asserts `SHA-256(reassembled) == 3c1c6629…5d68` (== stock). All 11
   part hashes are in the manifest. P1's hash equals the pinned UPD slice
   (`4bdcdb06…8976`); P7's hash equals the pinned APP slice (`80350bd2…d923`).
2. **Fresh F117 subprocess re-run.** The builder re-runs the committed
   `scripts/images/t339_roundtrip.py` (pinned `b63c8532…4826`); it exits 0 and prints
   `PASS rebuilt image build/images/T-339-stock-roundtrip-rebuild.dat
   sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`.

---

## 3. The C1 mod image — change set

### 3.1 The two-file version scheme (owner, 2026-12-13; T-402 Rev 4)

The install gate `SetupMenuVersionUpCheck` (`0x40485F08`) parses the candidate container's
`FFSD_BRN` version (`NewVer`) and compares it numerically against the running APP's
hard-coded current version (`CurrVer`). Only `NewVer` strictly greater than `CurrVer` passes
(T-392/T-393; T-395 readers census: no held consumer compares the two copies; T-460 closed
the update-menu exclusivity for the C1 site/cave).

* the **candidate container** says **2.00.07** → installs over the running stock 2.00.06 (`7 > 6`);
* the **running APP** says **2.00.00** → the genuine stock 2.00.06 installs over the mod
  (`6 > 0`; the true byte-identical rollback);
* the mod re-installs over itself (`7 > 0`; reflash possible).

### 3.2 The change set (stock values verified before editing)

| Class | What it is | Container range (changed bytes in the diff) | Stock → candidate | Citation |
|---|---|---|---|---|
| **C1 site** | the FSIM-preview tail trampoline at VA `0x4020F76C` (`b 0x402093CC`) → `b 0x40E38274` | `[0x091F348C,0x091F3490)`; changed `[0x091F348C,0x091F348F)` (3 B; top byte `0xEA` matches) | `0xEAFFE716` → **`0xEA30A2C0`** | T-455 §1.1; T-456 V1; T-457 manifest blob [0,4) |
| **C1 cave** | 53-word / 212 B cave at VA `0x40E38274` (screen-0x2050 + PB + `0x886==5` gate → marker `0x29` → `BL PB_DrawFilmSimuFilter`, stock fallback on every refusal) | `[0x09E1BF94,0x09E1C068)`; 170 of 212 bytes differ (30 runs) | 212 zero bytes → blob [4,216) | T-455 §1.1/§1.2; T-456; T-457 manifest blob [4,216) |
| **V1** | the candidate container's `FFSD_BRN` revision digit (APP P7, VA `0x400009A0`) | `[0x08FE46C0,0x08FE46C1)` | `0x36 '6'` → `0x37 '7'` | T-392 §3.2/§6; T-393 §1; T-395 §2 |
| **V2** | APP running `CurrVer.rev` stored to the version struct/log argument (VA `0x40486094`) | `[0x09469DB4,0x09469DB5)` (word `0x09469DB4..B8`) | `0xE3A02006` (`mov r2,#6`) → **`0xE3A02000`** (`mov r2,#0`) | T-392 §3.1; T-393 §1; T-395 §2 |
| **V3** | APP running `CurrVer.rev` compared in the decision tree (VA `0x40486228`) | `[0x09469F48,0x09469F49)` (word `0x09469F48..4C`) | `0xE3530006` (`cmp r3,#6`) → **`0xE3530000`** (`cmp r3,#0`) | T-392 §3.3; T-393 §2; T-395 §2 |
| **C** | the container correction word | `[0x1FC,0x200)` (4 B) | `0x03B263C0` → **`0x02989A2CB`** (`c0 63 b2 03` → `cb a2 89 29`) | owner P0 exception 2026-12-07 |

The unchanged neighbouring constants: `mov r3,#2` at `0x40486090` (`0xE3A03002`) and
`mov r6,#0` at `0x40486098` (`0xE3A06000`); the `FFSD_BRN:` parser window has a single
occurrence at `0x08FE46A4`; V1/V2/V3 go to **`00`**, not `07`.

**The blob is declared as the full 216 B class** (site 4 B + cave 212 B); within it 173 bytes
differ from stock (site 3/4; cave 170/212). The 43 unchanged bytes inside the class are the
site's top byte `0xEA` and 42 zero bytes in the cave's immediate/encoding words.

---

## 4. Verifier-region boundary check (exact, derived from the image bytes)

The builder refuses any declared APP-file site intersecting the exact verifier regions:

| Region (APP file offsets) | VA | Source citation | Intersects a changed site? |
|---|---|---|---|
| bootstrp blob copy/sum source `[0x00E37C00, 0x00E38274)` | `[0x40E37C00,0x40E38274)` | T-336 §3.4; T-267; T-340 §5.0; T-388 §7 | **no** — cave starts exactly at `0xE38274` |
| entry padding `[0x000001F0, 0x00000200)` | `[0x400001F0,0x40000200)` | T-336 §2; T-340 §5.0 | **no** — all zero, unchanged |
| executed byte-sum loop `[0x00020000, 0x00040000)` | `[0x40020000,0x40040000)` | T-377 §1.2; T-396 §2; T-402 §2 | **no** — V1 `0x9A0`, V2 `0x486094`, V3 `0x486228`, site `0x20F76C`, cave `0xE38274..0xE38348` are all outside |

**The bootstrap copy geometry is derived from the image's own pool words**, not prose:
`0x400007AC = 0x3F000000` (dest base), `0x400007A4 = 0x3F000674` (dest end), `0x400007D0 =
0x40E37C00` (source) → copy length **`0x674`** B, source `[0x40E37C00, 0x40E38274)`
(0x400005F4..0x4000061C loop, T-336 §3.4 / T-267 / T-291).

**A note on the T-396 `APP_VERIFIER_SUMMED` conservative widening.** Its second entry spans
`[0xE37C00, 0xE38400)` (the whole 0x800 tail) while its own note calls it "the 0x674-byte
copy source". The actual copy is 0x674 B ending at `0x40E38274`; the remaining 396 B
`[0x40E38274,0x40E38400)` is the stock-zero pad where the T-455 design places the cave
(validated T-456; carried through T-459/T-460; 212 B cave + 184 B pad remains). This build
therefore checks the exact ranges above and asserts the cave lies in that pad and is
disjoint from the 0x674-byte copy source (self-test gates 17–19 inject a site into the blob,
shift the cave into the copy source, and put a site in the loop — all refused).

---

## 5. Protected regions (never changed) and the sanctioned exception

Ranges are end-exclusive container offsets. Every row was compared byte-for-byte against
stock and is identical in the candidate (`assert_protected`); the independent spot check
agreed.

| Region | Why protected | Basis (citation) | Candidate |
|---|---|---|---|
| **P0 `[0x000,0x1FC)` header** | Control block: its fields select every stage's source and the checksum domain; `0x10` sets the additive-sum domain. | parser `0x400167B0`–`0x400167BC`; checksum `0x40018330`; T-339 §4 | **identical** |
| **P1 `[0x200,0xA2C00)` first stage (UPD)** | The updater that performs the update; byte-identical across 1.01/1.20/1.30/2.00; no held stage writes it; P1 hash = pinned UPD slice `4bdcdb06…8976`. | container-map §7.3; T-119/T-122; AGENTS.md | **identical** |
| **P2 `[0xA2C00,0xA3C00)` HDR1** | Stage-control block (storage mode, read-back enable, FW2 flag, declared lengths, volume sizes). | parser `0x40016844`–`0x40016890`; T-339 §4 | **identical** |
| **P3 `[0xA3C00,0xA3D20)` HDR2** | The two XOR-0x7A records supply the source offset and length of the whole-volume writes. | parser `0x40016894`–`0x4001696C`; T-339 §4 | **identical** |
| **P8 `[0x9E1C120,0x9E1CA70)` HDR3** | Backup/reconciliation list; changes which device files are backed up and checked. | `[r4+0x264]` reads at `0x400186E0` and `0x40019E20`; T-339 §4 | **identical** |
| **P10 `[0x9E1D16A,0x9E1D66A)` trailer** | Destination UNKNOWN and outside the additive-sum domain ⇒ protected by rule. | T-339 §4; T-121 §2 | **identical** |

**The sanctioned P0 exception (owner, 2026-12-07).** The header `[0x000,0x200)` must be
byte-identical to stock **except** the 4-byte correction word at `0x1FC`. The builder
asserts **both** parts:

* **(a)** the only differing header bytes are `0x1FC,0x1FD,0x1FE,0x1FF`, all inside the
  sanctioned 4-byte word (`changed_header_bytes = [0x1fc, 0x1fd, 0x1fe, 0x1ff]`,
  `all_inside_0x1fc_word = true`); and
* **(b)** `u32LE(0x1FC) = 0x02989A2CB` and the recomputed additive sum over `[0, 0x09E1D16A)`
  is exactly `0`, under both implementations.

**The first stage (UPD) and the NAND reserved-block header are never touched.** UPD is
copied through byte-identically (P1 identical and equal to the pinned UPD slice). No
container region is a destination of a first-stage or NAND-header write in the held
evidence: the updater reads its sources from the container parts (P6 raw Linux image, P7
Firmware1/APP, HDR2's volume records, HDR3's backup list, DRAMPAR3V) and writes device-side
destinations in the backup → Firmware1 → Firmware2 order with no rollback (T-119/T-122);
the NAND reserved-block header is a device-side structure the updater recomputes at flash
time (op 3; T-339 §4.1) — not a container field, and treated as immutable by the rule.

---

## 6. The byte-diff manifest (actual; `cmp -l` agrees: exactly 180 positions)

**Exactly 180 changed bytes in 35 maximal runs.** The builder fails closed on any other
count (`len(diffs) == 35`, sum of sizes == 180) and `assert_expected_diff` requires every
run to be contained in exactly one declared class whose stock/new slices equal the pinned
bytes (6 classes: correction word; V1; V2; V3; C1 site; C1 cave).

| `[start,end)` | Size | Stock | Candidate | Class |
|---|---:|---|---|---|
| `[0x000001fc,0x00000200)` | 4 B | `c0 63 b2 03` | `cb a2 89 29` | correction word (C) |
| `[0x08fe46c0,0x08fe46c1)` | 1 B | `36` | `37` | V1 FFSD rev digit |
| `[0x091f348c,0x091f348f)` | 3 B | `16 e7 ff` | `c0 a2 30` | C1 site word (blob [0,4)) |
| `[0x09469db4,0x09469db5)` | 1 B | `06` | `00` | V2 CurrVer struct immediate |
| `[0x09469f48,0x09469f49)` | 1 B | `06` | `00` | V3 CurrVer compare immediate |
| `[0x09e1bf94,0x09e1bf9d)` | 9 B | `00 00 00 00 00 00 00 00 00` | `07 40 2d e9 50 09 05 e3 e6` | C1 cave (blob [4,216)) |
| `[0x09e1bf9e,0x09e1bfad)` | 15 B | `00 ×15` | `44 e3 08 20 01 e3 b2 10 90 e1 50 c0 02 e3 0c` | C1 cave |
| `[0x09e1bfae,0x09e1bfb1)` | 3 B | `00 00 00` | `51 e1 2a` | C1 cave |
| `[0x09e1bfb3,0x09e1bfb9)` | 6 B | `00 ×6` | `1a 14 05 0f e3 e0` | C1 cave |
| `[0x09e1bfba,0x09e1bfbc)` | 2 B | `00 00` | `44 e3` | C1 cave |
| `[0x09e1bfbd,0x09e1bfc5)` | 8 B | `00 ×8` | `10 90 e5 86 18 d1 e5 05` | C1 cave |
| `[0x09e1bfc6,0x09e1bfc9)` | 3 B | `00 00 00` | `51 e3 24` | C1 cave |
| `[0x09e1bfcb,0x09e1bfcd)` | 2 B | `00 00` | `1a 08` | C1 cave |
| `[0x09e1bfce,0x09e1bfd0)` | 2 B | `00 00` | `90 e5` | C1 cave |
| `[0x09e1bfd2,0x09e1bfd5)` | 3 B | `00 00 00` | `50 e3 21` | C1 cave |
| `[0x09e1bfd7,0x09e1bfd8)` | 1 B | `00` | `0a` | C1 cave |
| `[0x09e1bfd9,0x09e1bfe2)` | 9 B | `00 ×9` | `10 a0 e1 21 1a a0 e1 13 c4` | C1 cave |
| `[0x09e1bfe3,0x09e1bfe5)` | 2 B | `00 00` | `e3 0c` | C1 cave |
| `[0x09e1bfe6,0x09e1bfe9)` | 3 B | `00 00 00` | `51 e1 1c` | C1 cave |
| `[0x09e1bfeb,0x09e1bff0)` | 5 B | `00 ×5` | `1a b6 10 d0 e1` | C1 cave |
| `[0x09e1bff1,0x09e1bff5)` | 4 B | `00 ×4` | `c0 08 e3 0c` | C1 cave |
| `[0x09e1bff6,0x09e1bff9)` | 3 B | `00 00 00` | `51 e1 0d` | C1 cave |
| `[0x09e1bffb,0x09e1c001)` | 6 B | `00 ×6` | `0a 31 0e 51 e3 0b` | C1 cave |
| `[0x09e1c003,0x09e1c009)` | 6 B | `00 ×6` | `0a 05 0c 51 e3 09` | C1 cave |
| `[0x09e1c00b,0x09e1c00e)` | 3 B | `00 00 00` | `0a 01 c5` | C1 cave |
| `[0x09e1c00f,0x09e1c011)` | 2 B | `00 00` | `e3 0c` | C1 cave |
| `[0x09e1c012,0x09e1c015)` | 3 B | `00 00 00` | `51 e1 06` | C1 cave |
| `[0x09e1c017,0x09e1c01d)` | 6 B | `00 ×6` | `0a 01 c0 8c e2 0c` | C1 cave |
| `[0x09e1c01e,0x09e1c021)` | 3 B | `00 00 00` | `51 e1 03` | C1 cave |
| `[0x09e1c023,0x09e1c029)` | 6 B | `00 ×6` | `0a 01 c0 8c e2 0c` | C1 cave |
| `[0x09e1c02a,0x09e1c02c)` | 2 B | `00 00` | `51 e1` | C1 cave |
| `[0x09e1c02f,0x09e1c031)` | 2 B | `00 00` | `0a 0a` | C1 cave |
| `[0x09e1c033,0x09e1c038)` | 5 B | `00 ×5` | `ea 6a df 4d e2` | C1 cave |
| `[0x09e1c039,0x09e1c049)` | 16 B | `00 ×16` | `10 a0 e3 c0 10 cd e5 29 10 a0 e3 a0 11 cd e5 …` | C1 cave |
| `[0x09e1c04a,0x09e1c068)` | 30 B | `00 ×30` | `a0 e3 0d 10 a0 e1 a7 a7 dc eb 6a df 8d e2 07 …` | C1 cave |

Class totals: correction word 4 B / 1 run; V1 1 B / 1 run; V2 1 B / 1 run; V3 1 B / 1 run;
C1 site 3 B / 1 run; C1 cave 170 B / 30 runs — **180 B / 35 runs**.

No other changed byte exists: the UPD, HDR1, HDR2, HDR3, the trailer, the volumes, the Linux
raw image and the DRAMPAR3V block are byte-identical to stock. `cmp -l` against stock
reports exactly 180 positions.

---

## 7. Checksums and the backdoor verifier

### 7.1 Container checksum

| Check | Result |
|---|---|
| 32-bit additive sum over `[0x00000000, u32LE@0x10 = 0x09E1D16A)`, impl A (`struct`, 1 MiB) | **`0x00000000`** |
| Same, impl B (`array('I')`, 4 MiB) | **`0x00000000`** |
| Independent re-check on the written file (separate spot check, 4-byte word scan) | **`0x00000000`** |
| Stored correction word `0x1FC` | **`0x02989A2CB`** (stock `0x03B263C0`) |
| Domain excludes the trailer | `[0x09E1D16A,0x09E1D66A)` = `0x500` B outside the sum; unchanged |

Delta arithmetic: the sum of the LE u32 deltas of all changed words outside `0x1FC` is
`+0xDA28C0F5`; the correction word moves by `0x02989A2CB − 0x03B263C0 = 0x25D73F0B` (mod
2³²) → net `0`. (The changed words: V1 word `0x08FE46C0`, the C1 site word `0x091F348C`, V2
word `0x09469DB4`, V3 word `0x09469F48`, and the 53 aligned cave words
`0x09E1BF94..0x09E1C068`.)

### 7.2 The APP backdoor verifier recomputed over the built image

| Sum | Range | Stock | Candidate | Note |
|---|---|---|---|---|
| **Executed verifier direct byte-sum loop** | APP file `[0x20000,0x40000)` (VA `[0x40020000,0x40040000)`) | `0xDEFAF5` | **`0xDEFAF5`** (identical) | `0x40000488` loop (`ldrb/add`), confirmed by emulation; every changed byte lies outside the range |
| **Bootstrap blob 0x674 sum8** | APP file `[0xE37C00,0xE38274)` | `0x0002B64F` | **`0x0002B64F`** (identical) | the copy/sum source; cave starts at `0xE38274` (outside) |
| **Entry padding** | APP file `[0x1F0,0x200)` | all zero | **all zero** | unchanged |
| **First-stage load sum16** (whole loaded APP) | APP image (size `0xE38400`) | `0x77CB` | **`0xC35F`** | the `:DEF_FW2` arm `0x4000FAE0..FAFC` computes `sum16([loaded image], size)` vs the device op-4 sub-code `0xE/0xF` expected value (T-308 §Q2; checkpoint 3 §3.5). Device-side, updater-maintained (op 3 at flash time; T-339 §4.1): **not a container field**, so no container byte is recomputed for it; the file/card arm skips this sum. |
| **Container additive sum** | `[0, 0x09E1D16A)` | `0` | **`0`** | §7.1 |

No image-side verifier field is recomputed; the only recomputed container field is `0x1FC`.

### 7.3 The executed verifier `0x40000338` emulated over the built APP (T-402 pattern @ `21504b3`)

Harness: `tests/t377_verifier_emulation.py` (pinned `6254cfb4…`; xhalf `aace8371…`) executes
the APP slice's own A32 instructions at `0x40000338` with the captured NAND-header state
(`[0x10004054]` bit1=0; `+0x0C=0x40000`, `+0x14=0x31B`, `+0x1C=0xE38400` → `AD8=0x200`),
over the stock APP and the built APP (all C1 + V1/V2/V3 bytes in place).

| Image | Verdict | ROM-entry log | Visited |
|---|---|---|---|
| stock APP | `TRAP: blx to ROM/outside 0x00004E34 @0x40000900 (unemulated leg)` | `rom-entry r7=0xDEFAF5` | 123 |
| **mod APP (built)** | **identical** (same verdict, same log, same visited set) | `rom-entry r7=0xDEFAF5` | 123 |
| **negative control: flip at VA `0x40030000`** (inside the loop range) | fires | **`rom-entry r7=0xDEFBA2`** — diverges and bites | 123 |
| control: flip at VA `0x40E37C10` (inside the 0x674 blob) | holds | `rom-entry r7=0xDEFAF5` | 123 |
| control: flip at VA `0x40E38274` (cave) | holds | `rom-entry r7=0xDEFAF5` | 123 |
| control: flip at VA `0x4020F76C` (site) | holds | `rom-entry r7=0xDEFAF5` | 123 |

**Stock == mod on every image-driven leg**, including the executed summed leg
(`r7 = 0xDEFAF5`); the in-range flipped-byte control diverges (`→ 0xDEFBA2`), proving the
harness differentiates content; the blob/cave/site flips are outside the executed loop
(boundary documented). The **ROM-leg bound** stands as the owner-accepted residual
(T-391/T-399/T-401; T-402 flash-readiness §2): the final accept uses ROM services reading
device flash; the executed image-driven legs are identical and the in-range control bites.

---

## 8. Version readback and the two-file cycle matrix (actual bytes of the written image)

The builder re-opens the written image and re-parses both fields: the FFSD_BRN string
**and** the code's own nibble indices (`r4 = block + 0x10`), and decodes the CurrVer
instruction words; the independent spot check agreed with the raw bytes.

| Image | FFSD_BRN string | FFSD parse (string / nibbles) | CurrVer struct word | CurrVer compare word | Running CurrVer decode |
|---|---|---|---|---|---|
| stock | `v2.0x00.0x06` | (2,0,6) / (2,0,6) | `0xE3A02006` (`mov r2,#6`) | `0xE3530006` (`cmp r3,#6`) | (2,0,6) |
| **candidate** | `v2.0x00.0x07` | **(2,0,7) / (2,0,7)** | **`0xE3A02000`** | **`0xE3530000`** | **(2,0,0)** |

The read-back fails closed unless the candidate FFSD parses (2,0,7) **and** the APP words
decode (2,0,0) with the exact words above; self-test gate 14 proves the retired V2/V3 = 07
scheme is rejected.

### 8.1 The cycle matrix (four rows, evaluated from the actual instruction words/FFSD bytes)

| Running APP | Candidate | Decision | Meaning |
|---|---|---|---|
| stock (CurrVer 2.00.06) | stock 2.00.06 | **OlderVer** | equal → refuse (the live-observed case) |
| stock (CurrVer 2.00.06) | mod 2.00.07 | **OK** | 2.00.07 > 2.00.06 → install the C1 mod |
| mod (CurrVer 2.00.00) | stock 2.00.06 | **OK** | 2.00.06 > 2.00.00 → install the genuine stock (**true rollback**) |
| mod (CurrVer 2.00.00) | mod 2.00.07 | **OK** | 2.00.07 > 2.00.00 → reinstall the mod (reflash) |

The mod's own gate also refuses a hypothetical equal 2.00.00 candidate (OlderVer).

---

## 9. Failure X125 harness checklist — carried and dispositioned

Failure X125 (`XHF-705`) retired the RAM-test route and listed the blind spots the image
route must not resurrect. None applies to the flashed-image route; each is stated:

| # | X125 item | Disposition on the image route (T-461) |
|---|---|---|
| 0 | **Primary defect — the C1 site `0x4020F76C` lies inside CodeSentry Region 0 `[0x40001820, 0x40D5EFD0)`** (F119/T-371 live `w=0x7FFF`; a CPU0 RAM write there would trip CodeSentry and wedge) | **N/A** — no CPU0 RAM write to guarded RAM. Per F119/T-364 the bootloader copies the flashed APP image **before** CodeSentry is programmed and the APP boots with cold caches; the C1 bytes are part of the loaded image (the cave `0x40E38274` was already outside Region 0). |
| 1 | **Prearm descriptor class** (`t457_session_driver.py:243`: `desc_of(pa)` where `desc_of(slot_va)` was required; read payload refused `0xE0` on the first round) | **N/A** — the image route has no driver, no pre-arm descriptor table and no live payload rounds. The builder pins the exact stock container bytes at the site/cave/version offsets and refuses on any mismatch (self-test gates 2–5). |
| 2 | **Live-slot RO question** (`live_slot_invariant` always False: `D443.live_slot_invariant` → `l1_word_for` required the Linux-RO descriptor `0x1D406` while the APP sections `0x40E`/`0x402` are RW `0x15406` → guaranteed `PATCH_LIVE_SLOT_FAIL`) | **N/A** — no L1 descriptor/live-slot logic and no runtime remap in the image route; the APP bytes are written in the container image and loaded/relocated by the bootloader. |
| 3 | **Missing ARMv7 I-cache invalidation** (`t457_patch.s:149-155`: data-only `DCCIMVAC` + DSB/ISB; no `ICIMVAU` `c7,c5,1` / `ICIALLU` `c7,c5,0`; stale Harvard L1 I-cache on patched RAM code) | **N/A** — the flashed image is copied by the bootloader before the APP executes and boots with cold caches (F119/T-364); no live code is modified, so no runtime I-cache maintenance is needed. |
| 4 | **Unpinned wrapper imports** (`t457_live_wrapper.py:36-41`: `t443_session_driver.py`, `t437_session_driver.py`, `t455_c1_emulation.py` unpinned) | **CLOSED by construction** in this builder — every imported module is SHA-256 pinned and re-verified at load: T-396 machinery `06475b5d…`, T-455 emulation `f18d4e22…`, T-339 round-trip `b63c8532…`, t377 harness `6254cfb4…`, xhalf `aace8371…`; any drift exits 2 before building. |

---

## 10. THE STOP POINT — SIGNED — the owner's V.bin received and spliced; the signed hash pinned

**STATUS: SIGNED — the owner's V.bin received and spliced; the signed hash pinned.** The
owner ran the signing command offline (his private key, never committed):

```sh
openssl dgst -sha256 -sign owner_priv.pem -out build/images/t461-V.bin build/images/t461-signed-data.bin
# assert 256 B
```

producing `build/images/t461-V.bin`, 256 B, SHA-256
`f5e446fdd316c0e5c384a381bba3593508a147e127b0a8b0c16e1da9326af742`. The lead verified it
against `owner_pub.pem` (`14a06c83…b608`): **Verified OK**. The staged splice
(`scripts/images/t461_splice_signed.py`, pinned to the unsigned artifacts) then inserted V
at `[T, T+0x100)` (`T = 0x09E1D16A`) into `build/images/t461-c1-lever-fix-candidate.dat`
(`59d66541…8db0`) → **the SIGNED C1 candidate
`build/images/t461-c1-lever-fix-signed.dat`, 165,795,434 B, SHA-256
`1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f`**. Full evidence in
§13 and `research/images/t461-signed-manifest.json`.

For the record, the build-stage STOP point was: the build emits the **unsigned** mod image +
its **signed-data blob** and stops. The signed-data form is the validated §6.2 / F122 form:
`[0, T) ‖ [T+0x100, T+0x500)` with `T = 0x09E1D16A` (from the trailer header word at
`size−0x400+0x34`; `data_off = 0`, `sig_off = T`, `sig_len = 0x100`, hash/crypto `(1,1)`,
`size − T = 0x500`) — 165,795,178 B, SHA-256
`1a787cb8b8bdcbf0fa138b8117b757421e354aa28eaaac92cb6743bd9670c5de`. The unsigned image
carries the stock trailer V unchanged at `[T, T+0x100)`. `owner_priv.pem` is the owner's,
offline, never committed; `build/images/t461-V.bin` is deliberately distinct from the
sealed T-433 root `V.bin`.

**What awaits now (OUT of the splice task; not started here):** the independent-validator
flash-readiness review on the exact **signed** hash `1ae11809…782f`; the independent
validation; the merged Sitting-2 plan (the T-443 key-swap + install + the bound two-photo
freshness verification + the genuine-stock revert; the boot-loop risk headline; the
shared-screen scope as the owner's accept/reject); the plan-critic; the fresh Tier-3 go on
the exact signed pins. **NOTHING IS DEPLOYED: no card copy, no camera, no live work.**

---

## 11. Self-test and reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# full build + all checks (round-trip → edits → protected → diff → sums → executed verifier → read-backs → matrix → manifest)
.venv/bin/python3 scripts/images/t461_build_c1_mod.py

# mutant gates + clean control + determinism + executed-verifier control (no output image)
.venv/bin/python3 scripts/images/t461_build_c1_mod.py --self-test

# independent spot checks
shasum -a 256 build/images/t461-c1-lever-fix-candidate.dat   # 59d66541…8db0
shasum -a 256 build/images/t461-signed-data.bin              # 1a787cb8…c5de
cmp -l firmware/original/2.00/FPUPDATE.DAT \
       build/images/t461-c1-lever-fix-candidate.dat          # exactly 180 byte positions
```

Self-test gates (22, all PASS): stock SHA drift; C1 site stock word mismatch; stock cave
non-zero; FFSD digit mismatch; CurrVer compare word mismatch; blob SHA drift (one mutated
byte); clean-build control (35 runs / 180 B, protected, blob read-back, FFSD (2,0,7),
CurrVer (2,0,0), gate matrix); extra changed byte; UPD byte change; header byte change
(outside `0x1FC`); stale `0x1FC`; stale sum after data flip; wrong candidate version ('8');
retired V2/V3 = 07 scheme; C1 cave patch missing; built site word reverted; site inside the
0x674 blob; cave overlapping the 0x674 copy source; site inside the executed loop range;
part tiling gap; determinism; executed verifier stock==mod with the in-range control
biting. Mutations are in-memory only; the self-test writes no image.

The builder is deterministic (no timestamps, no environment-dependent values) and writes
only `build/images/t461-c1-lever-fix-candidate.dat` and `build/images/t461-signed-data.bin`
(git-ignored) and `research/images/t461-build-manifest.json` (committed, hashes/provenance
only; SHA `5d521957…318f`). It never writes to a removable medium and never opens
`firmware/original/` for writing (re-hashed after the run: unchanged). The fresh T-339
re-run rewrites `build/images/T-339-stock-roundtrip-rebuild.dat` (ignored) and
`research/images/t339-parts-inventory.json` (byte-identical; no repo diff).

---

## 12. Handoff / what the validator should re-derive first

### Return to the lead

* **Unsigned C1 mod candidate:** `build/images/t461-c1-lever-fix-candidate.dat`,
  165,795,434 B, **SHA-256 `59d66541a6966a6be20fae6f5e460dd019836db2fc43f6b96994cd3b5b558db0`**.
* **Signed-data blob:** `build/images/t461-signed-data.bin`, 165,795,178 B,
  **SHA-256 `1a787cb8b8bdcbf0fa138b8117b757421e354aa28eaaac92cb6743bd9670c5de`**
  (`T = 0x09E1D16A`; `[0,T) ‖ [T+0x100,T+0x500)`).
* **The owner's signing command:**
  `openssl dgst -sha256 -sign owner_priv.pem -out build/images/t461-V.bin build/images/t461-signed-data.bin`
  (assert 256 B). **SIGNED:** he ran it; the splice and the signed candidate are in §13
  (`build/images/t461-c1-lever-fix-signed.dat`, SHA-256 `1ae11809…782f`); the
  flash-readiness review on that exact signed hash is next.
* **Round-trip:** PASS — fresh `t339_roundtrip.py` re-run and in-memory 11-part reassembly
  both give `3c1c6629…5d68`.
* **Diff map:** **35 runs / 180 changed bytes**: `[0x1FC,0x200)` (4 B); `[0x8FE46C0,0x8FE46C1)`
  (1 B); `[0x91F348C,0x91F348F)` (3 B, C1 site word 4-byte class); `[0x9469DB4,0x9469DB5)`
  (1 B); `[0x9469F48,0x9469F49)` (1 B); 30 cave runs inside `[0x9E1BF94,0x9E1C068)` (170 B).
  Nothing else differs (`cmp -l`: 180 positions).
* **Protected check:** UPD, HDR1, HDR2, HDR3, trailer and header `[0,0x1FC)` byte-identical;
  the header's only differing bytes are the sanctioned `0x1FC` word (`0x1FC..0x1FF`),
  value `0x02989A2CB`; NAND reserved-block header device-side and untouched.
* **Checksums / verifier:** additive sum `0` (two impls + independent); loop sum
  `0xDEFAF5` stock==mod; blob sum `0x2B64F` stock==mod; entry pad zero; first-stage sum16
  `0x77CB`→`0xC35F` (device-side, updater-maintained); executed verifier stock==mod with
  the in-range flip diverging (`0xDEFAF5→0xDEFBA2`) and blob/cave/site flips holding.
* **Version read-backs / matrix:** candidate FFSD **(2,0,7)** (string + nibbles agree);
  running CurrVer **(2,0,0)** (words `0xE3A02000`/`0xE3530000`); stock×stock refuse;
  stock×mod install; mod×stock install (true rollback); mod×mod install (reflash).
* **X125 checklist:** all four harness items N/A or closed (§9); the primary CodeSentry
  contradiction N/A on the flashed-image route.
* **Not flash-ready.** This is a Tier-1 build. Nothing may be copied to a card or flashed
  until the owner signs, the splice produces the signed hash, and an independent-validator
  flash-readiness report covers **that exact signed SHA-256**.

### Re-derive first (smallest independent checks)

1. `cmp -l` the image against stock — expect exactly the 180 positions in the manifest
   (35 runs); confirm the `[0x91F348C,0x91F348F)` site word and the 30 cave runs inside
   `[0x9E1BF94,0x9E1C068)`.
2. Independently re-derive the 216 B blob from the pinned T-455 emulation
   (`f18d4e22…`); confirm SHA `981bc750…1591`, site word `0xEA30A2C0`, and that the built
   container's site+cave bytes equal it (the 184 B pad after the cave zero).
3. Parse the `FFSD_BRN` block at container `0x08FE46A4` independently (string regex and the
   code's nibble indices) → (2,0,7); decode the two CurrVer words (`0x40486094`,
   `0x40486228`) → `0xE3A02000` / `0xE3530000`; re-evaluate the four matrix rows.
4. Recompute the 32-bit additive sum over `[0, u32@0x10)` and the `0x1FC` correction word
   (`0x02989A2CB`); recheck the protected regions and the P0 exception (both parts).
5. Re-derive the verifier regions: the copy pool words (`0x400007A4/AC/D0`) give a 0x674 B
   copy ending at `0x40E38274` (the cave start); confirm every changed byte lies outside
   the blob, entry padding and the loop range `[0x20000,0x40000)`.
6. **Re-drive the executed verifier** (independent harness) over the built APP with the
   captured header state: stock == mod on every image-driven leg; in-loop flip diverges and
   bites; blob/cave/site flips hold.
7. Recompute the signed-data blob independently from the written image (`[0,T) ‖
   [T+0x100,T+0x500)`, `T=0x09E1D16A`) and confirm SHA `1a787cb8…c5de`; confirm the stock V
   is still in the unsigned image's trailer and the trailer is untouched.

### Deviations / notes

* **The T-396 `APP_VERIFIER_SUMMED` conservative window.** As in §4: the C1 cave sits in
  the 396 B stock-zero pad after the 0x674 B bootstrap blob; the builder checks the exact
  ranges derived from the image's copy pool words and records why the T-396 0x800-tail
  widening is not the actual copy.
* **V2/V3 → `00`, not `07`.** The two-file scheme's point: candidate 2.00.07, running APP
  2.00.00, genuine stock as the true byte-identical revert. Self-test gate 14 rejects the
  retired `07` scheme.
* **The first-stage 16-bit load sum changes** (`0x77CB → 0xC35F`) because the APP bytes
  change; it is not a container field — the updater recomputes it into the NAND
  reserved-block header at flash time (op 3; T-339 §4.1), and the file/card arm skips the
  sum (T-308 §Q2).
* **No signature, no splice, no deployed artifact.** Bytes stay out of git; the candidate
  name cannot be deployed by accident and the output lives only under `build/images/`.
* **Physical destinations and the on-flash NAND header values remain UNKNOWN** (inherited;
  T-339 §7, checkpoint 3 §4).

---

## 13. The signed candidate — the owner's V.bin received and spliced (2026-12-17)

**STATUS: SIGNED — the owner's V.bin received and spliced; the signed hash pinned.**
The unsigned artifacts stay untouched as provenance; nothing else changed, nothing
deployed, no card copy, no camera, no live work.

**Splicer:** `scripts/images/t461_splice_signed.py` (deterministic, SHA-pinned; SHA-256
`bd5af441e4c9e5d3f4f7e0068b0058c1f7acbb6cb162d36f9b0cd3748d208fbc`; self-test PASS —
wrong V pin, change outside the V slot, and the wrong-key / throwaway-signature / torn-V
negative controls all bite). Repro: `.venv/bin/python3 scripts/images/t461_splice_signed.py`
(and `--self-test`). The splice was run twice: byte-identical signed candidate and manifest
(the random throwaway key's hash is deliberately not recorded).

| Item | Value |
|---|---|
| **SIGNED C1 candidate** (git-ignored) | `build/images/t461-c1-lever-fix-signed.dat`, 165,795,434 B, **SHA-256 `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f`** |
| Owner signature V (git-ignored) | `build/images/t461-V.bin`, 256 B, `f5e446fdd316c0e5c384a381bba3593508a147e127b0a8b0c16e1da9326af742` |
| Unsigned candidate (provenance, unchanged) | `build/images/t461-c1-lever-fix-candidate.dat`, `59d66541a6966a6be20fae6f5e460dd019836db2fc43f6b96994cd3b5b558db0` |
| Signed-data blob (unchanged) | `build/images/t461-signed-data.bin`, 165,795,178 B, `1a787cb8b8bdcbf0fa138b8117b757421e354aa28eaaac92cb6743bd9670c5de` |
| Owner public key (pin `14a06c83…b608`) | `owner_pub.pem` |
| Signed manifest (committed, hashes only) | `research/images/t461-signed-manifest.json`, SHA-256 `0fae61cdb9e26ab2ef0dbccd207dbced12c239251b0f53d91fb1c339dd38edab` |

### 13.1 The splice — exact

`[T, T+0x100) ← V` with `T = 0x09E1D16A` (container offsets `[0x09E1D16A, 0x09E1D26A)`).

- Full-file diff vs the **unsigned** image: **exactly 256 changed bytes in one run
  `[0x09E1D16A, 0x09E1D26A)`** (`cmp -l`: 256 positions); `[0, T)` and `[T+0x100, SIZE)`
  byte-identical to unsigned; `signed[T:T+0x100] == V`.
- Diff vs **stock**: 36 runs / 436 changed bytes = the 35 build runs (180 B) + the V slot
  run (256 B); the trailer header `[T+0x100, T+0x500)` is byte-identical to stock.
- `signed_data` recomputed from the signed image (excluding the V slot) equals the
  signed-data blob (`1a787cb8…c5de`).

### 13.2 Two-directional verify — PASS

| Direction | Command | Result |
|---|---|---|
| **(a) positive — owner's key** | `openssl dgst -sha256 -verify owner_pub.pem -signature build/images/t461-V.bin build/images/t461-signed-data.bin` | **rc 0, `Verified OK`** |
| **(b) negative — WRONG key** | throwaway RSA-2048 keypair generated temp-only (never persisted); `openssl dgst -sha256 -verify <throwaway_pub.pem> -signature build/images/t461-V.bin build/images/t461-signed-data.bin` | **rc 1, `Verification Failure`** (refused) |
| negative — throwaway-key signature vs owner key | sign the blob with the throwaway private key; verify against `owner_pub.pem` | **refused** |
| negative — torn V (temp copy, byte 10 XOR 1) | verify against `owner_pub.pem` | **rc 1, `Verification Failure`** |

The wrong-key refusal proves the signature is genuinely the owner's key's and not vacuously
valid.

### 13.3 Post-splice integrity re-check — PASS

- **Executed verifier `0x40000338`** (pinned t377 harness) over the **signed** APP with the
  captured NAND-header state: **stock == unsigned == signed** (same verdict, same log
  `rom-entry r7=0xDEFAF5`, same visited set, 123 instructions); the in-range flipped-byte
  control on the signed APP (`VA 0x40030000`) **diverges and bites** (`r7 → 0xDEFBA2`); the
  blob/cave/site flips hold. The V slot lies in the trailer, outside the APP part P7 and
  outside the verifier's sum regions; the signed APP part is byte-identical to the unsigned
  APP part.
- **Protected regions:** P0 header `[0,0x1FC)`, UPD, HDR1, HDR2, HDR3 byte-identical to
  stock; the header's only differing bytes remain the sanctioned `0x1FC` word
  (`0x02989A2CB`); the trailer differs from stock **only** within the V slot
  `[T,T+0x100)` and the trailer header `[T+0x100,T+0x500)` is byte-identical to stock.
- **Checksums:** additive sum over `[0,T)` = **0** (both impls; V is outside the sum
  domain); `0x1FC = 0x02989A2CB`.
- **Readbacks unchanged:** candidate FFSD **(2,0,7)** (`v2.0x00.0x07`); running CurrVer
  **(2,0,0)** (words `0xE3A02000`/`0xE3530000`); C1 site word `0xEA30A2C0`; C1 cave blob
  `981bc750…1591`; 184 B pad tail zero. Gate matrix unchanged: stock×stock refuse;
  stock×signed install; signed×stock install (true rollback); signed×signed install
  (reflash).

### 13.4 Handoff

* **SIGNED candidate:** `build/images/t461-c1-lever-fix-signed.dat`,
  165,795,434 B, **SHA-256 `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f`**
  — the exact hash the flash-readiness review and every go pin.
* **Single best next step:** the independent-validator **flash-readiness review on this
  exact signed hash** (`1ae11809…782f`), then the independent validation, the merged
  Sitting-2 plan, the plan-critic, and the fresh Tier-3 go on the exact signed pins.
  **NOTHING IS DEPLOYED.**

*Offline, Tier-1 build only. The lead owns canonical grades and the Linear record.*
