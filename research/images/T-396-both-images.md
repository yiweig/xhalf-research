# T-396 (XHF-632) — both candidate update images under the owner's version space: the mod at 2.00.07 and the revert at 2.00.08

**Task:** T-396 (Linear `XHF-632`) · **Owner:** image-builder · **Date:** 2026-12-11
**Mode:** offline, Tier 1 build only. No flash, no card copy, no camera, no live round, no
execution of firmware. `firmware/original/` was opened read-only and re-hashed after the run;
both images were written only into the git-ignored `build/images/` tree. No Linear/Notion write.

**Builder:** `python3 scripts/images/t396_build_both.py` → exit 0 (both images, all checks).
**Self-test:** `python3 scripts/images/t396_build_both.py --self-test` → **17/17** (15 fail-closed
mutant gates + a clean-build control + a determinism control), exit 0.
**Determinism:** the full build was run twice; the two runs produced byte-identical images and the
same SHA-256s.

---

## 0. Verdict

| # | Deliverable | Verdict | Where |
|---|---|---|---|
| 1 | Stock 2.00 `FPUPDATE.DAT` round-trips byte-for-byte from its 11 parts (F117 proof, fresh **and** in-memory) | **PASS** — both report `3c1c6629…5d68` | §2 |
| 2 | **Mod image** = stock + the T-388 OFF→ON edit + the version bumps to 2.00.07 + the recomputed `0x1FC` | **PASS** — output `55528d6f…8bca`, 165,795,434 B | §3–§6 |
| 3 | **Revert image** = stock content + the version bumps to 2.00.08 + the recomputed `0x1FC` (no OFF→ON edit) | **PASS** — output `2e6e6d6c…f469`, 165,795,434 B | §3–§6 |
| 4 | Protected regions byte-identical (UPD, HDR1, HDR2, HDR3, trailer; header except `0x1FC`) | **PASS** — all six identical in both images | §5 |
| 5 | Diff maps are exactly the declared classes (5 classes / 7 bytes mod; 4 classes / 4 bytes revert) | **PASS** — no other changed byte | §6 |
| 6 | Version fields read back from the written files: FFSD_BRN parse and the CurrVer instruction words | **PASS** — 2.00.07 / 2.00.08, both fields, both images | §8 |
| 7 | Version-bump byte ranges lie outside the in-image verifier sum regions (`[0x40E37C00,0x40E38274)`, `[0x1F0,0x200)`) | **PASS** — guard fires; mutant gates 15–16 prove it bites | §3.3, §9 |
| 8 | Container additive sum recomputed and independently checked | **PASS** — `0x00000000` in both; `0x1FC` = `0x03B26173` (mod) / `0x03B263BA` (revert) | §7 |

**Artifacts**

| Artifact | Path | Size | SHA-256 |
|---|---|---:|---|
| Mod image (**git-ignored, not committed**) | `build/images/t396-auto-power-off-on-v207-candidate.dat` | 165,795,434 B | `55528d6ff1acd4625d14ba7a471b7430d3decd5f0dc74b17c661b23683e98bca` |
| Revert image (**git-ignored, not committed**) | `build/images/t396-revert-stock-v208-candidate.dat` | 165,795,434 B | `2e6e6d6cabd95537de7306659b840d2d162cc8e8ef95300f4c3347621499f469` |
| Manifest (committed, hashes/provenance only) | `research/images/t396-build-manifest.json` | — | see §9 |
| Builder (committed) | `scripts/images/t396_build_both.py` | — | `06475b5d35a9f393051b1cfa48a1c016702f5e652b3ad106488f2c8fc0555a8e` |

---

## 1. Inputs and provenance (verified in-run)

| Input | Size | SHA-256 | Check |
|---|---:|---|---|
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | size + `SHA256SUMS` line + recomputed digest, all equal; re-hashed after the run, unchanged |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (UPD) | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | recomputed, equals checkpoint 3 §6.3 pin |
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (APP) | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed, equals checkpoint 3 §6.3 pin; container P7 range byte-equal to this slice |

Tools: repo venv CPython 3.12.12, stdlib only for the builder (the independent cross-check used
the repo's Capstone 5.x via `scripts/analysis/xhalf.py`). VA convention `VA = 0x40000000 + APP
file offset` (PROVISIONAL repository mapping; no claim here depends on a physical address).
All ranges are end-exclusive.

---

## 2. The stock round-trip (standing rule) — PASS

Two independent proofs fired in the same run, before any modified image:

1. **Fresh F117 re-run.** The builder executes the committed `scripts/images/t339_roundtrip.py`
   as a subprocess; it exits 0 and prints
   `PASS rebuilt image build/images/T-339-stock-roundtrip-rebuild.dat sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`
   (script SHA-256 `b63c85329f7f9b9839ab280bfbe29d460e1477626fbe76d9b3ecd05c28d64826`).
2. **In-memory re-derivation.** The builder re-derives the 11 parts from the container bytes
   (header offsets, HDR1/HDR2/HDR3 structure, `firstburn`/zImage/SquashFS geometry), asserts they
   tile `[0, 165,795,434)` exactly, reassembles them, and asserts
   `SHA-256(reassembled) == 3c1c6629…5d68` (== stock). The APP part P7 hashes to the pinned APP
   slice (`80350bd2…d923`); the UPD part P1 hashes to the pinned UPD slice
   (`4bdcdb06…8976`). All 11 part hashes are in the manifest.

No modified image is emitted unless both pass (exit 1 on any mismatch; exit 2 on input drift).

---

## 3. The owner's version space and the three version sites

**Why a version bump is needed (basis: the validated T-392/T-393 finding).** The version-up
**install gate** `SetupMenuVersionUpCheck` (`0x40485F08`) parses the candidate container's
`FFSD_BRN` version (`NewVer`) and compares it numerically against the running APP's hard-coded
current version (`CurrVer`). **Only `NewVer` strictly greater than `CurrVer` passes**; equal or
older takes the `OlderVer` branch (`0x4048622C → 0x4048624C`) and both install callers skip the
flash worker. The offer display does no version comparison (the hand-check false-green).
Therefore the mod must be strictly newer than the running 2.00.06, and the revert strictly newer
than the installed mod (owner decision 2026-12-11: mod = 2.00.07, revert = 2.00.08).

### 3.1 The three version sites (stock values verified before editing)

| Site | What it is | Container range (changed byte) | APP file / VA | Stock → mod → revert |
|---|---|---|---|---|
| **V1** | The container's `FFSD_BRN` version revision digit — the field the menu gate parses; this **is** the APP's embedded `FFSD_BRN` (one copy) | `[0x08FE46C0,0x08FE46C1)` | `0x9A0` / `0x400009A0` | `0x36 '6'` → `0x37 '7'` → `0x38 '8'` |
| **V2** | APP hard-coded `CurrVer.rev` stored to the version struct / log argument: `mov r2,#6` (`0xE3A02006`) | `[0x09469DB4,0x09469DB5)` (byte 0 of the word) | `0x486094` / `0x40486094` | `0x06` → `0x07` → `0x08` |
| **V3** | APP hard-coded `CurrVer.rev` compared in the decision tree: `cmp r3,#6` (`0xE3530006`) | `[0x09469F48,0x09469F49)` (byte 0 of the word) | `0x486228` / `0x40486228` | `0x06` → `0x07` → `0x08` |

The unchanged neighbouring constants: `mov r3,#2` (major) at VA `0x40486090` and `mov r6,#0`
(minor) at VA `0x40486098`, plus the `ldrb` loads and all branch words of the tree.

**V1 location detail.** Header word `0x1C` = `0x08FE3D20` (the APP base). The parser reads
`0x1EFF` bytes and finds `FFSD_BRN:` at container `0x08FE46A4` (APP `+0x984`); the block is
`FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0`, with the version string at `0x08FE46B5`
(VA `0x40000995`). The parser's own nibble indices (`r4 = block + 0x10`) read the rev hi/lo at
`[r4+0xB]`/`[r4+0xC]` = container `0x08FE46BF`/`0x08FE46C0`. The builder asserts that this is the
**only** `FFSD_BRN:` occurrence in the parser window. The second occurrence in the APP
(`0x09BC4D76`) is the parser's search literal `"FFSD_BRN:\x00"` and is **unchanged** in both
images. Citations: T-392 §3.2/§6 (parser and block), T-393 §1 (independent parse).

**V2/V3 provenance.** T-392 §3.1 records `mov r3,#2 / mov r2,#6 / mov r6,#0` stored to
`[r4+3]/[r4+5]/[r4+4]`; T-392 §3.3 records the branch tree with `cmp r3,#6` at `0x40486228`.
T-393 §2 independently re-derived the words and used `0x40486228` as its **value mutant**
(`#6→#7`). The builder bumps both so the installed APP's stored/logged `CurrVer` and its compared
threshold stay consistent.

### 3.2 The version bytes in the container

Because the APP part is inside the container's additive-sum domain, each version byte and the
OFF→ON edit changes the sum; the `0x1FC` correction word compensates (§7). The four version bytes
are the only payload-byte changes beyond the T-388 edit.

### 3.3 The version sites vs the in-image verifier sum regions — PASS

The record (T-336/T-338; T-340 §5.0; T-388 §7) attributes an in-image sum to
`[0x40E37C00,0x40E38274)` (the `0x674`-byte bootstrap blob, APP file `[0xE37C00,0xE38274)`) and
`[0x1F0,0x200)` (the APP entry padding; file `[0x1F0,0x200)`), plus the `[0x10004054]` register.
The changed APP file ranges are:

| Changed APP range | Inside `[0xE37C00,0xE38274)`? | Inside `[0xE37C00,0xE38400)`? | Inside `[0x1F0,0x200)`? |
|---|---|---|---|
| `[0x9A0,0x9A1)` (V1) | no | no | no |
| `[0x486094,0x486095)` (V2) | no | no | no |
| `[0x486228,0x486229)` (V3) | no | no | no |
| `[0xBDCD74,0xBDCD76)` (edit, mod only) | no | no | no |

The builder **refuses to build** if any declared site intersects a sum region
(`check_sites_outside_summed`); self-test gates 15–16 inject a site into the blob and into the
padded entry and prove the refusal bites. The verifier residual (the runtime ROM/medium legs,
`0x4E34`/`0xB24`) is unchanged from T-388 §7 and must still be driven by the validator (§11).

---

## 4. The two builds

| | Mod image | Revert image |
|---|---|---|
| Stock content | yes | yes |
| OFF→ON edit `0x40BDCD74` (`1f 01`→`69 03`) | **yes** | **no** (stock behaviour) |
| V1 FFSD_BRN rev digit | `'7'` | `'8'` |
| V2 CurrVer struct imm | `7` | `8` |
| V3 CurrVer compare imm | `7` | `8` |
| `0x1FC` correction word | recomputed `0x03B26173` | recomputed `0x03B263BA` |
| Additive sum over `[0,0x09E1D16A)` | `0x00000000` | `0x00000000` |

The revert is the **stock behaviour** (no OFF→ON edit) with the version stamps; it is not
byte-identical to stock (4 bytes differ: `0x1FC` + the three version bytes).

---

## 5. Protected regions (never changed) and the sanctioned differences

Ranges are end-exclusive container offsets. Every row below was compared byte-for-byte against
stock and is identical in **both** images (builder `assert_protected`; independent re-check §6).

| Region | Why protected | Basis (citation) | Both images |
|---|---|---|---|
| **P0 `[0x000,0x1FC)` header (except the correction word)** | Control block: its fields select every stage's source and the checksum domain; `0x10` sets the additive-sum domain. | parser `0x400167B0`–`0x400167BC`; checksum `0x40018330`; T-339 §4 | **identical** |
| **P1 `[0x200,0xA2C00)` first stage (UPD)** | The updater that performs the update; byte-identical across 1.01/1.20/1.30/2.00; no held stage writes it. | container-map §7.3; T-119/T-122; AGENTS.md | **identical** |
| **P2 `[0xA2C00,0xA3C00)` HDR1** | Stage-control block (storage mode, read-back enable, FW2 flag, declared lengths, volume sizes). | parser `0x40016844`–`0x40016890`; T-339 §4 | **identical** |
| **P3 `[0xA3C00,0xA3D20)` HDR2** | The two XOR-0x7A records supply the source offset and length of the whole-volume writes. | parser `0x40016894`–`0x4001696C`; T-339 §4 | **identical** |
| **P8 `[0x9E1C120,0x9E1CA70)` HDR3** | Backup/reconciliation list; changes which device files are backed up and checked. | `[r4+0x264]` reads at `0x400186E0` and `0x40019E20`; T-339 §4 | **identical** |
| **P10 `[0x9E1D16A,0x9E1D66A)` trailer** | Destination UNKNOWN and outside the additive-sum domain ⇒ protected by rule. | T-339 §4; T-121 §2 | **identical** |

**Sanctioned differences (declared offsets only):**

1. **`0x1FC` correction word** (`[0x1FC,0x200)`): the owner's P0 exception (2026-12-07); the
   builder sets it so the additive sum is 0 and asserts the field value.
2. **The version field** (owner version-space decision, 2026-12-11): V1/V2/V3 at the exact
   offsets in §3.1, each recomputed and read back. **Wording note:** V1 is in APP part **P7**
   (FW1/APP), not in the `[0x000,0x200)` P0 header; V2/V3 are APP code. The P0 header's only
   difference remains the `0x1FC` word. Nothing else in P0 changes.

**The first stage (UPD) and the NAND reserved-block header are never touched.** UPD is copied
through byte-identically (P1 hash == the pinned UPD slice). The NAND reserved-block header is a
device-side structure the updater recomputes at flash time (op 3; T-339 §4.1); it is not a
container field.

---

## 6. Diff maps vs stock (actual; independently rechecked with `cmp -l`)

### Mod image — 7 changed bytes, 5 maximal runs

| `[start,end)` | Size | Stock | Candidate | Class |
|---|---:|---|---|---|
| `[0x000001FC,0x000001FE)` | 2 B | `c0 63` | `73 61` | recomputed container correction word (field `[0x1FC,0x200)`) |
| `[0x08FE46C0,0x08FE46C1)` | 1 B | `36` | `37` | V1 container FFSD_BRN revision digit (APP P7, VA `0x400009A0`) |
| `[0x09469DB4,0x09469DB5)` | 1 B | `06` | `07` | V2 CurrVer struct/rev immediate (VA `0x40486094`) |
| `[0x09469F48,0x09469F49)` | 1 B | `06` | `07` | V3 CurrVer compare immediate (VA `0x40486228`) |
| `[0x09BC0A94,0x09BC0A96)` | 2 B | `1f 01` | `69 03` | the T-388 AUTO POWER OFF ID edit (APP P7) |

### Revert image — 4 changed bytes, 4 maximal runs

| `[start,end)` | Size | Stock | Candidate | Class |
|---|---:|---|---|---|
| `[0x000001FC,0x000001FD)` | 1 B | `c0` | `ba` | recomputed container correction word (field `[0x1FC,0x200)`) |
| `[0x08FE46C0,0x08FE46C1)` | 1 B | `36` | `38` | V1 container FFSD_BRN revision digit (APP P7, VA `0x400009A0`) |
| `[0x09469DB4,0x09469DB5)` | 1 B | `06` | `08` | V2 CurrVer struct/rev immediate (VA `0x40486094`) |
| `[0x09469F48,0x09469F49)` | 1 B | `06` | `08` | V3 CurrVer compare immediate (VA `0x40486228`) |

`cmp -l` (1-based, octal), actual run:

* **mod:** positions `509,510` (offsets `0x1FC,0x1FD`), `150881985` (`0x8FE46C0`),
  `155622837` (`0x9469DB4`), `155623241` (`0x9469F48`), `163318421,163318422`
  (`0x9BC0A94,0x9BC0A95`) — exactly 7 positions.
* **revert:** positions `509` (`0x1FC`), `150881985` (`0x8FE46C0`), `155622837`
  (`0x9469DB4`), `155623241` (`0x9469F48`) — exactly 4 positions.

The builder's `assert_expected_diff` is stricter than a count: every run must be contained in
exactly one declared field, each field's stock/candidate slices must equal the pinned old/new
bytes, each required class must have at least one changed byte, and the total changed bytes must
match. The self-test proves it rejects an extra byte (gate 4), a missing edit (gate 13) and an
undeclared edit in the revert (gate 14).

---

## 7. Checksums

| Check | Mod | Revert |
|---|---|---|
| 32-bit additive sum over `[0x00000000, u32LE@0x10 = 0x09E1D16A)`, impl A (`struct`, 1 MiB) | **`0x00000000`** | **`0x00000000`** |
| Same, impl B (`array('I')`, 4 MiB) | **`0x00000000`** | **`0x00000000`** |
| Independent re-check on the written file | **`0x00000000`** | **`0x00000000`** |
| Stored correction word `0x1FC` | `0x03B26173` (stock `0x03B263C0`) | `0x03B263BA` (stock `0x03B263C0`) |
| Domain excludes the trailer | `[0x09E1D16A,0x09E1D66A)` = `0x500` B outside the sum; unchanged | same |

Deltas are exact:

* **mod:** the edit changes the LE word at `0x9BC0A94` by `0x0369 − 0x011F = 0x24A`; the three
  version bytes add `+1 +1 +1 = 3`; the correction word moves by `−0x24D`
  (`0x03B263C0 → 0x03B26173`), so the total stays 0.
* **revert:** the three version bytes add `+2 +2 +2 = 6`; the correction word moves by `−6`
  (`0x03B263C0 → 0x03B263BA`), so the total stays 0.

---

## 8. Version-field read-back and the gate matrix (actual, from the written files)

The builder re-opens each written image and re-parses both fields: the FFSD_BRN string **and** the
code's own nibble indices (`r4 = block + 0x10`), and decodes the CurrVer instruction words. The
independent cross-check re-decoded the same bytes with Capstone and evaluated the branch tree from
the actual instruction words; both agree.

| Image | FFSD_BRN string | FFSD parse (string / nibbles) | CurrVer struct word | CurrVer compare word | CurrVer decode | Gate on own version | Gate on next version |
|---|---|---|---|---|---|---|---|
| stock | `v2.0x00.0x06` | (2,0,6) / (2,0,6) | `0xE3A02006` (`mov r2,#6`) | `0xE3530006` (`cmp r3,#6`) | (2,0,6) | OlderVer | 2.00.07 OK |
| **mod** | `v2.0x00.0x07` | **(2,0,7) / (2,0,7)** | **`0xE3A02007`** | **`0xE3530007`** | **(2,0,7)** | OlderVer | 2.00.08 OK |
| **revert** | `v2.0x00.0x08` | **(2,0,8) / (2,0,8)** | **`0xE3A02008`** | **`0xE3530008`** | **(2,0,8)** | OlderVer | 2.00.09 OK |

**Cross-install matrix** (installed APP's gate × candidate container's parsed version), derived
from the actual image bytes:

| Installed APP → candidate | stock 2.00.06 | mod 2.00.07 | revert 2.00.08 |
|---|---|---|---|
| **stock 2.00.06** (CurrVer 6) | OlderVer (refused) | **OK** | **OK** |
| **mod 2.00.07** (CurrVer 7) | OlderVer | OlderVer (same-version refused) | **OK** |
| **revert 2.00.08** (CurrVer 8) | OlderVer | OlderVer | OlderVer (same-version refused) |

**Consequences for the flash plan (implications, not authorisation):** stock installs the mod
(7 > 6) **or** the revert (8 > 6) directly; the mod installs the revert (8 > 7); the version ladder
is one-way — once the revert (2.00.08) is installed, neither the mod (2.00.07) nor stock (2.00.06)
can be installed without a further version bump. Re-installing the same image is refused
(equal version), which also prevents an accidental double flash.

---

## 9. Self-test (actual run — 17/17)

| Gate | Expected | Observed |
|---|---|---|
| Stock SHA mutated | exit 2 before parsing | `StopInput: SHA256SUMS says … != pinned 0000…` |
| Mod edit site mutated away from `1f 01` | refuse | `CheckFail: edit site 0x9bc0a94 does not hold … 1f01` |
| Clean mod + revert builds | diff maps accept the declared sets | 5 runs / 7 bytes; 4 runs / 4 bytes |
| Extra byte change in volume A | reject | `diff run [0x100000,0x100001) lies in 0 declared classes` |
| UPD byte change (`0x210`) | reject | `protected region P1_updater_code_UPD differs` |
| Header byte change (`0x10`) | reject | `protected region P0_header_except_correction_word differs` |
| Stale `0x1FC` | reject | `sum non-zero` |
| Data-byte flip with stale sum | reject | `sum 0x1 != 0` |
| Part-tiling shift | reject | `gap/overlap at P4_volume_A` |
| FFSD rev digit not `'6'` | refuse | `stock FFSD version string mismatch` |
| CurrVer compare word not `0xE3530006` | refuse | `stock CurrVer compare word 0xe3530007 != 0xe3530006` |
| Wrong read-back version | refuse | `read-back version mismatch` |
| Mod without the OFF→ON edit | reject | `class 'the AUTO POWER OFF ID edit…': candidate bytes 1f01 != new 6903` |
| Revert carrying the OFF→ON edit | reject | `diff run [0x9bc0a94,0x9bc0a96) lies in 0 declared classes` |
| Version site inside the `0x674` blob | refuse | `STOP: … intersects the in-image verifier sum region bootstrap blob …` |
| Version site inside the entry padding | refuse | `STOP: … intersects … entry padding …` |
| Determinism | two in-memory builds per image byte-identical | PASS |

The mutations are in-memory only; the self-test writes no image.

---

## 10. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# full build + all checks (round-trip, edits, protected, diff, checksum, version read-back, manifest)
.venv/bin/python3 scripts/images/t396_build_both.py

# mutant gates only (no output image)
.venv/bin/python3 scripts/images/t396_build_both.py --self-test

# independent spot checks
shasum -a 256 build/images/t396-auto-power-off-on-v207-candidate.dat   # 55528d6f…8bca
shasum -a 256 build/images/t396-revert-stock-v208-candidate.dat        # 2e6e6d6c…f469
cmp -l firmware/original/2.00/FPUPDATE.DAT \
       build/images/t396-auto-power-off-on-v207-candidate.dat            # exactly 7 byte positions
cmp -l firmware/original/2.00/FPUPDATE.DAT \
       build/images/t396-revert-stock-v208-candidate.dat                 # exactly 4 byte positions
```

The builder is deterministic (no timestamps, no environment-dependent values) and writes only the
two `build/images/` images (git-ignored) and `research/images/t396-build-manifest.json`. It never
writes to a removable medium and never opens `firmware/original/` for writing (re-hashed after the
run: unchanged). The fresh T-339 re-run rewrites `build/images/T-339-stock-roundtrip-rebuild.dat`
(ignored) and `research/images/t339-parts-inventory.json`; the latter is byte-identical (no git
diff).

---

## 11. Handoff / what the validator should re-derive first

### Return to the lead

* **Mod image:** `build/images/t396-auto-power-off-on-v207-candidate.dat`, 165,795,434 B,
  SHA-256 `55528d6ff1acd4625d14ba7a471b7430d3decd5f0dc74b17c661b23683e98bca`.
* **Revert image:** `build/images/t396-revert-stock-v208-candidate.dat`, 165,795,434 B,
  SHA-256 `2e6e6d6cabd95537de7306659b840d2d162cc8e8ef95300f4c3347621499f469`.
* **Round-trip:** PASS — fresh `t339_roundtrip.py` re-run and in-memory 11-part reassembly both
  give `3c1c6629…5d68`.
* **Diff maps:** mod = `[0x1FC,0x1FE)`, `[0x8FE46C0,0x8FE46C1)`, `[0x9469DB4,0x9469DB5)`,
  `[0x9469F48,0x9469F49)`, `[0x9BC0A94,0x9BC0A96)` (7 bytes); revert =
  `[0x1FC,0x1FD)`, `[0x8FE46C0,0x8FE46C1)`, `[0x9469DB4,0x9469DB5)`, `[0x9469F48,0x9469F49)`
  (4 bytes). Nothing else differs.
* **Protected check:** UPD, HDR1, HDR2, HDR3, trailer, and header `[0,0x1FC)` all byte-identical
  in both images; the NAND reserved-block header is device-side and untouched.
* **Checksums:** additive sum `0x00000000` in both (two implementations + independent re-check);
  `0x1FC` = `0x03B26173` (mod) / `0x03B263BA` (revert).
* **Version bump ranges for the validator and the flash plan:**
  * V1 (container FFSD_BRN rev digit): container `[0x08FE46C0,0x08FE46C1)`, APP `0x9A0`,
    VA `0x400009A0`.
  * V2 (CurrVer struct/rev imm): container `[0x09469DB4,0x09469DB5)` (word
    `[0x09469DB4,0x09469DB8)`), APP `0x486094`, VA `0x40486094`.
  * V3 (CurrVer compare imm): container `[0x09469F48,0x09469F49)` (word
    `[0x09469F48,0x09469F4C)`), APP `0x486228`, VA `0x40486228`.
  * Edit (mod only): container `[0x09BC0A94,0x09BC0A96)`, APP `0xBDCD74`, VA `0x40BDCD74`.
  * `0x1FC` correction word: container `[0x1FC,0x200)`.

### Re-derive first (smallest independent checks)

1. `cmp -l` the two images against stock — expect exactly the 7 / 4 positions above.
2. Parse the `FFSD_BRN` block at container `0x08FE46A4` independently (string regex **and** the
   code's nibble indices `r4+2 / r4+6,7 / r4+0xB,0xC`) and confirm (2,0,7) / (2,0,8), and that the
   pinned block is the only `FFSD_BRN:` in the parser's `0x1EFF`-byte window.
3. Decode the two CurrVer words (`0x40486094`, `0x40486228`) and re-evaluate the branch tree on
   `(2,0,6)`, `(2,0,7)`, `(2,0,8)`, `(2,0,9)`; confirm the cross-install matrix in §8.
4. Recompute the 32-bit additive sum over `[0, u32@0x10)` and the `0x1FC` correction word.
5. Re-confirm the protected regions (byte compare) and that no changed byte lies in the in-image
   verifier sum regions.
6. **Executed-verifier re-review on both new hashes** (the issue's next step): drive the actual
   check at `0x40000338` over stock and each candidate with the captured NAND-header state, with
   a negative control inside `[0x40E37C00,0x40E38274)`, and confirm (a) the check bites and (b) each
   edit yields the same verdict as stock. The runtime ROM/medium legs (`0x4E34`/`0xB24`) remain
   unmodelled here; the T-391 ROM-leg bound applies with the completeness argument per the owner's
   dated decision.

### Deviations / notes

* **The brief's "version constant's VA (~0x40000984)"** is the FFSD_BRN block (the version the
  menu gate parses). The **compared** `CurrVer` operand is the hard-coded constant at VA
  `0x40486094` (stored/log arg) and `0x40486228` (the compare). Both fields were bumped, as the
  owner's decision requires; the exact ranges are above.
* **The version field is in APP part P7, not the P0 header.** The owner's exception wording
  ("the container's version field joins the 0x1FC correction word as the sanctioned P0
  difference") is applied as a declared sanctioned *difference* at the V1/V2/V3 offsets; the
  `[0x000,0x200)` P0 header still differs only in `0x1FC`.
* **The revert correction delta is −6, not −3:** the three version bytes are each `+2`
  (`'6'→'8'`, `6→8`, `6→8`); the mod's are `+1` each plus the `0x24A` edit, hence −`0x24D`.
* **The revert is the stock behaviour, not a byte-identical stock image** (4 bytes differ:
  `0x1FC` + the three version stamps). This is exactly the owner's "stock content at 2.00.08".
* **Not flash-ready by itself.** This is a Tier-1 build. Nothing may be copied to a card or
  flashed until the independent-validator flash-readiness report covers **these exact SHA-256s**
  and the executed-verifier re-review in the task brief. The on-camera visible effects (the OFF→ON
  cell showing "ON"; the version screens) are Tier-3 owner observations, not established here.
* **Physical destinations and the on-flash NAND header values remain UNKNOWN** (inherited;
  T-339 §7, checkpoint 3 §4). The first-stage load sum and the installed-image checksum are
  device-side and are not container fields.
