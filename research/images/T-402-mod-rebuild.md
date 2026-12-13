# T-402 (XHF-638) — the mod rebuild under the owner's NEW version scheme (2026-12-13)

**Task:** T-402 (Linear `XHF-638`) · **Owner:** image-builder · **Date:** 2026-12-13
**Mode:** offline, Tier-1 build only. No flash, no card copy, no camera, no live round, no
execution of firmware. `firmware/original/` was opened read-only and re-hashed after the run;
the image was written only into the git-ignored `build/images/` tree. No Linear/Notion write.

**Builder:** `python3 scripts/images/t402_build_mod.py` → exit 0 (image + all checks).
**Machinery:** the proven T-396 builder `scripts/images/t396_build_both.py`, imported by
pinned SHA-256 (`06475b5d…5a8e`) and re-verified in-run; only the scheme parameters differ.
**Self-test:** `python3 scripts/images/t402_build_mod.py --self-test` → **17/17** (15 fail-closed
mutant gates + a clean-build control + a determinism control), exit 0.
**Determinism:** the full build was run twice; the two runs produced a byte-identical image
(and a byte-identical manifest) with the same SHA-256.

---

## 0. Verdict

| # | Deliverable | Verdict | Where |
|---|---|---|---|
| 1 | Stock 2.00 `FPUPDATE.DAT` round-trips byte-for-byte from its 11 parts (F117 proof, fresh **and** in-memory) | **PASS** — both report `3c1c6629…5d68` | §2 |
| 2 | **The mod image** = stock + V1 `'6'→'7'`, V2/V3 `06→00`, the OFF→ON edit, the recomputed `0x1FC` | **PASS** — output `a6a2b62c…9557`, 165,795,434 B | §3–§6 |
| 3 | The diff map is **EXACTLY 7 bytes / 5 runs**, each in a declared class | **PASS** — no other changed byte | §5 |
| 4 | Protected regions byte-identical (UPD, HDR1, HDR2, HDR3, trailer; header below `0x1FC`); the header's only differing bytes are the sanctioned `0x1FC` word | **PASS** | §4 |
| 5 | The candidate's FFSD_BRN parse reads **(2,0,7)**; the running-APP instruction words decode with immediate **0** (CurrVer 2.00.00) | **PASS** — string + nibble parse agree; words `0xE3A02000` / `0xE3530000` | §7 |
| 6 | The gate matrix on the actual bytes (equal→refuse, stock→mod install, mod→stock install, mod→mod install) | **PASS** — all four rows | §7.2 |
| 7 | Container additive sum recomputed and independently checked | **PASS** — `0x00000000` (two implementations + an independent re-check); `0x1FC = 0x03B26181` | §6 |
| 8 | The version sites lie outside the in-image verifier sum regions; mutant gates 15–16 prove the refusal bites | **PASS** | §3.3, §8 |

**Artifacts**

| Artifact | Path | Size | SHA-256 |
|---|---|---:|---|
| **Mod candidate image** (**git-ignored, not committed**) | `build/images/t402-auto-power-off-on-candidate.dat` | 165,795,434 B | `a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557` |
| Manifest (committed, hashes/provenance only) | `research/images/t402-build-manifest.json` | — | `d6aa9ddb3f65e85b24ae752e593717e85a541691c7c4079029fa9fbd78fc17a7` |
| Builder (committed) | `scripts/images/t402_build_mod.py` | — | `3380a704f0205d103798bcb838e50e67d75e3b718417132ae30ef95147cda11d` |

**The revert is not a build.** Under the owner's new scheme the true rollback is the **genuine
stock file itself**: `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256
`3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`. No revert image was built.

---

## 1. Inputs and provenance (verified in-run)

| Input | Size | SHA-256 | Check |
|---|---:|---|---|
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | size + `SHA256SUMS` line + recomputed digest, all equal; re-hashed after the run, unchanged |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (UPD) | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | recomputed, equals checkpoint 3 §6.3 pin |
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (APP) | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed, equals checkpoint 3 §6.3 pin; container P7 range byte-equal to this slice |
| `scripts/images/t396_build_both.py` (machinery) | — | `06475b5d35a9f393051b1cfa48a1c016702f5e652b3ad106488f2c8fc0555a8e` | pinned in the builder and re-verified at load; mismatch = STOP |

Tools: repo venv CPython 3.12.12; the builder is stdlib-only. VA convention `VA = 0x40000000 +
APP file offset` (PROVISIONAL repository mapping; no claim here depends on a physical address).
All ranges are end-exclusive.

**Owner corrections carried in (2026-12-13):** the **new version scheme** (this task's brief):
the candidate is 2.00.07, the running APP is 2.00.00. The prior T-396 scheme (mod 2.00.07 with
CurrVer 2.00.07, revert 2.00.08) is **superseded**, not an alternative.

---

## 2. The stock round-trip (standing rule) — PASS

Two independent proofs fired in the same run, before any modified image:

1. **Fresh F117 re-run.** The builder executes the committed `scripts/images/t339_roundtrip.py`
   (`b63c8532…4826`) as a subprocess; it exits 0 and prints
   `PASS rebuilt image build/images/T-339-stock-roundtrip-rebuild.dat sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`.
2. **In-memory re-derivation.** The builder re-derives the 11 parts from the container bytes
   (header offsets, HDR1/HDR2/HDR3 structure, `firstburn`/zImage/SquashFS geometry), asserts they
   tile `[0, 165,795,434)` exactly, reassembles them, and asserts
   `SHA-256(reassembled) == 3c1c6629…5d68` (== stock). The APP part P7 hashes to the pinned APP
   slice (`80350bd2…d923`); the UPD part P1 hashes to the pinned UPD slice
   (`4bdcdb06…8976`). All 11 part hashes are in the manifest.

No modified image is emitted unless both pass (exit 1 on any mismatch; exit 2 on input drift).

---

## 3. The owner's new version scheme and the change set

### 3.1 Why this scheme (basis: T-392/T-393/T-395)

The version-up **install gate** `SetupMenuVersionUpCheck` (`0x40485F08`) parses the candidate
container's `FFSD_BRN` version (`NewVer`) and compares it numerically against the running APP's
hard-coded current version (`CurrVer`). **Only `NewVer` strictly greater than `CurrVer` passes**;
equal or older takes the `OlderVer` branch (`0x4048622C → 0x4048624C`) and both install callers
skip the flash worker (T-392; T-393, 41/41).

The owner's new scheme (2026-12-13) makes the numbers deliberately asymmetric:

* the **candidate container** says **2.00.07** (so it installs over the running stock 2.00.06:
  `7 > 6`);
* the **running APP** says **2.00.00** (so the genuine stock 2.00.06 installs over the mod:
  `6 > 0`) — a **true byte-identical rollback**;
* the mod re-installs over itself (`7 > 0`), so a reflash is possible too.

**Why the inconsistency is safe:** the candidate version and the running APP's `CurrVer` are two
different copies, and **no held consumer compares them**. The T-395 readers census (129/0 checks,
CONFIRMED bounded) found the install gate to be the only version comparison in the held APP; the
other copies (version-up creator, Bluetooth `DscFwVersion`, the `0x400DE164/16C/174` getters,
`COLDDATA.BIN`) are report-only and are not touched by V1/V2/V3. The version-up screen shows only
major/minor (`2.00`, unchanged); the offer line reads the **candidate file** and will show
`Update to FW Ver.2.0007`; the BT handshake still reports `2.0006` (its own immediates).

### 3.2 The change set (stock values verified before editing)

| Site | What it is | Container range (changed byte) | Stock → candidate | Citation |
|---|---|---|---|---|
| **V1** | the candidate container's `FFSD_BRN` revision digit (the field the gate parses; this **is** the APP's embedded `FFSD_BRN`, one copy) | `[0x08FE46C0,0x08FE46C1)` | `0x36 '6'` → `0x37 '7'` | T-392 §3.2/§6; T-393 §1; T-395 §2 |
| **V2** | APP running `CurrVer.rev` stored to the version struct / log argument: `mov r2,#6` | `[0x09469DB4,0x09469DB5)` (word `[0x09469DB4,0x09469DB8)`) | `0xE3A02006` → **`0xE3A02000`** (`mov r2,#0`) | T-392 §3.1; T-393 §1; T-395 §2 |
| **V3** | APP running `CurrVer.rev` compared in the decision tree: `cmp r3,#6` | `[0x09469F48,0x09469F49)` (word `[0x09469F48,0x09469F4C)`) | `0xE3530006` → **`0xE3530000`** (`cmp r3,#0`) | T-392 §3.3; T-393 §2; T-395 §2 |
| **E** | AUTO POWER OFF array element 5 (ID 287 "OFF" → ID 873 "ON") | `[0x09BC0A94,0x09BC0A96)` | `1f 01` → `69 03` | T-377 §12; T-388; T-396 §3 |
| **C** | the container correction word | `[0x1FC,0x200)` | `0x03B263C0` → `0x03B26181` | owner P0 exception 2026-12-07 |

**The critical difference from the retired build:** V2/V3 go to **`00`**, not `07`. The candidate
says 2.00.07; the running APP reports 2.00.00. (The retired T-396 mod had V2/V3 = 7.)

The unchanged neighbouring constants: `mov r3,#2` (major) at VA `0x40486090` and `mov r6,#0`
(minor) at VA `0x40486098`, plus the `ldrb` loads and all branch words of the tree.

**V1 location detail.** Header word `0x1C` = `0x08FE3D20` (the APP base). The candidate-file
parser reads `0x1EFF` bytes and finds `FFSD_BRN:` at container `0x08FE46A4` (APP `+0x984`); the
block is `FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0`, version string at `0x08FE46B5`. The
parser's own nibble indices (`r4 = block + 0x10`) read the rev hi/lo at `[r4+0xB]`/`[r4+0xC]` =
container `0x08FE46BF`/`0x08FE46C0`. The builder asserts the pinned block is the **only**
`FFSD_BRN:` occurrence in the parser window (the other literal in the APP is the search string
`"FFSD_BRN:\x00"` at `0x09BC4D76`, unchanged).

### 3.3 The change sites vs the in-image verifier sum regions — PASS

The record (T-336/T-338; T-340 §5.0; T-388 §7) attributes an in-image sum to
`[0x40E37C00,0x40E38274)` (the `0x674`-byte bootstrap blob, APP file `[0xE37C00,0xE38274)`) and
`[0x1F0,0x200)` (the APP entry padding), plus the `[0x10004054]` register. The changed APP file
ranges are `[0x9A0,0x9A1)`, `[0x486094,0x486095)`, `[0x486228,0x486229)`, `[0xBDCD74,0xBDCD76)`
— all outside both regions and outside the executed loop's read range
`[0x40020000,0x40040000)` (the T-396 flash-readiness finding). The builder **refuses to build**
if any declared site intersects a sum region (`check_sites_outside_summed`); self-test gates
15–16 inject a site into the blob and into the padding and prove the refusal bites.

---

## 4. Protected regions (never changed) and the sanctioned differences

Ranges are end-exclusive container offsets. Every row below was compared byte-for-byte against
stock and is identical in the candidate (builder `assert_protected`; independent re-check §5).

| Region | Why protected | Basis (citation) | Candidate |
|---|---|---|---|
| **P0 `[0x000,0x1FC)` header (except the correction word)** | Control block: its fields select every stage's source and the checksum domain; `0x10` sets the additive-sum domain. | parser `0x400167B0`–`0x400167BC`; checksum `0x40018330`; T-339 §4 | **identical** |
| **P1 `[0x200,0xA2C00)` first stage (UPD)** | The updater that performs the update; byte-identical across 1.01/1.20/1.30/2.00; no held stage writes it. | container-map §7.3; T-119/T-122; AGENTS.md | **identical** |
| **P2 `[0xA2C00,0xA3C00)` HDR1** | Stage-control block (storage mode, read-back enable, FW2 flag, declared lengths, volume sizes). | parser `0x40016844`–`0x40016890`; T-339 §4 | **identical** |
| **P3 `[0xA3C00,0xA3D20)` HDR2** | The two XOR-0x7A records supply the source offset and length of the whole-volume writes. | parser `0x40016894`–`0x4001696C`; T-339 §4 | **identical** |
| **P8 `[0x9E1C120,0x9E1CA70)` HDR3** | Backup/reconciliation list; changes which device files are backed up and checked. | `[r4+0x264]` reads at `0x400186E0` and `0x40019E20`; T-339 §4 | **identical** |
| **P10 `[0x9E1D16A,0x9E1D66A)` trailer** | Destination UNKNOWN and outside the additive-sum domain ⇒ protected by rule. | T-339 §4; T-121 §2 | **identical** |

**The sanctioned P0 exception (owner, 2026-12-07).** The header `[0x000,0x200)` must be
byte-identical to stock **except** the 4-byte correction word at `0x1FC`. The builder asserts
**both** parts of the rule:

* **(a)** the only differing header bytes are `0x1FC` and `0x1FD`, inside the sanctioned word
  (`assert_header_exception`: `changed_header_bytes = [0x1fc, 0x1fd]`, `all_inside_0x1fc_word =
  true`); and
* **(b)** `u32LE(0x1FC) == 0x03B26181` and the recomputed additive sum over `[0, 0x09E1D16A)` is
  exactly `0`, under both implementations.

**The first stage (UPD) and the NAND reserved-block header are never touched.** UPD is copied
through byte-identically (P1 hash == the pinned UPD slice). The NAND reserved-block header is a
device-side structure the updater recomputes at flash time (op 3; T-339 §4.1); it is not a
container field — and the rule treats it as immutable.

---

## 5. Diff map vs stock (actual; independently rechecked with `cmp -l`)

**Exactly 7 changed bytes in 5 maximal runs** — the builder fails closed on any other count
(`len(diffs) == 5` and `sum(size) == 7`), and `assert_expected_diff` requires every run to be
contained in exactly one declared class whose stock/new slices equal the pinned bytes.

| `[start,end)` | Size | Stock | Candidate | Class |
|---|---:|---|---|---|
| `[0x000001FC,0x000001FE)` | 2 B | `c0 63` | `81 61` | recomputed container correction word (field `[0x1FC,0x200)`) |
| `[0x08FE46C0,0x08FE46C1)` | 1 B | `36` | `37` | V1 candidate FFSD_BRN revision digit (APP P7, VA `0x400009A0`) |
| `[0x09469DB4,0x09469DB5)` | 1 B | `06` | `00` | V2 running CurrVer struct/rev immediate (VA `0x40486094`) |
| `[0x09469F48,0x09469F49)` | 1 B | `06` | `00` | V3 running CurrVer compare immediate (VA `0x40486228`) |
| `[0x09BC0A94,0x09BC0A96)` | 2 B | `1f 01` | `69 03` | the AUTO POWER OFF ID edit (APP P7, VA `0x40BDCD74`) |

`cmp -l` (1-based, octal), actual run — exactly 7 positions:

```
509       300 201     # 0x1FC: c0 -> 81
510       143 141     # 0x1FD: 63 -> 61
150881985  66  67     # 0x8FE46C0: '6' -> '7'
155622837   6   0     # 0x9469DB4: 06 -> 00
155623241   6   0     # 0x9469F48: 06 -> 00
163318421  37 151     # 0x9BC0A94: 1f -> 69
163318422   1   3     # 0x9BC0A95: 01 -> 03
```

No other changed byte exists. The UPD, HDR1, HDR2, HDR3, the trailer, the volumes, the Linux raw
image and the DRAMPAR3V block are byte-identical to stock.

---

## 6. Checksums

| Check | Result |
|---|---|
| 32-bit additive sum over `[0x00000000, u32LE@0x10 = 0x09E1D16A)`, impl A (`struct`, 1 MiB) | **`0x00000000`** |
| Same, impl B (`array('I')`, 4 MiB) | **`0x00000000`** |
| Independent re-check on the written file (fresh 64 KiB-row implementation, §5 spot check) | **`0x00000000`** |
| Stored correction word `0x1FC` | **`0x03B26181`** (stock `0x03B263C0`) |
| Domain excludes the trailer | `[0x09E1D16A,0x09E1D66A)` = `0x500` B outside the sum; unchanged |

The delta is exact: the OFF→ON edit changes the LE u32 word at `0x9BC0A94` by
`0x0369 − 0x011F = 0x24A`; V1 adds `+1`; V2 and V3 each add `−6`; net `+0x23F` (`+575`). The
correction word moves by `−0x23F` (`0x03B263C0 → 0x03B26181`), so the total stays 0.

---

## 7. Version-field read-back and the gate matrix (actual, from the written file)

The builder re-opens the written image and re-parses both fields: the FFSD_BRN string **and** the
code's own nibble indices (`r4 = block + 0x10`), and decodes the CurrVer instruction words; the
independent spot check agreed with the raw bytes (§5).

| Image | FFSD_BRN string | FFSD parse (string / nibbles) | CurrVer struct word | CurrVer compare word | Running CurrVer decode |
|---|---|---|---|---|---|
| stock | `v2.0x00.0x06` | (2,0,6) / (2,0,6) | `0xE3A02006` (`mov r2,#6`) | `0xE3530006` (`cmp r3,#6`) | (2,0,6) |
| **candidate** | `v2.0x00.0x07` | **(2,0,7) / (2,0,7)** | **`0xE3A02000`** | **`0xE3530000`** | **(2,0,0)** |

The major (`0xE3A03002`) and minor (`0xE3A06000`) immediates are unchanged, so the running
version is exactly `2.00.00` — the deliberate inconsistency of the new scheme.

### 7.1 The critical assertion

`read_back_version_fields` fails closed unless the candidate's FFSD_BRN parses **(2,0,7)** *and*
the APP words decode **(2,0,0)**, with the exact words `0xE3A02000` / `0xE3530000`. Self-test
gate 14 mutates a clean build to the **retired** V2/V3 = 07 scheme (with the correction word
recomputed) and proves the `== 0` assertion rejects it:
`CheckFail: CurrVer decode (2, 0, 7) != (2,0,0)`.

### 7.2 The gate matrix (four required rows, evaluated from the actual bytes)

| Running APP | Candidate | Candidate FFSD | Decision | Meaning |
|---|---|---|---|---|
| stock (CurrVer 2.00.06) | stock 2.00.06 | 2.00.06 | **OlderVer** | equal → refuse (the live-observed case) |
| stock (CurrVer 2.00.06) | mod 2.00.07 | 2.00.07 | **OK** | 2.00.07 > 2.00.06 → install the mod |
| mod (CurrVer 2.00.00) | stock 2.00.06 | 2.00.06 | **OK** | 2.00.06 > 2.00.00 → install the genuine stock (**the true rollback**) |
| mod (CurrVer 2.00.00) | mod 2.00.07 | 2.00.07 | **OK** | 2.00.07 > 2.00.00 → reinstall the mod (reflash) |

`emulate_gate` decodes `CurrVer` from each installed image's own `0x40486090/94/98` words and
evaluates the T-392/T-393 decision tree on the candidate's parsed `FFSD_BRN` version. The
consequence (an implication, not authorisation): the mod installs over stock, stock installs over
the mod, and the mod reinstalls over itself; an equal-version install is refused at every rung.

---

## 8. Self-test (actual run — 17/17)

| Gate | Expected | Observed |
|---|---|---|
| Stock SHA mutated | exit 2 before parsing | `StopInput: SHA256SUMS says … != pinned 0000…` |
| Edit site mutated away from `1f 01` | refuse | `CheckFail: edit site 0x9bc0a94 does not hold … 1f01` |
| Clean build (control) | diff map 5 runs / 7 bytes; protected; FFSD (2,0,7); CurrVer (2,0,0) | PASS |
| Extra byte change in volume A | reject | `diff run [0x100000,0x100001) lies in 0 declared classes` |
| UPD byte change (`0x210`) | reject | `protected region P1_updater_code_UPD differs` |
| Header byte change (`0x10`) | reject | `protected region P0_header_except_correction_word differs` |
| Stale `0x1FC` | reject | `sum non-zero` |
| Data-byte flip with stale sum | reject | `sum 0x1 != 0` |
| Part-tiling shift | reject | `gap/overlap at P4_volume_A` |
| FFSD rev digit not `'6'` | refuse | `stock FFSD version string mismatch` |
| CurrVer compare word not `0xE3530006` | refuse | `stock CurrVer compare word 0xe3530007 != 0xe3530006` |
| Wrong candidate version (V1 `'8'`) | reject | `FFSD_BRN parse (2, 0, 8) != (2,0,7)` |
| Mod without the OFF→ON edit | reject | `class 'the AUTO POWER OFF ID edit…': candidate bytes 1f01 != new 6903` |
| **Retired V2/V3 = 07 scheme** | **reject** | `CurrVer decode (2, 0, 7) != (2,0,0)` |
| Version site inside the `0x674` blob | refuse | `STOP: … intersects the in-image verifier sum region bootstrap blob …` |
| Version site inside the entry padding | refuse | `STOP: … intersects … entry padding …` |
| Determinism | two in-memory builds byte-identical | PASS |

The mutations are in-memory only; the self-test writes no image.

---

## 9. Supersession of the retired images (owner's scheme change, 2026-12-13)

The retired files are **left in place, untouched**; this build does not modify or delete them.
The manifest records the supersession.

| Retired artifact | SHA-256 | Old scheme | Superseded by |
|---|---|---|---|
| `build/images/t396-auto-power-off-on-v207-candidate.dat` (T-396 mod) | `55528d6ff1acd4625d14ba7a471b7430d3decd5f0dc74b17c661b23683e98bca` | container 2.00.07, running CurrVer **2.00.07** (V2/V3 = 7) | **this build** (V2/V3 = 0; genuine-stock rollback) |
| `build/images/t396-revert-stock-v208-candidate.dat` (T-396 built revert) | `2e6e6d6cabd95537de7306659b840d2d162cc8e8ef95300f4c3347621499f469` | a **built** revert at 2.00.08 | **the genuine stock file itself** (not a build): `firmware/original/2.00/FPUPDATE.DAT`, `3c1c6629…5d68` |
| `build/images/T-388-auto-power-off-on-candidate.dat` (first candidate) | `4f99be999d861cbad15020d79832c06233d72bd52a57c817580e6189bce71907` | OFF→ON only, no version change | **this build** |

The T-396 flash-readiness review (`research/validation/T-396-flash-readiness.md`) covers the
retired hashes only. **This new hash needs its own independent-validator flash-readiness review**
before any owner action.

---

## 10. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# full build + all checks (round-trip, edits, protected, diff, checksum, read-back, matrix, manifest)
.venv/bin/python3 scripts/images/t402_build_mod.py

# mutant gates only (no output image)
.venv/bin/python3 scripts/images/t402_build_mod.py --self-test

# independent spot checks
shasum -a 256 build/images/t402-auto-power-off-on-candidate.dat   # a6a2b62c…9557
cmp -l firmware/original/2.00/FPUPDATE.DAT \
       build/images/t402-auto-power-off-on-candidate.dat          # exactly 7 byte positions
```

The builder is deterministic (no timestamps, no environment-dependent values) and writes only
`build/images/t402-auto-power-off-on-candidate.dat` (git-ignored) and
`research/images/t402-build-manifest.json` (committed, hashes/provenance only). It never writes to
a removable medium and never opens `firmware/original/` for writing (re-hashed after the run:
unchanged). The fresh T-339 re-run rewrites `build/images/T-339-stock-roundtrip-rebuild.dat`
(ignored) and `research/images/t339-parts-inventory.json`; the latter is byte-identical (no git
diff).

---

## 11. Handoff / what the validator should re-derive first

### Return to the lead

* **Mod candidate:** `build/images/t402-auto-power-off-on-candidate.dat`, 165,795,434 B,
  **SHA-256 `a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557`**.
* **The revert is the genuine stock file** (`firmware/original/2.00/FPUPDATE.DAT`,
  `3c1c6629…5d68`), not a build.
* **Round-trip:** PASS — fresh `t339_roundtrip.py` re-run and in-memory 11-part reassembly both
  give `3c1c6629…5d68`.
* **Diff map:** exactly `[0x1FC,0x1FE)`, `[0x8FE46C0,0x8FE46C1)`, `[0x9469DB4,0x9469DB5)`,
  `[0x9469F48,0x9469F49)`, `[0x9BC0A94,0x9BC0A96)` — **7 bytes / 5 runs**; nothing else differs.
* **Protected check:** UPD, HDR1, HDR2, HDR3, the trailer, and header `[0,0x1FC)` are all
  byte-identical to stock; the header's only differing bytes are inside the sanctioned `0x1FC`
  word (`0x1FC,0x1FD`), whose value is the recomputed `0x03B26181`. The NAND reserved-block
  header is device-side and untouched.
* **Checksums:** additive sum `0x00000000` (two implementations + an independent third);
  `0x1FC = 0x03B26181`.
* **Version read-backs:** candidate FFSD_BRN **(2,0,7)** (string + nibble parse agree); running
  APP CurrVer **(2,0,0)** (words `0xE3A02000` / `0xE3530000`; major/minor unchanged).
* **Gate matrix:** stock×stock = OlderVer (equal, refuse); stock×mod = OK; mod×stock = OK (true
  rollback); mod×mod = OK (reflash).
* **Superseded:** the T-396 mod `55528d6f…` and built revert `2e6e6d6c…` (both retired; left in
  place). The T-396 flash-readiness review does **not** cover this hash.

### Re-derive first (smallest independent checks)

1. `cmp -l` the image against stock — expect exactly the 7 positions in §5.
2. Parse the `FFSD_BRN` block at container `0x08FE46A4` independently (string regex **and** the
   code's nibble indices `r4+2 / r4+6,7 / r4+0xB,0xC`); confirm (2,0,7) and that the pinned block
   is the only `FFSD_BRN:` in the parser's `0x1EFF`-byte window.
3. Decode the two CurrVer words (`0x40486094`, `0x40486228`) in the candidate and confirm
   `0xE3A02000` / `0xE3530000` (immediate 0), then re-evaluate the branch tree for the four
   matrix rows in §7.2.
4. Recompute the 32-bit additive sum over `[0, u32@0x10)` and the `0x1FC` correction word.
5. Re-confirm the protected regions (byte compare), the header-exception assertion (§4), and
   that no changed byte lies in the in-image verifier sum regions.
6. **Executed-verifier re-review on this exact hash** (the same standard the T-396 review
   applied): drive the actual check at `0x40000338` over the stock and this candidate with the
   captured NAND-header state, with a negative control inside `[0x40E37C00,0x40E38274)`, and
   confirm (a) the check bites and (b) the edits yield the same verdict as stock. The ROM-leg
   bound stands as the owner-accepted residual.

### Deviations / notes

* **V2/V3 → `00`, not `07`.** This is the new scheme's whole point: the candidate is 2.00.07
  while the running APP reports 2.00.00, which makes the genuine stock the rollback. The builder
  asserts the `== 0` decode and self-test gate 14 proves the retired `07` scheme is rejected.
* **The candidate version and the running version are deliberately inconsistent.** The safety
  argument is the T-395 census: no held reader compares the copies. The external consequences
  (phone app still told `2.0006`; offer line shows `2.0007`) are report-only in the held APP.
* **One image, not two.** The revert is the genuine stock file, so no second build exists.
  Nothing was deleted; the retired files remain in `build/images/` and are marked superseded in
  the manifest.
* **Not flash-ready by itself.** This is a Tier-1 build. Nothing may be copied to a card or
  flashed until an independent-validator flash-readiness report covers **this exact SHA-256**
  (`a6a2b62c…9557`) and the executed-verifier re-review. Deploying is the owner's step.
* **Physical destinations and the on-flash NAND header values remain UNKNOWN** (inherited;
  T-339 §7, checkpoint 3 §4). The first-stage load sum and the installed-image checksum are
  device-side and are not container fields.
