# T-509 (XHF-767) — Independent Fresh-Code Phase-2 Signed Verification Addendum: Stage-1 `.RAW`+`.JPG` Candidate (`t506-raw-stage1-signed.dat`)

**Overall Verdict: `PASS` (Phase-2 Signed Image Verification Cleared — HOLD ON DEPLOYMENT PENDING `plan-critic` & OWNER TIER-3 GO)**
- **Fresh-code verification suite:** `tests/t509-verify-signed.py` (`77 PASS, 0 FAIL`, exit `0`; Python 3.12.12 stdlib + LibreSSL 3.3.6 `openssl` + `flash_gate.py` subprocess; zero imports of `t469_build_6stage.py`, `t506_splice_signed.py`, or `t508-raw-stage1-flash-readiness.py`)
- **Pinned signed image verified:** `build/images/t506-raw-stage1-signed.dat` (`165,795,434` B, SHA-256 `239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0`)
- **Mandatory `flash_gate.py` floor:** exit **`0`** (`VERDICT: PASS`) on the exact signed image hash above
- **Addendum relationship:** Extends Phase-1 flash-readiness report [`research/validation/T-508-raw-stage1-flash-readiness.md`](T-508-raw-stage1-flash-readiness.md) to the owner-signed Phase-2 image by proving `[0, 0x09E1D16A)` and `[0x09E1D26A, 0x09E1D66A)` (including the entire APP slice `[0x08FE3D20, 0x09E1C120)`) are 100% byte-identical to the T-508-validated unsigned candidate (`2e182763…`), while independently verifying checksums, protected regions, and dual RSA-2048 PKCS#1 v1.5 signature validity directly from the signed `.dat`.
- **Deployment gate:** **DO NOT COPY TO SD CARD OR FLASH** on the strength of this addendum alone. Deployment remains gated on (1) `plan-critic` review of the live session plan, and (2) an explicit owner **Tier-3 go** with day-of SD card attestation (no `.brn` / `firmware*` files on card; non-deployable filename kept until owner deploys).

---

## What was NOT emulated or tested

Per the post-Sitting-2 no-false-confidence rule (owner, 2026-12-30), the following boot, updater, hardware, cryptographic-deployment, and runtime assumptions were **NOT** emulated or tested by this offline Phase-2 addendum:

1. **No on-camera updater (UPD), NAND write, or H13 recovery execution:** Neither the Fujifilm first-stage updater (`UPD`), nor on-device RSA signature checking, nor NAND flash programming / reserved-block header writing (`+0x42 = 0x3896`, `+0x44 = 0x3B15`), nor stock 2.00 menu-revert flashing was executed on hardware or emulated end-to-end.
2. **No hardware proof of the camera's active verification key or version-gate acceptance:** Dual RSA-2048 PKCS#1 v1.5 verification proves the signature in `[0x09E1D16A, 0x09E1D26A)` verifies against workspace `owner_pub.pem` (`14a06c83…`). Whether the physical camera accepts this key and firmware revision `2.00.07` during an actual update depends on on-device state and hardware behavior not tested here.
3. **No new Unicorn emulation in T-509 (inherits T-508 scope and all T-508 blind spots):** T-509 proves the signed image's APP slice `[0x08FE3D20, 0x09E1C120)` (SHA-256 `6450d0678d44b6f9c21a63aababee84f8fe0587bebdba32e6b0f8346118a5fd1`) is byte-identical to the T-508 unsigned candidate, inheriting T-508's Unicorn 2.1.4 emulation. Every runtime blind spot recorded in T-508 remains unmodeled:
   - No full RTOS, multi-stage NAND DMA boot (`0x40000338` / `thrMboot` `0x4000F064`), MMU, cache coherency (D-cache clean/invalidate around `raw_buf`), or interrupt modeling.
   - No real camera sensor DMA, ISP pipeline timing, VFS/FAT32 SD card write latency (~18 MB synchronous write inside `ViewCB_RawData`), watchdog timers, or burst/continuous/movie/2-in-1 shooting interactions.
   - Callees stubbed in T-508 (`0x4051B340`, `0x40534998`, `0x40535430`, `0x402CE16C`, `0x405B3528`, `0x40126930`) and live camera `.RAW` frame dimensions, CFA phase, black/white levels, and DNG color fidelity remain unverified against a real captured frame.
4. **No CodeSentry or unmapped runtime anti-tamper modeling** beyond the container sum (`0x1FC`), 6-stage multiboot table (`0x40000B00..0x40000BA8`), and NAND header sums (`+0x42/+0x44`).
5. **No physical camera, USB/PTP, SD card, or `/Volumes` operations** were performed.

---

## 0. Pinned Artifact Provenance (Fail-Closed Verified)

All 8 pinned inputs (plus the manifest-referenced splicer script and this validator script) matched exact byte size and SHA-256 before any downstream check proceeded:

| Role | Path | Size (B) | SHA-256 |
|---|---|---:|---|
| **Signed candidate (target)** | `build/images/t506-raw-stage1-signed.dat` | 165,795,434 | `239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0` |
| Owner signature `V` | `build/images/t506-V.bin` | 256 | `460b168dfa351ca6665cc1404a6b0172989dfe253dd79bd4531de34080232eb5` |
| Phase-1 unsigned candidate (T-508) | `build/images/T-469-raw-stage1-t506-candidate.dat` | 165,795,434 | `2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2` |
| Signed-data blob | `build/images/t506-raw-stage1-signed-data.bin` | 165,795,178 | `e4277c668d865d93ab97eb3bc0d68406c572ad9d01fc9865eb79f55fdcbb4851` |
| Stock baseline (read-only) | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| Owner public key | `owner_pub.pem` | 451 | `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` |
| Signed manifest | `research/images/t506-signed-manifest.json` | 7,989 | `21961e75096f534a8aadfdc67b482dee5f38242c40b3c7aebaa760de2db557a8` |
| Pre-flash floor gate | `scripts/images/flash_gate.py` | 9,558 | `57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0` |
| Phase-2 splicer (manifest pin check only) | `scripts/images/t506_splice_signed.py` | 34,975 | `090ee1c6904742791224b09a32cf1fb476c2259a677eb313773982f343955a2c` |
| **T-509 fresh-code validator** | `tests/t509-verify-signed.py` | 38,786 | `b0f26b9295c32201b7f41421cf937f2a67fad118872330e27f7a37fc1f2ddf4b` |

- Container header field `[0x10, 0x14)` decoded directly from `t506-raw-stage1-signed.dat`: `T = 0x09E1D16A`, `SIZE - T = 0x500` (`1,280` B trailer = `0x100` V slot + `0x400` trailer tail).

---

## 1. Exact Diff vs Unsigned Candidate (`2e182763…`) — `PASS`

Full 165,795,434-byte streaming comparison of `build/images/t506-raw-stage1-signed.dat` against `build/images/T-469-raw-stage1-t506-candidate.dat`:

- **Differing runs:** exactly **1** contiguous run `[0x09E1D16A, 0x09E1D26A)` (`256` bytes), strictly inside `[T, T+0x100)`.
- **Pre-trailer `[0, 0x09E1D16A)`:** 100% byte-identical (SHA-256 `b97557ed38e0aa27dcf396be704ffaf2fd96d243029e9bfad9f7c9d261017c21`).
- **Trailer tail `[0x09E1D26A, 0x09E1D66A)` (`1,024` B):** 100% byte-identical.
- **V slot `[0x09E1D16A, 0x09E1D26A)` (`256` B):** 100% byte-identical to `build/images/t506-V.bin` (SHA-256 `460b168dfa351ca6665cc1404a6b0172989dfe253dd79bd4531de34080232eb5`).
- **APP slice `[0x08FE3D20, 0x09E1C120)` (`14,910,464` B):** 100% byte-identical (SHA-256 `6450d0678d44b6f9c21a63aababee84f8fe0587bebdba32e6b0f8346118a5fd1`), proving exact inheritance of T-508's Unicorn 2.1.4 post-`.bss`-zeroed ARM emulation of `V1`, `V3`, `ViewCB_RawData`, `View_RawDPCProcess`, and `0x4051F210`.

---

## 2. Exact Diff vs Stock (`3c1c6629…`), Protected Regions, & `.bss` / Blank Space — `PASS`

Full 165,795,434-byte streaming comparison of `build/images/t506-raw-stage1-signed.dat` against `firmware/original/2.00/FPUPDATE.DAT`:

- **Total diff:** exact **282 bytes across 10 contiguous runs** (the 9 Phase-1 runs totaling `26` B + the `256`-B owner signature slot):

| Run | Container `[start, end)` | Len | Stock → Signed | Description |
|---:|---|---:|---|---|
| 1 | `[0x000001fc, 0x00000200)` | 4 B | `c063b203` → `da6ebafa` | Container correction word `0x1FC` (`0xFABA6EDA`) |
| 2 | `[0x08fe46c0, 0x08fe46c1)` | 1 B | `36` → `37` | `V1`: `FFSD_BRN` rev `'6'` → `'7'` (`2.00.07`) |
| 3 | `[0x08fe48c4, 0x08fe48c6)` | 2 B | `7796` → `e991` | Stage-29 expected sum `0x40000BA4` (`0x91E9`) |
| 4 | `[0x09469f48, 0x09469f49)` | 1 B | `06` → `00` | `V3`: menu revert gate `0x40486228` |
| 5 | `[0x09482ef8, 0x09482efc)` | 4 B | `d3e501eb` → `010000ea` | `RAW-1`: `0x4049F1D8` |
| 6 | `[0x09482f08, 0x09482f0a)` | 2 B | `5f01` → `0800` | `RAW-2`: `0x4049F1E8` |
| 7 | `[0x09502f74, 0x09502f78)` | 4 B | `b437d3e1` → `0230a0e3` | `RAW-3`: `0x4051F254` |
| 8 | `[0x09503170, 0x09503174)` | 4 B | `0110a0e3` → `070000ea` | `RAW-4`: `0x4051F450` |
| 9 | `[0x09503324, 0x09503328)` | 4 B | `b437d3e1` → `0230a0e3` | `RAW-5`: `0x4051F604` |
| 10 | `[0x09e1d16a, 0x09e1d26a)` | 256 B | *(stock sig)* → *(`t506-V.bin`)* | Owner RSA-2048 signature `V` slot `[T, T+0x100)` |

- **All 7 pre-trailer protected regions + trailer tail (100% byte-identical to stock):**
  - `[0x00000000, 0x000001FC)` header pre-sum (`508` B)
  - `[0x00000200, 0x000A2C00)` first stage `UPD` (`666,112` B)
  - `[0x000A2C00, 0x000A3C00)` `HDR1` (`4,096` B)
  - `[0x000A3C00, 0x000A3D20)` `HDR2` (`288` B)
  - `[0x000A3D20, 0x08FE3D20)` `VolA` (`150,208,512` B)
  - `[0x09E1C120, 0x09E1CA70)` `HDR3` (`2,384` B)
  - `[0x09E1CA70, 0x09E1D16A)` `DRAMPar3v` (`1,786` B)
  - `[0x09E1D26A, 0x09E1D66A)` trailer tail `[T+0x100, SIZE)` (`1,024` B)
- **APP `.bss`, startup scratch, boot-check code, and blank space (100% clean):**
  - APP `.bss` in-file slice `[0xE37C00, 0xE38400)` and all 4 low startup-overwritten scratch regions (`[0xAD0, 0xAE0)`, `[0xBC0, 0xBD0)`, `[0xC00, 0xC44)`, `[0xC80, 0xEA4)`) are 100% byte-identical to stock.
  - All 5 boot-check code/table basis ranges (`[0x0, 0x954)`, `[0xB00, 0xB94)`, `[0xBAC, 0xBC0)`, `[0xEFE4, 0xF384)`, `[0x29314, 0x2A200)`) are 100% byte-identical to stock.
  - **0** modified APP bytes fall inside any stock-zero 4-byte aligned word (`zero_word_hits=[]`, no code cave).

---

## 3. Fresh-Code Integrity Checksums Directly on Signed `.dat` — `PASS`

Recomputed directly from `build/images/t506-raw-stage1-signed.dat` with fresh code:

- **Container 32-bit additive sum over `[0, 0x09E1D16A)`:**
  - Impl A (`array('I')` with 2-byte zero-padded tail): **`0x00000000`**
  - Impl B (streaming `struct.iter_unpack('<I')` + explicit 2-byte zero-padded tail): **`0x00000000`**
  - Header correction word `[0x1FC, 0x200)`: **`0xFABA6EDA`**
  - Mutant check (1-bit flip at `0x500000`): shifts sum to `0x00000001 != 0` — **CAUGHT**.
- **6-Stage Multiboot Table & Stage-11 Hole decoded directly from signed APP `[0x08FE3D20, 0x09E1C120)`:**
  - ARM `ldr` instructions at `0x40000390` and `0x40000394` decode to literal pool VAs `0x4000079C` (`0x0098B3FF`) and `0x400007A0` (`0x00ADA280`) -> Stage-11 hole sectors **`[0x4C59, 0x56D1)`**.
  - All 22 derived byte spans from table `[0x40000B00, 0x40000B80)` tile `[0x20000, 0xE38400)` exactly with zero gaps and zero overlaps.
  - All 6 recomputed sums match their stored expected words (`[0x40000B94..0x40000BA8]`):

| Stage | Expected Word VA | Recomputed | Stored | Status |
|---:|---|---:|---:|---|
| 9 (entry) | `0x40000B94` | `0x8E05` | `0x8E05` | PASS |
| 11 | `0x40000B98` | `0xBDE6` | `0xBDE6` | PASS |
| 23 | `0x40000B9C` | `0xCD8F` | `0xCD8F` | PASS |
| 28 | `0x40000BA0` | `0xD350` | `0xD350` | PASS |
| 29 | `0x40000BA4` | `0x91E9` | `0x91E9` | PASS |
| 32 | `0x40000BA8` | `0xB757` | `0xB757` | PASS |

- **Address/base & byte-flip mutants:**
  - Shifting Stage-11 hole start bound `0x4C59 -> 0x4C5A` causes Stage-9 (`0xF50E != 0x8E05`) and Stage-11 (`0x56DD != 0xBDE6`) to fail — **CAUGHT**.
  - Flipping 1 bit at Stage-29 `RAW-1` (`0x4049F1D8`) shifts Stage-29 sum to `0x91E8 != 0x91E9` — **CAUGHT**.
- **NAND header checksums (computed directly from signed APP slice):**
  - `checksum1` (`APP[0:0x40000]`): **`0x3896`**
  - `checksum2` (`APP[0x40000:0xE38400]`): **`0x3B15`**

---

## 4. Dual Independent RSA-2048 PKCS#1 v1.5 Verification Directly from Signed `.dat` — `PASS`

Message `msg = signed[0:0x09E1D16A] || signed[0x09E1D26A:0x09E1D66A]` (`165,795,178` B) and signature `sig = signed[0x09E1D16A:0x09E1D26A]` (`256` B) were extracted **directly from `build/images/t506-raw-stage1-signed.dat`** into a temporary directory (auto-deleted on exit):

- **Cross-checks:**
  - `sha256(extracted_msg) == e4277c668d865d93ab97eb3bc0d68406c572ad9d01fc9865eb79f55fdcbb4851` (exact match with `build/images/t506-raw-stage1-signed-data.bin`)
  - `sha256(extracted_sig) == 460b168dfa351ca6665cc1404a6b0172989dfe253dd79bd4531de34080232eb5` (exact match with `build/images/t506-V.bin`)
- **Fresh pure-Python SPKI DER parse of `owner_pub.pem`:**
  - DER length `294` B, DER SHA-256 `eff9a166bedb2cccf229fa85c4220d348ef92a858bc5244760ff932baf7635fe`
  - Algorithm OID `1.2.840.113549.1.1.1` (`rsaEncryption`), NULL parameters
  - Public exponent `e = 65537`, 256-byte modulus (2048-bit) SHA-256 `2b2b5c0d24450ac9f3705c5d2b388a26c9a64bc5d0654aa5ed87c887318ae51e`

| Case | Method A (`openssl dgst -sha256 -verify`, LibreSSL 3.3.6) | Method B (Pure-Python `pow(sig, e, n)` vs PKCS#1 v1.5 EM) | Verdict |
|---|---|---|---|
| **Genuine signed `.dat`** | `rc=0`, `Verified OK`, `stderr=''` | `exact PKCS#1 v1.5 EM match` (`0 <= sig < n`) | **PASS** |
| **Neg Ctrl (i): 1-bit flip in `sig` (`sig[0] ^ 1`)** | `rc=1`, `Verification Failure` | `EM mismatch` | **PASS (both FAIL)** |
| **Neg Ctrl (ii): 1-bit flip in `msg` (`msg[0x1234] ^ 1`)** | `rc=1`, `Verification Failure` | `EM mismatch` | **PASS (both FAIL)** |
| **Neg Ctrl (iii-a): stock sig on stock msg under `owner_pub.pem`** | `rc=1`, `Verification Failure` | `signature integer >= modulus n` | **PASS (both FAIL)** |
| **Neg Ctrl (iii-b): stock sig on cand msg under `owner_pub.pem`** | `rc=1`, `Verification Failure` | `signature integer >= modulus n` | **PASS (both FAIL)** |

---

## 5. Mandatory `flash_gate.py` Floor on Exact Signed Image — `PASS` (Exit `0`)

Executed as subprocess:

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/images/flash_gate.py build/images/t506-raw-stage1-signed.dat
```

- **Exit code:** **`0`** (`stderr` empty)
- **Full verbatim stdout:**

```text
image  build/images/t506-raw-stage1-signed.dat
sha256 239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0

PASS          container sum: 0x00000000, must be 0
PASS          protected regions: identical to stock
PASS          boot-check code: identical to stock
PASS          boot checksum, stage 9: sum 0x8e05, word at 0x40000b94 is 0x8e05
PASS          boot checksum, stage 11: sum 0xbde6, word at 0x40000b98 is 0xbde6
PASS          boot checksum, stage 23: sum 0xcd8f, word at 0x40000b9c is 0xcd8f
PASS          boot checksum, stage 28: sum 0xd350, word at 0x40000ba0 is 0xd350
PASS          boot checksum, stage 29: sum 0x91e9, word at 0x40000ba4 is 0x91e9
PASS          boot checksum, stage 32: sum 0xb757, word at 0x40000ba8 is 0xb757
PASS          memory overwritten at startup: no changes there

Not in the image: the updater must write these to the NAND header:
  +0x42 0x3896 (APP below 0x40000)
  +0x44 0x3b15 (the rest)
Not covered by this gate:
  - whether the patched code is correct
  - whether an unused-looking area is really unused while the camera runs
  - whether the updater accepts the signature and version
  - anything that depends on the hardware

VERDICT: PASS
```

---

## 6. Manifest Cross-Verification (`research/images/t506-signed-manifest.json`) — `PASS`

All fields of `research/images/t506-signed-manifest.json` (`21961e75096f534a8aadfdc67b482dee5f38242c40b3c7aebaa760de2db557a8`) matched independently computed values:

- `signed`, `owner_signature_V`, `pins.{unsigned,stock,signed_data,owner_pub}` (including all 8 ASN.1 SPKI DER fields), `splice` (`T`, V slot `[0x09e1d16a, 0x09e1d26a)`, `changed_bytes_vs_unsigned=256`, byte-identity flags), `splicer.sha256`, and `verify_genuine_V`.
- `flash_gate_on_signed`: `exit_code == 0`, `stderr == ""`, and `stdout` matches our fresh subprocess execution byte-for-byte.
- `t469_verify_on_signed`: confirmed `exit_code == 1` with `diff vs stock: 10 runs / 282 bytes` and exactly one violation (`P10_trailer` `['0x09e1d16a', '0x09e1d66a']`), expected solely because T-469's unsigned builder requires the entire trailer to match stock whereas Phase-2 signing replaces the `V` slot `[T, T+0x100)`.

---

## 7. Reproducibility & Phase-2 Signed Clearance Status

Command executed (pure Tier-0 offline read-only; temporary files strictly in `tempfile.TemporaryDirectory()`):

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B tests/t509-verify-signed.py
```

- Result: **`SUMMARY: 77 PASS, 0 FAIL`**, exit code **`0`**
- Validator script SHA-256 (`tests/t509-verify-signed.py`): `b0f26b9295c32201b7f41421cf937f2a67fad118872330e27f7a37fc1f2ddf4b`

### Phase-2 Signed Clearance Status
- **Signed candidate (`build/images/t506-raw-stage1-signed.dat`, SHA-256 `239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0`):** **CLEARED** on independent fresh-code Phase-2 verification (integrity, protected regions, V-slot-only splice vs T-508 unsigned candidate, dual RSA-2048 PKCS#1 v1.5 verification + negative controls, `flash_gate.py` exit `0`, and manifest cross-check).
- **Flash / deployment gate:** **HOLD — subject to:**
  1. `plan-critic` review of the live session plan; and
  2. Explicit owner **Tier-3 go** pinned to SHA-256 `239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0` with day-of SD card attestation.
