# T-508 (XHF-766) — Independent Fresh-Code Flash-Readiness Review: Stage-1 `.RAW`+`.JPG` Candidate (T-506) & Mac `.RAW -> .DNG` Tool (T-507)

**Overall Verdict: `PASS` (Phase-1 unsigned candidate & T-507 offline tool ONLY — HOLD ON DEPLOYMENT)**
- **Fresh-code validation suite:** `tests/t508-raw-stage1-flash-readiness.py` (`76 PASS, 0 FAIL`, exit `0`; zero builder/earlier-validator imports)
- **Mandatory `flash_gate.py` floor:** exit `0` (`VERDICT: PASS`) on `build/images/T-469-raw-stage1-t506-candidate.dat` (`2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2`)
- **Deployment gate:** **DO NOT COPY TO SD CARD OR FLASH.** This review covers the **Phase-1 unsigned** candidate only. Deployment still requires: (1) owner Phase-2 offline signing (`t506-V.bin`) and splicing via `scripts/images/t506_splice_signed.py`, (2) Phase-2 final signed-image verification (including `flash_gate.py` exit `0`, dual RSA verification, and V-slot-only diff vs this pinned unsigned hash), (3) a `plan-critic`-reviewed live session plan, and (4) an explicit owner **Tier-3 go** with day-of SD card attestation.

---

## What was NOT emulated or tested

Per the post-Sitting-2 no-false-confidence rule (owner, 2026-12-30), the following boot, updater, hardware, and runtime assumptions were **NOT** emulated or tested by this offline review:

1. **No Phase-2 RSA signature exists yet:** `build/images/T-469-raw-stage1-t506-candidate.dat` still carries stock trailer bytes in `[0x09E1D16A, 0x09E1D26A)` (unsigned against `owner_pub.pem`). Neither the owner's private key nor any real `t506-V.bin` was handled or verified; `t506_splice_signed.py --self-test` proved splicer logic using a throwaway temp RSA-2048 keypair only.
2. **No on-camera updater, NAND write, or H13 recovery execution:** The Fujifilm first-stage updater (UPD), NAND reserved-block header update (`+0x42 = 0x3896`, `+0x44 = 0x3B15`), RSA verification on real hardware, and menu-revert flash to stock 2.00 were NOT executed on hardware or emulated end-to-end.
3. **No full RTOS / multi-stage boot / peripheral hardware emulation:** Unicorn 2.1.4 ran isolated ARM slices (accept-tail `.bss` zero-loop `[0x40000684, 0x400006C4)`, V3 version gate `0x404861F8..0x4048626C`, `ViewCB_RawData` `0x4049F0C8`, `View_RawDPCProcess` `0x4049FAA8`, and `.RAW` writer `0x4051F210`) with flat RAM and stubbed OS/VFS/DCF/callback callees. The following were **not** modeled:
   - Entry verifier `0x40000338` and `thrMboot` `0x4000F064` execution under real NAND DMA / caches / MMU / interrupts (stage sums were verified statically from the APP's own table and literal pool, not by emulating NAND reads).
   - Real camera sensor DMA, ISP pipeline timing, cache coherency (D-cache clean/invalidate around `raw_buf`), VFS/FAT32 SD card write throughput/latency (~18 MB synchronous write inside `ViewCB_RawData`), watchdog timers, or burst/continuous/movie/2-in-1 shooting interactions.
   - Real `0x4051B340` (calibration check), `0x40534998` (DCF file counter increment / synchronization with the paired `.JPG` file number), `0x40535430` (DCF directory creation), `0x402CE16C`, `0x405B3528`, or `0x40126930` internal behavior (all stubbed in Unicorn; real runtime globals such as `[0x413D36C4 + 0x258]` force-16-bit flag and `COLDDATA+0x74` are assumed `0` on stock single-shot operation, though Case E defensively verified `COLDDATA+0x74 == 3`).
   - Actual live X-HF1 `.RAW` output dimensions, active area, optical-black border width, CFA phase, black/white levels, or ColorMatrix1 accuracy (T-507 `raw12_to_dng.py` was tested only on synthetic frames and firmware 2.00 pixel-reader emulation, not a real camera-captured `.RAW` file).
4. **No CodeSentry or anti-tamper runtime check beyond static multiboot checksums:** Any unmapped runtime integrity check outside the 6-stage multiboot table (`0x40000B00..0x40000BA8`), container sum (`0x1FC`), and NAND header `+0x42/+0x44` was not modeled.
5. **No physical camera, USB/PTP, SD card, or `/Volumes` actions** were performed.

---

## 0. Pinned Artifact Provenance (Fail-Closed Verified)

All 10 pinned inputs matched exact byte size and SHA-256 before any check proceeded:

| Role | Path | Size (B) | SHA-256 |
|---|---|---:|---|
| Stock baseline (read-only) | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| Phase-1 unsigned candidate | `build/images/T-469-raw-stage1-t506-candidate.dat` | 165,795,434 | `2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2` |
| Signed-data blob | `build/images/t506-raw-stage1-signed-data.bin` | 165,795,178 | `e4277c668d865d93ab97eb3bc0d68406c572ad9d01fc9865eb79f55fdcbb4851` |
| Phase-2 splicer | `scripts/images/t506_splice_signed.py` | 34,975 | `090ee1c6904742791224b09a32cf1fb476c2259a677eb313773982f343955a2c` |
| Owner public key | `owner_pub.pem` | 451 | `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` |
| Pre-flash floor gate | `scripts/images/flash_gate.py` | 9,558 | `57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0` |
| T-506 build report | `research/images/T-506-raw-stage1-build.md` | 18,463 | `e2f4d995472a91a646134bd8a7f434f8a551e497bd1f3e0bf2c94a297977d699` |
| T-506 build manifest | `research/images/t469-raw-stage1-t506-manifest.json` | 15,000 | `a84f0622fbb3b1cef5383aa21ef18eb81fe477b64bfd6a8961bde13a1f0e69ba` |
| T-507 DNG converter | `scripts/firmware-format/raw12_to_dng.py` | 48,116 | `9909797d8b87d1fd4352f9254c5d96999151379061a07cdcb417622fba061e3f` |
| T-507 test suite | `tests/t507-raw12-to-dng-test.py` | 27,205 | `4339a341860bee141328d2318b5467c87ec3f7fb8e0e83fc244498bb36270faa` |
| **T-508 fresh-code validator** | `tests/t508-raw-stage1-flash-readiness.py` | 46,604 | `db66eb4cf0c02eba7ccca709b287e408787ae43e0c0a13e32ab4953d84a5f022` |

---

## 1. Full-File Byte Diff, Protected Regions, `.bss`/Blank Space, & Capstone Decode — `PASS`

Full 165,795,434-byte comparison of `T-469-raw-stage1-t506-candidate.dat` against stock `FPUPDATE.DAT` confirmed **exact total differing bytes == 26 across exact 9 contiguous runs**, with **zero** other differences anywhere in the file:

| Run | Container `[start, end)` | Len | APP VA `[start, end)` | Stock → Candidate | Capstone 5.0.7 ARM decode (with unchanged immediate neighbors) |
|---:|---|---:|---|---|---|
| 1 | `[0x000001fc, 0x00000200)` | 4 B | — | `c063b203` → `da6ebafa` | Container correction word `0x03B263C0` → `0xFABA6EDA` |
| 2 | `[0x08fe46c0, 0x08fe46c1)` | 1 B | `[0x400009a0, 0x400009a1)` | `36` → `37` | `V1`: `FFSD_BRN` rev `'6'` → `'7'` (`2.00.07`) |
| 3 | `[0x08fe48c4, 0x08fe48c6)` | 2 B | `[0x40000ba4, 0x40000ba6)` | `7796` → `e991` | Stage-29 expected word `0x00009677` → `0x000091E9` |
| 4 | `[0x09469f48, 0x09469f49)` | 1 B | `[0x40486228, 0x40486229)` | `06` → `00` | `V3`: prev `ldrb r3, [r4, #9]` \| `cmp r3, #6` → `cmp r3, #0` \| next `bls #0x4048624c` |
| 5 | `[0x09482ef8, 0x09482efc)` | 4 B | `[0x4049f1d8, 0x4049f1dc)` | `d3e501eb` → `010000ea` | `RAW-1`: prev `bne #0x4049f2e0` \| `bl #0x4051892c` → `b #0x4049f1e4` \| next `cmp r0, #1` |
| 6 | `[0x09482f08, 0x09482f0a)` | 2 B | `[0x4049f1e8, 0x4049f1ea)` | `5f01` → `0800` (word `5f0102eb` → `080002eb`) | `RAW-2`: prev `add r0, sp, #4` \| `bl #0x4051f76c` → `bl #0x4051f210` \| next `b #0x4049f1fc` |
| 7 | `[0x09502f74, 0x09502f78)` | 4 B | `[0x4051f254, 0x4051f258)` | `b437d3e1` → `0230a0e3` | `RAW-3`: prev `ldr r3, [pc, #0x4c0]` \| `ldrh r3, [r3, #0x74]` → `mov r3, #2` \| next `cmp r3, #1` |
| 8 | `[0x09503170, 0x09503174)` | 4 B | `[0x4051f450, 0x4051f454)` | `0110a0e3` → `070000ea` | `RAW-4`: prev `bl #0x400595b8` \| `mov r1, #1` → `b #0x4051f474` \| next `mov r0, #0x16` |
| 9 | `[0x09503324, 0x09503328)` | 4 B | `[0x4051f604, 0x4051f608)` | `b437d3e1` → `0230a0e3` | `RAW-5`: prev `ldr r3, [pc, #0x110]` \| `ldrh r3, [r3, #0x74]` → `mov r3, #2` \| next `cmp r3, #3` |

- **Protected regions (100% byte-identical to stock):** header `[0, 0x1FC)` (508 B), UPD `[0x200, 0xA2C00)` (666,112 B), HDR1 `[0xA2C00, 0xA3C00)` (4,096 B), HDR2 `[0xA3C00, 0xA3D20)` (288 B), VolA `[0xA3D20, 0x08FE3D20)` (150,208,512 B), HDR3 `[0x09E1C120, 0x09E1CA70)` (2,384 B), DRAMPar3v `[0x09E1CA70, 0x09E1D16A)` (1,786 B), Trailer `[0x09E1D16A, 0x09E1D66A)` (1,280 B).
- **`.bss` and blank-space check:** APP `.bss` in-file slice `[0xE37C00, 0xE38400)` (VA `[0x40E37C00, 0x40E38400)`) is 100% identical to stock; **0** changed bytes fall inside any stock-zero 4-byte word (no code cave).

---

## 2. Fresh-Code Integrity Checksums & Mutants — `PASS`

- **Container sum `[0, T)` (`T = 0x09E1D16A`, verified from header `[0x10..0x14)`):**
  - Impl A (`array('I')` zero-padded): `0x00000000`
  - Impl B (streaming `struct.iter_unpack('<I')` + explicit 2-byte zero-padded tail): `0x00000000`
  - Correction word `[0x1FC..0x200)`: `0xFABA6EDA` (stock `0x03B263C0`)
- **6-Stage Multiboot Table & Hole Independently Decoded from Candidate APP `[0x08FE3D20, 0x09E1C120)`:**
  - Table `[0x40000B00, 0x40000B94)` is 100% byte-identical to stock (`6` stages).
  - Stage-11 hole bounds decoded directly from the candidate entry verifier's own literal pool (`0x4000079C = 0x98B3FF`, `0x400007A0 = 0xADA280`, referenced by `ldr` at `0x40000390/0x40000394` and `sdiv #0x200`): sectors `[0x4C59, 0x56D1)`.
  - Verified all 22 derived byte spans tile `[0x20000, 0xE38400)` exactly with zero gaps and zero overlaps.
  - All 6 recomputed sums match their stored expected words (`[0x40000B94..0x40000BA8]`):

| Stage | Expected Word VA | Stock Recomputed = Stored | Candidate Recomputed = Stored | Status |
|---:|---|---:|---:|---|
| 9 (entry) | `0x40000B94` | `0x8E05` | `0x8E05` | PASS |
| 11 | `0x40000B98` | `0xBDE6` | `0xBDE6` | PASS |
| 23 | `0x40000B9C` | `0xCD8F` | `0xCD8F` | PASS |
| 28 | `0x40000BA0` | `0xD350` | `0xD350` | PASS |
| 29 | `0x40000BA4` | `0x9677` | `0x91E9` | PASS |
| 32 | `0x40000BA8` | `0xB757` | `0xB757` | PASS |

- **NAND Header Checksums (`+0x42` / `+0x44`, written by updater on flash):**
  - `checksum1 = sum(APP[0:0x40000]) & 0xFFFF`: candidate `0x3896`, stock `0x3828`, delta `+0x006E` (`V1` `+1` + Stage-29 word `+0x6D`) — PASS.
  - `checksum2 = sum(APP[0x40000:0xE38400]) & 0xFFFF`: candidate `0x3B15`, stock `0x3FA3`, delta `-0x048E` (`0xFB72` mod `2^16`) — PASS.
- **4 Checksum & Address/Base Mutants (all caught):**
  - `M1` (flip 1 byte in Stage 29 at `RAW-1`): Stage-29 sum shifts to `0x91E8 != 0x91E9` — CAUGHT.
  - `M2` (address/base mutant: shift Stage-11 hole start bound `0x4C59 -> 0x4C5A`): Stage-9 sum shifts to `0xF50E != 0x8E05` and Stage-11 sum shifts to `0x56DD != 0xBDE6` — CAUGHT.
  - `M3` (flip 1 byte in `[0, T)` at `0x500000`): both container-sum implementations yield `0x00000001 != 0x00000000` — CAUGHT.
  - `M4` (revert Stage-29 expected word `0x40000BA4` to stale stock `0x9677`): mismatch `0x91E9 != 0x9677` — CAUGHT.

---

## 3. Mandatory `flash_gate.py` Floor Check — `PASS` (Exit `0`)

Executed `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/images/flash_gate.py build/images/T-469-raw-stage1-t506-candidate.dat` (exit code **`0`**):

```text
image  build/images/T-469-raw-stage1-t506-candidate.dat
sha256 2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2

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

## 4. Unicorn 2.1.4 Emulation Directly on Candidate APP After Native `.bss` Zero-Loop — `PASS`

Candidate APP bytes `[0x08FE3D20, 0x09E1C120)` were loaded directly from `build/images/T-469-raw-stage1-t506-candidate.dat` into Unicorn 2.1.4 at `0x40000000`. The full `.bss` region `[0x40E37C00, 0x40E68880)` (`199,808` B) was pre-filled with `0xFF`, and the candidate's own accept-tail zero-loop `[0x40000684, 0x400006C4)` was executed natively:
- **`.bss` zeroing:** All `199,808` bytes of `[0x40E37C00, 0x40E68880)` wiped cleanly to `0x00`.
- **Patch survival:** All 7 declared edits (`V1`, `V3`, `RAW-1..RAW-5`) plus Stage-29 expected word (`0x40000BA4`) remained 100% intact in Unicorn RAM after `.bss` zeroing.

All subsequent emulation tests ran directly on this post-`.bss`-zeroed RAM snapshot (with the candidate's own `0x4000CDF0` `memset`, `0x4000CEB0` `sprintf`, `0x400595B8` `strcat`, `0x4051892C`, and `0x4051F76C` executing **natively**):

| Test | Scenario | Observed Result | Verdict |
|---|---|---|---|
| **4a** | `V1` version string (`0x40000984..0x400009B0`) | `FFSD_BRN:KC36D10 v2.0x00.0x07@HW_KC36D10_B0`, byte at `0x400009A0 == '7'` (`0x37`) | PASS |
| **4b** | `V3` menu revert gate (`0x404861F8..0x4048626C`) | Candidate accepts genuine stock `2.00.06` (`rev=6` -> branch `0x40486230`, `r0=0`); rejects `rev=0` (`0x4048624C`, `r0=1`); stock mutant (`cmp r3,#6`) rejects `rev=6` (`0x4048624C`, `r0=1`) | PASS |
| **4c-A** | `ViewCB_RawData` normal shot (`0x4051B340=0`, `4000x3000` bitmode 2) | Opens exact `"D:\DCIM\100_FUJI\DSCF0042.RAW"` (`flags=0x25`), writes `(fd=0x1234, buf=0x42000000, len=18,000,000)`, closes `0x1234`; 0 calls to `ClbtClacRawSnr` (`0x4051E3A8`), `0x400BBF50`, `malloc` (`0x4006F450`), `0x402B390C`, or `0x4051F648`; STILL calls `0x402CE16C` & `0x405B3528`; preserves `{r4..r11, sp}`; returns `0` | PASS |
| **4c-B** | `ViewCB_RawData` calib active (`0x4051B340=1`) | Aborts cleanly; `0x4051F210` never called; 0 opens/writes/closes; preserves `{r4..r11, sp}`; returns `0` | PASS |
| **4c-C** | `ViewCB_RawData` with `vfsOpen == 0` failure | 1 open attempt, 0 writes, 0 closes; STILL calls `0x402CE16C` & `0x405B3528`; preserves `{r4..r11, sp}`; returns `0` | PASS |
| **4c-D** | `View_RawDPCProcess` (`0x4049FAA8`, `COLDDATA+0x74=0`) | Native `0x4051892C` returns `0`; NEVER calls `0x4051F76C` or `0x4051F210`; 0 file I/O; preserves `{r4..r11, sp}` | PASS |
| **4c-E** | Defensive `COLDDATA+0x74 == 3` (`ViewCB_RawData` & direct `0x4051F210`) | `RAW-5` (`mov r3, #2`) blocks Mode-3 footer block completely; `0x402B390C` NEVER called; NULL deref at `0x4051F648` NEVER reached; direct `0x4051F210` writes exact `18,000,000` B cleanly | PASS |
| **U1** | Unicorn mutant: revert `RAW-4` (`0x4051F450`) to stock `mov r1, #1` | Hits `0x400BBF50` (VFP toggle) AND `0x4051E3A8` (`ClbtClacRawSnr`) | CAUGHT |
| **U2** | Unicorn mutant: revert `RAW-3` (`0x4051F254`) to stock `ldrh` (`COLDDATA=0`) | Skips open/write completely (0 opens, 0 writes) | CAUGHT |
| **U3** | Unicorn mutant: revert `RAW-5` (`0x4051F604`) to stock `ldrh` (`COLDDATA=3`) | Calls `0x402B390C` AND reaches `0x4051F648` (NULL deref site) | CAUGHT |

---

## 5. Signed-Data Blob, `t506_splice_signed.py`, and T-507 `raw12_to_dng.py` Audit — `PASS`

### 5.1 Signed-data blob & Phase-2 splicer
- **Signed-data blob:** Independently reconstructed `cand[0:0x09E1D16A] || cand[0x09E1D26A:0x09E1D66A]` from `T-469-raw-stage1-t506-candidate.dat`; exact byte-for-byte match with `build/images/t506-raw-stage1-signed-data.bin` (`165,795,178` B, SHA-256 `e4277c668d865d93ab97eb3bc0d68406c572ad9d01fc9865eb79f55fdcbb4851`).
- **`owner_pub.pem` & `t506_splice_signed.py` pin audit:** Independently decoded ASN.1 SPKI DER from `owner_pub.pem` (`294` B, OID `1.2.840.113549.1.1.1`, 256 B modulus, `e=65537`) and verified all 6 SHA-256 pins (`STOCK_SHA`, `UNSIGNED_SHA`, `SIGNED_DATA_SHA`, `OWNER_PUB_SHA`, `SPKI_DER_SHA`, `MODULUS_SHA`) in `scripts/images/t506_splice_signed.py` match exactly.
- **`t506_splice_signed.py --self-test`:** Exited `0` (`VERDICT: PASS self-test - splicer logic proven end-to-end with a temp keypair`); refused all 3 negative controls (wrong key, 1-byte-flipped `V`, 1-byte-flipped signed data), verified `flash_gate.py` exit `0` on the temp signed image, and left zero temp files in `build/` or git.

### 5.2 T-507 `raw12_to_dng.py` audit & verification
- **`raw12_to_dng.py selftest`:** Exited `0` (`PASS selftest: 12-bit round-trip + shift4 + DNG write/parse (64x48=3072 px)`).
- **`tests/t507-raw12-to-dng-test.py`:** Exited `0` (`SUMMARY: 51 PASS, 0 FAIL`, including ExifTool `Validate=OK`, 192-px Unicorn match against firmware `0x405B2F7C`/`0x405B2F3C`, and 12 MP `4000x3000` unpack in `0.631 s`).
- **Fresh-code CLI & TIFF/DNG parser audit (inside `t508-raw-stage1-flash-readiness.py`):**
  - Independent 12-bit LE packer -> `raw12_to_dng.py convert` -> independent from-scratch TIFF/DNG parser confirmed strictly ascending IFD0 tags, `next_ifd == 0`, strict DNG 1.4/1.6 tag types (`CFARepeatPatternDim=SHORT`, `CFAPattern=BYTE`, `CFAPlaneColor=BYTE`, `CFALayout=SHORT`, `BlackLevel=RATIONAL`, `WhiteLevel=LONG`, `DefaultCropOrigin/Size=RATIONAL`, `ColorMatrix1=SRATIONAL(9)`, `AsShotNeutral=RATIONAL(3)`, `ActiveArea=LONG(4)`), EOF-aligned pixel strip, and bit-exact pixel recovery.
  - Confirmed overwrite refusal without `--force` (exit `1`) and confirmed `inspect` on an `18,000,000` B raw file ranks `1. 4000x3000  stride=6000  aspect=4:3 exact` first.
- **Code audit notes (no blocking bugs found; 3 minor operational caveats to keep in mind):**
  1. `--shift4` auto-scales default `WhiteLevel` (`4095 << 4 = 65520`) when `--white` is omitted, but does **not** scale user-supplied `--black` values (users passing `--shift4 --black ...` should provide already-scaled 16-bit black levels).
  2. Per DNG Spec, `CFAPattern` is relative to the top-left of `ActiveArea`; passing odd `top` or `left` in `--active` shifts CFA parity unless `--cfa` is adjusted accordingly (always prefer even crop origins).
  3. Overwrite safety checks `out_path.exists()` before `out_path.write_bytes(...)` (non-atomic vs `"xb"` and does not explicitly block `-o <same-as-input>` when `--force` is passed). Fine for offline single-user Mac conversion; keep `--force` off during normal use.

---

## 6. Reproducibility & Phase-1 Clearance Note

Command executed (read-only on all pinned artifacts):

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B tests/t508-raw-stage1-flash-readiness.py
```

- Result: **`SUMMARY: 76 PASS, 0 FAIL`**, exit code **`0`**
- Script SHA-256 (`tests/t508-raw-stage1-flash-readiness.py`): `db66eb4cf0c02eba7ccca709b287e408787ae43e0c0a13e32ab4953d84a5f022`

### Phase-1 Unsigned Clearance Status
- **Phase-1 unsigned candidate (`2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2`):** **CLEARED to proceed to Phase-2 offline owner signing.**
- **T-507 offline Mac converter (`9909797d8b87d1fd4352f9254c5d96999151379061a07cdcb417622fba061e3f`):** **CLEARED for offline post-capture `.RAW -> .DNG` inspection and conversion.**
- **Flash / deployment status:** **HOLD.** Not cleared for SD card copy or flashing until:
  1. Phase-2 offline signing produces `build/images/t506-V.bin` and `t506_splice_signed.py` emits `build/images/t506-raw-stage1-signed.dat`;
  2. Independent Phase-2 verification confirms the final signed image hash, `flash_gate.py` exit `0`, dual RSA verification against `owner_pub.pem`, and V-slot-only diff against this validated unsigned candidate;
  3. `plan-critic` reviews the live session plan; and
  4. Owner issues an explicit **Tier-3 go** with day-of SD card attestation.
