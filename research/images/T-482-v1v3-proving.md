# T-482 (XHF-734) — V1+V3 proving candidate (Phase 1 unsigned + Phase 2 signed)

**Status: SIGNED candidate produced offline (Phase 2 complete). HOLD still stands:
NOT deployed, no card/flash/camera action taken. The signed image below is a
build artifact only; deployment remains an owner action after an independent
flash-readiness review of the exact signed hash. Phase 1 sections (§1–§12) are
unchanged; Phase 2 is appended at the end.**

Tier 1 offline building only, into git-ignored `build/images/`, per the 2026-12-31
owner pivot (supersedes the EXIF/string tasks). No Linear writes were made by this agent;
Linear was read read-only (XHF-734, "In Progress").

## 1. What was built

Exactly **2 APP content bytes** changed vs stock, plus builder-owned recomputations:

| Change | APP offset | VA | Container offset | Stock → candidate |
|---|---|---|---|---|
| V1 FFSD_BRN rev digit | `0x9A0` | `0x400009A0` | `0x08FE46C0` | `0x36 ('6') → 0x37 ('7')` (NewVer 2.00.07) |
| V3 `cmp r3,#6` imm LSB | `0x486228` | `0x40486228` | `0x09469F48` | `0x06 → 0x00` (word `0xE3530006 → 0xE3530000`, `cmp r3,#0`) |

No V2, no string/EXIF edits, no cave bytes, no `.bss` changes, no UPD/header changes
except the recomputations in §4.

## 2. Pinned inputs (verified before use, fail-closed)

| Input | SHA-256 | Size |
|---|---|---|
| `firmware/original/2.00/FPUPDATE.DAT` (stock, read-only) | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | 165,795,434 |
| `scripts/images/t469_build_6stage.py` | `d302571214af6c307895dfd186d1d293fef35e119ff4dbacfe73fb68827cd349` | 70,306 |
| `scripts/images/flash_gate.py` | `57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0` | 9,558 |
| `owner_pub.pem` | `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` | 451 |

All four matched the task pins exactly at the start of the run. Starting `git status`
was clean. All Python runs used `python3 -B` with `PYTHONDONTWRITEBYTECODE=1`;
no new `.pyc` was created (the pre-existing `scripts/images/__pycache__/` contents
were left untouched).

## 3. Round-trip proof (before any modified image)

Command: `.venv/bin/python3 -B scripts/images/t469_build_6stage.py roundtrip` — **exit 0**

```
PASS stock provenance: firmware/original/2.00/FPUPDATE.DAT 165795434 B sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS UPD slice: firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin 666112 B sha256=4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
PASS APP slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin 14910464 B sha256=80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
PASS machinery pins: t396=06475b5d35a9f393... t339=b63c85329f7f9b98... inventory=9aab0148c71402b9...
PASS byte decode: 86 instruction pins + 16 literal pins
PASS decode: entry ranges + stage bands + hole tile [0x20000,0xE38400) exactly
PASS round-trip (a): 11-part decomposition/reassembly sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS round-trip: part hashes == T-339 parts-inventory.json
PASS round-trip (b): header + UPD slice + middle + APP slice + tail sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS round-trip (c): build/images/T-469-stock-roundtrip-candidate.dat sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68 (streaming byte compare clean)
PASS round-trip proof written: research/images/t469-roundtrip-proof.json
```

Stock reproduced **byte-for-byte** (output SHA-256 == stock SHA-256). The `build` mode
re-ran the same round-trip internally and passed (§5). The tracked proof file
`research/images/t469-roundtrip-proof.json` was rewritten with identical content
(`git status` showed no modification).

## 4. Protected regions (never changed; one sanctioned exception)

Sources: container layout `research/firmware-format/container-map.md` §2; update path
and integrity checks, checkpoint 3 §3.4/§3.5 (`research/checkpoints/2026-12-06-checkpoint-3.md`,
from `research/disassembly/T-119-official-update-authentication.md`); the builder's
region model (`research/images/t469-v1v3-proving-t482-manifest.json`); `flash_gate.py`
`PROTECTED`/`SANCTIONED` lists.

| Region | Range `[start,end)` | Result vs stock |
|---|---|---|
| Container header except correction word | `[0x00000000,0x000001FC)` | byte-identical |
| Correction word (**sanctioned exception**, owner 2026-12-07 after T-339/XHF-571) | `[0x1FC,0x200)` | only LSB differs: `0xC0 → 0xCB` (word `0x03B263C0 → 0x03B263CB`); recomputed sum == 0 |
| UPD (first stage) | `[0x200,0xA2C00)` | byte-identical |
| HDR1 | `[0xA2C00,0xA3C00)` | byte-identical |
| HDR2 | `[0xA3C00,0xA3D20)` | byte-identical |
| HDR3 | `[0x09E1C120,0x09E1CA70)` | byte-identical |
| DRAMPar3v block (destination/persistence UNKNOWN → treated protected) | `[0x09E1CA70,0x09E1D16A)` | byte-identical |
| Trailer incl. unsigned V slot | `[0x09E1D16A,0x09E1D66A)` | byte-identical (V slot still holds stock bytes) |

## 5. Build

Changespec: `research/images/t482-v1v3-changespec.json`
(SHA-256 `e051da7de79344cc6cf88089c80d6a021ba8a9f3ce74c677a573111bc65bafed`).

Command: `.venv/bin/python3 -B scripts/images/t469_build_6stage.py build research/images/t482-v1v3-changespec.json` — **exit 0**

```
PASS round-trip (a): 11-part decomposition/reassembly sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
...
PASS round-trip (c): build/images/T-469-stock-roundtrip-candidate.dat sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68 (streaming byte compare clean)
PASS build: build/images/T-469-v1v3-proving-t482-candidate.dat 165795434 B sha256=f9d4cedf2ac24e3caeb35cbb5e9cfaffce9ae2543d4ad418f85162e5a2c76ba7
PASS manifest: research/images/t469-v1v3-proving-t482-manifest.json
--- verify: built-candidate sha256=f9d4cedf2ac24e3caeb35cbb5e9cfaffce9ae2543d4ad418f85162e5a2c76ba7
    container sum: a=0x00000000 b=0x00000000 0x1FC=0x03b263cb (required 0x03b263cb)
    stage 9 (entry): recomputed=0x8e05 present=0x8e05 read@0x40000b94 [OK ]
    stage        11: recomputed=0xbde6 present=0xbde6 read@0x40000b98 [OK ]
    stage        23: recomputed=0xcd8f present=0xcd8f read@0x40000b9c [OK ]
    stage        28: recomputed=0xd350 present=0xd350 read@0x40000ba0 [OK ]
    stage        29: recomputed=0x9671 present=0x9671 read@0x40000ba4 [OK ]
    stage        32: recomputed=0xb757 present=0xb757 read@0x40000ba8 [OK ]
    checksum1=0x3823 checksum2=0x3f9d
    diff vs stock: 4 runs / 4 bytes
    verdict: PASS
```

- **Unsigned candidate:** `build/images/T-469-v1v3-proving-t482-candidate.dat`
  (git-ignored, non-deployable name), 165,795,434 B,
  SHA-256 `f9d4cedf2ac24e3caeb35cbb5e9cfaffce9ae2543d4ad418f85162e5a2c76ba7`
- **Builder manifest:** `research/images/t469-v1v3-proving-t482-manifest.json`,
  SHA-256 `fa5324063d79166b8621ad8fc13f72800694a9267d2daf1afbcc39ae8b22e6ff`

Standalone verify command
(`t469_build_6stage.py verify build/images/T-469-v1v3-proving-t482-candidate.dat`)
also exited **0, verdict PASS**, with the same stage table and `diff vs stock: 4 runs / 4 bytes`.

## 6. Byte-diff manifest vs stock (independent, fresh code)

Independent verifier: `scripts/images/t482_verify_unsigned.py`
(SHA-256 `11ea2789e54b39fa326d6251866d6469d66e4bc95a35c44235b60836f60f80e0`;
self-contained, imports nothing from the builder; **53/53 checks PASS, exit 0**).

**Exact differing byte offsets (4 bytes total) — no other container byte differs:**

| Container offset | Content | Stock → candidate | Origin |
|---|---|---|---|
| `0x000001FC` | correction word LSB | `0xC0 → 0xCB` (`0x03B263C0 → 0x03B263CB`; bytes `0x1FD..0x1FF` unchanged) | builder recomputation (net content −11) |
| `0x08FE46C0` | V1 rev digit | `0x36 → 0x37` | V1 change |
| `0x08FE48C4` | stage-29 expected word LSB (APP `0xBA4`, VA `0x40000BA4`) | `0x77 → 0x71` (word `0x00009677 → 0x00009671`; bytes +1..+3 `96 00 00` unchanged) | builder recomputation for V3 (−6) |
| `0x09469F48` | V3 `cmp` immediate LSB | `0x06 → 0x00` | V3 change |

All six expected stage words (u32LE at APP `0xB94..0xBA8`, stages 9/11/23/28/29/32),
candidate values: `0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9671, 0xB757`
(stock: `0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757`). Only stage 29 changed.
All six stage sums were recomputed fresh by the verifier (stock-table ranges,
stage-11 hole `[0x4C59,0x56D1)` included) and match the candidate words.

Neighbourhood of V3 verified: `0x40486224` = `0xE5D43009` (`ldrb r3,[r4,#9]`) unchanged;
`0x40486228` = `0xE3530000` (`cmp r3,#0`); `0x4048622C` = `0x9A000006` unchanged
(`bls 0x4048624C`).

APP `.bss` `[0xE37C00,0xE38400)`: byte-identical to stock (2,048 B). Observed fact,
stated for correctness: the stock *file* bytes in that range are **not** zero
(1,417 of 2,048 nonzero) — the region is zeroed at boot, so file identity, not file
zeroness, is the invariant. No candidate byte changed there (no cave in `.bss`).

## 7. Checksums / sums

| Quantity | Stock | Candidate | Note |
|---|---|---|---|
| Container additive sum `[0,T)`, `T=0x09E1D16A` | 0 | **0** (both implementations) | `T+0x500 == SIZE`; `T` field unchanged |
| `checksum1` = byte-sum APP `[0,0x40000)` & 0xFFFF | `0x3828` | **`0x3823`** | see discrepancy note below |
| `checksum2` = byte-sum APP `[0x40000,0xE38400)` & 0xFFFF | `0x3FA3` | **`0x3F9D`** (= −6, V3) | written by updater to NAND header `+0x44` at install (F126/T-476; gate prints `+0x42`/`+0x44`) |

> **Discrepancy vs the task prompt's stated expectation (flagged for the lead):**
> the prompt stated candidate `checksum1 = 0x3829` (+1 from V1 only). That overlooks
> the stage-29 expected-word LSB at APP `0xBA4` (`0x77→0x71`, −6), which lies inside
> checksum1's `[0,0x40000)` range. The correct value under the stated definition is
> `0x3823` (net −5). Three independent computations agree: this verifier, the T-469
> builder, and `flash_gate.py` all compute `0x3823`. No image was altered to force
> `0x3829`; the verifier asserts `0x3823` and prints the decomposition.

## 8. flash_gate results (verbatim stdout; stderr empty in all runs)

Unsigned candidate, `.venv/bin/python3 -B scripts/images/flash_gate.py build/images/T-469-v1v3-proving-t482-candidate.dat`
— **exit 0** (identical output with explicit `--stock firmware/original/2.00/FPUPDATE.DAT`, also exit 0):

```
image  build/images/T-469-v1v3-proving-t482-candidate.dat
sha256 f9d4cedf2ac24e3caeb35cbb5e9cfaffce9ae2543d4ad418f85162e5a2c76ba7

PASS          container sum: 0x00000000, must be 0
PASS          protected regions: identical to stock
PASS          boot-check code: identical to stock
PASS          boot checksum, stage 9: sum 0x8e05, word at 0x40000b94 is 0x8e05
PASS          boot checksum, stage 11: sum 0xbde6, word at 0x40000b98 is 0xbde6
PASS          boot checksum, stage 23: sum 0xcd8f, word at 0x40000b9c is 0xcd8f
PASS          boot checksum, stage 28: sum 0xd350, word at 0x40000ba0 is 0xd350
PASS          boot checksum, stage 29: sum 0x9671, word at 0x40000ba4 is 0x9671
PASS          boot checksum, stage 32: sum 0xb757, word at 0x40000ba8 is 0xb757
PASS          memory overwritten at startup: no changes there

Not in the image: the updater must write these to the NAND header:
  +0x42 0x3823 (APP below 0x40000)
  +0x44 0x3f9d (the rest)
Not covered by this gate:
  - whether the patched code is correct
  - whether an unused-looking area is really unused while the camera runs
  - whether the updater accepts the signature and version
  - anything that depends on the hardware

VERDICT: PASS
```

Stock control (`flash_gate.py firmware/original/2.00/FPUPDATE.DAT`) — **exit 0, VERDICT: PASS**
(identical structure; stage-29 sum/word `0x9677`; `+0x42 0x3828`, `+0x44 0x3fa3`).

Sitting-2 negative control (`flash_gate.py build/images/t461-c1-lever-fix-signed.dat`) — **exit 1**:

```
image  build/images/t461-c1-lever-fix-signed.dat
sha256 1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f

PASS          container sum: 0x00000000, must be 0
PASS          protected regions: identical to stock
PASS          boot-check code: identical to stock
FAIL          boot checksum, stage 9: sum 0xda0e, word at 0x40000b94 is 0x8e05
PASS          boot checksum, stage 11: sum 0xbde6, word at 0x40000b98 is 0xbde6
PASS          boot checksum, stage 23: sum 0xcd8f, word at 0x40000b9c is 0xcd8f
FAIL          boot checksum, stage 28: sum 0xd2e6, word at 0x40000ba0 is 0xd350
FAIL          boot checksum, stage 29: sum 0x966b, word at 0x40000ba4 is 0x9677
PASS          boot checksum, stage 32: sum 0xb757, word at 0x40000ba8 is 0xb757
FAIL          memory overwritten at startup: zeroed at startup (.bss and thread stacks): [0x40e38274,0x40e3827d), [0x40e3827e,0x40e3828d), [0x40e3828e,0x40e38291), [0x40e38293,0x40e38299), [0x40e3829a,0x40e3829c), [0x40e3829d,0x40e382a5) and 24 more

Not in the image: the updater must write these to the NAND header:
  +0x42 0x3829 (APP below 0x40000)
  +0x44 0x8b36 (the rest)
Not covered by this gate:
  - whether the patched code is correct
  - whether an unused-looking area is really unused while the camera runs
  - whether the updater accepts the signature and version
  - anything that depends on the hardware

VERDICT: FAIL (do not flash)
```

The gate discriminates (PASS on unsigned/stock, FAIL exit 1 on Sitting-2), and the
unsigned candidate clears it at exit 0. Per project rules this PASS is necessary,
not sufficient, and carries the gate's NOT_COVERED list.

## 9. Signing blob (for the owner's Phase-2 signature)

`signed_data = cand[:T] + cand[T+0x100:T+0x500]`, `T = 0x09E1D16A`

- Path: `build/images/t482-v1v3-signed-data.bin` (git-ignored), 165,795,178 B
- SHA-256: `b7dd760a8cb2c23c03beb4b317870de647ed58bc793240b5bff2e56764a2f711`
  (re-read from disk after writing; bytes and hash verified equal)
- `cand[T+0x100:T+0x500]` == `stock[T+0x100:T+0x500]` byte-for-byte (trailer header
  identical to stock). First 32 bytes at `[T+0x100,+0x120)`:
  `201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201`
- The unsigned V slot `[T,T+0x100)` currently equals stock's bytes (placeholder until
  Phase 2); the blob excludes it by construction.

**Owner signing command for Phase 2** (run from repo root; `owner_priv.pem` is a
placeholder for the private-key path the owner chooses — the key itself was never
handled, searched for, or read by this agent):

```
openssl dgst -sha256 -sign owner_priv.pem -out build/images/t482-V.bin build/images/t482-v1v3-signed-data.bin
```

## 10. Splicer (Phase-2 tool, proven by self-test in Phase 1)

`scripts/images/t482_splice_signed.py`
(SHA-256 `1f51597d224b67df6d66547613ace6a22745804424e8200a5d6a2fb210fcef98`;
rerun `shasum -a 256` to confirm — the file was hashed after its final edit).

- Real mode: `--v <path>` (+ explicit `--force` to overwrite). Pins unsigned SHA,
  signed-data SHA, `owner_pub.pem` SHA/size, SPKI DER length/SHA
  (`294 B`, `eff9a166…7635fe`), modulus length/SHA (`256 B`, `2b2b5c0d…ae51e`),
  `e=65537`, OID assert, OpenSSL-DER cross-check; any mismatch or an existing signed
  output/manifest → exit 2 before writing anything.
- Dual verification: (a) `openssl dgst -sha256 -verify`; (b) pure-Python PKCS#1 v1.5
  with the self-contained DER parser (`pow(sig,e,n)` byte-exact vs expected EM,
  `sig < n` asserted; DER prefix `3031300d060960864801650304020105000420`).
- Negative controls in `TemporaryDirectory` only: wrong-key signature, 1-byte-flipped
  V, genuine V over 1-byte-flipped signed data — all must fail both methods and be
  refused by the splicer.
- Splice asserts diff vs unsigned is non-empty and 100% inside `[T,T+0x100)`, writes
  `build/images/t482-v1v3-proving-signed.dat`, re-reads/hash-verifies, runs
  `flash_gate.py` and T-469 `verify` on the signed image, and records both verbatim
  plus all hashes in `research/images/t482-signed-manifest.json`. (In Phase 2,
  T-469 verify did refuse the signed image solely over the sanctioned V-slot
  trailer diff — see the Phase 2 section; the builder was not edited.)
- `--self-test` (run now, Phase 1): **exit 0, PASS**. Synthetic temp container from
  the real unsigned image (read-only), temp RSA-2048 keypair signing, dual verify OK,
  controls (i)–(iii) refused, temp splice diff 256 bytes all inside the V slot,
  `flash_gate.py` exit 0 on the temp signed image, temp dir cleaned up, zero files
  left in `build/` or git. (An initial self-test run caught and fixed a DER-parser
  off-by-one before any write; the pinned owner key then parsed cleanly and the
  rerun passed.)

## 11. Files created by this run

Git-tracked (untracked, hashes-only — no firmware bytes):

- `research/images/t482-v1v3-changespec.json`
- `research/images/t469-v1v3-proving-t482-manifest.json` (builder manifest)
- `scripts/images/t482_verify_unsigned.py` (independent verifier, 53 checks)
- `scripts/images/t482_splice_signed.py` (Phase-2 splicer + self-test)
- `research/images/T-482-v1v3-proving.md` (this report)
- `research/images/t482-signed-manifest.json` (Phase 2 signed manifest)

Git-ignored build artifacts:

- `build/images/T-469-v1v3-proving-t482-candidate.dat` (unsigned candidate)
- `build/images/t482-v1v3-signed-data.bin` (signing blob)
- `build/images/T-469-stock-roundtrip-candidate.dat` (rewritten by builder round-trip modes)

No tracked file was modified (`t469-roundtrip-proof.json` rewritten identically).
No commit/push was made (Phase 1 deliverable). Temp scratch logs were cleaned up.

## 12. For the independent validator — re-derive first

1. Unsigned candidate SHA-256/size and the exact 4-byte diff set (§6) from stock.
2. Container sum == 0 with correction word `0x03B263CB`; `T` field unchanged.
3. All six stage words and fresh recomputed stage sums (incl. stage-11 hole).
4. `checksum1 = 0x3823` (not `0x3829` — see §7 note), `checksum2 = 0x3F9D`.
5. Protected regions incl. trailer/V slot identical; `.bss` identical.
6. Signed-data blob hash `b7dd760a…f711` and trailer-header identity.
7. Splicer pins and `--self-test` rerun (temp-only) before Phase 2.

**NOT done in Phase 1:** owner signature, signed image, flash-readiness review,
independent validation, any live/card/flash action, any Linear write.
(Owner signature + signed image were completed offline in Phase 2 below;
everything else on that list remains not done.)

---

## Phase 2 — owner signature splice (signed candidate produced offline)

The owner signed `build/images/t482-v1v3-signed-data.bin` locally and placed
`build/images/t482-V.bin` (256 B). Command run:

```
.venv/bin/python3 -B scripts/images/t482_splice_signed.py --v build/images/t482-V.bin
```

**Exit 0.** Splicer output (condensed pin lines; full gate output in §P2.3):

```
PASS pins: unsigned f9d4cedf2ac2..., signed-data b7dd760a8cb2..., owner_pub 14a06c831071... (SPKI DER/modulus pins asserted during parse)
PASS owner_pub parse: OID 1.2.840.113549.1.1.1, modulus 256 B sha 2b2b5c0d2445..., e=65537, DER 294 B sha eff9a166bedb..., openssl DER cross-check OK
PASS genuine V: openssl rc=0 'Verified OK'; pure-Python PKCS#1 v1.5 exact EM match (sig<n=True)
PASS control (i): throwaway-key signature refused by openssl, pure-Python, and splicer
PASS control (ii): 1-byte-flipped V refused by openssl, pure-Python, and splicer
PASS control (iii): genuine V over 1-byte-flipped signed data refused by both methods and splicer
PASS negative controls (i)-(iii) all refused
PASS signed-data blob matches unsigned [0,T)||[T+0x100,T+0x500)
PASS splice written: build/images/t482-v1v3-proving-signed.dat 165795434 B sha256=579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4 (256 changed bytes, all in V slot)
PASS manifest: research/images/t482-signed-manifest.json sha256=ddcaf5015d98cfcfbd4b319fe8b41e57d19fc8109cf5c8dc287afa15763be83f
RETURN signed candidate: build/images/t482-v1v3-proving-signed.dat sha256=579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4
```

An independent spot-check after the run also gave
`openssl dgst -sha256 -verify owner_pub.pem -signature build/images/t482-V.bin build/images/t482-v1v3-signed-data.bin` → `Verified OK`, exit 0.

### P2.1 Exact signed artifacts

| Artifact | Path | Size | SHA-256 |
|---|---|---|---|
| Signed candidate | `build/images/t482-v1v3-proving-signed.dat` (git-ignored) | 165,795,434 | `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4` |
| Owner signature V | `build/images/t482-V.bin` (git-ignored) | 256 | `57985a4054034ce243f643db840fd9dca3940328d3b4715ea738d54f248e2015` |
| Signed manifest | `research/images/t482-signed-manifest.json` | 7,974 | `ddcaf5015d98cfcfbd4b319fe8b41e57d19fc8109cf5c8dc287afa15763be83f` |
| Splicer | `scripts/images/t482_splice_signed.py` | 34,943 | `1f51597d224b67df6d66547613ace6a22745804424e8200a5d6a2fb210fcef98` |

Signed SHA-256 above was computed independently with `shasum -a 256` after the
splicer run and matches the splicer's own re-read hash and the manifest.

### P2.2 Diff confirmations (independently recomputed)

- **Signed vs unsigned:** exactly **256 differing bytes**, all inside the V slot
  `[0x09E1D16A, 0x09E1D26A)` (contiguous run `[T,T+0x100)`); 0 differing bytes
  outside it (`[0,T)` and `[T+0x100,SIZE)` identical); slot bytes == owner's V.
- **Signed vs stock:** **260 differing bytes total** = the same 4 unsigned
  positions (`0x1FC`, `0x08FE46C0`, `0x08FE48C4`, `0x09469F48`) **plus 256 bytes
  inside the V slot** (every V-slot byte differs from stock's slot); 0 differing
  bytes anywhere else.

### P2.3 flash_gate on the signed image (verbatim)

Command recorded in the signed manifest (run by the splicer as a subprocess):
`.venv/bin/python3 -B scripts/images/flash_gate.py build/images/t482-v1v3-proving-signed.dat`
— **exit 0**. The same command with explicit
`--stock firmware/original/2.00/FPUPDATE.DAT` appended was also run separately:
**exit 0**, stdout identical, stderr empty.

```
image  build/images/t482-v1v3-proving-signed.dat
sha256 579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4

PASS          container sum: 0x00000000, must be 0
PASS          protected regions: identical to stock
PASS          boot-check code: identical to stock
PASS          boot checksum, stage 9: sum 0x8e05, word at 0x40000b94 is 0x8e05
PASS          boot checksum, stage 11: sum 0xbde6, word at 0x40000b98 is 0xbde6
PASS          boot checksum, stage 23: sum 0xcd8f, word at 0x40000b9c is 0xcd8f
PASS          boot checksum, stage 28: sum 0xd350, word at 0x40000ba0 is 0xd350
PASS          boot checksum, stage 29: sum 0x9671, word at 0x40000ba4 is 0x9671
PASS          boot checksum, stage 32: sum 0xb757, word at 0x40000ba8 is 0xb757
PASS          memory overwritten at startup: no changes there

Not in the image: the updater must write these to the NAND header:
  +0x42 0x3823 (APP below 0x40000)
  +0x44 0x3f9d (the rest)
Not covered by this gate:
  - whether the patched code is correct
  - whether an unused-looking area is really unused while the camera runs
  - whether the updater accepts the signature and version
  - anything that depends on the hardware

VERDICT: PASS
```

Per `flash_gate.py`'s own printed note, **`+0x42 = 0x3823` and `+0x44 = 0x3F9D`
are the values the FW1 updater must write to the NAND reserved-block header at
install time** (they are computed by the on-camera updater, not stored in the
container). `0x3823` net delta vs stock `0x3828` is −5 = V1 (+1, APP `0x9A0`)
plus stage-29 expected-word LSB (−6, APP `0xBA4`), both inside the
`<0x40000` checksum1 domain; `0x3F9D` is stock `0x3FA3` −6 from V3.

### P2.4 T-469 verify on the signed image (verbatim violation)

Command: `.venv/bin/python3 -B scripts/images/t469_build_6stage.py verify build/images/t482-v1v3-proving-signed.dat`
— **exit 1**. Exact relevant lines:

```
--- verify: build/images/t482-v1v3-proving-signed.dat sha256=579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4
    container sum: a=0x00000000 b=0x00000000 0x1FC=0x03b263cb (required 0x03b263cb)
    stage 9 (entry): recomputed=0x8e05 present=0x8e05 read@0x40000b94 [OK ]
    stage        11: recomputed=0xbde6 present=0xbde6 read@0x40000b98 [OK ]
    stage        23: recomputed=0xcd8f present=0xcd8f read@0x40000b9c [OK ]
    stage        28: recomputed=0xd350 present=0xd350 read@0x40000ba0 [OK ]
    stage        29: recomputed=0x9671 present=0x9671 read@0x40000ba4 [OK ]
    stage        32: recomputed=0xb757 present=0xb757 read@0x40000ba8 [OK ]
    checksum1=0x3823 checksum2=0x3f9d
    diff vs stock: 5 runs / 260 bytes
    VIOLATION: {'check': 'protected_region', 'region': 'P10_trailer', 'range': ['0x09e1d16a', '0x09e1d66a']}
    verdict: REFUSED
```

Classification: this refusal is **solely** the sanctioned V slot. The builder's
P10 check requires the whole trailer to equal stock, but stock's V slot holds
the stock signature, so any correctly re-signed image necessarily differs
there. The independent diffs in §P2.2 prove the signed trailer differs from
stock only within `[T,T+0x100)`. `flash_gate.py` is authoritative for trailer
sanction: its `SANCTIONED` list explicitly includes `(SUM_END, SUM_END+0x100)`
(the signature slot) while protecting everything else, and it PASSes at exit 0.
The builder was **not** edited to force a PASS.

## What was NOT emulated or tested

- No camera, PTP, or signature-staging execution of any kind; no boot; no updater run.
- `+0x42`/`+0x44` are written by the on-camera FW1 updater at install time — they are
  not container bytes, and their on-device write path was not executed here.
- LCD / version-gate behavior was assessed by static branch reading only (V1 rev digit,
  V3 `cmp r3,#0`); runtime version-display and gate decisions on hardware were **not**
  emulated or tested and remain for independent validation.
- No key-swap execution and no stock-revert path was live-run on this image.
- H13 recovery does not cover a post-load APP crash; note this image touches no code
  logic except the version-check immediate, places no cave bytes, and changes no `.bss`.
- `flash_gate.py` PASS remains necessary, not sufficient (its NOT_COVERED list applies):
  patched-code correctness, runtime use of apparently-unused areas, updater acceptance
  of signature/version, and all hardware-dependent behavior are unverified here.

**Phase 2 verdict: PASS (offline build/splice only).** Signed candidate SHA-256
`579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4` is pinned for
the independent flash-readiness review. HOLD stands: nothing was copied to a card,
no update was started, nothing was flashed.
