# T-117 — The 0x500 trailer: comparative structure, fields, entropy and competing interpretations

**Task:** T-117 · **Owner:** firmware-container · **Date:** 2026-11-15
**Question:** what is the real on-disk format of the 0x500 trailer appended to
1.20 / 1.30 / 2.00, and what can and cannot be decided about its purpose?
**Scope:** read-only byte analysis of the four original images. No extraction,
no materialisation, no decryption, no key search/recovery, no forgery, no
authentication bypass, no execution, no device interaction. Nothing under
`firmware/original/` was written; no generated artifact is committed.

**Tools:** Python 3.14.6 (`hashlib`, `mmap`, `struct`, `zlib`, `array`), macOS
26.6.2 (Darwin 25.6.0). Everything below is reprinted by two task-owned scripts
(§10); the report quotes their output, not hand-copied bytes.

**Inputs** (hashes re-verified inside the test script; they match
`research/firmware-format/container-map.md` §1 and `findings/confirmed.md`
item 6):

| Path | Bytes | Hex | SHA-256 |
|---|---|---|---|
| `firmware/original/1.01/FPUPDATE.DAT` | 162,254,474 | `0x9ABCE8A` | `a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d` |
| `firmware/original/1.20/FPUPDATE.DAT` | 163,727,242 | `0x9C2478A` | `a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9` |
| `firmware/original/1.30/FPUPDATE.DAT` | 163,630,698 | `0x9C0CE6A` | `72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b` |
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `0x9E1D66A` | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

All ranges are absolute file offsets and `[start, end)` end-exclusive.
Trailer-relative offsets are written `+0xNNN` and are **relative to T**, where
`T = u32 little-endian @ file offset 0x10`.

Confidence legend as in `AGENTS.md`: **CONFIRMED** (byte value plus an
independent arithmetic or 3/3 cross-version identity), **PROVISIONAL** (best
reading, falsifier named), **UNKNOWN**, **DETECTED** (pattern matched, nothing
implied about presence or use).

---

## 0. Result in one paragraph

The 0x500 trailer is a **fixed 0x500-byte record appended after the content
without alignment padding**, consisting of exactly four parts: a 256-byte
high-entropy, per-build value `V`; a 32-byte fixed, non-random constant
(`0x20,0x1f,…,0x01`); a 16-byte ASCII version field `"0.001.000\0"`; and a
68-byte scalar descriptor (17 little-endian u32 slots) followed by 908 zero
bytes. The descriptor is **byte-identical in all three trailers except two
u32 slots that contain T itself**: with those two fields zeroed the 0x80-byte
descriptor hashes identically 3/3 (`6907a538…74c4`). The only quantitative
relationship between trailer and content is those two T fields, which bracket
`[0, T)`. `V` is statistically indistinguishable from 256 uniform random
bytes, is unique per version (≈ half its bits differ between any two
versions regardless of how much content changed), occurs nowhere else in the
four images, is not a plain digest of any of the five plausible ranges at any
standard digest length, and carries no ASN.1/PEM/OID/archive framing. **The
field map is high-confidence; the purpose of `V` remains INCONCLUSIVE.**
Structure is consistent with a signature envelope but does not establish one,
and no key, key identifier, algorithm identifier or enforcement site is
present in the trailer itself.

---

## 1. Boundary derivation and the alignment finding

| | 1.01 | 1.20 | 1.30 | 2.00 |
|---|---|---|---|---|
| `u32@0x10` = T | `0x9ABCE8A` (162,254,474) | `0x9C2428A` (163,725,962) | `0x9C0C96A` (163,629,418) | `0x9E1D16A` (165,794,154) |
| file size | `0x9ABCE8A` | `0x9C2478A` | `0x9C0CE6A` | `0x9E1D66A` |
| size − T | `0` | `0x500` (1,280) | `0x500` | `0x500` |
| T mod 4 | 2 | 2 | 2 | 2 |
| T mod 16 | `0xA` | `0xA` | `0xA` | `0xA` |

**CONFIRMED** (test `B/*`): the length rule holds 4/4 and 1.01 is the
no-trailer control. This rederives `container-map.md` §3.2 and
`confirmed.md` item 4 from the bytes; no claim is copied.

Three observations that constrain any consumer:

1. **The trailer is not aligned.** `T ≡ 2 (mod 4)` in all four images, because
   the content ends with the `DRAMPAR3V` block: it starts at a 4-aligned offset
   in all four (`0x9ABC790` / `0x9C23B90` / `0x9C0C270` / `0x9E1CA70`) but is
   `0x6FA` bytes long, so it ends 2 mod 4. There is **no padding between content
   and trailer**: the last 16 content bytes are identical in all four images and
   are `8a 49 00 84 49 01 80 89 02 02 80 49 00 00 ff ff`.
2. **The descriptor is 4-aligned relative to T, not absolutely.** Every
   non-zero scalar parses as a sensible little-endian u32 at `T + 4k`
   (`+0x130, +0x134, …`), while the same bytes are 2-mod-4 misaligned in the
   file. Shifting the grid by ±2 bytes destroys the identity: on 1.20 the words
   at `+0x132` / `+0x136` read `0x428A0000` / `0x000109C2`, not `T`. A consumer
   therefore reads fields at *offsets from T*, i.e. the record is appended
   verbatim and addressed relative to the declared content length.
   **CONFIRMED** (value parse + T identity at `+0x134`/`+0x150`).
3. **The trailer is a pure append.** The 0x500 bytes immediately preceding T
   are byte-identical in all four files (`d41dbea7…7c0f`), including in 1.01,
   which has no trailer. Adding the trailer required no restructuring, no
   realignment and no change to the preceding 0x500 bytes. **CONFIRMED**
   (test `B/1.01 (T-0x174,T) equals 1.20 …`).

---

## 2. Annotated structure

### 2.1 Region table

| Rel. | Len | 1.20 absolute | 1.30 absolute | 2.00 absolute | Content | Grade |
|---|---|---|---|---|---|---|
| `+0x000` | `0x100` (256) | `[0x9C2428A,0x9C2438A)` | `[0x9C0C96A,0x9C0CA6A)` | `[0x9E1D16A,0x9E1D26A)` | opaque value `V`, per-build | bytes **CONFIRMED**, purpose **UNKNOWN** |
| `+0x100` | `0x20` (32) | `[0x9C2438A,0x9C243AA)` | `[0x9C0CA6A,0x9C0CA8A)` | `[0x9E1D26A,0x9E1D28A)` | `20 1f 1e … 02 01` (descending 32→1) | bytes **CONFIRMED**, role **UNKNOWN** |
| `+0x120` | `0x10` (16) | `[0x9C243AA,0x9C243BA)` | `[0x9C0CA8A,0x9C0CA9A)` | `[0x9E1D28A,0x9E1D29A)` | `"0.001.000"` + 7 NUL | bytes **CONFIRMED**; label (`container/format version`) **PROVISIONAL** |
| `+0x130` | `0x44` (68) | `[0x9C243BA,0x9C243FE)` | `[0x9C0CA9A,0x9C0CADE)` | `[0x9E1D29A,0x9E1D2DE)` | 17 × u32 LE descriptor | **CONFIRMED** (values), semantics **PROVISIONAL** |
| `+0x174` | `0x38C` (908) | `[0x9C243FE,0x9C2478A)` | `[0x9C0CADE,0x9C0CE6A)` | `[0x9E1D2DE,0x9E1D66A)` | all `0x00` | **CONFIRMED** |

Last non-zero trailer byte is `+0x170` (the low byte of the last u32); the
first all-zero byte is `+0x171`; the zero *field* region begins at `+0x174`.
So 372 of 1,280 bytes are used.

Sub-region hashes (all reproducible with `t117_trailer_map.py map`):

| Range | 1.20 | 1.30 | 2.00 |
|---|---|---|---|
| whole `0x500` | `94b77dfa802f91601bcdde30e0d676ee50d4ea5c800ea19721ec0e473c3a688d` | `501c6fbfd6e2ba9cecbd8275841cdff7668da6aaebc8d43852c24606b3fea7b2` | `5dba09a03aa61629638f6a861da21910d83674777a86dd222c29af6ebb9d69c3` |
| `V` `[+0x000,+0x100)` | `65ec6a7c40115df4e3e5bd4a5a973d78582fcb4ab20ac8ade2c89845943efc9b` | `0911f72c955f6bc89568702a475f540d7a2b4976094f65505a1f031465faf07d` | `035fbbd0986f8dec9c0524f8c5ac6c9bd7402a6595ee82bb694791a3ccc89d9f` |
| desc `[+0x100,+0x180)` | `cd670bd25527efbed99e85537784a5956061dd9f82323e56f95850acbe240f8e` | `ac964bb497b7c08b71769ed405c290fc007ab274ab1dda751fd21b33f69c8a7f` | `3bf3c4aaa9b6feb94218c78c46e3f100dd5eb9e05cb6866c13605f4440a5aac7` |
| constant32 | `4d9dd9451ec30afdac127017bab76d26d74f06efcfa8f27755b8b31aa3bfe4a8` | same | same |
| version field | `55126905634f905019fc296ce10fa9792220f27834e0720040c28b3187deb512` | same | same |
| zero fill `0x38C` | `41ced6daa116dc5db0ce8745f6380ddaffc5d997e9fc7f5604ec0031961c832c` | same | same |
| desc with `+0x134`/`+0x150` zeroed | `6907a5385ec543ec417f97368e383610920c189e23ee8f1671181aa3240174c4` | same | same |

The whole-trailer hashes reproduce `container-map.md` §6 exactly, which is an
independent confirmation that this task derived the same boundary, not that it
inherited the conclusion.

### 2.2 The descriptor, byte-exact (1.20 shown; `8a 42 c2 09` = T)

```
+0x100  20 1f 1e 1d 1c 1b 1a 19 18 17 16 15 14 13 12 11
+0x110  10 0f 0e 0d 0c 0b 0a 09 08 07 06 05 04 03 02 01
+0x120  30 2e 30 30 31 2e 30 30 30 00 00 00 00 00 00 00   "0.001.000\0..."
+0x130  00 00 00 00 | 8a 42 c2 09 | 01 00 00 00 | 00 00 00 00
+0x140  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
+0x150  8a 42 c2 09 | 00 01 00 00 | 01 00 00 00 | 01 00 00 00
+0x160  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
+0x170  01 00 00 00
+0x174  … 908 × 00 … EOF
```

### 2.3 Field table (17 little-endian u32 slots)

| Rel. | 1.20 abs | 1.20 | 1.30 | 2.00 | Class | Label and grade |
|---|---|---|---|---|---|---|
| `+0x130` | `0x9C243BA` | `0x00000000` | `0x00000000` | `0x00000000` | CONST | unknown zero slot — **UNKNOWN** |
| `+0x134` | `0x9C243BE` | `0x09C2428A` (163,725,962) | `0x09C0C96A` (163,629,418) | `0x09E1D16A` (165,794,154) | = T | content length / end of covered range — **CONFIRMED** (identity) / **PROVISIONAL** (label) |
| `+0x138` | `0x9C243C2` | `1` | `1` | `1` | CONST 1 | count/flag/type — **UNKNOWN** |
| `+0x13C`–`+0x14C` | `0x9C243C6…0x9C243D6` | `0` ×5 | `0` ×5 | `0` ×5 | CONST 0 | unused — **UNKNOWN** |
| `+0x150` | `0x9C243DA` | `0x09C2428A` | `0x09C0C96A` | `0x09E1D16A` | = T | start offset of `V` — **CONFIRMED** (identity) / **PROVISIONAL** (label) |
| `+0x154` | `0x9C243DE` | `0x00000100` (256) | `0x00000100` | `0x00000100` | CONST | length of `V` (= its observed length) — **CONFIRMED** (relation) |
| `+0x158` | `0x9C243E2` | `1` | `1` | `1` | CONST 1 | flag/count/type — **UNKNOWN** |
| `+0x15C` | `0x9C243E6` | `1` | `1` | `1` | CONST 1 | flag/count/type — **UNKNOWN** |
| `+0x160`–`+0x16C` | `0x9C243EA…0x9C243F6` | `0` ×4 | `0` ×4 | `0` ×4 | CONST 0 | unused — **UNKNOWN** |
| `+0x170` | `0x9C243FA` | `1` | `1` | `1` | CONST 1 | flag/count — **UNKNOWN** |

Evidence for the table as a whole: (a) all 17 slots are byte-pattern-consistent
as LE u32 at `T+4k`, and the two T-valued slots match the header's LE length
exactly (the BE reading of the same four bytes, e.g. `0x8A42C209` =
2,320,048,137, is far beyond any file quantity); (b) 15 of 17
values are constant 3/3 while exactly the two T-valued slots vary 3/3, so the
slot grid is not an artefact of coincidence — the varying values land on the
grid; (c) zeroing those two slots makes the 0x80-byte descriptor hash
identically in all three trailers.

**Width ambiguity, stated rather than resolved:** `+0x154` is `00 01 00 00`,
which is `256` as LE u32 *and* `256` as LE u16 followed by `0`. Nothing in the
bytes distinguishes 17 u32 slots from a mixed u32/u16 layout at these offsets.
The u32 reading is preferred only because every other slot is consistent with
it and because 0x100-as-length matches `V`'s measured length. **PROVISIONAL.**

### 2.4 Grouping models (all PROVISIONAL; the field table above is the observed fact)

| Model | Reading | For | Against |
|---|---|---|---|
| **A** flat record | 48-byte preamble (32-byte constant + version string) then a scalar block; `V` is the payload | simplest description of the bytes; no record boundaries need to exist | leaves the four `1`s and the zero gaps unexplained |
| **B** two 0x20-stride entries at `+0x130` and `+0x150` | `+0x130` = `{0, T, 1, 0, 0,0,0,0}`, `+0x150` = `{T, 0x100, 1, 1, 0,0,0,0}`, i.e. (offset, length[, count/flags]) for the content and for `V`; trailing `+0x170 = 1` is a separate scalar | `{T, 0x100}` is exactly `V`'s start and length; `{0, T}` is exactly the content span | the third stride slot `+0x170` does not have the same shape (only one non-zero word) |
| **C** 0x400-byte reserved metadata area | `[+0x100, +0x500)` is a 1,024-byte reserved area with 116 bytes used; `V` is the payload | `+0x100` is a round boundary; 0x500 = `0x100` payload + `0x400` area | nothing in the bytes marks a 0x400 area; the zero fill is uniform |

Discriminator for all three: instruction-level evidence of which offsets the
consumer reads (T-118). Byte-only analysis cannot separate them, and none of
them changes the crypto conclusions.

### 2.5 What the trailer does **not** contain (bounded negatives)

Tested over the whole `[T, T+0x500)` (part of the 139 checks, §10):

* **No algorithm identifier**: no OID (`2a 86 48 86 f7 0d …`), no `"RSA"`,
  `"SHA"`, `"AES"`, `"HMAC"`, `"SIG"` text, no DER `SEQUENCE`, no PEM armour.
* **No key material and no key identifier**: `V` is not constant across
  versions (so it is not a fixed key or certificate), and there is no second
  opaque 128/256-byte field. The only candidate "identifier" left is the
  constant 32-byte pattern or one of the four constant `1` fields — neither is
  distinguishable from a flag by bytes alone (**UNKNOWN**).
* **No record length field**: no u32 in the descriptor equals `0x500` or
  `0x400`. A consumer must derive the trailer length as `file_size − T` (or
  know it as a constant).
* **No checksum of `V`**: none of `crc32(V)`, `adler32(V)`, additive-u32 sum
  of `V`, or byte sum of `V` appears in any descriptor u32 slot.
* **No second copy** of `V`, of the descriptor, of the constant32 or of
  `"0.001.000"` anywhere in any of the four files. In particular the
  constant32 is **not** embedded in the frozen updater
  `[0x200,0xA2C00)` or in the main app: if device code uses it, it constructs
  it rather than storing it (a bounded negative; generated constants are a
  blind spot).

---

## 3. Cross-version comparison

### 3.1 Differing byte ranges between trailers

| Pair | Differing bytes | Ranges |
|---|---|---|
| 1.20 vs 1.30 | 262 / 1280 | `[0x000,0x100)`, `[0x134,0x137)`, `[0x150,0x153)` |
| 1.20 vs 2.00 | 261 / 1280 | `[0x000,0x100)`, `[0x134,0x137)`, `[0x150,0x153)` |
| 1.30 vs 2.00 | 259 / 1280 | `[0x000,0x100)`, `[0x135,0x137)`, `[0x151,0x153)` |

(The T-field ranges are 3 bytes, not 4, because the top byte of T happens to
coincide in each pair.) **Every** structural byte outside `V` and those two
slots is identical 3/3 — the trailer's format is stable across 1.20, 1.30 and
2.00, while its payload is not.

### 3.2 `V` is independent per build

| Pair | Hamming distance | Bytes differing |
|---|---|---|
| 1.20 vs 1.30 | 1,062 / 2,048 bits | 256 / 256 |
| 1.20 vs 2.00 | 1,040 / 2,048 bits | 255 / 256 |
| 1.30 vs 2.00 | 1,016 / 2,048 bits | 255 / 256 |

All three pairs sit at ≈ 50 % bit difference, i.e. the same as two independent
uniform draws — and they do so **regardless of how much content changed**:
`research/version-diff/changed-ranges.md` §3/§4 record 1.20→1.30 as a
predominantly in-place edit (content −96,544 bytes net) and 1.30→2.00 as a
rebuilt payload, yet `V`'s distance to its predecessor is the same ≈ 50 % in
both cases. That is the *expected* behaviour for any cryptographic digest or
signature of the whole content (avalanche), and equally the expected behaviour
for random data; it does exclude readings such as "`V` is a compacted/patch
encoding of what changed" or "`V` is an obfuscated copy of the changed
regions", which would have to explain a constant rate independent of change
size. **PROVISIONAL** (one line of evidence).

`V`'s first byte and integer bit length (big-endian reading):

| | msb | lsb | bit length |
|---|---|---|---|
| 1.20 | `0x04` | `0xAC` | 2,043 |
| 1.30 | `0x9C` | `0xCA` | 2,048 |
| 2.00 | `0xB5` | `0x6D` | 2,048 |

Two of three have an **even** least-significant byte. That is normal for a
random or signed integer value and abnormal for an RSA modulus (always odd),
which reinforces "`V` is a per-build value, not the key" — but with n = 3 this
is corroboration, not proof (**PROVISIONAL**).

---

## 4. `V`: entropy, statistics, and what they do not show

| Metric | 1.20 | 1.30 | 2.00 | Reference |
|---|---|---|---|---|
| empirical entropy (bits/byte, 256 samples) | 7.1330 | 7.1575 | 7.1775 | ≈ 7.28 expected for 256 uniform draws over 256 bins; 8.0 is unreachable at n = 256 |
| χ² vs uniform (df = 255) | 266.0 | 252.0 | 264.0 | mean 255, sd ≈ 22.6 |
| monobit z | −1.19 | +1.81 | −0.93 | \|z\| < 2 expected 95 % of the time |
| distinct byte values | 157 | 158 | 164 | ≈ 162 expected (256·(1−e⁻¹)) |
| distinct 16-byte blocks | 16 / 16 | 16 / 16 | 16 / 16 | no internal repetition |
| repeated 4-byte words | 0 / 64 | 0 / 64 | 0 / 64 | ≈ 5×10⁻⁷ expected — a **low-power** check, listed for completeness |

**Interpretation, deliberately narrow.** `V` is *indistinguishable from 256
uniform random bytes* by every cheap test applied. Consequences:

* `container-map.md` §6 calls the blob "high-entropy" and §7.2 reports a
  ≈ 7.92 bit/byte plateau for large payload windows. Applied to `V`, neither
  number discriminates: **7.13–7.18 bits/byte is what 256 uniform bytes look
  like at that sample size**, so the trailer's entropy figure is consistent
  with uniform data and says nothing about whether `V` is encrypted, signed or
  random. (The §7.2 plateau is a different measurement on 1 MiB windows and is
  not invalidated by this; it simply does not transfer to a 256-byte field.)
* Uniformity is compatible with: an asymmetric-crypto output (signature or
  ciphertext), a keyed digest truncated/extended to 256 bytes, a random nonce,
  a build-unique opaque identifier, or compressed-then-encrypted data. It is
  **not** discriminating, and no amount of further statistical testing on 256
  bytes will make it discriminating.

---

## 5. Checksum scope vs trailer (re-derived, distinct from T-121)

Hypothesis: the additive correction word at `0x1FC` makes the sum of LE u32
words over `[0, u32@0x10)` zero mod 2³², final partial word zero-padded.

| File | stored `0x1FC` | Σ`[0,T)` LE pad-tail | control: drop 2-byte tail | control: BE words | control: Σ`[0x200,T)` | Σ`[T,EOF)` | Σ`[0,EOF)` |
|---|---|---|---|---|---|---|---|
| 1.01 | `0x17A50ADE` | `0x00000000` | `0xFFFF0001` | `0xDE5BE8C8` | `0xCE5AC09B` | `0` (empty) | `0x00000000` |
| 1.20 | `0xBD97FB5C` | `0x00000000` | `0xFFFF0001` | `0x39C2BE3E` | `0x280E741D` | `0xB0840BA0` | `0x0BBEB062` |
| 1.30 | `0x7D95B06C` | `0x00000000` | `0xFFFF0001` | `0xF30972D0` | `0x68172B4D` | `0xEAAC21F2` | `0x2215EA88` |
| 2.00 | `0x03B263C0` | `0x00000000` | `0xFFFF0001` | `0x46BB21FA` | `0xE1815FF9` | `0x3BB49CC9` | `0x9CE73B94` |

This rederives `confirmed.md` item 15's numbers (including 1.01
`0x17A50ADE` and 2.00 `0x03B263C0`) and adds the **scope** statement that
matters here:

* The checksum domain **ends exactly at T** in all four files, and the trailer
  is outside it 3/3. A consumer that summed to EOF would see a non-zero total
  and reject every trailered image — so any consumer of this checksum must use
  `u32@0x10` as the domain end.
* Because `0x1FC` lies inside `[0,T)`, appending the trailer cannot change the
  checksummed value at all. Adding the 0x500 record therefore did not require
  recomputing the container checksum — consistent with the trailer being
  produced by a *separate, later* step than the container packing, and
  implying the container's own integrity field says nothing about the trailer.
  (**PROVISIONAL** inference about process order, not about enforcement.)
* Whether anything enforces either the checksum or any trailer property is
  **not** established here. T-121 owns the checksum's regression consolidation;
  the updater's behaviour is T-118's.

---

## 6. Standardised-crypto-container tests

**These are detection-level results, not verification.** A zero hit says "no
such encoding is present"; it never says "therefore it is/ is not scheme X".
Every positive-control result below is likewise detection only.

Run over `[T, T+0x500)` only, with a positive control proving the matcher
works (a synthetic buffer with an inserted CMS OID is detected).

| Test | Result (3/3 images) | What it means |
|---|---|---|
| DER `30 81` / `30 82` SEQUENCE | **0 hits** | no DER-encoded object starts in the trailer |
| PKCS#7/CMS `signedData` OID (`06 09 2A 86 48 86 F7 0D 01 07 02`) | **0 hits** | not a CMS/PKCS#7 SignedData blob |
| PKCS#1 `rsaEncryption` OID | **0 hits** | no embedded RSA public key |
| PEM armour (`-----BEGIN`), `ssh-rsa` | **0 hits** | no textual key/signature |
| ZIP / gzip / PGP / `age` magic | **0 hits** | not an archive or an age file |
| PKCS#1 v1.5 block prefix `00 01 FF FF` | **0 hits** | expected even if `V` *is* RSA: the padding lives inside the public-key operation, not in the stored signature |
| ≥ 8 consecutive `0xFF` | **0 hits** | no erased/blank region inside the trailer |
| plain digest of `[0,T)`, `[0x200,T)`, `[0,T−0x100)`, `[0,T−0x500)`, `[0x200,T−0x800)` | **no hit** for MD5/SHA-1/SHA-256/SHA-512 at **any** byte offset in the trailer (1,217–1,265 windows depending on digest width) | `V` is not a stored digest of the obvious ranges, and the trailer holds no such digest anywhere else either |

**Correct framing of these negatives (important):**

* Absence of ASN.1/PEM/OIDs is **not** evidence against RSA signatures. A
  PKCS#1 v1.5 or PSS signature's stored value is the raw public-key operation
  output: no structure is visible until a public key is applied. The same is
  true of RSA ciphertext. The negatives above therefore eliminate *container*
  encodings, and nothing more.
* The `0xFF`-run and `00 01 FF FF` absences are likewise uninformative for RSA
  and mildly informative against a naive "here is a raw padded block" format.
* Length reasoning is the one structural argument available without a key:
  **256 bytes is not the output length of any standard hash** (MD5 16, SHA-1
  20, SHA-256 32, SHA-384 48, SHA-512/Whirlpool 64, SHA3-512 64), and is
  unusual for a MAC (typical 16–64). 256 bytes is the natural width of
  RSA-2048 and a plausible plaintext length for a 240-byte metadata block
  under a 16-byte-block cipher. This **narrows** the field from "any digest"
  to "asymmetric-crypto-sized or opaque", and cannot go further by bytes.

`V` bit length 2,043 (1.20) is 1/32-probability-unusual for a uniform
2048-bit draw — noted for completeness, not treated as evidence.

---

## 7. Competing interpretations, with explicit positives, negatives and deciders

**H-117a — authenticity envelope: `V` is a signature over `[0,T)` (RSA-2048
raw / PKCS#1 v1.5 / PSS), the descriptor declares the covered span and the
signature length.**
*For:* 256-byte uniform value; descriptor fields `{0, T}` and `{T, 0x100}` read
naturally as "content span" and "signature offset/length"; descriptor is a
constant 3/3 format template with only the covered-length fields varying;
the record is a separate append that ignores the container checksum; 1.01
(the pre-envelope build) has no record at all.
*Against:* no key, key id, algorithm id or certificate in the trailer, so
nothing here can be *positively* checked and the envelope is not
self-describing; no digest of the content exists anywhere in the record (as
expected for a signature, but it removes the cheap corroboration a manifest
would have provided); the 32-byte non-random constant and the four `1`s have no
identified role in an envelope.
*Decides it:* a correctly extracted public key (or a device-side verification
routine) such that the public-key operation on `V` yields a valid encoding of a
digest of `[0, T)` (or of an identified subrange). Falsified if a correctly
extracted key/algorithm fails on all three images, or if no verification
material exists in the package and the device never reads `V`.

**H-117b — keyed digest / MAC.**
*For:* descriptor shape fits; MACs are cheap and common in firmware pipelines.
*Against:* 256 bytes is 4–16× any standard MAC width; no truncation/parameter
structure is recorded; a MAC would normally be accompanied by a key id.
*Decides it:* a device-side reference to a keyed-hash routine applied to
`[0,T)` with output length 256 (implausible) — otherwise this is the weakest
candidate.

**H-117c — encrypted metadata / ciphertext.**
*For:* 256 = 16 × 16 (block-cipher multiple) and = RSA-2048 width; uniformity;
per-build variation; the 32-byte constant is the right size for a key/IV
descriptor; no plaintext metadata exists anywhere in the trailer, yet a
"version/signature record" would plausibly carry more metadata than 116 bytes
of mostly zeros.
*Against:* an IV or key would not be the fixed countdown `0x20…0x01` (unless
it is a deliberate test/placeholder value); an encrypted record would normally
store its own plaintext length and algorithm; a `{0, T}` pair describes the
*content*, not a 240-byte plaintext.
*Decides it:* a successful decryption under any key derivable from the package
(untested here, see §8) yielding structured metadata, or a device-side
decrypt routine touching `V`.

**H-117d — proprietary / non-crypto per-build value.**
*For:* no key material, no algorithm id, no framing, no digest relation;
uniform-but-arbitrary values are exactly what a nonce, build serial, or
obfuscated blob look like; the 0x500 reservation with 908 zero bytes looks
like a *slot* kept for future/optional content rather than a tight encoding.
*Against:* 0x500 = 1,280 bytes is a large reserved slot for a 256-byte value;
if the value were merely informational, the two `T` fields would be redundant
(the length is already in the header); the presence of a `{offset,length}`
description is more characteristic of a *signed/covered* object than of an ID.
*Decides it:* absence of any reader for `T+0x000…+0x174` in both candidate
executables, plus no change in consumer behaviour across 1.01 → 1.20.

**H-117e — composite (most likely shape of the truth):** the descriptor is a
**generic 0x500-byte envelope slot** (format version `"0.001.000"`, a fixed
32-byte prologue, a payload descriptor) whose single 256-byte payload happens
to be filled with an RSA-2048-sized opaque value in these three builds; purpose
(signature vs ciphertext vs ID) is decided by consumer code that is **not in
the trailer**. This reading is compatible with every observation above and
predicts that the constant 32 bytes and the `1`s will decode as format
bookkeeping (type/length/count), not crypto parameters.
*Decides it:* identifying the consumer and the offset table it uses (§8, §9).

**Status of H4 (`findings/hypotheses.md`):** unchanged in substance, now better
bounded — *structure consistent with an envelope; purpose INCONCLUSIVE*. No
promotion is proposed.

---

## 8. Interpretation limits — what cannot be decided from these bytes

1. **No key, no verification.** Every crypto statement here is at *detection*
   level or is a length/entropy argument. Nothing in this task verifies,
   forges, or bypasses anything. `V`'s purpose stays **INCONCLUSIVE**.
2. **The frozen updater cannot be the whole story.** `[0x200,0xA2C00)` is
   byte-identical in all four images (re-verified, `4bdcdb06…8976`), including
   1.01 which has **no** trailer. So the same consumer bytes are present in a
   file with a trailer and one without. Whatever reads or enforces the trailer
   either (i) tolerates its absence (skip-if-absent), or (ii) is not in that
   region at all — e.g. in the per-version main app (which is replaced every
   release) or in device ROM/boot code outside the package, or (iii) nothing
   enforces it. **This does not establish non-enforcement**; it constrains
   *where* enforcement can be. (**PROVISIONAL**, derived from two confirmed
   facts; instruction-level resolution is T-118's.)
3. **No semantic labels are proven.** "covered range", "signature length",
   "type/flag", "container format version" are labelled **PROVISIONAL**. The
   values and their constancy are **CONFIRMED**; the meanings are not.
4. **`V`'s generation is opaque.** Bytes cannot distinguish signature,
   ciphertext, MAC and random ID, and the 256-byte sample size makes further
   statistics pointless. Only a key, a consumer, or an independent sample of
   another trailered image can discriminate.
5. **Untested in T-117 (deliberately):** decrypting `V` under a key guessed
   from the trailer's own constants (e.g. AES-256 with key `0x20…0x01`);
   searching the executables for a 2048-bit modulus or for readers of the
   trailer fields (T-118 owns instruction-level analysis and §9 proposes the
   byte-level census); testing whether the camera accepts a modified trailer
   (forbidden). Each is a one-line falsifier for a specific hypothesis and is
   named in §9 so it is not lost.

---

## 9. Single best next experiment

**Bounded "verification-material and consumer census" over the four original
images (byte-level, no disassembly), coordinated with T-118 so the two do not
duplicate:**

1. **Material census (decides H-117a/b/c vs H-117d).** Search the whole 2.00
   file *outside* the trailer for constants that could verify or decrypt `V`:
   (a) every 256-byte window that is invariant across 1.01 ↔ 2.00 and has
   RSA-modulus shape (MSB set, odd) — the frozen updater is the prime location
   because it is identical across releases; (b) any 32-byte window equal to the
   trailer's constant32 in obfuscated/reversed/bit-inverted form; (c) any
   occurrence of the ASCII `"0.001.000"` produced dynamically as immediate
   halves. A positive in (a) turns "signature" from *consistent* into
   *testable*; a bounded zero across the whole package is itself decisive
   evidence that the package carries no verification material.
2. **Consumer census (decides H-117e and §8.2).** Using the shared index
   (`scripts/analysis/locate.py refs`), look for references to the trailer
   field offsets `0x10/0x100/0x130/0x134/0x150/0x154/0x174` and to
   `file_size − T`-style length arithmetic, first in the frozen updater and
   then in the per-version main app. A hit only in the main app implies
   *post-flash* self-check or downgrade protection, not pre-flash verification
   — a materially different security conclusion — and would explain the
   absent-from-1.01 record without a frozen-updater change.

**Why this is the best next step:** it is the cheapest experiment that can
move `V`'s purpose from INCONCLUSIVE to PASS/FAIL, it needs no new inputs and
no key recovery, and its negative outcome (no material, no reader) is exactly
as decision-relevant as a positive one for the persistent-firmware question.

---

## 10. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# annotated map (regions, hashes, hexdump, field table) for one image
python3 scripts/firmware-format/t117_trailer_map.py map firmware/original/2.00/FPUPDATE.DAT

# cross-version identity/difference, template hash, V statistics table, content tail
python3 scripts/firmware-format/t117_trailer_map.py compare

# checksum scope rederivation with controls
python3 scripts/firmware-format/t117_trailer_map.py scope

# 139 assertions (provenance, structure, statistics, digest sweep,
# container scan, checksum scope, descriptor negatives) + controls
python3 scripts/firmware-format/t117_trailer_tests.py
```

Observed on 2026-11-15: `t117_trailer_tests.py` → **139 checks, 0 failed**,
exit 0. The test script fails closed if any pinned SHA-256 or size is wrong, so
it cannot silently analyse a different file set. Both scripts are read-only
(`mmap(ACCESS_READ)`); neither writes to disk; neither executes payload bytes.

| Script | Purpose | Side effects |
|---|---|---|
| `scripts/firmware-format/t117_trailer_map.py` | `map` / `compare` / `scope` / `all` | stdout only |
| `scripts/firmware-format/t117_trailer_tests.py` | 139 PASS/OBS checks, exit 0/1 | stdout only |

---

## 11. Verdict

| Question (T-117 deliverable) | Verdict |
|---|---|
| Annotated trailer structure with field-level confidence | **PASS** — four regions, 17 u32 slots, per-field evidence and grade (§2) |
| Cross-version comparison with exact bytes/hashes | **PASS** — differing ranges, template hash, per-version `V` hashes, Hamming distances (§3) |
| Padding / alignment / length indicators | **PASS** — no inter-record padding, T-relative alignment, 908-byte zero fill, no stored trailer length (§1, §2.5) |
| Additive checksum vs trailer scope | **PASS** — rederived and scope-separated (§5) |
| Entropy / byte statistics with negative and alternative explanations | **PASS** — quantified, small-sample caveat, non-discriminating (§4) |
| Standardised-crypto-container tests | **PASS** — 0 hits with positive controls, plus correct framing of what they do *not* rule out (§6) |
| Composite-purpose hypotheses with positives/negatives/deciders | **PASS** — H-117a…e (§7) |
| Purpose of `V` | **INCONCLUSIVE** — no key, no key/algorithm identifier, no consumer identified; no promotion proposed |
| Enforcement of anything in the trailer | **UNKNOWN** — and constrained to outside the frozen updater region unless presence-tolerant (§8.2) |

Nothing in this report supports treating the trailer as a signature,
as verified integrity, or as a barrier to or enabler of persistent firmware
modification. It supports one negative of practical value: **the package
itself contains no key material, no algorithm identifier and no self-describing
crypto container**, so any verification that exists must be implicit in device
code or in the `"0.001.000"` format version.
