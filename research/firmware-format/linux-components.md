# T-013 — zImage, SquashFS and additive-checksum verification (legacy claims, in place)

**Task:** T-013 on `research/task-board.md`. **Date:** 2026-11-11.
**Question (P0):** in firmware **2.00**, is there an ARM Linux zImage at
`[0x82C3D20, 0x84C0D90)` and a SquashFS filesystem at `[0x86C3D20, 0x8FD2820)`
with the legacy-claimed hashes, headers and lengths, and do the first two
`firstburn` numbers equal those lengths?
**Question (P1):** is header field `0x1FC` an additive LE-u32 checksum over the
declared package extent, totalling 0 mod 2^32 in all four versions?

**Permissions used:** read-only, in-place. Nothing was extracted, materialised,
decompressed or executed; `firmware/original/` was opened `rb` only. No REA, no
disassembler, no architecture claims (T-012 owns instruction-level analysis).
Originals re-hashed after all work: unchanged.

**Grades.** `VERIFIED` = reproduced here with two independent implementations
and/or corroborating internal cross-field checks; promotion to project
`CONFIRMED` still requires T-014. `DETECTED` = pattern present, not proof of
function. `INCONCLUSIVE` = not decidable within the approved method.

Tools: Python 3.14.6 (`hashlib`, `struct`, `re`), Apple `shasum -a 256`
(SHA-2, 256-bit), Perl 5.x, `dd` from macOS. Script:
`scripts/firmware-format/linux_components.py` (read-only; modes default,
`--checksum`, `--selftest`, `--alternates`).

---

## 0. Input verification (STOP condition)

`shasum -a 256 firmware/original/<v>/FPUPDATE.DAT` and `stat -f %z`:

| Version | Bytes | SHA-256 | Expected | Result |
|---|---:|---|---|---|
| 1.01 | 162,254,474 | `a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d` | same | **PASS** |
| 1.20 | 163,727,242 | `a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9` | same | **PASS** |
| 1.30 | 163,630,698 | `72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b` | same | **PASS** |
| 2.00 | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | same | **PASS** |

The script independently re-verifies size and SHA-256 before every run and
exits `STOP` on mismatch. All four matched; the investigation proceeded.

---

## 1. zImage — `[0x82C3D20, 0x84C0D90)` in 2.00

### 1.1 Range arithmetic and hash

```
start 0x82C3D20 = 137,116,960
end   0x84C0D90 = 139,201,936
length           = 0x1FD070 = 2,084,976 B   (end − start, end-exclusive)
```

| Check | Observed | Claimed | Verdict |
|---|---|---|---|
| range length | 2,084,976 | 2,084,976 | **PASS** |
| SHA-256 (Python `hashlib`, 1 MiB chunks) | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` | same | **PASS** |
| SHA-256 (`dd bs=1 skip=137116960 count=2084976 \| shasum -a 256`) | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` | same | **PASS** (second toolchain) |
| `start = firstburn + 0x20000` | `0x82A3D20 + 0x20000 = 0x82C3D20` | — | **PASS** |

### 1.2 Header fields (offset relative to `z = 0x82C3D20`)

| Field | Absolute | Value | Check | Verdict |
|---|---|---|---:|---|
| u32 LE `z+0x24` | `0x82C3D44` | `0x016F2818` | documented ARM zImage header magic | **PASS** |
| u32 LE `z+0x28` (start) | `0x82C3D48` | `0x00000000` = 0 | — | observed |
| u32 LE `z+0x2C` (end) | `0x82C3D4C` | `0x001FD070` = 2,084,976 | — | observed |
| `end − start` | — | `0x1FD070` = 2,084,976 | equals range length | **PASS** |
| u32 LE `z+0x30` | `0x82C3D50` | `0x04030201` | not part of the claim; not interpreted | — |

First 32 bytes (hex, uninterpreted — instruction-level reading is T-012's):
`0000a0e1 0000a0e1 0000a0e1 0000a0e1 0000a0e1 0000a0e1 0000a0e1 11c08fe2`.

The magic `0x016F2818` occurs **exactly once** in the whole 2.00 file, at
`0x82C3D44` — i.e. at the claimed start, not one of many candidates. Negative
control: `0xDEADBEEF` occurs 0 times.

### 1.3 Version string (DETECTED only)

* `Linux version …` and literal `3.18.11`: **0 occurrences** in the 2,084,976-byte
  range. **INCONCLUSIVE** for the legacy "Linux 3.18.11" claim — a self-compressed
  kernel stores its banner inside the compressed payload, so absence in the
  container bytes is expected and is **not** counter-evidence.
* **DETECTED:** a well-formed gzip member header at `z+0x3193`
  (abs `0x82C6EB3`): `1f 8b 08 00 | mtime=0 | xfl=02 | os=03`, FLG=0, CM=8
  (deflate). This is consistent with a compressed kernel payload inside the
  zImage. Caveat: a 3-byte magic has ~12 % chance of appearing at least once in
  2 MB, so this is a *detection*; the header *validity* (CM/FLG/MTIME fields all
  canonical) is what makes it credible. No decompression was attempted (that
  would be extraction-adjacent and is not approved).

**zImage verdict: PASS** for range, length, hash, magic, and header start/end
arithmetic. Linux *version* and code architecture: **INCONCLUSIVE here** (T-012).

---

## 2. SquashFS — `[0x86C3D20, 0x8FD2820)` in 2.00

### 2.1 Range arithmetic and hash

```
start 0x86C3D20 = 141,311,264
end   0x8FD2820 = 150,808,608
length           = 0x90EB00 = 9,497,344 B
```

| Check | Observed | Claimed | Verdict |
|---|---|---|---|
| range length | 9,497,344 | 9,497,344 | **PASS** |
| SHA-256 (Python `hashlib`) | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` | same | **PASS** |
| SHA-256 (`dd \| shasum -a 256`) | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` | same | **PASS** (second toolchain) |
| ASCII `hsqs` occurrences in 2.00 | exactly **1**, at `0x86C3D20` | — | **PASS** |

### 2.2 Superblock at `0x86C3D20` (SquashFS 4.0 documented layout, u32/u64 LE)

| Off | Field | Value | Consistency check | Verdict |
|---:|---|---|---|---|
| 0 | magic | `68 73 71 73` = `hsqs` | expected | **PASS** |
| 4 | inodes | 858 | — | observed |
| 8 | mkfs_time | 0x6A7E81C8 = 1,786,675,656 | DERIVED UTC 2026-08-14T02:47:36Z (informational) | — |
| 12 | block_size | 131,072 (0x20000) | power of two; within 4 KiB–1 MiB | **PASS** |
| 16 | fragments | 28 | — | observed |
| 20 | compression | **1** (= zlib) | — | observed (matches claim) |
| 22 | block_log | 17 | `2^17 = 131072 = block_size` | **PASS** |
| 24 | flags | 0x02C0 | bits 6,7,9 = DUPLICATE, EXPORT, NO_XATTR | observed |
| 26 | no_ids | 1 | — | observed |
| 28 | version major | **4** | — | **PASS** |
| 30 | version minor | **0** | 4.0 as claimed | **PASS** |
| 32 | root_inode | 0x000000001C621318 | — | observed |
| **40** | **bytes_used** | **0x90EB00 = 9,497,344** | **== range length** | **PASS (key check)** |
| 48 | id_table_start | 0x90EAF8 | = bytes_used − 8 | **PASS** |
| 56 | xattr_id_table_start | 0xFFFFFFFFFFFFFFFF | absent ⇔ flag NO_XATTR set | **PASS** |
| 64 | inode_table_start | 0x909CD0 | < directory_table_start | **PASS** |
| 72 | directory_table_start | 0x90BEF1 | < fragment_table_start | **PASS** |
| 80 | fragment_table_start | 0x90E2D8 | < lookup_table_start | **PASS** |
| 88 | lookup_table_start | 0x90EAEA | < id_table_start = bytes_used − 8 | **PASS** |

Independent corroboration beyond the magic: version 4.0, `block_log` exactly
matches `block_size`, all table offsets lie inside `bytes_used` and are strictly
increasing in the documented order, the last table ends exactly at `bytes_used`,
and the absent-xattr-table sentinel agrees with the NO_XATTR flag. A file that
merely contained the string `hsqs` would not satisfy these simultaneous
constraints.

**No decompression / no `unsquashfs` was run** (not approved and not needed:
`bytes_used == declared length` is the falsifiable structural check).

### 2.3 Userspace / release strings (DETECTED only)

`OpenWrt`, `Chaos Calmer`, `spca6500`, `SPCA6500`, `15.05`: **0 occurrences**
in the range. **INCONCLUSIVE** for the legacy userspace claim. SquashFS metadata
and data blocks are zlib-compressed by default (compression id = 1), so absence
of plaintext is expected and is **not** evidence against the claim. No claim is
made either way about OpenWrt/Chaos Calmer/spca6500 content.

**SquashFS verdict: PASS** for range, length, hash, magic, compression id,
block size, version 4.0, and `bytes_used == length`. Contents/userspace:
**INCONCLUSIVE** by design.

---

## 3. `firstburn` cross-check — `0x82A3D20` in all four versions

Text block `[0x82A3D20, 0x82A3D4B)`, 43 bytes, NUL-terminated, re-read directly:

| Version | Text |
|---|---|
| 1.01 | `firstburn\n2170928\n8433915\n2490368\n33554432\n` |
| 1.20 | `firstburn\n2170872\n8185766\n4194304\n33554432\n` |
| 1.30 | `firstburn\n2170880\n8104968\n4194304\n33554432\n` |
| 2.00 | `firstburn\n2084976\n9497344\n4194304\n33554432\n` |

**2.00 (the P0 question):**

| Check | Value | Verdict |
|---|---|---|
| value 1 vs zImage length | 2,084,976 = `0x1FD070` | **PASS** |
| value 2 vs SquashFS length | 9,497,344 = `0x90EB00` | **PASS** |

**Cheap analogous-layout test in the other three versions (all decidable, no
offset hunting):** each file contains exactly one zImage magic (at the same
`0x82C3D44`) and exactly one `hsqs`. Parsing the header at `0x82C3D20` and the
superblock at the single `hsqs` gives:

| Version | zImage `end−start` | value 1 | SquashFS `bytes_used` | value 2 | `hsqs` − zImage start | value 3 |
|---|---:|---:|---:|---:|---:|---:|
| 1.01 | 2,170,928 | 2,170,928 ✔ | 8,433,915 | 8,433,915 ✔ | `0x260000` = 2,490,368 | 2,490,368 ✔ |
| 1.20 | 2,170,872 | 2,170,872 ✔ | 8,185,766 | 8,185,766 ✔ | `0x400000` = 4,194,304 | 4,194,304 ✔ |
| 1.30 | 2,170,880 | 2,170,880 ✔ | 8,104,968 | 8,104,968 ✔ | `0x400000` = 4,194,304 | 4,194,304 ✔ |
| 2.00 | 2,084,976 | 2,084,976 ✔ | 9,497,344 | 9,497,344 ✔ | `0x400000` = 4,194,304 | 4,194,304 ✔ |

This is 12/12 agreement across four files, so the `firstburn` block behaves as a
**component-geometry record** for these two components: value 1 = zImage
`end−start`, value 2 = SquashFS `bytes_used`, value 3 = SquashFS start − zImage
start (reserved span). Value 4 = 33,554,432 (`0x2000000`) is **not explained**
by anything measured here (out of scope; no claim).

---

## 4. Boundary and fill map (2.00)

| Range | Length | Fill | Verdict |
|---|---:|---|---|
| `[0x82C3D20, 0x84C0D90)` zImage | 2,084,976 | component | see §1 |
| `[0x84C0D90, 0x86C3D20)` gap 1 | 2,109,328 | `0x00` (all bytes tested) | **VERIFIED** |
| `[0x86C3D20, 0x8FD2820)` SquashFS | 9,497,344 | component | see §2 |
| `[0x8FD2820, 0x8FE3D20)` gap 2 | 70,912 | `0x00` (all bytes tested) | **VERIFIED** |
| `[0x8FE3D20, …)` following region | — | not mapped here (T-012) | boundary only |

Maximal `0x00` runs containing each gap (scan outwards until a non-zero byte):

* gap 1: `[0x84C0D8B, 0x86C3D20)`, **2,109,333 B** — begins **5 bytes before**
  the declared zImage end `0x84C0D90`. This matches the earlier observation
  `[0x84C0D8B, 0x86C3D20)` in `container-map.md` §7.1 (2,109,333 B) exactly.
* gap 2: `[0x8FD281B, 0x8FE3D20)`, **70,917 B** — begins **5 bytes before**
  `0x8FD2820`.

The 5-byte overlap is explained by the components' own trailing bytes being
zero, not by slack: the last 16 B of the zImage range are
`…7cd01f00 80d01f00 78d01f00 00000000` and the last 16 B of the SquashFS range
are `00000480 00000000 f2ea9000 00000000` — i.e. little-endian pointer values
whose high bytes are zero. The zero fill therefore starts inside the declared
extent; it does **not** imply the declared lengths are too long.

**Following structure.** The byte at `0x8FE3D20` is non-zero (first 16 B:
`ae0300ea 890000ea 900000ea 9b0000ea`). That offset is T-012's candidate
main-application start; only the boundary arithmetic is noted here
(`SquashFS end + 0x11500 = 0x8FE3D20`, gap 70,912 B of `0x00`). No identification,
no architecture, no disassembly is claimed by T-013.

---

## 5. P1 — header field `0x1FC` as an additive checksum

**Algorithm tested (as specified):** treat the file as LE u32 words over the
declared extent `[0, field@0x10)`; sum mod 2^32; the final partial word (extent
not a multiple of 4) is zero-padded to 4 bytes; the stored word at `0x1FC`
(508) is **inside** the summed extent; the `0x500` trailer is excluded.
Chunking for reproducibility: 1 MiB reads (multiple of 4, words never straddle
chunks), `struct.iter_unpack('<I')`, remainder added once as
`int.from_bytes(tail + b'\x00'*(4-rem), 'little')`.

| Version | extent `@0x10` | extent (B) | `%4` | stored `@0x1FC` | total mod 2^32 | Verdict |
|---|---|---:|---:|---|---:|---|
| 1.01 | `0x9ABCE8A` = file size | 162,254,474 | 2 | `0x17A50ADE` | `0x00000000` | **PASS** |
| 1.20 | `0x9C2428A` | 163,725,962 | 2 | `0xBD97FB5C` | `0x00000000` | **PASS** |
| 1.30 | `0x9C0C96A` | 163,629,418 | 2 | `0x7D95B06C` | `0x00000000` | **PASS** |
| 2.00 | `0x9E1D16A` | 165,794,154 | 2 | **`0x03B263C0`** | `0x00000000` | **PASS** |

The 2.00 stored word equals the legacy-claimed `0x03B263C0`. `extent + 0x500 =
file size` for 1.20/1.30/2.00; `extent = file size` for 1.01 (no trailer), which
ties this field to the already-confirmed trailer structure (`confirmed.md`
item 4).

**Negative control (required), in memory only.** 2.00, offset `0x100000`,
original byte `0x02` → `0xFD` (XOR 0xFF) applied inside the chunk buffer, never
written:
`total = 0x000000FB`, non-zero — exactly the flipped delta (0xFD−0x02 = 0xFB),
confirming the sum is genuinely additive. The on-disk byte was re-read
afterwards: unchanged (`0x02`).

**Competing hypotheses (`--alternates`), all four versions:**

| Hypothesis | 1.01 | 1.20 | 1.30 | 2.00 |
|---|---:|---:|---:|---:|
| declared LE form (selected) | `0x00000000` ✔ | `0x00000000` ✔ | `0x00000000` ✔ | `0x00000000` ✔ |
| big-endian u32 words | `0xDE5AE8C8` ✘ | `0x39C1BE3E` ✘ | `0xF30872D0` ✘ | `0x46BA21FA` ✘ |
| whole file incl. `0x500` trailer | `0x00000000`¹ | `0x0BBEB062` ✘ | `0x2215EA88` ✘ | `0x9CE73B94` ✘ |
| final partial word dropped | `0xFFFF0001` ✘ | `0xFFFF0001` ✘ | `0xFFFF0001` ✘ | `0xFFFF0001` ✘ |

¹ 1.01 has no trailer, so "whole file" is the same range — zero by construction.
The `0xFFFF0001` identity across all four is not a coincidence: the extent's last
two bytes are `0xFFFF` in every file, and `0xFFFF0001 + 0x0000FFFF = 0x100000000`.
That also means the rule "include the final partial word" is load-bearing: drop
it and every version fails.

**Independent implementation cross-check:** Perl, separate code path, chunked
`unpack("V*")` with `% 4294967296` per word, explicit tail `unpack("v")`:
2.00 total over `[0, 0x9E1D16A)` = `0x00000000`. **PASS.**

**Interpretation.** Because the stored word lies inside the summed range, the
zero total is equivalent to `stored = −Σ(other words) mod 2^32`. Four
independent files each satisfy this 1-in-2^32 relation, so `0x1FC` is
**VERIFIED as an additive LE-u32 correction word** over exactly
`[0, field@0x10)`. It is not a digest (a digest coincidence would not survive
the BE/trailer/partial-word discriminators in this pattern).

---

## 6. Per-claim verdict table

| # | Legacy claim | Verdict | Evidence | Unresolved remainder |
|---|---|---|---|---|
| 1 | zImage at `[0x82C3D20, 0x84C0D90)` | **PASS** | length 2,084,976 = `end−start`; hash matches via two toolchains | none for the range |
| 2 | zImage length 2,084,976 | **PASS** | §1.1 | none |
| 3 | zImage SHA-256 `877dc1b0…5cd5118` | **PASS** | Python + `dd\|shasum` | none |
| 4 | zImage header magic `0x016F2818` at `+0x24` | **PASS** | single occurrence in file, at `0x82C3D44` | none |
| 5 | zImage start/end fields valid | **PASS** | `0x00000000` / `0x001FD070`; difference = length | — |
| 6 | zImage "Linux 3.18.11" | **INCONCLUSIVE** | no plaintext banner; gzip member DETECTED at `z+0x3193` | needs decompression (not approved) or T-012 code evidence |
| 7 | SquashFS at `[0x86C3D20, 0x8FD2820)` | **PASS** | length + hash + `hsqs` at claimed start | none for the range |
| 8 | SquashFS length 9,497,344 | **PASS** | `bytes_used == range length` | none |
| 9 | SquashFS SHA-256 `8c8602a0…84b113` | **PASS** | Python + `dd\|shasum` | none |
| 10 | SquashFS 4.0 | **PASS** | major 4, minor 0; table ordering and offsets self-consistent | none |
| 11 | SquashFS zlib (compression id 1) | **PASS** | superblock `+20 = 1`; `block_log` matches `block_size` | data not decompressed |
| 12 | OpenWrt Chaos Calmer 15.05 / spca6500 | **INCONCLUSIVE** | 0 plaintext hits, expected under zlib-compressed metadata | needs approved decompression/`unsquashfs` |
| 13 | first two `firstburn` numbers = those lengths (2.00) | **PASS** | 2,084,976 and 9,497,344 | none |
| 14 | (extension) `firstburn` values 1–3 are the component geometry in 1.01/1.20/1.30 | **PASS** | 12/12 agreement, §3 | value 4 (`0x2000000`) unexplained |
| 15 | Checksum at `0x1FC`, 2.00 stored `0x03B263C0` | **PASS** | exact match | — |
| 16 | Checksum totals 0 in all four versions | **PASS** | 4/4 zero; BE/trailer/partial-word controls fail | semantics beyond "correction word" unknown |

**Contradictions with the legacy claims: none found** for P0/P1 as stated.
Two legacy elements are simply *not verifiable by this method* (Linux version,
OpenWrt userspace), and one legacy-adjacent expectation is **corrected in
wording**: the "0x00 run starts at `0x84C0D8B`" observation is real but the run
begins 5 bytes *inside* the declared zImage extent because those bytes are
zero high bytes of LE pointers — it is not padding that shortens the zImage.

---

## 7. What this does **not** establish

* **H8 is resolved only for these two identified regions** in the sense that a
  specific 2.08 MB block and a specific 9.50 MB block are structurally
  identified as a zImage and a SquashFS 4.0 filesystem (not ciphertext). It does
  **not** claim that every high-entropy region in the file is explained, that
  other regions are not compressed/encrypted, or that the container has no
  further transforms. The ≈7.92 bit/byte plateau elsewhere (H8) is untouched.
* Architecture and bootability of the zImage contents are **not** verified here;
  the ARM zImage magic is a container-format identifier, and instruction-level
  claims belong to T-012. Nothing was executed or emulated.
* The SquashFS is identified by superblock structure; its file *contents* were
  not read, listed or decompressed, so no claim is made about what it contains.
* The P1 result establishes an additive LE-u32 correction word over
  `[0, field@0x10)` including `0x1FC`. It does **not** explain the `0x500`
  trailer (H4 stays open), nor prove the checksum is *enforced* by any updater,
  nor that `0x1FC` is the only integrity mechanism.
* `firstburn` value 4 = 33,554,432 (`0x2000000`) remains unexplained.
  DRAMPAR3V, the trailer, and per-version payload layouts were not investigated.
* Single-agent result: grades are `VERIFIED`-in-task; promotion to project
  `CONFIRMED` requires T-014 independent validation.

---

## 8. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
shasum -a 256 firmware/original/*/FPUPDATE.DAT        # §0
stat -f '%N %z' firmware/original/*/FPUPDATE.DAT
python3 scripts/firmware-format/linux_components.py                # §1–4
python3 scripts/firmware-format/linux_components.py --checksum     # §5
python3 scripts/firmware-format/linux_components.py --selftest     # §5 negative control
python3 scripts/firmware-format/linux_components.py --alternates   # §5 discriminators

# second toolchain for the two hashes
dd if=firmware/original/2.00/FPUPDATE.DAT bs=1 skip=$((0x82C3D20)) \
   count=$((0x84C0D90-0x82C3D20)) 2>/dev/null | shasum -a 256
dd if=firmware/original/2.00/FPUPDATE.DAT bs=1 skip=$((0x86C3D20)) \
   count=$((0x8FD2820-0x86C3D20)) 2>/dev/null | shasum -a 256
```

The script opens every input `rb`, verifies size + SHA-256 first, and writes
nothing. Nothing in `firmware/original/` was modified; `firmware/extracted/`
remains empty.
