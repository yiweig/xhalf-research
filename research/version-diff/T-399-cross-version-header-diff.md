# T-399 — cross-version container header / part-descriptor / trailer diff

**Task:** T-399 (Linear `XHF-635`), team XHF. **Role:** `firmware-diff` subagent.
**Date:** 2026-12-12. **Mode:** offline, read-only. No camera, USB, live round,
execution, extraction, build, flash, or Linear/Notion write. No firmware byte was
executed or written.

**Question (owner's, 2026-12-12):** the flash plan's accepted ROM-leg bound rests on
the official-update argument — every official update passes the same verifier through
the same updater. Does that argument have a **stored-checksum hole**: a field in the
container header, a part descriptor or the trailer that every official release
maintained silently and that the two candidate images (T-388 / T-396) did not update?

**Outputs.** This report and `scripts/version-diff/t399_header_diff.py`
(SHA-256 `62a3021f72ae1e712e18c219a5a4daa71374983fd74599177a9f1402ba470fba`).
Run `python3 -I -B scripts/version-diff/t399_header_diff.py` → exit 0,
199 lines, deterministic stdout SHA-256
`bdb9e70d0482ca40b1db946ab78a23dadf80d159c5df3d07d03e5cb007770779`
(two consecutive runs byte-identical). Self-test `--self-test` → **7/7 PASS**.

> **Path deviation (permission, not preference).** The task suggested
> `research/disassembly/T-399-…` and `scripts/disassembly/t399_*.py`. The deployed
> `firmware-diff` permission set allows edits only under `research/version-diff/*`
> and `scripts/version-diff/*`; the `disassembly/` paths are denied by the tool.
> This report and script therefore live at the permitted paths. Same deviation as
> T-339 (XHF-571) documented; content is unaffected.

---

## 0. Verdict (short)

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Does the P0 container header contain an unexplained field that changes with APP content? | **No.** Its 5 differing slots are all size/offset (`0x10/0x1C/0x24/0x28`) or the `0x1FC` correction word. | **CONFIRMED** (4/4 byte diff) |
| 2 | Does any of the 11 parts' header/descriptor? | **No.** P1, HDR1, HDR2, both BPBs and DRAMPAR3V are byte-identical 4/4; HDR3 changes once (19→21, two named records); the P7 `FFSD_BRN` block is a version field. | **CONFIRMED** |
| 3 | Does the trailer? | **One field.** The 256-byte per-build value `V` is **UNEXPLAINED** and changes at every release; the two `T`-valued descriptor slots are sizes. | bytes **CONFIRMED**; `V`'s purpose **UNKNOWN** |
| 4 | **Decision rule** | The header and **every part descriptor** are clean. The trailer's `V` is the **named candidate** (unexplained + changes at every release; the correlation test is undetermined with no negative control). **⇒ STOP per the pre-declared rule.** But `V` is provably **outside the updater's additive-checksum domain** and has no held reader, so it is not a candidate for the *container verifier*. | **STOP, named candidate** |

**One-line verdict:** *no stored-checksum hole exists in the header or any part
descriptor; the single unexplained field is the trailer's per-build `V`, which the
container verifier's checksum cannot cover — named as the rule's candidate, with the
consumer census (T-117 §9) as the decisive test.*

---

## 1. Inputs, provenance, method

### 1.1 Inputs (size + SHA-256 re-verified in-run; abort on any drift)

| Version | Path | Size (B) | SHA-256 |
|---|---|---:|---|
| 1.01 | `firmware/original/1.01/FPUPDATE.DAT` | 162,254,474 | `a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d` |
| 1.20 | `firmware/original/1.20/FPUPDATE.DAT` | 163,727,242 | `a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9` |
| 1.30 | `firmware/original/1.30/FPUPDATE.DAT` | 163,630,698 | `72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b` |
| 2.00 | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

These are the four SHAs recorded in the T-339 (XHF-571) / F117 chain and in
`research/firmware-format/container-map.md` §1; all four match the on-disk
`SHA256SUMS`. The two extracted slices T-339 pins (UPD, 2.00 APP) were not needed
here; the whole containers were read directly.

### 1.2 Method — field-mapped, not a blob diff

The four files have different lengths and, after `0x82A3D20`, different internal
offsets. The comparison therefore aligns by **detected structure** (T-339's 11-part
map), never by raw byte position:

* **P0 `[0,0x200)`** — same offset; field map below.
* **P1–P10** — each part is extracted from its own version's boundaries and compared
  at *relative* offsets. HDR3 is variable-length (0x870 vs 0x950); its 0x870 common
  prefix is compared, the length difference is reported, and the appended records are
  read.
* A differing byte run must lie inside **exactly one** declared field. If it does not,
  the script prints `UNCLASSIFIED` and exits 1. This run: **0 unclassified bytes**
  (199-line stdout, one `UNCLASSIFIED differing bytes: 0` line).
* Structural identities that would break on any boundary drift were asserted, not
  assumed: `extent + 0x500 == size` (trailered) / `extent == size` (1.01);
  `HDR3 + 0x20 + count×0x70 == DRAMPAR3V`; HDR1/HDR2/HDR3/DRAMPAR3V magics; the HDR2
  records tile the two volumes and equal the BPB lengths; `firstburn` values equal the
  zImage/SquashFS fields; `HDR3 − FW1 == APP length`, `FW1 − firstburn == rawC length`.
* Fail-closed self-test (`--self-test`, in-memory only): magic flip, `extent +4`,
  `0x1FC` bit flip, data-byte flip, HDR3 count +1, DRAM offset +4, and a field-map gap
  are each rejected. **7/7 PASS.**

### 1.3 Cross-check against the earlier T-004 diff

T-004 (`research/version-diff/changed-ranges.md`, 2026-11-11) already computed the
same structural deltas with a different tool. Every number below agrees with it:
the header changes only in slots `0x10/0x1C/0x24/0x28/0x1FC`; HDR1/HDR2/DRAM are
constant; HDR3 changes at 1.30 only; the trailer differs in `V` + two `T` slots.
This report adds the **classification** and the **owner's decision rule**, which
T-004 did not have.

---

## 2. The container at a glance (derived per version)

| Version | `T` (0x10) | FW1 (0x1C) | HDR3 (0x24) | DRAM (0x28) | APP len (0x24−0x1C) | rawC len (0x1C−0x20) | HDR3 n | trailer |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1.01 | `0x09ABCE8A` | `0x08D43D20` | `0x09ABBF20` | `0x09ABC790` | `0x0D78200` | `0x0AA0000` | 19 | **absent** |
| 1.20 | `0x09C2428A` | `0x08EA3D20` | `0x09C23320` | `0x09C23B90` | `0x0D7F600` | `0x0C00000` | 19 | present |
| 1.30 | `0x09C0C96A` | `0x08E83D20` | `0x09C0B920` | `0x09C0C270` | `0x0D87C00` | `0x0BE0000` | 21 | present |
| 2.00 | `0x09E1D16A` | `0x08FE3D20` | `0x09E1C120` | `0x09E1CA70` | `0x0E38400` | `0x0D40000` | 21 | present |

Structural identities (4/4): `0x10 = size − 0x500` (1.20/1.30/2.00) or `size` (1.01);
`0x1C = 0x82A3D20 + rawC len`; `0x24 = 0x1C + APP len`;
`0x28 = 0x24 + 0x20 + HDR3 n × 0x70`.

---

## 3. P0 — the 512-byte container header `[0x000,0x200)`

Field map (T-339/F117 §2.1 and `container-map.md` §3; ranges end-exclusive). Only the
five rows marked **differs** change across the four containers; `0x14/0x18/0x20` and
`[0x2C,0x1FC)` are constant.

| Field `[rel)` | 1.01 | 1.20 | 1.30 | 2.00 | Class | Citation / arithmetic |
|---|---|---|---|---|---|---|
| `[0x00,0x10)` magic | `SUNP BURN FILE\0\0` | same | same | same | CONST | parser `0x400167B0`–`0x400167BC` |
| **`[0x10,0x14)` content length T** | `0x09ABCE8A` | `0x09C2428A` | `0x09C0C96A` | `0x09E1D16A` | **SIZE** | `T = size − 0x500` 3/3, `= size` in 1.01; checksum domain end (UPD `0x40018330`; T-119 §3.2) |
| `[0x14,0x18)` HDR1 offset | `0x000A2C00` | same | same | same | SIZE (const) | HDR1 magic at target 4/4 |
| `[0x18,0x1C)` HDR2 offset | `0x000A3C00` | same | same | same | SIZE (const) | HDR2 magic at target 4/4 |
| **`[0x1C,0x20)` FW1/APP offset** | `0x08D43D20` | `0x08EA3D20` | `0x08E83D20` | `0x08FE3D20` | **SIZE** | `= 0x82A3D20 + rawC len`; rawC len `0xAA0000/0xC00000/0xBE0000/0xD40000` |
| `[0x20,0x24)` firstburn offset | `0x082A3D20` | same | same | same | SIZE (const) | `firstburn` text at target 4/4; equals end of volume B |
| **`[0x24,0x28)` HDR3 offset** | `0x09ABBF20` | `0x09C23320` | `0x09C0B920` | `0x09E1C120` | **SIZE** | `= 0x1C + APP len`; APP len `0xD78200/0xD7F600/0xD87C00/0xE38400` |
| **`[0x28,0x2C)` DRAMPAR3V offset** | `0x09ABC790` | `0x09C23B90` | `0x09C0C270` | `0x09E1CA70` | **SIZE** | `= 0x24 + 0x20 + HDR3 n×0x70`; identity 4/4 |
| `[0x2C,0x1FC)` zero padding | 464 × `00` | same | same | same | CONST | asserted zero 4/4 |
| **`[0x1FC,0x200)` correction word** | `0x17A50ADE` | `0xBD97FB5C` | `0x7D95B06C` | `0x03B263C0` | **CORRECTION** | verified per container in §7 |

Differing byte runs (relative; exact, from the script): `[0x10,0x13)`,
`[0x1E,0x1F)`, `[0x25,0x27)`, `[0x28,0x2B)` and `[0x1FC,0x200)` — 11–13 bytes per
pair, matching T-004 §2.1/§3.1/§4.1. Every run maps to one declared field.

**No version field in P0.** T-392 §6 already established this; the diff confirms it:
the header carries only offsets, the length and the correction word.

---

## 4. The other ten parts — headers / descriptors

Hashes are SHA-256 prefixes of the *whole part* (or of the stated descriptor only).
"4/4" means byte-identical in all four containers.

### 4.1 P1 — UPD first stage `[0x200,0xA2C00)`

| | Value |
|---|---|
| Size | 666,112 B |
| SHA-256 | `4bdcdb060c89dcaa…` (4/4 identical) |
| Leading words | code (`0xEA0000CE`-class ARM branch table at `0x200`), not a descriptor |
| Class | CONST — no differing byte |

This is the frozen updater (`container-map.md` §7.3; T-119/T-122). It is the same
bytes in a trailered and a non-trailered container.

### 4.2 P2 — HDR1 `[0xA2C00,0xA3C00)`

| Field `[rel)` | 4/4 value | Class | Citation |
|---|---|---|---|
| `[0x00,0x10)` magic | `SUNP BURN HDR 1\0` | CONST | parser `0x40016838` |
| `[0x20,0x24)` storage mode | `5` (Nand) | CONST | parser `0x40016864`; T-339 §3.2 |
| `[0x40,0x44)` sentinel | `0xFFFFFFFF` | CONST | — |
| `[0x74,0x78)` volume A size | `0x07800000` | SIZE (const) | equals BPB A 245,760×512 |
| `[0x78,0x7C)` volume B size | `0x00A00000` | SIZE (const) | equals BPB B 20,480×512 |
| `[0x7C,0x80)` constant | `0x04000000` | CONST | — |
| `[0x80,0x84)` read-back enable | `1` | CONST | parser `0x40016880`; T-339 §3.2 |
| `[0xA0,0xA4)` FW2 flag | `0` | CONST | guard `0x40018B40` |
| `[0xA4,0xA8)` declared FW1 length | `0` | CONST | length fallback `0x40017618` |
| `[0xA8,0xAC)` declared FW2 length | `0` | CONST | length fallback `0x40017618` |

Whole-part SHA-256 `561cf7699f396b2f…`; 4/4 identical. **No differing word.**

### 4.3 P3 — HDR2 `[0xA3C00,0xA3D20)`

Whole-part SHA-256 `69edc5231a030505…`; 4/4 identical. The two XOR-0x7A records
decode identically 4/4:

| Record | Tag | Source offset `+0x70` | Size `+0x74` |
|---|---:|---:|---:|
| 0 | `060916:build<sign>a?` | `0x000A3D20` | `0x07800000` |
| 1 | `060916:build<sign>b?` | `0x078A3D20` | `0x00A00000` |

The tag is a **constant** build stamp (`060916`), not a version field — it does not
change across the four releases. The offset/size pair is constant because the two
volumes are fixed-position and fixed-size. **No differing word.**

### 4.4 P4 / P5 — the FAT16 BPB descriptors (first 512 B of each volume)

| Part | Descriptor SHA-256 | 4/4 |
|---|---|---|
| P4 volume A at `0xA3D20` | `fc0917e3dd2a0010…` | identical |
| P5 volume B at `0x78A3D20` | `e94d2277b0d6fb66…` | identical |

The BPBs (OEM `ICATCH`, 512 B/sector, FAT16, total sectors 245,760 / 20,480, `55 AA`)
are identical. The **volume images** change (P4 differs across all four; the volume-B
image changes at 1.30 and is shared by 1.30/2.00), but that is payload, not a
descriptor. **No differing descriptor word.**

### 4.5 P6 — the `firstburn` text block `[0x82A3D20,0x82A3D4C)`

44 bytes, differing digits only. The four numeric tokens:

| Field `[rel)` | 1.01 | 1.20 | 1.30 | 2.00 | Class | Arithmetic |
|---|---:|---:|---:|---:|---|---|
| `[0x0A,0x12)` zImage length | 2,170,928 | 2,170,872 | 2,170,880 | 2,084,976 | **SIZE** | equals `u32(zImage+0x2C)` |
| `[0x12,0x1A)` SquashFS `bytes_used` | 8,433,915 | 8,185,766 | 8,104,968 | 9,497,344 | **SIZE** | equals `u64(SquashFS+40)` |
| `[0x1A,0x22)` SquashFS offset delta | 2,490,368 | 4,194,304 | 4,194,304 | 4,194,304 | **SIZE** | equals `SquashFS_start − zImage_start` |
| `[0x22,0x2B)` constant | 33,554,432 | same | same | same | CONST | `0x2000000` |

All three changing tokens are **sizes/geometry**, verified against the zImage and
SquashFS headers (4/4). No checksum-like field.

### 4.6 P7 — the APP part: leading words and the `FFSD_BRN` descriptor

P7 is `[0x1C,0x24)`. Its leading 16 bytes are an ARM branch table
(`AE0300EA 890000EA …`), **identical 4/4**; the rest of P7 is payload and changes
wholesale — that is expected and is the modification target, not a container
descriptor.

The in-part descriptor is the `FFSD_BRN` block at **APP+0x984** (T-392 §6; the
container offsets are `0x8D446A4 / 0x8EA46A4 / 0x8E846A4 / 0x8FE46A4`). It is a
**version field**:

| Field `[rel to block)` | 1.01 | 1.20 | 1.30 | 2.00 | Class |
|---|---|---|---|---|---|
| `[0x12,0x13)` major digit | `1` | `1` | `1` | `2` | **VERSION** |
| `[0x16,0x18)` minor digits | `01` | `20` | `30` | `00` | **VERSION** |
| `[0x1B,0x1D)` revision digits | `00` | `01` | `00` | `06` | **VERSION** |

Full strings: `FFSD_BRN:KC36D10 v1.0x01.0x00@HW_KC36D10_B0`,
`…v1.0x20.0x01…`, `…v1.0x30.0x00…`, `…v2.0x00.0x06…`.

**Supported fact (not a promotion):** under the display format `%x.%02x%02x`
(T-119 §6), these encode major.minor = 1.01, 1.20, 1.30, 2.00 — the directory labels
are the major.minor pair in hex. This corroborates the four version labels (T-001 kept
them PROVISIONAL because it found no in-file release identifier; T-392 established the
2.00.06 parse). The exact parser of the 1.20/1.30 minor strings was not re-derived
here; T-392 owns it.

The two candidate images already edit this field: V1 at container `0x8FE46C0`
(block `+0x1C`, the revision low digit) changes `6`→`7`/`8` (T-396 §5/§6). So the
version field is **not** a hole; it is a sanctioned, updated field.

### 4.7 P8 — HDR3 `[0x24,0x28)`

| Version | HDR3 length | SHA-256 | Count | Records | 4/4 relation |
|---|---:|---|---:|---|---|
| 1.01 | `0x870` | `fa086c85223290cc…` | 19 | 19 | identical to 1.20 |
| 1.20 | `0x870` | `fa086c85223290cc…` | 19 | 19 | identical to 1.01 |
| 1.30 | `0x950` | `7cd46e1ea118be69…` | 21 | 21 | identical to 2.00 |
| 2.00 | `0x950` | `7cd46e1ea118be69…` | 21 | 21 | identical to 1.30 |

The only differing word in the common 0x870 prefix is the **count** at `+0x10`
(19→21); the first 2,160 bytes are otherwise byte-identical (T-004 §3.1). The
extension is exactly two 0x70-byte named records:

```
record 19  B:\USER_RES\LOG_DSC0.BIN
record 20  B:\USER_RES\LOG_FMT0.BIN
```

Class: **SIZE (record count)** + **VERSION/FEATURE list** (the two appended names).
This is a release-scope list extension, not a checksum; it changed at 1.30, not at
2.00. The records carry only NUL-terminated names (all trailing bytes zero;
`container-map.md` §5.5), so there is no offset/length/checksum field inside a record.

### 4.8 P9 — DRAMPAR3V `[0x28,T)`

1,786 bytes (`0x6FA`), SHA-256 `97cc52ee2732967b…`; **4/4 identical** at the same
relative offsets (`container-map.md` §5.7). **No differing word.**

---

## 5. P10 — the trailer `[T,T+0x500)`

Present in 1.20/1.30/2.00; **absent in 1.01** (the no-trailer control). Whole-trailer
SHA-256: `94b77dfa802f9160…` / `501c6fbfd6e2ba9c…` / `5dba09a03aa61629…`.

| Field `[rel)` | 1.20 | 1.30 | 2.00 | Class |
|---|---|---|---|---|
| **`[0x000,0x100)` `V`** | 256 B, `65ec6a7c…` | 256 B, `0911f72c…` | 256 B, `035fbbd0…` | **UNEXPLAINED** |
| `[0x100,0x120)` descending 32..1 | same 3/3 | same | same | CONST |
| `[0x120,0x130)` `"0.001.000"` | same 3/3 | same | same | CONST |
| `[0x130,0x134)` zero | `0` | `0` | `0` | CONST |
| **`[0x134,0x138)` = T** | `0x09C2428A` | `0x09C0C96A` | `0x09E1D16A` | **SIZE** |
| `[0x138,0x150)` flags/zeros | `1,0…` | same | same | CONST |
| **`[0x150,0x154)` = T** | `0x09C2428A` | `0x09C0C96A` | `0x09E1D16A` | **SIZE** |
| `[0x154,0x174)` V length/flags | `256,1,1,0,1` | same | same | CONST |
| `[0x174,0x500)` zero fill | 908 × `00` | same | same | CONST |

Differing runs: `V` (255–256 of 256 bytes per pair) and the two `T` slots
(3 bytes each, the top byte happens to coincide). Everything else is identical 3/3 —
the trailer format is stable, its payload is not (T-117 §3.1).

### 5.1 Why the two `T` slots are SIZE, not a checksum

Each equals `u32@0x10` exactly, 3/3 (`desc_134 == T`, `desc_150 == T`; `desc_154 ==
0x100` = `V`'s length). T-117 §2.3 reads them as `{start, length}` descriptors of the
content and of `V`; the **identity** is CONFIRMED, the label PROVISIONAL. A field that
equals the content length by arithmetic is a size, not a content checksum.

### 5.2 `V` — the unexplained field

What the bytes establish (this run re-derives the T-117 numbers):

* **Unique per build.** `V` hashes `65ec6a7c…`, `0911f72c…`, `035fbbd0…`; it differs
  from its predecessor in 255–256 of 256 bytes at ~50 % of bits, *regardless of how
  much the content changed* (T-117 §3.2: 1,062 / 1,040 / 1,016 bits over 2,048).
* **Not a plain digest.** md5/sha1/sha256 of `[0,T)` and `[0x200,T)` have **no hit at
  any offset in the trailer** (this run); T-117 §6 tested five ranges and 1,217–1,265
  windows — no hit for MD5/SHA-1/SHA-256/SHA-512.
* **Not random-looking in a discriminating way.** Empirical entropy 7.13–7.18 b/B,
  χ² ≈ 252–266 (df 255), monobit |z| < 2 — exactly what 256 uniform bytes look like
  (T-117 §4). Uniformity is compatible with a signature, a ciphertext, a keyed digest,
  a nonce or an opaque build ID; 256 bytes cannot discriminate.
* **No framing, key, or algorithm id** in the trailer (T-117 §2.5/§6).
* **Outside the additive-checksum domain.** The updater sums `[0, u32@0x10)` (T-119
  §3.2, `0x40018330`); `V` starts *at* `u32@0x10`. Summing to EOF is **nonzero**
  3/3 (`0x0BBEB062 / 0x2215EA88 / 0x9CE73B94`) — see §7.
* **No held reader.** T-339 §3.3 P10 is a bounded negative over the parser field
  reads and every stage source load: no offset field or parser read reaches the
  trailer. T-117 §8.2 adds that the frozen UPD is byte-identical in 1.01 (no trailer)
  and in trailered builds, so any consumer either tolerates `V`'s absence or is
  outside UPD. T-119 Q2 found no cryptographic verifier consumed on the traced update
  path. Blind spots: computed/indirect reads, runtime-installed hooks, ROM, and the
  61.5 % of the APP outside the function index.

`V` is therefore **UNEXPLAINED by classification**: it is not a version field (no
readable version values), not a size/offset (not derived from T or any structural
arithmetic), not the `0x1FC` correction word, and not a value the updater recomputes
at flash time (the op-3/op-4 writes are installed-side; §8). Its purpose stays the
T-117 open question: signature vs ciphertext vs keyed digest vs per-build ID.

---

## 6. The header/descriptor field values in full (only differing rows)

| Region | Field | 1.01 | 1.20 | 1.30 | 2.00 | Class |
|---|---|---|---|---|---|---|
| P0 | `0x10` T | `0x09ABCE8A` | `0x09C2428A` | `0x09C0C96A` | `0x09E1D16A` | SIZE |
| P0 | `0x1C` FW1 | `0x08D43D20` | `0x08EA3D20` | `0x08E83D20` | `0x08FE3D20` | SIZE |
| P0 | `0x24` HDR3 | `0x09ABBF20` | `0x09C23320` | `0x09C0B920` | `0x09E1C120` | SIZE |
| P0 | `0x28` DRAM | `0x09ABC790` | `0x09C23B90` | `0x09C0C270` | `0x09E1CA70` | SIZE |
| P0 | `0x1FC` | `0x17A50ADE` | `0xBD97FB5C` | `0x7D95B06C` | `0x03B263C0` | CORRECTION |
| P6 | zImage len | 2,170,928 | 2,170,872 | 2,170,880 | 2,084,976 | SIZE |
| P6 | SquashFS used | 8,433,915 | 8,185,766 | 8,104,968 | 9,497,344 | SIZE |
| P6 | SquashFS delta | 2,490,368 | 4,194,304 | 4,194,304 | 4,194,304 | SIZE |
| P7 | major | `1` | `1` | `1` | `2` | VERSION |
| P7 | minor | `01` | `20` | `30` | `00` | VERSION |
| P7 | revision | `00` | `01` | `00` | `06` | VERSION |
| P8 | HDR3 count | 19 | 19 | 21 | 21 | SIZE |
| P10 | `+0x134` | — | `0x09C2428A` | `0x09C0C96A` | `0x09E1D16A` | SIZE |
| P10 | `+0x150` | — | `0x09C2428A` | `0x09C0C96A` | `0x09E1D16A` | SIZE |
| P10 | `V` | — | `65ec6a7c…` | `0911f72c…` | `035fbbd0…` | **UNEXPLAINED** |

**Classification accounting (differing fields): 15 total — 10 SIZE, 3 VERSION,
1 CORRECTION, 1 UNEXPLAINED, 0 RECOMPUTED.** Zero differing bytes outside the field
map.

---

## 7. The `0x1FC` correction word — verified per container

The updater's first action is a 32-bit additive word sum over `[0, u32@0x10)`
(T-119 §3.2: `0x40018330 ldr r7,[r1,#0x10]`, helper `0x4006B150`; nonzero ⇒ code 9
at `0x40018418`). Each container's `0x1FC` must be the negative of the sum of the
other words in that domain:

| Version | `sum[0,T)` | `sum` excluding `0x1FC` | `−0x1FC` | stored `0x1FC` | relation |
|---|---:|---:|---:|---:|---|
| 1.01 | `0x00000000` | `0xE85AF522` | `0xE85AF522` | `0x17A50ADE` | **yes** |
| 1.20 | `0x00000000` | `0x426804A4` | `0x426804A4` | `0xBD97FB5C` | **yes** |
| 1.30 | `0x00000000` | `0x826A4F94` | `0x826A4F94` | `0x7D95B06C` | **yes** |
| 2.00 | `0x00000000` | `0xFC4D9C40` | `0xFC4D9C40` | `0x03B263C0` | **yes** |

The independent relation is the *rest of the words* vs `−0x1FC`, not the tautology
`sum == 0`. Both hold 4/4. The trailer is outside the domain: `sum[0,EOF)` is
`0x0BBEB062 / 0x2215EA88 / 0x9CE73B94` for 1.20/1.30/2.00 (1.01 has no trailer and
`sum[0,EOF) == 0` because `T == size`).

**Consequence for the candidate images.** The T-388/T-396 builder changes only the
APP bytes, the version digits and `0x1FC`; the header/descriptor/trailer bytes are
copied. The `0x1FC` word is **recomputed by the builder** so the sum stays 0 — it is
a *value the builder updates*, not one the updater maintains. (The updater only
*checks* it.)

---

## 8. The “updater recomputes at flash time” class — zero container members

The owner's fourth class asks for a container field that the updater provably
recomputes at flash time, citing T-339 op-3/op-4. The cited ops are real, but they
act on the **installed-side NAND reserved-block header**, not on any container
field. Exact ops (T-339 §4.1; T-119 §5.1):

* **16-bit additive byte sum of a firmware chunk** — `0x400178A0 blx 0x4006B108`.
* **op 4 (geometry query)** — `0x40017778` / `0x400177A0` (`[fd+0x60]`).
* **op 6 (write)** — `0x400178FC blx ip`, `r1=source chunk, r2=len, r3=image,
  stack=offset`.
* **op 5 (read back)** — `0x400179C4 mov r0,#5` / `0x400179C8 blx ip`.
* **op 3 (store checksum/metadata), end of image** — `0x40017AE0 mov r0,#3` /
  `0x40017AE8 blx ip`.
* **op 3, conditional “checksum1 repair” stage** — `0x400188C8 blx ip`; log
  `"damage FW1 checksum1 %04x -> %04x"`.

The 16-bit sum is computed **from the source chunk** and *stored* via op 3 (T-119
§5.1: “stored, not compared”). T-339 §4.1 grades “op 3 is the reserved-header
writer” **PROVISIONAL** — so even the installed-side recompute is not “provable” in
the strict sense. But that grade does not matter for this task: **no container
region is written by op 3 or op 4.** Every op-3 target is the on-device header /
metadata; the container’s own `0x1FC` is *checked* by the updater, not rewritten.
Hence the RECOMPUTED class has **zero members** among the header, part descriptors
and trailer.

*Why this matters for the ROM-leg bound:* T-391 §4 rests the dependency on exactly
this flash-time recomputation of the authoritative (installed) header checksum. The
diff shows the container does not carry a second, hidden copy of that value.

---

## 9. The decision rule — classification, correlation test, verdict

### 9.1 The pre-declared rule (restated)

> Any **UNEXPLAINED** field that changes **with APP content** (across the four
> versions, the field tracks the APP part's changes and cannot be attributed to a
> version/size/offset/recomputed class) ⇒ a candidate stored checksum ⇒ **STOP**.
> If none, the official-update argument has no stored-checksum hole.

### 9.2 Classification result

* Header (P0): **5 differing fields — 4 SIZE + 1 CORRECTION. No unexplained field.**
* Part descriptors (P1–P9): **7 differing fields — 4 SIZE + 3 VERSION. No unexplained
  field.** (P1, HDR1, HDR2, both BPBs and DRAM are byte-identical 4/4.)
* Trailer (P10): **3 differing fields — 2 SIZE + 1 UNEXPLAINED (`V`).**

There is **no** unexplained APP-correlated field in the header or any part
descriptor. The **only** unexplained field anywhere in the three region classes is
the trailer's `V`.

### 9.3 The correlation test — undetermined, with no negative control

| Transition | APP identical? | APP length delta | `V` | HDR1 / HDR2 / DRAM | HDR3 |
|---|---|---|---|---|---|
| 1.01→1.20 | **no** | `+0x7400` | absent → present | identical | identical |
| 1.20→1.30 | **no** | `+0x8600` | changed (256/256 B) | identical | changed (19→21) |
| 1.30→2.00 | **no** | `+0xB0800` | changed (255/256 B) | identical | identical |

The APP changes at **every** transition, so there is **no release pair with an
identical APP** to serve as a negative control. `V` changes at every transition too.
Its ~50 % bit distance regardless of change size is the expected behaviour of a
whole-content signature *and* of a random nonce; 256 bytes cannot decide (T-117
§3.2/§8.4). The test is therefore **UNDETERMINED** — the diff cannot show whether
`V` tracks the APP specifically or is a per-build nonce.

Because the rule is pre-declared conservative, an undetermined-but-unexplained field
that co-varies with the build resolves to a **candidate**. That is the verdict.

### 9.4 Verdict

**STOP, with one named candidate: the trailer value `V` at `[T, T+0x100)`.**

* The **header and every part descriptor are clean** — 14 of the 15 differing fields
  are version/size/offset/correction; the 15th is `V`. The official-update argument
  has **no stored-checksum hole in the header or part-descriptor class**.
* `V` is **unexplained** and changes at every release. Per the rule it is a candidate
  stored checksum. **If a verifier reads `V` and checks it against the modified
  content, the two images would fail.**
* **However, the held evidence places `V` outside the verifier's domain:**
  1. the updater's only content-wide check is the additive sum over `[0, u32@0x10)`,
     and `V` starts at `u32@0x10` — outside it 3/3 (§7);
  2. summing the whole file is nonzero, so *any* consumer of that checksum must stop
     at `T` (T-117 §5);
  3. no held parser/stage reference reaches P10 (T-339 §3.3, bounded);
  4. the frozen UPD is identical in 1.01 (no trailer) and trailered builds, so any
     consumer tolerates `V`'s absence or is outside UPD (T-117 §8.2);
  5. no cryptographic verifier is consumed on the traced update path (T-119 Q2,
     bounded);
  6. at boot the camera reads the installed stages and the on-device header, not the
     SD-card container — a container trailer field cannot affect the mod's boot
     unless the *updater* reads it first.

So `V` is a **named candidate for the rule**, but **not a candidate for the container
verifier**. The ROM-leg bound is not broken by any header/descriptor field; the
trailer's `V` is the pre-existing T-117 open question, now narrowed to “is there a
consumer?”.

### 9.5 Disposition for the lead (the rule's “STOP” applied literally)

The rule's **STOP is recorded**: `V` is unexplained and co-varies with the build, so
it is the named candidate. The evidence below is what the lead needs to decide whether
that STOP is a blocker or a closure — it is **not** a re-interpretation of the rule:

* **Header/part-descriptor class: CLOSED** — no unexplained field, no stored-checksum
  hole. This is the class the official-update argument needed.
* **Trailer class: OPEN** — `V` is unexplained; the held evidence excludes it from
  the verifier's checksum domain and finds no reader, but the diff cannot prove
  non-enforcement. The decisive test is the **T-117 §9 consumer census**: a bounded,
  static search of the APP (and UPD) for readers of `T+0x000…+0x174` and for
  `file_size − T`-style arithmetic. That experiment is offline, read-only, and needs
  no camera. Until it returns, the trailer class stays named-candidate.

So: do **not** rebuild the two images on `V` alone *yet*, and do **not** record a
positive “no hole” finding for the trailer either. Rebuild only if the consumer census
finds a reader; otherwise close the trailer class as non-verifier and let the lead
attach the header/descriptor positive to the flash plan.

---

## 10. Blind spots and what this diff does not establish

1. **Fields identical across all four are invisible.** A field that never changed in
   the official history produces no diff. The owner's unchanged-copy guarantee covers
   exactly that class: the candidate images copy every header/part-descriptor/trailer
   byte except `0x1FC`. Residual: a constant field that is a checksum over a
   sub-region that is 4/4 identical but changed by our edit. Bounded here: the header
   `[0x2C,0x1FC)` is zero 4/4; HDR1/HDR2/HDR3/DRAM fields are structurally explained
   constants; the only APP sites the images change are the version digits (already a
   version field) and the 2-byte auto-power-off table. No descriptor field is a
   plausible checksum over a 12-byte APP table. This is a reasoned negative, not a
   proof.
2. **`V`'s purpose is not decidable from bytes** (T-117 §8.4). The diff classifies it
   as unexplained; it cannot say signature vs ciphertext vs keyed digest vs build ID.
3. **The correlation test has no negative control** (no release pair with an identical
   APP). §9.3 states this; the rule resolves undetermined to candidate.
4. **The trailer `T` slots** are classified SIZE because they equal `T` 3/3; T-117's
   `{start,length}` label is PROVISIONAL. A checksum that happened to equal `T` is
   excluded by the arithmetic (they track `T`, and `T` is the content length).
5. **The op-3 = reserved-header-writer** is T-339 PROVISIONAL. The RECOMPUTED class is
   empty for the container regardless of that grade.
6. **P7's payload is out of scope.** Only its leading 16 bytes and the `FFSD_BRN`
   descriptor are compared; the APP internals are the modification target, and the
   builder's own diff map (T-396 §6) is the authority for the images.
7. **No verifier was executed.** This is a byte/structure analysis. The claim “no
   consumer reads `V`” is a bounded static negative (T-339 §3.3, T-117 §8.2), with
   the blind spots named there: computed/indirect reads, runtime-installed hooks, ROM,
   and the un-indexed APP bytes.

---

## 11. Handoff

* **Report:** this file (`research/version-diff/T-399-cross-version-header-diff.md`).
* **Script:** `scripts/version-diff/t399_header_diff.py`
  (SHA-256 `62a3021f72ae1e712e18c219a5a4daa71374983fd74599177a9f1402ba470fba`).
  Run: `python3 -I -B scripts/version-diff/t399_header_diff.py` → exit 0, 199 lines,
  deterministic stdout `bdb9e70d…0777`; `--self-test` → 7/7 PASS; `--json` for the
  machine-readable field table.
* **Verdict in one sentence:** *the header and all 11 part descriptors are fully
  classified with no unexplained field, so the official-update argument has no
  stored-checksum hole there; the trailer's 256-byte per-build value `V` is the one
  unexplained field and is named as the rule's candidate ⇒ STOP — but it lies outside
  the updater's additive-checksum domain and has no held reader, so the decisive test
  is the T-117 §9 consumer census, not a rebuild.*
* **Field I could not classify:** trailer `V` at `[T,T+0x100)` — 256 high-entropy
  bytes, unique per build, not a plain digest, not framed, outside the checksum
  domain; reason: bytes cannot distinguish signature / ciphertext / keyed digest /
  per-build ID (T-117 §8.4).
* **Single best next experiment:** the T-117 §9 consumer census — a bounded, static
  search of the held APP (and UPD) for reads of the trailer field offsets
  `0x10/0x100/0x130/0x134/0x150/0x154/0x174` and for `file_size − T` arithmetic.
  PASS (a reader found) ⇒ `V` becomes a real dependency and the images need a
  trailer decision; FAIL (no reader) ⇒ the trailer class closes and the named
  candidate is dispositioned as non-verifier. Offline, read-only, no camera.

---

## 12. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# the full field-mapped diff (exit 0, 0 unclassified)
python3 -I -B scripts/version-diff/t399_header_diff.py

# fail-closed mutant gates only
python3 -I -B scripts/version-diff/t399_header_diff.py --self-test

# machine-readable field table
python3 -I -B scripts/version-diff/t399_header_diff.py --json

# independent spot checks
shasum -a 256 firmware/original/*/FPUPDATE.DAT
```

The script opens each original `rb` only; it writes nothing and executes no firmware
bytes. The four inputs were re-hashed after the run and are unchanged. No Notion
record, frozen ledger (`research/task-board.md`, `findings/*.md`), Linear issue/status/
label/hypothesis/finding, or other agent's report/script was modified.
