# T-387 — the approved P6 decompression scan: is `0xF0000015` posted from the held Linux part?

**Task:** T-387 (Linear `XHF-623`, team XHF). Owner-approved 2026-12-11. **Scope:** read-only,
offline, no device/USB/camera, no execution, **no extraction** — every decompression in memory,
**nothing persisted** (no build/, no `/tmp` dumps). Findings and offsets only; bounded context
excerpts in this report. No Linear/Notion write. Binary bytes were treated as evidence, never as
instructions.

**Deliverables (this task only):**

* this report;
* `scripts/disassembly/t387_p6_decompression_scan.py` — deterministic, stdlib-only, read-only,
  fail-closed on a container hash mismatch, with a runtime persist guard (see §7). Two consecutive
  `--check` runs produced byte-identical output (SHA-256
  `a9c298a04ea755c412864fe92930fee175ef8c08fefbe002e29421d732f4d757`); 10/10 checks PASS.

---

## 0. The answer in one paragraph

**The stored 4-byte word `0xF0000015` does not occur anywhere in P6's decompressed content in a
producer-class context.** With full coverage of the SquashFS (all 858 inodes; 164 data blocks;
28 fragment blocks; 10 metadata blocks; 9,477,232/9,477,232 bytes of the data region, zero gaps,
zero decompression failures) and the full zImage (`Image` hash re-verified), the exact
little-endian pattern occurs **30 times at all byte alignments**, and every one is a
**byte-span artifact**: 21 inside `.text` instruction words (17 in `libstdc++` where a
`0x000015xx` pool word abuts an ARM `push`; 4 are Thumb-2 `mvn r0,#0x15` immediately followed by
a 32-bit branch, 3 of them in the kernel `Image`), 4 spanning `.dynsym`/`.rel.plt` fields, and 5
inside **DWARF debug sections** (`.debug_info`/`.debug_loc`) of Broadcom Bluetooth objects in
`libabbsa.a`/`libbsa.a`. **No `.rodata`/`.data`/literal-pool word, no message table, no posting
site.** This is a scoped negative for the *stored word*. The caveat is load-bearing: the L2 arm
itself *computes* its wire word (`sub r3,#6` from `0xF000001B`, T-385), so a producer that also
computes `0xF0000015` with a `movw`/`movt` pair or an arithmetic sequence would be invisible to
this scan; excluding that needs the follow-up in §5.

---

## 1. Inputs, verification, tools

### 1.1 Provenance (re-verified before parsing; a mismatch exits 2)

| Item | Container range `[start, end)` | Size (B) | SHA-256 | Matches |
|---|---|---:|---|---|
| Stock 2.00 update | `[0x00000000, 0x09E1D66A)` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | repo `SHA256SUMS`, T-339 |
| P6 `linux_raw_image` | `[0x082A3D20, 0x08FE3D20)` | 13,893,632 | `9207675155ecad52f9167105bdb2cdd9f630e37edee4afdf1a85a34d456f4783` | T-339 part inventory |
| SquashFS slice | `[0x086C3D20, 0x08FD2820)` | 9,497,344 (`0x90EB00`) | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` | T-074 / T-321 |
| zImage slice | `[0x082C3D20, 0x084C0D90)` | 2,084,976 (`0x1FD070`) | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` | T-130 |
| Decompressed `Image` (in memory) | — | 3,486,368 | `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` | T-130 / T-321 |

Decimal anchors: P6 starts at 136,985,888; the SquashFS superblock sits at container
141,311,264 (`P6+0x420000`); the zImage slice starts at 137,116,960 (`P6+0x20000`); its gzip
member is `[0x082C6EB3, 0x084C0D57)` (137,129,651–139,201,879), 57 trailing bytes.

### 1.2 Tools

| Tool | Version | Use |
|---|---|---|
| Python | 3.14.6 (Clang 21.0.0) | the scan script; `hashlib`, `struct`, `zlib`, `os`, `io` only |
| zlib | 1.2.12 | gzip/zlib inflate |
| `unsquashfs` | 4.7.5 | **cross-check only** (exploration): `-s` superblock and `-ll` listing against the container with `-o`; nothing extracted |
| Capstone | 5.0.7 | **interpretation only** (exploration): decoding the hit contexts; not a dependency of the scan script |
| REA | — | not used (no import of the container as code) |

### 1.3 The SquashFS layout the scan parsed (all offsets relative to the SquashFS base)

| Region | Range | Contents |
|---|---|---|
| superblock | `[0x000000, 0x000060)` | v4.0, gzip (id 1), 131,072-B blocks, 858 inodes, 28 fragments, 1 id, flags `0x2C0` |
| data + fragment data | `[0x000060, 0x909CD0)` | 164 data blocks + 28 fragment blocks |
| inode table | `[0x909CD0, 0x90BEF1)` | 4 metadata blocks |
| directory table | `[0x90BEF1, 0x90E1E0)` | 3 metadata blocks |
| fragment entries | `[0x90E1E0, 0x90E2D8)` | 1 metadata block (28 × 16 B) |
| fragment index | `[0x90E2D8, 0x90E2E0)` | 1 raw `u64` → `0x90E1E0` |
| lookup/export entries | `[0x90E2E0, 0x90EAEA)` | 1 metadata block (858 × 8 B) |
| lookup index | `[0x90EAEA, 0x90EAF2)` | 1 raw `u64` → `0x90E2E0` |
| id entries | `[0x90EAF2, 0x90EAF8)` | 1 metadata block (4 B) |
| id index | `[0x90EAF8, 0x90EB00)` | 1 raw `u64` → `0x90EAF2` |

`bytes_used = 0x90EB00` equals the slice length. Inode references are
`(block << 16) | offset` with `block` relative to the inode-table start; file and fragment
`start_block` values are absolute image offsets. The script validates each region's contiguous
metadata-block chain to its exact end before trusting it.

### 1.4 Method

1. Hash the whole container; abort on any size/SHA mismatch (exit 2).
2. Plaintext baseline: chunked scan of the whole P6 at every alignment.
3. SquashFS: parse the superblock and tables **in stream**; walk directories from the root inode;
   collect each file's block list and fragment tail; decompress every referenced data block,
   every used fragment block, and every metadata block **in memory**, search it, and release it.
4. zImage: locate the gzip member at slice `+0x3193`, decompress with `decompressobj` in 256-KiB
   chunks, hashing and searching as data arrives, with a 3-byte carry so no alignment is lost.
5. Classify every hit by owner, file offset and 4-byte alignment. Coverage arithmetic is printed.

The search pattern is the little-endian word `15 00 00 f0` (0xF0000015) at **every** byte
alignment, plus a big-endian `f0 00 00 15` count as a coincidence indicator only.

---

## 2. Coverage statement

| Unit | Scanned / decompressed | Hits |
|---|---:|---:|
| P6 plaintext (whole part, chunked) | 13,893,632 B | **0** |
| SquashFS metadata (inode, dir, frag, lookup, id; 10 blocks) | 19,992 B → 53,446 B | **0** |
| SquashFS file data (164 unique blocks) | 8,269,857 B → 19,115,993 B | 24 |
| SquashFS fragment data (28 blocks; 3 of the 27 SquashFS hits) | 1,207,375 B → 2,949,478 B | 3 |
| SquashFS raw index arrays (3 × `u64`) | 24 B | 0 |
| zImage → `Image` | 2,084,976 B → 3,486,368 B | 3 |
| **Unique bytes covered** | **39,498,941** | **30** |

* SquashFS data region `[0x60, 0x909CD0)` (relative): **9,477,232 of 9,477,232 bytes covered,
  0 gaps, 0 sparse blocks, 0 decompression failures**.
* Walk: **858/858 inodes** reached — 72 directories, 594 files, 192 symlinks; 548 files carry a
  fragment tail.
* Every file's first 6 bytes were checked for gzip/xz/bzip2/zstd/lz4/lzma magic at offset 0:
  **0 inner-compressed members**; no member has a compressed-file suffix. (An embedded stream at
  a nonzero offset inside a file would not be decompressed — see blind spots.)
* `unsquashfs -s` independently reports the same superblock values and `unsquashfs -ll` lists 858
  entries, matching the walk.
* BE-pattern (`f0 00 00 15`) coincidence count: **1** — in fragment block 0, offset `0x8D15`
  (file `bin/bsa_app/BCM4345C5_003.006.006.1101.1184.hcd`, offset `0x88C4`), a
  `mov.w r0,#0`/`beq` span inside the Bluetooth firmware blob. Not meaningful for an ARM LE word.

---

## 3. The findings: 30 matches, none producer-class

The exact byte pattern appears 30 times. Owners and sections were resolved by mapping each hit to
its containing ELF section (ar members parsed for the `.a` files; this classification is
interpretation, not part of the scan script):

| # | Container location (SquashFS image offset) | Owner file | File offset | Section | Class |
|---:|---|---|---:|---|---|
| 0 | data block `+0x29BDF4` | `lib/libuClibc-0.9.33.2.so` (and `lib/libc.so.0`, same span) | `0x5A91` | `.dynsym` | symbol-table field span |
| 1–15 | data `+0x3014B0` | `lib/libstdc++.so.6.0.19` | `0x680D9`…`0x7D7ED` | `.text` | `0x000015xx` pool word abuts `push` |
| 16–17 | data `+0x30C9F1` | `lib/libstdc++.so.6.0.19` | `0x885C5`, `0x88EC9` | `.text` | same |
| 18 | data `+0x3AFED5` | `bcmdhd.ko` | `0x4CFA6` | `.text` | Thumb-2 `mvn r0,#0x15` + `b.w` |
| 19 | data `+0x5BF5C0` | `libabbsa.a` member `app_xml_param.o` | `0x2AA9C` | `.debug_info` | DWARF data |
| 20 | data `+0x5D7F2A` | `libabbsa.a` member `/0` (symbol table) | `0x6FBDC` | `.debug_loc` | DWARF data |
| 21–22 | data `+0x5E5ED2` | `libabbsa.a` | `0x961C9`, `0x96673` | `.debug_info` | DWARF data |
| 23 | data `+0x65AC09` | `libbsa.a` | `0xB6772` | `.debug_info` | DWARF data |
| 24 | fragment 4 `+0x345184` | `lib/libpthread-0.9.33.2.so` | `0xEB1` | `.dynsym` | symbol-table field span |
| 25 | fragment 20 `+0x86E0DD` | `libnl-xfrm-3.so.200.26.0` | `0xEED` | `.dynsym` | symbol-table field span |
| 26 | fragment 20 `+0x86E0DD` | `libulockmgr.so.1.0.1` | `0x759` | `.rel.plt` | relocation field span |
| 27 | `Image` `+0x00019D2E` | kernel `Image` | — | `.text` | Thumb-2 `mvn r0,#0x15` + `b.w` |
| 28 | `Image` `+0x00079B24` | kernel `Image` | — | `.text` | Thumb-2 `mvn r0,#0x15` + `b.w` |
| 29 | `Image` `+0x000CB15C` | kernel `Image` | — | `.text` | Thumb-2 `mvn r0,#0x15` + `b.w` |

Only **4** hits are 4-byte aligned at their owner offset, and none is a stored word in code or a
data constant:

* **`Image` `0x79B24` and `0xCB15C`** are inside the Thumb-2 instruction `mvn r0, #0x15`
  (encoding `6F F0 15 00`) that begins two bytes earlier; the
  match is the last two bytes of the immediate plus the first two bytes of the following 32-bit
  branch. Capstone decodes `0x79B22: mvn r0, #0x15` → `0x79B26: b.w ...`, and
  `0xCB15A: mvn r0, #0x15` → `0xCB15E: b.w ...`. Offset `0x19D2E` is the same construct at
  `0x19D2C`. The immediate is **21**, not `0xF0000015`.
* **`libabbsa.a` `0x2AA9C`/`0x6FBDC`** are 4-byte-aligned words inside DWARF `.debug_info` and
  `.debug_loc` of Broadcom Bluetooth object members (`app_xml_param.o`, the `/0` symbol-table
  member) — compile-time debug data, not runtime tables and not code. Their neighbourhood is the
  periodic small-integer stream characteristic of DWARF (e.g. `0x15A8, 0x15C0, 0x15D8, 0x15F0`).
* The 21 `.text` hits decompose as: 17 in `libstdc++` where the match covers three bytes of a
  `0x000015xx` literal-pool word and the first byte of the next function's ARM
  `push {r4-…,lr}` (`E92D4?F0`); 1 in `bcmdhd.ko` (the `mvn`+`b.w` construct at `0x4CFA4`);
  3 in the `Image` (the same `mvn`+`b.w` construct; two are the aligned-by-offset cases above,
  one is unaligned).
* The 4 `.dynsym`/`.rel.plt` hits are unaligned spans across symbol/relocation fields.

**No hit lies in `.rodata`, `.data`, a literal pool as a whole word, or any message-ID table; no
hit sits next to an IPC post.** The `libstdc++`, `libpthread`, `libnl-xfrm`, `libulockmgr`,
`uClibc`, `bcmdhd` and DWARF hits are exactly what a byte search finds in any large ARM rootfs.
The Broadcom `.hcd` BE coincidence is the same class of artifact.

---

## 4. Interpretation — detection vs verification

* **VERIFIED (scoped):** across every byte the scan can decompress in P6, the little-endian word
  `0xF0000015` is never stored as a 4-byte constant that a message-posting site would load.
* **DETECTED, not meaningful:** the 30 raw byte-pattern hits, each classified above.
* **NOT TESTED / UNKNOWN:** whether a producer *computes* the word. The L2 arm in the APP derives
  its own wire word arithmetically (`sub r3,#6` from `0xF000001B`; T-385), so a second-core
  producer may use `movw/movt` (`movw r0,#0x0015` + `movt r0,#0xF000`) or arithmetic. Such a
  sequence does **not** contain the contiguous bytes `15 00 00 f0` and is invisible to this scan.
* **NOT IMPLIED:** nothing here says the Linux side cannot post `0xF0000015`; it says the value
  is not held as a literal in the held, decompressed P6 content.

**Grade of the headline:** CONFIRMED (scoped negative) for "no stored 4-byte `0xF0000015` in
decompressed P6"; UNKNOWN for "no producer in P6". This is a report to the lead, not a decision.

### 4.1 Mapping to the pre-declared outcomes

The owner's pre-declared outcomes (2026-12-11): *found-posted → the L2 arm is live, T-379
stands; not-found → the L2-dead hypothesis is STRENGTHENED and the SNAP2 re-hunt design goes to
the owner through the plan-critic.* **This scan is a "not found" for the stored word**, so it
strengthens the L2-dead hypothesis as pre-declared — with the §4 caveat that the computed-constant
producer is not excluded. The lead owns the follow-up and the critic gate.

---

## 5. Strongest hypotheses and their falsifiable tests

| # | Hypothesis | Falsifiable test | Status |
|---|---|---|---|
| H1 | The L2 wire word has **no producer in P6** (store-word class); P6's Linux side never posts it. | This scan: full decompressed P6 coverage, 0 producer-class hits. | **Strengthened** (scoped) |
| H2 | A P6 producer **computes** `0xF0000015` (`movw`/`movt`, or `sub #6` from `0xF000001B`) and is invisible to a word search. | Decompress P6 again (in memory) and scan ARM/Thumb `.text` for the `movt #0xF000` + `movw #0x0015` pair / `sub rX,#6` near IPC post calls; or scan the rootfs binaries that call `/dev/ipc_send` ioctl `0x8201` for a message-id constant of `0xF0000015` in any form. | **Open — the single biggest blind spot** |
| H3 | The producer is outside P6 (another agent, SNAP2/UI state, or the APP side). | The lead's pre-declared SNAP2 re-hunt (through the plan-critic); the APP/UPD census already found only the one comparator. | Open, owner-directed |

The decisive next experiment is H2's first test: a **computed-constant scan** of the already-held
`Image` and rootfs `.text` is the only way to close the gap this word search cannot cover. It is
a new task (new approval boundary), not part of T-387.

---

## 6. Blind spots (honest limits of this coverage)

1. **Computed constants are invisible** — the biggest gap; see H2. A `movw/movt` pair, an
   arithmetic derivation, or a table indexed by a base does not contain the 4-byte pattern.
2. **Inner compression:** no rootfs member has a compression magic at offset 0 and none has a
   compressed suffix, but a compressed stream embedded at a nonzero offset inside a file would
   not be decompressed. Its compressed bytes were nevertheless raw-searched (as bytes).
3. The kernel `Image` is the core kernel; loadable modules are separate rootfs files and **were**
   covered (`bcmdhd.ko` alone contributes a hit).
4. The zImage's 57 trailing bytes (`+0x1FD037…+0x1FD070`) were covered only by the plaintext P6
   scan (raw, all alignments).
5. Metadata, index, symbol, relocation and DWARF tables were searched but cannot hold a
   meaningful producer; hits there are reported only to keep the arithmetic honest.
6. The search is exact LE; the BE count (1) is reported as a coincidence indicator, not a result.
7. Coverage is structural: any data the SquashFS inodes do not reference would appear as a
   data-region gap. There are none. All 858 inodes are reachable from the root.
8. This is P6 only. The rest of the container is covered at the stored-word level by T-385/T-386
   (exactly one occurrence, the APP comparator at container `0x095BF8E4`).

---

## 7. Nothing-persisted discipline

The script installs a persist guard before any read: write-mode `open`/`io.open`, `os.open`
write flags, and `os.remove/unlink/rename/replace/mkdir/rmdir/truncate/symlink/link` all raise.
It self-tests the guard with one refused write (counted: `blocked=1`), records every read path,
and at the end asserts that **the only path opened for reading was the container** and that
`tempfile` was never imported. Every decompression result is a local object; only offsets and
bounded context excerpts reach stdout and this report. The exploration cross-checks
(`unsquashfs -s`, `unsquashfs -ll`) printed to stdout and extracted nothing.

```sh
python3 scripts/disassembly/t387_p6_decompression_scan.py --check
# T-387 P6 decompression scan (in-memory only)
# ...
# PASS container sha256 / squashfs bytes_used / inode count reachable
# PASS no squashfs decompression failures / hit count == 30 / aligned hit count == 4
# PASS squashfs data decompressed == 19115993 / fragments decompressed == 2949478
# PASS squashfs metadata blocks == 10 / squashfs data region fully covered
# CHECK: PASS
```

Script SHA-256: `04a61919b0e53ebaaba1401e41641995deca307598e3ca741db162faf37ee073`
(see the commit; the report cites the committed file). Deterministic: two runs, identical
stdout (`a9c298a0…`).

---

## 8. How the §3 classification was produced

The owner/cluster/section mapping used in §3 came from re-reading the same in-memory blocks with
a small read-only harness: for each hit, the owning file was rebuilt from its inode block list and
fragment tail, and the hit offset was mapped through its ELF section headers (ar members were
parsed for `.a` files). This is interpretation, not part of the deterministic scan, and it wrote
nothing.
