# T-401 — the trailer-`V` consumer census (T-399's decisive test)

**Task:** T-401 (Linear `XHF-637`), team XHF. **Role:** `disassembly-analyst`.
**Date:** 2026-12-12. **Mode:** offline, read-only. No camera, USB, live round,
execution, extraction, build, flash, or Linear/Notion write. No firmware byte was
executed or written.

**Question (from XHF-637):** does **any** code in the held 2.00 APP, the held 2.00
UPD or the held PA-0 boot-ROM window **read the container trailer** `[T, T+0x500)` —
and if so, is the read **content-binding** (a digest/signature over the trailer or the
whole file) or **content-blind** (an ID/log/per-build value)?

**Outputs.** This report and `scripts/disassembly/t401_trailer_census.py`
(SHA-256 `44b4158ec2e0fb8fd6e7e9a54d9afea27b669dc7881dee6bc74df021b6e9c995`).
Run `python3 -I -B scripts/disassembly/t401_trailer_census.py` → exit 0, 467 lines,
deterministic stdout SHA-256
`bb6bbf7f773925224d9966a2151fc8d5e68f560017b3b1968ec386dcabc001d8`
(two consecutive runs byte-identical). Self-test `--self-test` → **13/13 PASS**.

**Prior record used as input, not re-derived:** T-399 (XHF-635,
`research/version-diff/T-399-cross-version-header-diff.md` @ `821c873`) — the trailer
field map, the `0x10 = size − 0x500` arithmetic, the `V` properties; T-339 (XHF-571)
§3.2/§3.3 — the parser field map and the container consumption chain; T-119 §3/§5 —
the engine, checksum, worker and stage anchors; T-117 §2/§5/§9 — the trailer structure
and the consumer-census question; T-118 §4/§8 — the crypto-capability negative.

---

## 0. Verdict (short)

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Does a held reader **read the trailer** `[T, T+0x500)`? | **No semantic reader.** The trailer bytes are *fetched* as part of chunk/whole-file reads, but no held code reads a trailer field for a value, a log, an ID or a check. | **CONFIRMED (bounded)** |
| 2 | Is there a **content-binding verification** (digest/signature) over the trailer or the whole file? | **No.** The updater's only content-wide check is the additive 32-bit word sum over exactly `[0, T)`; `V` starts at `T`. The one function named `CheckFirmwareUpgradeCheckSum` reads the whole file but computes and returns a constant `0` (a disabled check), and its gate bit is clear at every direct caller. No standard digest/signature constant exists in UPD or PA-0; the APP's only hash (MD5) hashes stack strings. | **CONFIRMED (bounded)** |
| 3 | Outcome (T-399's pre-declared space) | **(ii) no reader** ⇒ the trailer class closes; `V` is dispositioned **non-verifier**; T-399's no-hole evidence **completes for the whole container**. The images may carry the stock `V` unchanged. | **PASS** |

**One-line verdict:** *nothing in the held UPD, APP or PA-0 window interprets the
container trailer; `V` is a per-build value the camera's held code never reads for
content — so the two images' byte-identical stock `V` is harmless, and the no-hole
argument now covers the whole container.*

---

## 1. Inputs and provenance (verified in-run; abort on drift)

| Artifact | Path | Size (B) | SHA-256 |
|---|---|---:|---|
| UPD (first stage) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| APP (main application) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| APP function index | `research/tooling/firmware-2.00-app-index.json` | 16,233,947 | `4e66c224f1f37037aa60840f5462fe8482c3a787cdec269b96ea1c74ef38a4e9` |
| PA-0 boot-ROM window | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| Container 2.00 | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| Container 1.01 (no-trailer control) | `firmware/original/1.01/FPUPDATE.DAT` | 162,254,474 | `a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d` |

Tools: CPython 3.14.6; Capstone 5.0.7 (`CS_ARCH_ARM`, `CS_MODE_ARM |
CS_MODE_LITTLE_ENDIAN`); the shared hash-pinned loader `scripts/analysis/xhalf.py`
(T-107) and the persisted index (T-108/T-376). VA convention is the inherited
**PROVISIONAL** working hypothesis `VA = 0x40000000 + slice_offset`;
`orig = slice_offset + 0x200` (UPD) or `+ 0x8FE3D20` (APP). No claim here depends on
a physical address.

**Decode discipline.** Every offset hit emitted by the script is decoded twice — by
the script's own A32 decoder and by Capstone — and the two must agree on the mnemonic
and the semantic operand. Words Capstone refuses to decode (data on a 4-byte boundary)
are counted and excluded from positive evidence, never treated as a reader:
2 such words in the UPD, 38 in the APP, 0 in PA-0. The script fails closed on any
word that *both* decoders read differently.

---

## 2. What "reader" means here — the three classes

The census distinguishes three things that are easy to conflate:

| Class | Definition | Example found | Does it matter for the images? |
|---|---|---|---|
| **C1 — semantic, content-binding** | A value derived from `V` (or from the whole file including `V`) is compared against an expected value, and the comparison gates the update. | **None.** | Would fail the images (content ≠ stock `V`'s binding). **Not present.** |
| **C2 — semantic, non-binding** | A value derived from `V` is read for an ID/log/display, without a content check. | **None.** | Harmless: the images carry the stock `V`, so the displayed/logged value is the stock build's. |
| **C3 — mechanical fetch, content-blind** | Bytes in `[T, EOF)` are pulled into RAM as part of a chunk or whole-file read, and no value is derived from them. | The updater's chunk reads; `FWChkSum`; `vfsFileCopy`. | Harmless. |

The question is existential only for **C1**. The census finds **no C1 and no C2**,
and three C3 mechanisms (named below). "The bytes are fetched" is therefore true and
irrelevant; "the bytes are interpreted" is false in every held path.

---

## 3. The trailer arithmetic and the field set (input, checked, not re-derived)

| Check | Result |
|---|---|
| 2.00 `size` / `T = u32@0x10` | `0x9E1D66A` / `0x9E1D16A`; `size − T = 0x500` |
| `V` SHA-256 `[T, T+0x100)` | `035fbbd0986f8dec9c0524f8c5ac6c9bd7402a6595ee82bb694791a3ccc89d9f` (matches T-399 §5) |
| Trailer `+0x134` / `+0x150` | `0x9E1D16A` = `T` 2/2 |
| Trailer `+0x154` | `0x100` = `V`'s length |
| 1.01 `T` | `0x9ABCE8A` = size — **no trailer** (the control) |
| Additive checksum domain | `[0, T)`; `V` starts exactly at `T` (T-399 §7) |

The **census target set** is every non-zero field T-399 mapped, plus the trailer
base relation: `{0x100, 0x120, 0x130, 0x134, 0x138, 0x150, 0x154, 0x158, 0x15C,
0x170, 0x174}` and `0x500` (the `size − T` constant). The `0x10` field (T itself) is
handled separately in §6 because it is also the header's length word.

**The 1.01 tolerance argument (structural, inherited and re-checked).** The frozen
UPD `[0x200, 0xA2C00)` is byte-identical in 1.01 (no trailer) and in the three
trailered builds (T-117 §8.2; T-399 §4.1). Any mandatory trailer reader in the UPD
would therefore have rejected 1.01 as shipped. A UPD-side reader must be
**skip-if-absent**; this alone does not prove non-enforcement, but it bounds where a
mandatory verifier could live (outside the UPD, e.g. a stage not held).

---

## 4. Census A — distinctive constants over the held bytes

The trailer's own framing would be the cheapest thing for a reader to match. Search
over the full UPD (666,112 B), APP (14,910,464 B) and PA-0 (65,536 B):

| Pattern | UPD | APP | PA-0 |
|---|---:|---:|---:|
| trailer constant32 `20 1f 1e … 02 01` | 0 | 0 | 0 |
| trailer version string `"0.001.000"` | 0 | 0 | 0 |
| 2.00 `T` word `0x09E1D16A` (LE) | 0 | 0 | 0 |
| 2.00 `size` word `0x09E1D66A` (LE) | 0 | 0 | 0 |
| 2.00 `T+0x100` word `0x09E1D26A` (LE) | 0 | 0 | 0 |
| 2.00 `0x1FC` correction word `0x03B263C0` | 0 | 0 | 0 |

No held byte is a copy of the trailer's framing, of its base constants, or of the
2.00 container's length/end words. (This reproduces T-117 §2.5's bounded negative
and extends it to the PA-0 window.)

---

## 5. Census B — offset-immediate and displacement census

### 5.1 UPD (the updater, the only reader of the container proper)

Whole-file, 4-byte aligned, all condition codes; 2 Capstone-undecodable data words
excluded; every other hit double-decoded. Hits by value:

| Value | Hits | Inside the parser/engine windows? |
|---|---:|---|
| `0x100` | 104 | 3: `0x40017A04`, `0x40017A14` (`mov r1,#0x100` — the two 256-byte buffer dumps on a read-back failure), `0x4001903C` (`mov r0,#0x100` — a retry/delay value after `"[CardUpdate]create dir and try again."`, not an offset) |
| `0x120` | 8 | none |
| `0x130` | 5 | none |
| `0x134` | 6 | none — `0x40013EF0` is a **log line number** (`mov r2,#0x134` with `"vndr/usb_vndr_0x79.c"`), not an offset |
| `0x138` | 10 | none |
| `0x150` | 9 | none |
| `0x154` | 8 | none |
| `0x158` | 6 | none |
| `0x15C` | 9 | none |
| `0x170` | 43 | none — e.g. `0x40013C70 ldr r3,[r4,#0x170]` is a filter/statistics struct (fields `0x168/0x16C/0x170/0x174/0x178`), not a file buffer |
| `0x174` | 6 | none |
| `0x500` | 4 | none |

**`0x500` as a size-style operation (AL `SUB`/`ADD`/`CMP`): exactly two, both
non-file.** `0x40007C9C cmp sl,#0x500` and `0x40008250 cmp r3,#0x500` are the
SD/MMC speed-mode and counter comparisons inspected in context. **No `SUB ...,#0x500`
and no `ADD ...,#0x500` exists anywhere in the UPD** — so the `file_size − 0x500`
computation that would locate the trailer is absent from the updater.

**What the UPD's hits are.** The distinctive offsets appear only as ordinary struct
displacements (`[r4,#0x170]`, `[r3,#0x134]`, …) and log line numbers, all outside
the parser/engine windows. The parser/engine windows contain only the three `0x100`
sites above: two are hexdump lengths and the third is a retry value. This is a **negative within the code that
actually holds the container buffer**.

### 5.2 APP (the main application)

The APP contains 357–746 hits for each of `0x120…0x174` and 275 for `0x500`
across the whole slice: these are generic struct-field displacements in a 14.9 MB
application, so a raw offset match is **not** evidence of a trailer reader. The
discriminating census is therefore anchored on the update-file paths (§7), not on the
offset count. Two supporting checks:

* **`SUB/ADD/CMP #0x500` with an AL condition, indexed code** — the complete set was
  inspected. The three AL `SUB #0x500` instructions are `0x40095900` (a movie/
  resolution branch: `sub r5,r2,#0x7a000; …; sub r5,r5,#0x500; cmp r5,r4` against
  `0x493DF`), `0x40190C8C` (a state-code dispatch: `sub r0,r0,#0x500; cmp r0,#6;
  ldr r0,[table+r0]`) and `0x40578D6C` (a 4-way PTP/IP state jump:
  `sub r3,r0,#0x500; cmp r3,#3; ldrls pc,[pc,r3,lsl#2]`). None has a file size or a
  file base. The three conditional variants (`0x403644C8` / `0x40364548` `SUBls`,
  `0x40364584` `ADDlo`) are 0x780/0x1e0/0x27f/0x500 image-scaling arithmetic
  (1920/480/639/1280-pixel geometry), not file sizes.
* **Functions whose strings mention files/updates**: 37 hits; the containing
  functions were inspected (strings, and the hit's context for the notable ones). They are NAND-header, sensor, audio/MP4, EXIF and activity-log
  structures. The most suggestive, `FUN_400C8B1C` (`"NAND header chksum err"`,
  `"libnand/nand_rsv.c"`), reads `[r4,#0x174]` as a **NAND geometry field** inside an
  ECC/block calculation — the installed NAND header, not the SD container.

### 5.3 PA-0 (boot-ROM window)

31 double-decoded hits over 64 KiB: `0x100` masks/sizes, and struct fields at
`0x120/0x138/0x150/0x170/0x174` inside the ROM's USB/sensor descriptors. **No
`0x500` size arithmetic, no trailer constant, no trailer-base read.** The PA-0 string
census shows the ROM's loader vocabulary is NAND-side — `"nandLoadFW failed"`,
`"Load %u bytes"`, `"hdr%d signature ng"`, `"FW%d chksum1 fail"`, `"dram chk OK/NG"` —
i.e. the ROM loads and checks the **installed NAND header/FW images**, not the
SD-card `.brn` container. The ROM is therefore not a trailer consumer in the held
window.

---

## 6. The updater's parse-chain re-read (where the walk stops)

Re-derived from the container bytes and the T-119/T-339 sites; all ranges absolute
container offsets, end-exclusive.

| Read | Interval | Length | Site | Reaches `T`? |
|---|---|---:|---|---|
| checksum (summed) | `[0x000000000, 0x09E1D16A)` | `0x9E1D16A` | `0x40018330 E5917010 ldr r7,[r1,#0x10]` | ends **at T** |
| HDR3 (parser temp read) | `[0x09E1C120, 0x09E1CBC0)` | `0xAA0` | `0x40016A64 E1A0A388 lsl sl,r8,#7` / `0x40016A68 E28A7020 add r7,sl,#0x20` | no |
| FW1 (worker) | `[0x08FE3D20, 0x09E1C120)` | `0xE38400` | `0x40017618` length fallback | no |
| rawC | `[0x082A3D20, 0x08FE3D20)` | `0xD40000` | `0x400197AC` / `0x400197D8` | no |
| DRAM | `[0x09E1CA70, 0x09E1D16A)` | `0x6FA` | `0x40019BB8 05943010 ldreq r3,[r4,#0x10]`, `0x40019BBC E0655003 rsb r5,r5,r3` | ends **at T** |
| volumes (HDR2 records) | `[0x000A3D20, 0x078A3D20)` and `[0x078A3D20, 0x082A3D20)` | `0x7800000` / `0xA00000` | res/disk loop | no |

**The HDR3 over-read — arithmetic checked (this report corrects a plausible
misreading).** The parser reads `0x20 + count×0x80` bytes for HDR3, while the
structure is `0x20 + count×0x70` (records are stored 0x70-stride and expanded to
0x80-stride in RAM). With `count = 21`: read length `0xAA0`, structure length
`0x950`, over-read `0x150` — ending at `0x9E1CBC0`, which is **0x5AA bytes before
`T`** and inside the DRAM block. **The HDR3 read does not reach the trailer.**
(An earlier mental estimate of `0x750` was an arithmetic slip; the script computes
`count×0x10 = 0x150` and asserts `hdr3_read_end <= T` in the self-test.)
The same arithmetic holds cross-version: 1.20 read end `0x9C23CC0` (T−end `0x5CA`),
1.30 `0x9C0C3C0` (`0x5AA`), 2.00 `0x9E1CBC0` (`0x5AA`) — the HDR3 read never reaches
the trailer in any of the four stock containers (1.01 has HDR3 but no trailer at all).

**The checksum's *read* vs its *sum* — the one mechanical nuance.** The last chunk is
fetched by `0x40017654`: it seeks to the current offset and reads `bufSize` bytes
(`0x40018380 E594227C ldr r2,[r4,#0x27c]`; `0x4001768C E5942014 ldr r2,[r4,#0x14]`;
`0x400176A4 E12FFF33 blx` read). `bufSize` is the malloc size chosen by `FUN_40016F3C`
(either `fileSize` or a halved size), so the final read **can** span `[T, EOF)` into
the buffer. But the summed length is driven by the remaining count (`r7`, ending at
`T`) and the loop adds only that many bytes (`0x40018344–0x400183F4`). **`V` is
fetched, never summed, never compared.** `sum[T,EOF)` is `0x9CE73B94` for 2.00
(T-399 §7), so no whole-file additive check could accept any official trailered image
unless it stopped at `T` — which the engine does.

**Every `ldr rX,[rN,#0x10]` in the engine (the T word's consumers).** 35 sites; the
base-register census is `pc=4, sp=9, r4=6, r5=3, r6=4, r8=1, sb=3, sl=1, r0/1/2/3=4`.
The sites with a `T` role are exactly:

* `0x40016768 E5953010 ldr r3,[r5,#0x10]` — parser guard: the descriptor length word is non-zero;
* `0x40017644` — FW1 length fallback `next_structure − 0x1C` (T-339 §3.4);
* `0x40017710` — FW2 length `T − fw2_off` (**inactive**: FW2 offset `[0x2C] = 0`);
* `0x40018330` — checksum length `T`;
* `0x40018928` / `0x40018A70` — FW2 size-fit (**inactive**);
* `0x400197D8` — rawC length fallback (**not taken**: `[0x1C] ≠ 0`, so the FW1 offset is used);
* `0x40019BB8` — DRAM length `T − 0x28`.

The remaining sites are stack/literal-pool loads, a file-descriptor's buffer pointer
(`0x4001769C`), resource/disk record fields (`[r6,#0x10]`, `[r5,#0x10]`), HDR3
RAM-array bounds (`0x40018814`, `0x40019F08`) and callback progress counters
(`0x40017B20`, `0x40019708`, `0x40019B58`, `0x40019F48`, `0x4001A02C`). **None of the
`T`-role sites adds a trailer-relative offset.**

**Conclusion:** the updater's consumption walk stops exactly at `T`. There is no path
that reads `T`, `T+0x10`, `T+0x100` or any trailer field, and no `file_size − 0x500`
computation to locate the trailer.

---

## 7. The APP's container consumers (path-anchored)

A trailer reader in the APP must obtain the update file or its bytes. The 2.00 APP's
update-file string references resolve to these code paths (indexed references plus the
inspected unindexed version-up handler, which only passes the path to the gate):

| Function | File string | Role | Read interval | Reaches `[T,EOF)`? |
|---|---|---|---|---|
| `FUN_405AE02C` | `D:\FPUPDATE.DAT` / `H:\FW_TEMP.DAT` | SD firmware detect | `[0, 0x20)` header; then seek to `header[0x1C]` and read `0x1EFF` = `[0x08FE3D20, 0x08FE5C1F)` | **no** (0x1EFF bytes at the APP start, far below `T`) |
| `FUN_405AE61C` | (path passed in r0) | `CheckFirmwareUpgradeCheckSum` | `[0, size)` whole file | **yes — content-blind** |
| `FUN_40485F08` | `H:\FW_TEMP.DAT` (passed in r0 by its callers) | `SetupMenuVersionUpCheck` (install gate) | file-existence check + version parse; the whole-file check is gated off | no (the `FWChkSum` bit is clear) |
| `FUN_402EC23C` | `D:\FPUPDATE.DAT` | PIMA delete/remove | no open/read/seek BL in the function | n/a |
| `FUN_402ECB0C` | `FPUPDATE.DAT` (in a name-format path) | PIMA save/rename | no open/read/seek BL in the function | n/a |

**Task-scoped function index.** Direct `BL` counts are from this task's own scan
(UPD has no persisted index; APP counts agree with the T-376 index). They are lower
bounds: computed/`BLX`-register and IPC targets are a blind spot (T-119 §2, T-118 §9).

| Function (VA) | Tentative role | Evidence | Confidence | Direct `BL` callers |
|---|---|---|---|---:|
| UPD `0x40016F3C` | open the container, size it, read it (whole file or buffer), call parser + engine | `"filePath = %s"`, `"fileSize:%dKB, bufSize:%dKB"`, `0x4004073C` read, `0x40016758`/`0x4001831C` | CONFIRMED (T-119/T-339) | 1 (`0x4001733C`) |
| UPD `0x40016758` | container parser: header, HDR1/HDR2/HDR3 copies and magic checks | `"SUNP BURN FILE"`/`"HDR 1/2/3"`; field copies §6 | CONFIRMED | 2 (`0x40016CD8`, `0x40017238`) |
| UPD `0x40016CAC` | memory-route descriptor builder → parser | descriptor `{0,len,0,len,buf,len}`; T-119 §2 | CONFIRMED | 1 (`0x40016ED4`) |
| UPD `0x4001831C` | CardUpdate engine: additive checksum `[0,T)`, storage gate, stage order | §6; T-119 §3/§5 | CONFIRMED | 0 direct (two `BLX`-register routes) |
| UPD `0x400176CC` | FW1/FW2 worker: op 6 write, op 5 read-back, op 3 metadata | T-119 §5.1 | CONFIRMED | 2 (`0x40018B10`, `0x40018B60`) |
| UPD `0x40017654` | read fallback: seek + read `bufSize` into the parser buffer | `0x40040820` seek, `0x4004073C` read | CONFIRMED | 7 |
| APP `0x405AE02C` | SD firmware detect: copy, read header, scan `FFSD_BRN:` | §7; T-118 §6.1, T-392 §3 | CONFIRMED window | 1 (`0x4048A434`, offer) |
| APP `0x405AE61C` | `CheckFirmwareUpgradeCheckSum`: whole-file read, constant-0 no-op | §7; `sum32` log, `mov r0,#0` | CONFIRMED bytes | 1 (`0x4048606C`, gate; bit clear) |
| APP `0x405AE6E4` | `FFSD_BRN` version parser | `"*** Card Version"`/`byDigit` strings; T-392 §3 | CONFIRMED window | 1 (`0x40486114`, gate) |
| APP `0x40485F08` | `SetupMenuVersionUpCheck` install gate | `"SetupMenuVersionUpCheck"`; T-392 §3 | CONFIRMED | 3 |
| APP `0x40011838` | `vfsFileCopy` (byte copy, length compare) | `"vfsFileCopy"`, read/write loop §7 | CONFIRMED role | 1 (`0x402FA9F8` thunk path) |
| APP `0x402EC23C` | PIMA file operation on `D:\FPUPDATE.DAT` (delete/remove strings) | strings `"Not have FPUPDATE"`, `"PimaNodeDelete Fail"` | PROVISIONAL | 0 direct (indirect) |
| APP `0x402ECB0C` | PIMA `FPUPDATE Save`/rename path | `"FPUPDATE Save"`, `dcfFs*` | PROVISIONAL | 0 direct (indirect) |

**`FUN_405AE02C` — the version display path.** At `0x405AE058` it first calls
`vfsFileCopy(D:\FPUPDATE.DAT → H:\FW_TEMP.DAT)` (a byte copy: `FUN_40011838` opens
both, reads chunks up to `0x80000`, writes and compares lengths; no digest). It then
opens `H:\FW_TEMP.DAT` (`0x4013F4AC`), reads `0x20` bytes, checks `"SUNP BURN FILE"`,
copies the 4-byte word at buffer `+0x1C` (`0x405AE144 E3A02004 mov r2,#4`), seeks to
it (`0x405AE170`), and reads `0x1EFF` bytes (`0x405AE1A0`–`0x405AE1AC`) to scan for
`"FFSD_BRN:"` (`0x405AE1BC`). The read range is the APP part's first 0x1EFF bytes —
the version string, far below `T`. This matches T-392 §3's NewVer parse.

**`FUN_405AE61C` — the only whole-file reader, and it is a no-op.**
`0x405AE62C–0x405AE6C0` decodes to: `open(path, 0x10)` → `seek(END)` →
`vfsTell` (`0x405AE664 EBF61EE7 → 0x40336208 → vfsTell`) → rewind → `malloc(size)`
→ `read(fd, buf, size)` (`0x405AE6A0`) → `log("sum32=0x%08x", r5)` → `free` → `close`.
`r5` is set to `0` (`0x405AE668 E3A05000`) and the log uses it verbatim
(`0x405AE6A8 E1A01005`); the function returns `0` (`0x405AE6CC E3A00000`). **There is
no checksum loop, no hash call, no byte comparison.** The whole file — including `V` —
is fetched into a heap buffer and discarded. The caller checks only `r0 == 0`, so the
"check" can never fail.

It is also **not reached on the install path**: the gate executes the call only when
its flags argument (r5, copied from r2 at `0x40485F28 E1A05002`) has bit `0x10`
(`0x40486060 E3150010 tst r5,#0x10` / `0x40486064 0A000009 beq`). All three direct
gate `BL` sites pass flags `0x2B` or `0x2F`:

| Caller of `SetupMenuVersionUpCheck` | Flags `r2` | Bit `0x10`? |
|---|---:|---|
| `0x40486B8C` (`FUN_404869CC`) | `0x2B` | clear |
| `0x40498ED0` (`SetupMenuVersionUpHandler`) | `0x2F` | clear |
| `0x40499048` (`SetupMenuVersionUpHandler`) | `0x2F` | clear |

So the whole-file read is **dead code** on every held install path. Even if it ran,
it derives no value from the bytes and could not be a binding check: the *additive*
sum of a trailered file is non-zero (`0x9CE73B94` 2.00), so a "sum == 0" gate would
reject every official image; and no expected value is passed to the function.

**The other two PIMA functions** contain no open/read/seek call at all (their
callees and strings name delete/rename side effects). The save path builds a
`FPUPDATE.DAT` name and calls a `dcfFs*` helper; it does not read container bytes.

---

## 8. Digest / signature pattern census

| Pattern | UPD | APP | PA-0 |
|---|---:|---:|---:|
| MD5 IV | 0 | 1 (the known `0x405B5C38` init) | 0 |
| SHA-1 H0 | 0 | 0 | 0 |
| SHA-256 H0 | 0 | 0 | 0 |
| SHA-512 H0 | 0 | 0 | 0 |
| SHA-256 K[0:8] | 0 | 0 | 0 |
| CRC32 reflected table | 0 | 0 | 0 |

This reproduces T-118 §4's bounded negative and extends the constant census to the
PA-0 window. The APP's only hash implementation is MD5; its direct call graph is
`0x405B5F44 (MD5-of-string) ← {0x404B5668, 0x40514028}` and
`0x405B5C38 (init) ← 0x405B5F44` — both callers hash **stack strings** (a UUID pair
and a UI input; T-118 §4.4). **No digest routine is reachable from a container reader**,
and there is no signature/key material in either slice (T-118 §4.1–4.3). The one
"verify" vocabulary on the update path resolves to the additive word sum or the
source↔read-back `memcmp` (T-118 §5, T-119 §5.1).

**Why `FWChkSum` cannot be the signature.** It computes nothing. A *hypothetical*
fixed version would have to exclude the trailer (T-based) to accept any official
image; that is precisely the updater's `[0, T)` additive sum. The function's name is
therefore a disabled/legacy debug check over the file, not a content-binding verifier.

---

## 9. The boot ROM (PA-0) — the "pre-updater verifier" candidate

The PA-0 window is the ROM's page 0 (`"ROM CODE"`, `SPCA6500V13`). Its loader strings
are NAND-side: `nandLoadFW failed`, `Load %u bytes`, `nandGetRsvHeader failed`,
`hdr%d signature ng`, `FW%d chksum1 fail`, `FW1/FW2 size fail`, `dram chk OK/NG`.
Those identify the **installed NAND reserved header + FW1/FW2** path, i.e. the ROM
leg T-391 modelled — not an SD-container parse. The PA-0 constant and offset censuses
(§4, §5.3) find no trailer arithmetic and no trailer framing. **The ROM's held window
contains no container-trailer reader.**

This is the strongest available answer to "the verifier is outside UPD/APP": the
natural outside candidate is held for 64 KiB, and it is the NAND loader, not a
container verifier. The remaining ROM pages (`>0x10000`) are a blind spot (§11).

---

## 10. Outcome and consequences for the two images

**Outcome (ii): no reader.** The trailer class closes.

* `V` is dispositioned **non-verifier**: a per-build value that the camera's held code
  never reads for content. Nothing in the held APP/UPD/PA-0 compares it, logs it, uses
  it as an ID, or includes it in a checksum domain.
* **T-399's no-hole evidence completes for the whole container**: header and all 11
  part descriptors are fully classified (T-399 §9.2), and the one remaining
  unexplained field, `V`, has no consumer. There is no stored-checksum hole left.
* **The two images are fine as built.** They change only APP bytes, the version digits
  and the recomputed `0x1FC`; the trailer is copied byte-identical, so the stock `V`
  is carried. No rebuild is needed on `V`'s account, and no trailer decision is
  required.
* **Attach to the flash plan:** this census is the evidence that the ROM-leg bound's
  container side is closed: the updater's verifier is the additive sum over `[0,T)`
  (recomputed by the builder), and the trailer outside it is not consumed by anything
  held. The T-377/T-400 plan's assumption "trailer untouched because it is not read"
  now has a consumer census behind it rather than a bounded absence alone.

**What would still change the conclusion** (falsifiers, none observed): a held reader
of the trailer offsets from a file/container base; a `file_size − 0x500` computation on
a file-size source; a digest/signature routine called with the container buffer or the
file tail; or a ROM/pre-updater stage outside the held 64 KiB that enforces `V`.

---

## 11. Blind spots (scoped, not universal absences)

1. **Computed / indirect reads.** The census matches immediates, displacements and
   literal-pool constants. A reader that receives the trailer base in a register and
   indexes it without a distinctive immediate is not seen. Mitigation: the T word's
   consumers are enumerated (§6) and the three AL `SUB #0x500` instructions and the
   image-geometry variants are inspected (§5.2); a computed `T + rX` read would still evade both.
2. **Indirect / runtime-installed calls.** The gate's direct callers are 3; computed
   dispatch and the multiboot verify hook (`[0x40000BC0]`, zero in the image) are not
   resolved. The hook is boot-time and does not hold the SD container (T-118 §13), but
   this is a bound, not a proof.
3. **Unindexed APP bytes.** The index covers 50.35% of the APP. The offset *census*
   scans all bytes (not just indexed), but the consumer *path enumeration* relies on
   the update-file path strings. A reader that gets a container handle indirectly
   (e.g. from the PIMA layer) without naming the file would be missed.
4. **ROM pages outside `[0, 0x10000)`.** Only page 0 is held; the rest of the ROM is not
   a held input.
5. **The compressed SquashFS / Linux side.** The extracted rootfs image (`hsqs`) is
   compressed; the string census over it finds no plaintext hits (expected). A daemon
   in the Linux side could in principle read the SD file, but the update is performed
   by the bare-metal updater, and proving the Linux side inert would need an
   unsquashfs pass (not approved here and not needed for the flash route's decision).
6. **The AMP / second-core side** is inside the APP slice and is covered by the
   whole-file census, but its runtime partitioning is not modelled.
7. **No verifier was executed.** This is a static byte/instruction analysis. The claim
   is "no consumer in the held bytes", scoped to the exact searches above.

---

## 12. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# full census (exit 0; deterministic stdout)
python3 -I -B scripts/disassembly/t401_trailer_census.py

# mutant/decoder gates only
python3 -I -B scripts/disassembly/t401_trailer_census.py --self-test

# independent spot checks
shasum -a 256 firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin \
               firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
               firmware/extracted/pa0-page-composed-2026-12-05.bin
python3 scripts/disassembly/t119_flow.py dis upd 0x4001831C 0x40018420
python3 scripts/disassembly/t119_flow.py dis upd 0x40016A40 0x40016AF0
python3 scripts/disassembly/t119_flow.py dis app 0x405AE61C 0x405AE6E4
```

The script opens originals `rb` only; it writes nothing and executes no firmware
bytes. Every reported hit is cross-checked against Capstone; the self-test includes a
planted-offset scan, a `T+4` mutant, the `T+0x500 == size` identity, the end-exclusive
DRAM/HDR3 interval checks and the branch arithmetic. The self-test fails closed on a
decoder disagreement (13/13 gates). No Linear/Notion record, frozen ledger, or other
agent's report/script was modified.

---

## 13. Handoff

* **Report:** this file.
* **Script:** `scripts/disassembly/t401_trailer_census.py`
  (SHA-256 `44b4158ec2e0fb8fd6e7e9a54d9afea27b669dc7881dee6bc74df021b6e9c995`).
* **Verdict:** *no content-binding trailer reader exists in the held UPD, APP or PA-0
  window — and no semantic reader at all; the trailer is fetched only by content-blind
  chunk/whole-file reads — so `V` is a non-verifier, the images' stock `V` is harmless,
  and T-399's no-hole evidence completes for the whole container.*
* **Single biggest blind spot:** a reader that obtains the container handle or the
  trailer base through a **computed/indirect** path (a pointer table or a PIMA-layer
  handle) without naming the update file or using a distinctive immediate — the
  path-anchored enumeration would miss it, and the multiboot hook/PA-0 pages outside
  `0x10000` are the named outside-UPD/APP candidates.
* **Next smallest experiment (if the lead wants one):** a pointer-table scan for
  writers/installers of the update-file handle in the PIMA/vfs layer, or a bounded
  unsquashfs string scan of the Linux rootfs for `FPUPDATE`/trailer constants — only
  if the flash plan wants to reduce the unindexed-APP blind spot further; the
  decision does not depend on it.
