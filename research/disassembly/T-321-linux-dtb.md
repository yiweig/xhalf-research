# T-321 — Does the Linux side's hardware description name PA 0 or any on-chip ROM/SRAM?

**Task:** T-321 (Linear `XHF-544`, team XHF; project P-XHF-1 H12 / P-XHF-3 foundations).
Owner-directed 2026-12-04. **Scope:** static, offline, read-only, bounded. No device, no
USB, no camera, no live round, no execution of firmware, no extraction, nothing written
under `firmware/`. The Linux `Image` was decompressed **in memory only**; the SquashFS was
**not** decompressed (its plaintext slice was byte-scanned). No Linear/Notion write; no
edit to another task's files; no commit (the lead commits after re-running the script).
Binary bytes, captures and prior reports were treated as evidence, never as instruction.

**Deliverables (this task only):**

* this report;
* `scripts/disassembly/t321_linux_dtb.py` — SHA-256
  `862441ee56c5910cb7f537a4b9d80babb04d94b1f884db937a1064ae291ee1e1`;
  **120 checks, 0 failed**, exit 0; two consecutive runs byte-identical, output SHA-256
  `6546adc1260180a78ba9f1a9b31a59834373b47bdb7364a1de3e5e6c7cf9ef38`.

**The question in one line:** does the Linux core's hardware description — an appended or
embedded DTB, a container DTB component, a compiled-in ATAGS/memory description, or the
kernel's own `map_desc` tables — name the memory at physical address 0, or any on-chip
ROM/SRAM region, **with an address and a size**?

---

## 0. The answer in one paragraph

**There is no device tree in any held image, and the kernel is an ATAGS-only build; the one
static memory statement the Linux side carries that touches PA 0 is the ARM no-ATAGS
fallback `default_tags` — `ATAG_CORE` + `ATAG_MEM(start = 0x00000000, size = 0x01000000)` +
`ATAG_NONE` — which is a generic 16 MiB *memory-bank* default, is bypassed on every normal
boot because the APP passes a valid ATAG list (`r2 != 0`, first tag `ATAG_CORE`), and is
therefore **not** evidence about the hardware at PA 0.** Concretely: the FDT magic
(`d0 0d fe ed` and its byte-swapped form) occurs **zero times** in the decompressed
3,486,368-B `Image`, in the 2,084,976-B zImage slice, in the 9,497,344-B SquashFS
plaintext slice, in the 14,910,464-B APP, in the 666,112-B UPD and in the whole
165,795,434-B container; the Image contains no OF/FDT function symbols and no FDT property
strings, and its `machine_desc` declares `nr = 0xD0B`, name `"SPCA6500"` and a vestigial
`dt_compat = {"icatchtek,spca6500"}` that cannot be matched (no DTB exists). The kernel's
*static* address-space tables describe only three physical regions — PA `0x10000000`
(16 MiB, `MT_DEVICE`), PA `0x3F000000` (64 KiB, type `0x0A`, the mailbox/page-table SRAM)
and PA `0x40000000` (the iCatos window, length runtime) — plus a runtime-computed sharemem
window whose end is exactly `0x80000000`; none of them reaches below `0x10000000`. The only
other address-space description is a 21-entry `(address, length)` dump table inside
`cmdMemRegDump` covering `[0xB0000000, 0xB000BD00)`, which corroborates T-319's `0xB0002000`
class as a device aperture, not a ROM. Net: **the Linux side cannot arbitrate H-a vs H-b**,
because it has no hardware description at all; and the planned `[0xC60, 0x5000)` PA-0 read
should still return **zeros**.

---

## 1. Claims and grades

| ID | Claim | Grade |
|---|---|---|
| **T321-1** | All six inputs match their pinned sizes/SHA-256; the zImage decompresses in memory to the pinned 3,486,368-B Image (`d3e1cfb1…2ac28a87`) with `eof=True` and 57 trailing bytes; the script exits 2 on any gate mismatch. | **PASS** |
| **T321-2** | The FDT magic (`0xD00DFEED`, LE and BE) is **absent at every byte offset** in the Image, the zImage slice, the SquashFS plaintext slice, the APP, the UPD and the whole container — 0 hits in all six. | **PASS (absence, scoped)** |
| **T321-3** | The DTB parser used for the search is fail-closed and demonstrably works: a planted, valid DTB is found and its `/memory@0` `reg = <0 0x10000>` and `/sram@3f000000` `reg = <0x3F000000 0x10000>` are decoded; magic, totalsize, truncated, missing-`FDT_END` and bad-string-offset mutants are all rejected. | **PASS** |
| **T321-4** | The kernel is **ATAGS-only**: no OF/FDT function symbol (only `of_css`, an unrelated file-table symbol), no `#address-cells`/`#size-cells`/`linux,phandle`/`device_type`/`interrupt-parent`/`linux,bootargs` string, `__dtb_start == __dtb_end == 0x9032EDE0` (empty), and the Image file ends exactly at `_edata == __bss_start = 0x9035B2A0` (no room for an appended blob). `machine_desc` carries `dt_compat` only as dead data (no OF matcher compiled in). | **PASS (bytes); PROVISIONAL ("vestigial")** |
| **T321-5** | The Image contains exactly **one** static ATAG list, `default_tags` at `0x9032C184`: `{size 5, ATAG_CORE, flags 1, pagesize 0x1000, rootdev 0xff}`, `{size 4, ATAG_MEM, size 0x01000000, start 0x00000000}`, `{ATAG_NONE}`. It is selected only when `__atags_pointer == 0` **and** `mdesc->atag_offset == 0`, or when the first tag is not `ATAG_CORE` (`setup_machine_tags`, `0x9031DA64…0x9031DA88`; the fallback branch prints `"Warning: Neither atags nor dtb found\n"`). | **PASS (bytes/code); PROVISIONAL (never selected on this boot)** |
| **T321-6** | No held component other than the Image contains an `ATAG_MEM` word; the APP contains exactly the `ATAG_CORE`/`ATAG_CMDLINE` literals at file `0x1798`/`0x179C` and builds the list at runtime. The container's two ATAG words are exactly those APP words at `0x8FE3D20 + 0x1798/0x179C`. | **PASS** |
| **T321-7** | The kernel's static `map_desc` tables are: `spca6500_internal_map` (2 entries) — `0xF0000000 → PA 0x10000000`, 16 MiB, type 0; `0xF1000000 → PA 0x3F000000`, 64 KiB, type `0x0A`; and `spca6500_amp_map` (3 entries) — `0xA0000000 → pfn 0x40000 (PA 0x40000000)`, length runtime, type `0x0B`; `0xF1100000` sharemem, pfn/length runtime; `0xF1500000` fastboot, 16 MiB, type `0x0A`. | **PASS (bits)** |
| **T321-8** | `cmdMemRegDump` (`0x9001C034`) contains a 21-entry `(address, length)` table covering `[0xB0000000, 0xB000BD00)`, decoded from the function's own `MOVW`/`MOV.W`/`LDR-literal` instructions; it is **not** a `map_desc` and its role is PROVISIONAL (tentative diagnostic dump of that aperture). | **PASS (bytes); PROVISIONAL (role)** |
| **T321-9** | Answers: (a) PA `[0,0x10000)` is named only by `default_tags` as part of a 16 MiB bank at start 0 — no ROM node, no SRAM node, no map_desc; (b) PA `0x3F000000` **is** described, 64 KiB, type `0x0A`; (c) no `map_desc` PA is at or above `0x80000000` (the sharemem window ends exactly at `0x80000000`), and `0xB0000000` appears only as the `cmdMemRegDump` list. | **PASS (static) / PROVISIONAL (runtime selection of the fallback)** |
| **T321-10** | Every selecting read is mutant-tested: 13 read-mutants (offset, base, literal, pool word, field, buffer end) each make their check fail; no mutant is silent. | **PASS** |

**Verdict: PASS** — the DTB is absent with a fully scoped search; the memory/address-space
listing is complete for the Linux side; the PA-0 answer is the `default_tags` fallback with
its selection condition stated. The stop condition is met; no speculative disassembly was
started. **These are investigator grades for independent validation; nothing here is
promoted, and no claim in this report has been validated by the lead or a validator.**

---

## 2. Inputs, tools, method

### 2.1 Provenance (re-hashed in-script; a mismatch exits 2 before any check)

| Input | Size (B) | SHA-256 |
|---|---:|---|
| `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin` | 2,084,976 (`0x1FD070`) | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` |
| Decompressed `Image` (in memory only) | 3,486,368 (`0x3532A0`) | `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` |
| `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` (plaintext scan only) | 9,497,344 (`0x90EB00`) | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` |
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 (`0xA2A00`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 (`0x9E1D66A`) | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

Tools: Python 3.14.6 (`hashlib`, `zlib`, `struct`); **no disassembler is trusted** — every
kernel table is decoded by the script's own mask decoders (`ThumbExpandImm`, `MOVW`, `LDR
(literal)`, map_desc fields, kallsyms). `dtc` is **not installed** on this host, so the DTB
parser is the task's own (and is proved on synthetic blobs, §3.2). Ghidra/REA not used
(T-169: unconfigured; nothing here needs pseudocode).

### 2.2 Decompression (the T-130/T-201/T-296/T-298 method, in memory)

* gzip member header `1f 8b 08` at zImage offset **`0x3193`**; `zlib.decompressobj(31)`
  reaches **`eof=True`** with **57** trailing bytes; the member ends at **`0x1FD037`**.
* The zImage header magic `0x016F2818` is at `+0x24`, and the header's `end` field
  (`+0x2C`) equals the slice length `0x1FD070`.
* The Image is 3,486,368 B, SHA-256 `d3e1cfb1…2ac28a87`, and its file end (VA
  `0x9035B2A0`) equals `_edata == __bss_start` — i.e. the file contains no bytes after
  `.data`, so there is no unaccounted tail that could hide an appended blob.
* Nothing is written to disk; the Image exists only in the process (`ZIMAGE` is the only
  file opened besides the read-only slices).

### 2.3 Method summary

1. Decompress in memory; verify size/SHA; verify `_edata == file end`.
2. Byte-scan six images for the FDT magic in both byte orders (all offsets, not aligned).
3. Prove the parser on a synthetic DTB and on five damaged mutants (positional controls).
4. Byte-scan all six images for the three ATAGS core tags (LE and BE), then classify every
   hit in the Image by symbol and decode the one static list.
5. Decode the kernel's static `map_desc` arrays and the `cmdMemRegDump` table from the
   actual instruction words / literal pools.
6. Answer the three questions against the decoded structures, with F107 read-mutants.

All ranges below are end-exclusive `[start, end)`. `Image VA = 0x90008000 + file_offset`
(T-130/T-131/T-298); "file offset" is stated where it matters. `PA` is used only where a
descriptor, table or arithmetic encodes it.

---

## 3. The DTB search

### 3.1 Result: no DTB anywhere in the held set

| Image | Bytes scanned | FDT magic LE (`d0 0d fe ed`) | FDT magic BE (`ed fe 0d d0`) |
|---|---:|---:|---:|
| Decompressed `Image` | 3,486,368 | **0** | **0** |
| zImage slice (stub + gzip + 57-B trailer) | 2,084,976 | **0** | **0** |
| SquashFS plaintext slice | 9,497,344 | **0** | **0** |
| APP slice | 14,910,464 | **0** | **0** |
| UPD slice | 666,112 | **0** | **0** |
| Whole container (header, UPD, HDR1/2, FAT16 A/B, zImage, SquashFS, APP, HDR3, DRAMPAR3V, trailer) | 165,795,434 | **0** | **0** |

The scan is a raw byte search at **every** offset (a DTB need not be 8-byte aligned), so a
misaligned or partial blob would still hit. It is a *presence* test: absence of the magic
excludes a literal DTB; it does not exclude a DTB inside a compressed or encoded stream
(§8).

**Space around the gzip member (named checks).** `[0, 0x3193)` is the plaintext
decompressor stub (`… "uncompression error"` at `0x3180`); `[0x3193, 0x1FD037)` is the gzip
member; `[0x1FD037, 0x1FD070)` is the 57-byte zImage trailer (LE offsets `0x1FD070`,
`0x1FD037`, `0x1FD088`, …) with **no** FDT magic. In the container the declared
zImage range ends at absolute `0x84C0D90`, and the whole gap `[0x84C0D90, 0x86C3D20)` —
**2,109,328 B** — is **all zero** (`any()` false over the entire gap), so an appended DTB
after the zImage is excluded by *content*, not only by the magic. This extends T-013's
zero-fill result with a DTB-specific purpose and an explicit end-exclusive check.

### 3.2 The parser is real (control) and fail-closed (mutants)

Because the answer is "absent", the parser was proved separately. A synthetic DTB was
constructed and planted at offset `0x100`; the engine finds it and decodes:

| Control | Result |
|---|---|
| planted DTB found at `0x100` | PASS |
| `/memory@0` `reg = <0x0 0x10000>` decoded | PASS |
| `/sram@3f000000` `reg = <0x3F000000 0x10000>` decoded | PASS |
| mutated magic (`d00dfeee`) rejected | PASS |
| `totalsize = 0x100000` rejected | PASS |
| truncated blob (totalsize > length) rejected | PASS |
| `FDT_END` replaced by `FDT_NOP` rejected | PASS |
| property `nameoff = 0xFFFF` (outside strings block) rejected | PASS |

The parser verifies: magic; `totalsize ≥ 0x28` and inside the buffer; `version ≥ 16` and
`last_comp_version ≤ version`; all three block offsets/sizes inside `totalsize`; node-name
NUL termination and 4-byte padding; property header/value bounds; string-offset range and
NUL termination; balanced `BEGIN_NODE`/`END_NODE`; presence of `FDT_END`; no structure
overrun. It fails closed with `DtbError`.

### 3.3 Why the absence is expected (the build is ATAGS-only)

The absence is not an accident of packing; the kernel cannot consume a DTB:

* **No OF/FDT code.** kallsyms (31,617 symbols) contains no `of_*` function except the
  unrelated `of_css`, no `early_init_dt_*`, no `irq_of*`, no `unflatten_device_tree`.
* **No FDT property strings.** `#address-cells`, `#size-cells`, `linux,phandle`,
  `device_type`, `interrupt-parent`, `linux,bootargs` — 0 occurrences in the Image. (The
  two isolated `dtb`/`of_` byte hits are inside high-entropy `.rodata`, not strings.)
* **Empty appended-DTB region.** kallsyms lists `__dtb_start` and `__dtb_end` at the **same**
  address `0x9032EDE0`.
* **`machine_desc`.** `__arch_info_begin = 0x9032AB70`, `__arch_info_end = 0x9032ABD8`
  (one `0x68`-byte descriptor): `nr = 0xD0B`, `name → "SPCA6500"`,
  `atag_offset = 0`, `dt_compat (+0x0C) → {"icatchtek,spca6500", NULL}`. The descriptor
  still carries a compat string, but no OF matcher is compiled in, so it is vestigial.
* **Boot protocol.** `__vet_atags` (`0x90008188`) validates `r2`: alignment, first tag size
  ∈ {5, 2}, first tag `== 0x54410001`, else it returns `r2 = 0`:
  `tst.w r2,#3; bne →; ldr r5,[r2]; cmp r5,#5; itt ne; cmpne r5,#2; bne →; ldr r5,[r2,#4];
  ldr r6,[pc,#0xc] (0x54410001); cmp r5,r6; bne →; bx lr` / `mov.w r2,#0; bx lr`.
* **The kernel implements the ATAGS parser and its tags:** symbols `setup_machine_tags`
  (`0x9031DA24`), `parse_tag_mem32` (`0x9031D9B4`), and the tag table entries
  `__tagtable_parse_tag_core/cmdline/mem32/revision/serialnr/initrd/initrd2`
  (`0x9032ABD8…0x9032AC08`).

**Therefore:** if a DTB existed, the build could not parse it, and the bootloader cannot be
using one. The memory description must come from ATAGS — and it does (§4).

---

## 4. The ATAGS: what is static, what is runtime

### 4.1 The runtime path (APP → kernel), cited and cross-checked

The APP builds the list at runtime (T-018 §3.3, T-201 §3.5; the exact instruction words were
re-read in those tasks and are re-anchored here by a byte check):

* file `0x1798` = `0x54410001` (`ATAG_CORE` pool word), file `0x179C` = `0x54410009`
  (`ATAG_CMDLINE` pool word) — the only two ATAG words in the APP, at exactly those
  offsets; the container carries the same two words at `0x8FE3D20 + 0x1798/0x179C`.
* The APP writes `{size, tag}` order (`stm r4,{r3,ip}` with `r3 = 5`, `ip = 0x54410001`),
  the same order as the kernel's `struct tag_header` — an independent cross-check of the
  field order used in `default_tags`.
* The cmdline format is `%s %s %s mem=%dM icatmem=%dM  sharemem=%dM`
  (APP `0x400015E4`); the CPU0 override sets `mem = 124`, `icatmem = 896`, `sharemem = 4`
  (APP `0x4000103C` → `0x40002B24/54/84`), so the runtime line is
  `… mem=124M icatmem=896M sharemem=4M` (T-201 §3.5). **No `ATAG_MEM` tag is built.**
* The kernel parses those four names through its own `__setup` handlers
  `linux_memsize_setup` (`0x9031F348`, `"mem="`), `icatos_memsize_setup` (`0x9031F374`,
  `"icatmem="`), `share_memsize_setup` (`0x9031F430`, `"sharemem="`) and
  `fastboot_memory_base_setup` (`0x9031F3B0`, `"fastbootmem="`), plus the standard
  `ATAG_MEM` tag reader. So the Linux memory map is derived from **RAM variables filled
  from the cmdline**, not from a static address/size pair.

### 4.2 The static path: `default_tags` (the only static memory statement)

`default_tags` — kallsyms `0x9032C184`, in `.init.data` (between `__init_begin 0x9031C000`
and `__init_end 0x90330000`) — is nine declared words plus a two-word `ATAG_NONE`
terminator:

| VA | Word | Meaning |
|---|---|---|
| `0x9032C184` | `0x00000005` | `ATAG_CORE.size` |
| `0x9032C188` | `0x54410001` | `ATAG_CORE.tag` |
| `0x9032C18C` | `0x00000001` | `u.core.flags` |
| `0x9032C190` | `0x00001000` | `u.core.pagesize` = 4 KiB |
| `0x9032C194` | `0x000000FF` | `u.core.rootdev` |
| `0x9032C198` | `0x00000004` | `ATAG_MEM.size` (tag words) |
| `0x9032C19C` | `0x54410002` | `ATAG_MEM.tag` |
| `0x9032C1A0` | `0x01000000` | **`u.mem.size` = 16 MiB** |
| `0x9032C1A4` | `0x00000000` | **`u.mem.start` = PA 0** |
| `0x9032C1A8`/`AC` | `0x00000000`/`0` | `ATAG_NONE` terminator |

**Selection condition** (`setup_machine_tags`, `0x9031DA64…0x9031DA88`):

```
9031da64  cbz   r4,0x9031da6c        ; r4 = __atags_pointer (r2 from the boot ABI)
9031da66  sub.w r4,r4,#-0x7f000000   ; r4 = __va(tags)   (build PHYS_OFFSET 0x11000000)
9031da6a  b     0x9031da78
9031da6c  ldr   r4,[r5,#8]           ; mdesc->atag_offset (this build: 0)
9031da6e  cbz   r4,0x9031da76
9031da70  add.w r4,r4,#-0x70000000   ; __va(atag_offset)
9031da74  b     0x9031da78
9031da76  ldr   r4,[pc,#0x9c]        ; pool 0x9031DB14 = 0x9032C184  <- default_tags
9031da78  ldr   r3,[pc,#0x9c]        ; pool 0x9031DB18 = 0x54410001  (ATAG_CORE)
9031da7a  ldr   r2,[r4,#4]           ; first tag word
9031da7c  cmp   r2,r3
9031da7e  mov   r6,r3
9031da80  beq   0x9031da8a           ; valid ATAG_CORE -> use the boot list
9031da82  ldr   r0,[pc,#0x98]        ; pool 0x9031DB1C -> "Warning: Neither atags nor dtb found\n"
9031da84  bl    printk
9031da88  ldr   r4,[pc,#0x88]        ; default_tags again
```

So the fallback list is used when `r2 == 0` (and `atag_offset == 0`) **or** when the supplied
list does not begin with `ATAG_CORE`. On this platform the APP passes `r2` = the ATAG start
with `ATAG_CORE` first (T-018/T-201), so the fallback is **not** selected. The list is a
link-time constant (`start = 0`), not a measurement; `PHYS_OFFSET` is runtime-patched
(T-298 T298-2/T298-7).

### 4.3 Node/address-space listing (Linux side)

There is **no DT node** of any kind — so no `/memory`, `/reserved-memory`, `sram`, `rom`,
`ocram`, `imem`, `retmem`, `boot` or interrupt-controller node. The following are the
Linux-side structures that do describe memory or address space:

| # | Structure | Address space | `reg` / address decoded | Size | Type | Grade |
|---|---|---|---|---|---|---|
| 1 | `default_tags` `ATAG_MEM` | PA | **start `0x00000000`** | **`0x01000000` (16 MiB)** | memory bank | PASS (bytes); fallback only |
| 2 | `default_tags` `ATAG_CORE` | — | pagesize `0x1000`, rootdev `0xFF`, flags `1` | — | — | PASS |
| 3 | `spca6500_internal_map[0]` (`0x9032C304`) | VA→PA | `0xF0000000 → PA 0x10000000` | `0x01000000` (16 MiB) | `type 0` (`MT_DEVICE`) | PASS |
| 4 | `spca6500_internal_map[1]` | VA→PA | `0xF1000000 → PA 0x3F000000` | `0x00010000` (64 KiB) | `type 0x0A` | PASS |
| 5 | `spca6500_amp_map[0]` (`0x9033CD6C`) | VA→PA | `0xA0000000 → pfn 0x40000` (PA `0x40000000`) | runtime (`icatmem`, 896 MiB effective) | `0x0B` | PASS (bits); PROVISIONAL (length) |
| 6 | `spca6500_amp_map[1]` | VA→PA | `0xF1100000 → runtime pfn` | runtime (`sharemem`, 4 MiB) | `0x0A` | PASS (bits); PROVISIONAL (pfn) |
| 7 | `spca6500_amp_map[2]` | VA→PA | `0xF1500000 → runtime pfn` | `0x01000000` (16 MiB) | `0x0A` | PASS (bits); not installed (no `fastbootmem=`) |
| 8 | `cmdMemRegDump` table (`0x9001C034`) | PA | **`0xB0000000` … `0xB000BD00`**, 21 sub-blocks | see §5.2 | device aperture (PROVISIONAL) | PASS (bytes) |
| 9 | Kernel linear map | VA/PA | `PAGE_OFFSET 0x90000000`; `PHYS_OFFSET` runtime, page tables at `PHYS_OFFSET+0x4000` | — | Normal WB-WA | PASS (T-298) |
| 10 | Linux `mem=` window | PA | `0x78000000 … 0x7FC00000` (runtime, `mem=124M`) | 124 MiB | Normal, PL1 RO in the live L1 | **PROVISIONAL** (T-285/T-201; runtime value) |
| 11 | GIC | VA→PA | `0xF0000000 → PA 0x10000000` (table #3); `gic_init_bases(0,0x20,0xF0401000,0xF0402000)` ⇒ PA `0x10401000`/`0x10402000` | 16 MiB window | device | PASS (T-134) |
| 12 | Boot args (built-in) | — | `default_command_line = "rdinit=/etc/preinit"` (`0x9032BD84`) | — | no memory token | PASS |
| 13 | Boot args (runtime) | — | APP-built `ATAG_CMDLINE`: `%s %s %s mem=%dM icatmem=%dM  sharemem=%dM` | — | runtime | PASS (T-018/T-201) |
| 14 | `machine_desc` | — | `nr 0xD0B`, name `"SPCA6500"`, `atag_offset 0`, `dt_compat {"icatchtek,spca6500",NULL}` | — | — | PASS |

No entry in any table describes a PA below `0x10000000` except `default_tags` (item 1), and
no `map_desc` reaches or exceeds `0x80000000`.

---

## 5. The kernel's static address-space tables, decoded

### 5.1 `map_desc` arrays (16-byte entries `{virtual, pfn, length, type}`)

```
spca6500_internal_map @ 0x9032C304:
  [0] virtual 0xF0000000  pfn 0x00010000  length 0x01000000  type 0x00   -> PA 0x10000000
  [1] virtual 0xF1000000  pfn 0x0003F000  length 0x00010000  type 0x0A   -> PA 0x3F000000

spca6500_amp_map @ 0x9033CD6C:
  [0] virtual 0xA0000000  pfn 0x00040000  length 0x00000000  type 0x0B   -> PA 0x40000000, length runtime
  [1] virtual 0xF1100000  pfn 0x00000000  length 0x00000000  type 0x0A   -> pfn/length filled by share_memsize_setup
  [2] virtual 0xF1500000  pfn 0x00000000  length 0x01000000  type 0x0A   -> not installed (no fastbootmem=)
```

The two runtime-filled entries are exactly the `__setup` handlers: `icatos_memsize_setup`
sets `entry0.length = icatmem << 20`; `share_memsize_setup` computes
`entry1.pfn = (icatos + linux + 0x40000000) >> 12` and `entry1.length = sharemem << 20`.
With the effective `896 + 124 + 4` MiB split (T-201), the sharemem window is
`PA 0x7FC00000 … 0x80000000` — its **end is exactly `0x80000000`**, the highest physical
address the Linux side describes.

### 5.2 The `cmdMemRegDump` table — 21 `(address, length)` pairs

`cmdMemRegDump` (`0x9001C034`, kallsyms) loads 21 address/length pairs and passes each to a
dump/format routine. The addresses are `MOVW`/`MOV.W` immediates or `LDR (literal)` pool
words; the lengths are the following `r1` immediates. All are inside `[0xB0000000,
0xB000BD00)`:

| # | Address | Length | # | Address | Length |
|---:|---|---:|---:|---|---:|
| 0 | `0xB0000000` | `0x160` | 11 | `0xB0006600` | `0x070` |
| 1 | `0xB0001000` | `0x310` | 12 | `0xB0007000` | `0x390` |
| 2 | `0xB0001FF0` | `0x010` | 13 | `0xB0008000` | `0x300` |
| 3 | `0xB0002000` | `0x700` | 14 | `0xB0009000` | `0x260` |
| 4 | `0xB0003000` | `0x100` | 15 | `0xB0009300` | `0x100` |
| 5 | `0xB0004000` | `0x25C` | 16 | `0xB000A000` | `0x700` |
| 6 | `0xB0004FF0` | `0x010` | 17 | `0xB000AC00` | `0x010` |
| 7 | `0xB0005000` | `0x200` | 18 | `0xB000AFF0` | `0x010` |
| 8 | `0xB0005300` | `0x1A0` | 19 | `0xB000B000` | `0x200` |
| 9 | `0xB0006000` | `0x260` | 20 | `0xB000BC00` | `0x100` |
| 10 | `0xB0006400` | `0x100` | | | |

This is the Linux-side corroboration of T-319's candidate C5: the APP's single page-aligned
literal `0xB0002000` (APP `0x4030CA3C`) is inside a 21-block region the kernel's own
diagnostic command enumerates. The granularity (`0xB0001FF0 + 0x10` ending exactly at
`0xB0002000`; `0xB0004FF0 + 0x10`) is register-block-like, not ROM-like. It is **not** a
`map_desc`: no kernel VA mapping for `0xB0000000` exists in the static tables, so how (or
whether) the dump reaches it is UNKNOWN.

---

## 6. The three specific answers

**(a) Is anything described at PA `0..0x10000` — ROM? SRAM? what size?**
Only `default_tags` names it, and only as the first 64 KiB of a **16 MiB memory bank**
(`ATAG_MEM start 0, size 0x01000000`) — the ARM "no ATAGS supplied" fallback. It is a
*memory* tag, not a ROM or SRAM node; it is bypassed when the bootloader passes ATAGS; and
it is a build constant, not a hardware measurement. No `map_desc`, no iotable entry, no DT
node, and no other structure describes `[0, 0x10000)` or any on-chip ROM/SRAM at PA 0.
**No ROM is named anywhere on the Linux side.**

**(b) Does anything describe the `0x3F000000` window?**
**Yes.** `spca6500_internal_map[1]`: VA `0xF1000000` → **PA `0x3F000000`, 64 KiB, type
`0x0A`** (via `spca6500_map_io` → `iotable_init(map, 2)`; T-134 validated the alias). This
is the ThreadX/Linux mailbox + page-table + staging SRAM (`0x3F000000..0x3F010000`), the
same 64 KiB the APP's reset builder maps as `0x3F005415` (T-134/T-319). It is the only
on-chip SRAM the Linux side names, and it is *not* at PA 0.

**(c) Any region at `0x80000000` or above, or at `0xB0000000`?**
No `map_desc` PA is at or above `0x80000000`; the highest described PA is the sharemem
window's end, exactly `0x80000000` (exclusive). `0xB0000000` appears **only** as the
21-entry `cmdMemRegDump` dump list `[0xB0000000, 0xB000BD00)` — not as a mapping and not
as a ROM. T-319's C4 (`0x8003_0000` sentinel) and C5 (`0xB0002000`) are unchanged by the
Linux side except that C5 is now corroborated as a *table* of device-like sub-blocks.

---

## 7. F107 read-mutants (each changes what is READ and makes its check fail)

| # | Mutant (the read that changes) | Check that must fail | Bites |
|---|---|---|---|
| M1 | gzip offset `0x3193` → `0x3190` | gzip magic / decompression gate | ✓ |
| M2 | Image SHA pin first nibble changed | Image identity | ✓ |
| M3 | DTB magic byte `0xED` → `0xEE` in the search pattern | planted-DTB control | ✓ |
| M4 | parser reads a blob whose magic is mutated | parser acceptance | ✓ |
| M5 | `machine_desc` base `0x9032AB70` → `+4` (`nr` now the name pointer) | `nr == 0xD0B` | ✓ |
| M6 | `dt_compat` pointer `0x9021C5B0` → `+4` | `icatchtek,spca6500` string | ✓ |
| M7 | `spca6500_internal_map` base `0x9032C304` → `+0x10` | entry[1] `{0xF1000000,0x3F000,0x10000,0x0A}` | ✓ |
| M8 | `map_desc.pfn` field `+4` → `+8` (reads the length `0x10000`) | `pfn << 12 == 0x3F000000` | ✓ |
| M9 | `cmdMemRegDump` start `0x9001C034` → `0x9001C048` | first pair `0xB0000000/0x160` | ✓ |
| M10 | container gap end `0x86C3D20` → `+0x100` (reads SquashFS) | gap all-zero | ✓ |
| M11 | `ATAG_MEM` tag `0x54410002` → `0x54410003` | planted `ATAG_MEM` control | ✓ |
| M12 | `default_command_line` base `0x9032BD84` → `+4` | `rdinit=/etc/preinit` | ✓ |
| M13 | Image buffer end (drop the last byte) | Image SHA-256 | ✓ |

Thirteen mutants, thirteen bites. The mutants that guard the load-bearing claims are M5–M9
(the kernel table reads) and M1 (the decompression offset); M2/M13 guard the content
identity of the Image itself. The address/base mutants (M5, M6, M7, M9, M12) satisfy the
owner's address/base-mutant gate: changing the *address read*, not only the branch, makes
the check fail.

---

## 8. Scoped negatives and blind spots

* **"No DTB" scope.** A raw byte search for both magic orders at every offset of the six
  named images (≈196 MB total, sizes in §3.1). It does **not** cover: (i) a DTB inside a
  **compressed** SquashFS object (only the plaintext superblock/metadata/data-block bytes
  were scanned; T-305 inflated 201 zlib streams for a *different* question and was not
  repeated here, per the "SquashFS stays not decompressed" rule); (ii) a DTB embedded in a
  compressed or encoded blob inside the container (e.g. a second-stage image); (iii) a DTB
  supplied **at runtime by the unheld bootloader** into RAM; (iv) a DTB in an unheld NAND
  partition. For (i)–(iv) the kernel could not parse one anyway (no OF/FDT code), which
  bounds the practical impact: the Linux side is ATAGS-only regardless of whether such a
  blob exists.
* **"No ROM/SRAM node" scope.** Follows from "no DTB": with no OF engine there is no node
  table at all. It is not a statement about the hardware — the SoC may well have a ROM at
  PA 0 (T-319 C1, Finding F109 context); the Linux side simply does not describe it.
* **`default_tags` selection.** The fallback path is instruction-verified, but whether any
  boot path on this camera ever passes `r2 == 0` or a non-`ATAG_CORE` list is UNKNOWN. The
  measured boot does not (T-018/T-201); the unheld pre-UPD boot ROM and UPD-side handoff are
  outside this task.
* **`map_desc` statics.** The two `amp_map` runtime entries are filled by `__setup` handlers
  from the cmdline; a *dynamically built* `map_desc` passed to `iotable_init` elsewhere would
  not appear in the static arrays (blind spot). The `cmdMemRegDump` addresses are read from
  code, but whether the command executes, and what the dump routine does with an address
  (plain load vs. an indirect/debug access), is UNKNOWN.
* **`0xB0002000` code-ness.** The kernel-side reference is inside a named function, so the
  *reference* is code; the *aperture* is still unproven as memory vs. registers. T-319's
  MMIO-plausible risk class stands.
* **Image tail.** The decompressed Image ends at `_edata`; BSS symbols (e.g.
  `spca6500_linux_memory_size = 0x9035B5F0`) lie **beyond the file** and are zero-initialised
  at link. No static value exists for them; they are set at runtime.

---

## 9. Self-check

1. **Bytes/operands/ranges.** Every kernel table is decoded from the pinned Image with
   explicit masks (`map_desc` 4×u32; kallsyms tables; `ThumbExpandImm`; `MOVW`; `LDR
   (literal)`); no mnemonic text is trusted. Ranges are end-exclusive; the zImage header
   `end` (`+0x2C`) equals the slice length; the container gap end is the SquashFS start.
2. **Branch/selection path.** The `default_tags` fallback is followed through the actual
   `cbz/cmp/beq` chain at `0x9031DA64…0x9031DA88` and its pool words (`0x9031DB14`,
   `0x9031DB18`, `0x9031DB1C`), not assumed from the symbol name.
3. **Source→destination / pointer gaps.** No copy chain is involved; the only "pointer
   slot" (the fallback pool word) is resolved as an address and checked against the symbol;
   runtime-filled `map_desc` fields are marked runtime, not read as zeros-as-truth.
4. **Credible alternative.** The alternative reading — "the 16 MiB bank at PA 0 is a real
   hardware description" — is carried and rejected: it is link-time data, selected only by
   the no-ATAGS branch, and the boot supplies ATAGS. The alternative "a DTB exists inside a
   compressed object" is named as a blind spot and bounded by the ATAGS-only build.
5. **Label/stop condition.** PASS is the requested deliverable (DTB found/absent + memory
   list + implication). The report does not promote any Linear record, does not call the
   Linux side's absence evidence about hardware, and does not widen the PA-0 read.

---

## 10. Implication (verbatim)

**Implication.** The Linux side contributes **no hardware description that can arbitrate
the PA-0 question**. There is no DTB in any held image and the Image is an ATAGS-only build
(no OF/FDT code, no DT property strings, an empty `[__dtb_start,__dtb_end)`, and a
`dt_compat` string that no matcher can consume), so there is no `/memory`,
`/reserved-memory`, `sram` or `rom` node to consult. The one static memory statement it does
carry — `default_tags`: `ATAG_MEM(start 0x00000000, size 0x01000000)` — is the ARM no-ATAGS
fallback, is bypassed on every normal boot because the APP passes a valid ATAG list
(`r2 != 0`, first tag `ATAG_CORE`), and describes a generic 16 MiB **RAM bank**, not a ROM;
it is a link-time constant, not a measurement of this SoC, so it neither supports nor
refutes **H-a** (RAM populated at boot and later cleared) or **H-b** (a visibility switch to
a vectors-only view). Read as hardware evidence it would be actively misleading: it would
say "PA 0 is RAM" on any board this kernel was built for. For the planned
`[0xC60,0x5000)` read the expected result is unchanged: **zeros**, exactly as
`[0x2C,0xC60)` read. Keep the range as planned and do **not** widen it in the same step, for
three reasons: (i) it lies inside the same 64 KiB large page (`0x5615`, Normal WB-WA) whose
`[0,0xC60)` prefix is already live-proven readable, so its fault/hang profile is the proven
one, not a new risk class; (ii) it is exactly the span in which the boot-time low-VA
service bodies would live — the highest called entry is `0x4E34` (T-319 §2.5), so
`0x4E34..0x4FFF` is the first place a surviving handler could appear — which makes it the
highest-information first tail read; (iii) `0x4E38..0x10000` adds no known call target, and
extending past `0x10000` would require a 1 MiB *section* descriptor (T-319 C1's different
risk class) for no discriminating gain. Because the DTB result supplies no expected content
and no size for the window, the read still cannot distinguish H-a from H-b; it tests only
whether *any* boot code survives, and a zero result should be logged as "vectors-only
residue confirmed to `0x5000`", not as a PA-0/ROM verdict.

---

## 11. Reproducibility

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 -I scripts/disassembly/t321_linux_dtb.py            # 120 checks, 0 failed, exit 0
python3 -I scripts/disassembly/t321_linux_dtb.py | shasum -a 256
# 6546adc1260180a78ba9f1a9b31a59834373b47bdb7364a1de3e5e6c7cf9ef38
```

* Script SHA-256: `862441ee56c5910cb7f537a4b9d80babb04d94b1f884db937a1064ae291ee1e1`.
* Output SHA-256 (two consecutive runs byte-identical):
  `6546adc1260180a78ba9f1a9b31a59834373b47bdb7364a1de3e5e6c7cf9ef38`.
* Input gate: six size+SHA-256 pins; a mismatch prints `GATE: …` and exits 2 before any
  content check. Exit 1 on any failed check.
* Check groups: P0 provenance (10); P1 decompression/identity (8); P2 DTB scan +
  parser controls (15); P3 ATAGS classification + `default_tags` (17); P4 kernel
  boot/memory structures (38); P5 static address-space tables (12); P6 the specific
  answers (7); P7 read-mutants (13). Total 120.
* Nothing under `firmware/` is written; the Image exists only in memory; no network; no
  firmware execution.

## 12. Handoff

* **Result/grade:** **PASS** — no DTB anywhere in the held set (fully scoped); the Linux
  side's only PA-0 statement is the `default_tags` 16 MiB fallback bank; `0x3F000000` is a
  64 KiB type-`0x0A` window; nothing is described at ≥ `0x80000000`; `0xB0000000` is a
  21-entry diagnostic dump list.
* **New evidence:** the exact `default_tags` bytes and its selection branch; the empty
  `[__dtb_start,__dtb_end)`; the absence of every OF/FDT symbol and DT property string; the
  zero DTB magic counts per image and the all-zero zImage→SquashFS gap; the decoded
  `map_desc` arrays and the 21-entry `0xB000_xxxx` table; the `__setup` handlers that build
  the memory map from the APP's cmdline.
* **Remaining uncertainty:** whether the fallback is ever selected (unheld stages); a DTB
  hidden in a compressed object (bounded by the ATAGS-only build); the role of the
  `0xB000_0000` aperture; the runtime `mem=`/`icatmem=`/`sharemem=` values (PROVISIONAL
  from T-201).
* **Not done / not promoted:** no Linear/Notion write, no finding promotion, no live step,
  no extraction, no `firmware/` write, no commit.
* **Single best next step (static, bounded):** decide whether the `cmdMemRegDump` route is
  *executed* and what it does with an address — walk the command-table registration and the
  dump routine `0x9001BC54`/`0x9001BE70` to see whether the 21 `0xB000_xxxx` addresses are
  dereferenced as memory or handed to a debug engine. That either raises `0xB0000000` from
  a table to a reachable device aperture or closes it as an inert table.
