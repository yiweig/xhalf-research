# T-169 — Kernel-side media-strap census: does the zImage consume `[0x10000058] & 0xE0`?

**Task:** T-169 (Linear team `XHF`; disassembly-analyst, investigative slot 1 of 2).
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear `XHF-13`); static,
read-only, offline. Only the kernel Image and the container's board blobs were read; the APP and
UPD slices were **not** opened (their censuses are cited). `firmware/` was read O_RDONLY and is
unmodified. No device, emulation, execution, network or hardware step. Nothing was written to
Linear or Notion; nothing is promoted. The legacy `fujifilm-firmware-playground` repository was not
read; T-168's and T-170's files were not touched.
**Status:** investigative, **pending independent validation**.

**Question (one falsifiable question).** Does the decompressed kernel Image — or any board-config
blob in the update container — contain (a) a **consumer of the media field `[7:5]`** of the board
strap register at physical `0x10000058`, or (b) a **compile-time `mediaType` / board-config
constant that pins the internal storage backend**?

---

## 0. Result in one paragraph

**PASS-empty for the media field — with one qualified positive that does not change the answer.**
The kernel Image contains **exactly one** access to the strap halfword: VA `0x90019CEC`,
`ldrh.w r3,[r3,#0x58]`, on the kernel's static alias `0xF0000058` (physical `0x10000058`). That
reader tests **bit 3** (`lsls r3,r3,#0x1c; bmi`) and selects a clock/PLL table; it **never extracts
bits `[7:5]`**. No literal word, `movw`+`movt` pair, callee-passed argument, or other
constant-based access anywhere in the 3,486,368-byte Image reads `0x10000058`/`0xF0000058`. The
only "MediaType" strings are (i) the **SDIO HAL** print `clkFreq:0x%x busWidth:0x%x mediaType:0x%x`
(`arch/arm/mach-spca6500/drivers/sdio/hal/hal_peripheral_sdio.c`) and (ii) the **FMGPIO** debug
routine, which reads GPIO bytes at physical `0x10004048` (virtual `0xF0004048`), **not** the strap
register and **not** storage. The container's HDR1/HDR2/HDR3/`firstburn`/DRAMPAR3V blobs and the two FAT volumes
carry no identified media-type/board storage selector (their unidentified scalars are not evidence
either way). **Consequence for F61:** the kernel image cannot remove
F61's residual falsifier (`strap ∈ {0x80,0xA0,0xC0}`); the offline route is **exhausted**, the
falsifier class stands as a named runtime fact, and the only closure is an owner-gated runtime read
of `[0x10000058] & 0xE0` on a running X-HF1 (the hardware boundary).

---

## 1. Provenance, tools, reproduction

| Item | Value |
|---|---|
| Container (read only, unmodified) | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (**recomputed by the script**) |
| zImage slice | `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, original `[0x82C3D20,0x84C0D90)`, 2,084,976 B, SHA-256 `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` (**recomputed; exit 2 on mismatch**) |
| Kernel Image (memory only) | gzip piggy at slice `0x3193` → 3,486,368 B, SHA-256 `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` (**recomputed; matches T-130/T-131/T-158**) |
| Tools | Python 3.14.6; Capstone 5.0.7 (ARM/A32 and Thumb-2, little-endian) for the census; `zlib` for the in-memory gzip; stdlib `struct`/`hashlib` for the raw-word and FAT checks |
| REA | REA MCP opened the raw Image as `format=raw-binary, architecture=arm, entry_point=0x90008000` (SHA verified), but **no analysis provider can analyze a headerless raw image**: Ghidra is not configured (`GHIDRA_INSTALL_DIR` unset), Hopper/IDA reject raw binaries. No REA-derived evidence is relied on; this limitation is recorded rather than worked around. |
| Container blobs | `read`/`seek` only; hashes above. FAT names/short text files are read into memory; nothing is extracted to the repository. |
| Cited prior work | T-130/T-131 (zImage gzip → Image), T-158 @ `6f589a0` (NAND-only board kernel; driver census; §4.4 FMGPIO lead), T-165 @ `2a51a08` (five-form strap census; the APP's seven readers; APP site 3 = bit 3 + 7-entry timing table), T-156 @ `697807e` (UPD four-backend dispatch), T-162 @ `ca2eb36` (validation of T-154/T-156/T-158), T-001 §4/§5 (container map, HDR1 geometry), T-007 (FAT16 parse) |

**Reproduction (writes nothing; fail-closed on every pinned hash):**

```sh
python3 scripts/disassembly/t169_kernel_media_census.py        # 9 claims PASS; exit 0
python3 scripts/disassembly/t169_kernel_media_census.py -v     # per-site listing
python3 scripts/disassembly/t169_kernel_media_census.py dis 0x90019ce8 0x90019d30
```

Exit codes: `2` = an input hash/size mismatch or a failed positive control (environment); `1` = a
claim FAILed; `0` = all claims pass. Runtime ≈ 20 s.

**Address model (PROVISIONAL, inherited).** Kernel Image `VA = 0x90008000 + image_offset`; the
base is the lexical/link base T-158 derived mechanically (literal words equal to `off+0x90008000`
for 6828/9494 strings ≥12 chars), **not** a physical address and not re-proven here. Because the
Image is a *decompressed* vmlinux, Image offsets are **not** container offsets (only the outer
gzip lives in the container); all claims below use Image offsets and display VAs. Ranges are
end-exclusive `[start,end)`.

**Scan model, stated honestly.** The Image is **not position-relocated at scan time**: constants,
literal pools and branches are the link-time values. `CONFIG_ARM_PATCH_PHYS_VIRT`-style runtime
patching of a few instruction sequences is a stated blind spot (§7). The census works on the raw
Image; it does not claim that the scanned addresses are the runtime addresses after any relocation.

---

## 2. Architecture and mode determination (before any interpretation)

The Image is a **`CONFIG_THUMB2_KERNEL` build**, not an A32 image:

* entry words `0x90008000: e28f9001 e12fff19` = `add r9,pc,#1; bx r9` — the standard ARM entry
  stub that switches to Thumb-2 (`arch/arm/kernel/head.S`);
* the Image contains **0** words `e1a00000` (ARM NOP) and **4,705** halfwords `bf00` (Thumb NOP);
* the entry decodes coherently as Thumb from offset 8 (`bl __hyp_stub_install`, `mrs`, `msr`,
  `eret`, …), not as ARM.

The census therefore scans **Thumb-2 at every halfword boundary** *and* **A32 at every word
boundary**; ARM assembler routines remain in the Image, so no mode is assumed absent. This
corrects an implicit A32-only assumption that would have made a "no reader" result vacuous:
an A32-only scan of this Image would decode mostly data and would neither see the one real Thumb
reader nor the kernel's real Thumb MMIO accesses.

---

## 3. Claim table

| ID | Claim | Verdict | Evidence class |
|---|---|---|---|
| **T169-C1** | Provenance and mode: both pinned hashes verify; the Image's entry words are `e28f9001/e12fff19`; 4,705 Thumb NOPs vs 0 ARM NOPs ⇒ Thumb-2 build; both modes scanned | **PASS** | [image] |
| **T169-C2** | **Direct constants:** no occurrence of `0x10000058` or `0xF0000058` at any byte alignment; no `movw`+`movt` pair builds either; no A32 materialization of a bank base | **PASS** | [image] |
| **T169-C3** | **Effective-address census:** scanning every materialization of a constant in `[0x10000000,0x10000100)` ∪ `[0xF0000000,0xF0000100)` (86 sites: 82 `mov`-immediate + 4 literal-pool loads) yields **exactly one** access to the strap halfword: VA `0x90019CEC`, `ldrh.w r3,[r3,#0x58]`, effective address `0xF0000058`; **zero** at `0x10000058` | **PASS** | [image] |
| **T169-C4** | **Field decode:** the one reader tests **bit 3** (`0x90019CF0 lsls r3,r3,#0x1c`; `0x90019CF2 bmi 0x90019D18`), returning `0x6978`; otherwise it indexes a 7-entry TBB on `arg&7`. Its caller (`0x90019D1E`) reads `0xF0000087 & 7` and passes it. It contains no `and #0xE0`, no `ubfx #5,#3`, no bit-7 test | **PASS** | [image] |
| **T169-C5** | **No `[7:5]` consumer:** the only strap-register access consumes bit 3. Corroboration: 53 halfword/byte accesses with displacement `0x58` (position-level decode; loads and stores), of which exactly one resolves to a strap-bank base; **0** `and #0xE0` / `ubfx #5,#3` sites lie within 0x40 bytes after any `0x58` access | **PASS** | [image] |
| **T169-C6** | **Strings/config:** `mediaType` occurs only in the SDIO HAL (`0x902B733E`, source path `…/drivers/sdio/hal/hal_peripheral_sdio.c`); `FMGPIO %d MediaType` belongs to a GPIO-bitmap routine reading physical `0x10004048`; `emmc`/`mmcblk`/`sdhci`/`spi-nor`/`media_type`/`flash_type`/`board_type` are absent; the built-in cmdline is only `rdinit=/etc/preinit`; `console=`/`mtdparts=` are kernel parameter names, not values | **PASS** | [image] |
| **T169-C7** | **Board blobs:** HDR1's interpreted fields are the two FAT volume sizes (`0x07800000`, `0x00A00000`); its other non-zero scalars are unidentified; HDR1/HDR2/HDR3/`firstburn`/DRAMPAR3V contain no media/board storage token. The FAT tree has 2,544 live entries (excluding `.`/`..`), roots `RO_RES`/`USER_RES`, **0** config-named files; 99 text-like files scanned, **0** storage-token hits | **PASS (scoped)** | [image] |
| **T169-C8** | **Verdict / F61:** no kernel or board-blob consumer of the media field `[7:5]` and no compile-time storage-type constant exist in the held artifacts. The offline route to F61's residual is **exhausted**; the falsifier class (`strap ∈ {0x80,0xA0,0xC0}`) stands as a named runtime fact; closure requires the owner-gated runtime read | **PASS-empty** | [image] + [cited] |
| **T169-C9** | **Positive/negative controls:** synthetic A32 and Thumb-2 strap readers are found (EA `0x10000058`); synthetic `+0x5c` is not; the real dual-base `0x10c` alias and the one real strap reader are found; the FMGPIO literal `0xF0004048` is verified | **PASS** | [image] + synthetic |

The **scoped negatives and blind spots** are stated in §7. They are limits of the method, not a
separate script assertion.

**Explicit non-claims.** This report does **not** establish: the numeric runtime value of
`[0x10000058] & 0xE0`; that the Linux system boots on a given unit; that the strap GPIOs are
electrically as assumed; that no future/other firmware stage (U-Boot, boot ROM, ThreadX) reads the
field; that the one reader's role is clock/PLL (tentative, from its arithmetic and call graph); or
that any byte becomes executable. It does not re-derive T-158's driver census or T-165's APP
census.

---

## 4. Method: the census and its controls

### 4.1 Forms tested

The question "does any code read `[0x10000058]`?" is answered by proving effective addresses, not
by searching for nearby-looking instructions. Five addressing forms were tested, mirroring T-165:

1. **Direct literal.** Every 4-aligned word and every byte-aligned occurrence of `0x10000058` and
   `0xF0000058`. Result: 0 / 0.
2. **Constant construction.** Every `mov/movs/movw/mvn` immediate and every `ldr`-literal whose
   pool word lies in the two 256-byte banks, plus every `movw`+`movt` pair within six
   instructions. 86 Thumb materializations (82 `mov`-immediate, 4 literal-pool), **0 A32**.
3. **Base + immediate.** A bounded linear abstract interpretation from each materialization
   (48 instructions) tracks the constant through `mov`, `movt`, `add/sub` and derived bases, and
   evaluates every memory operand. Every access on a tracked register is reported with its
   effective address.
4. **Register index / block transfer.** Indexed forms are evaluated when both registers are known;
   `ldm/stm` register-slot offsets are tested against the strap EA. (From a `0x10000000` base, a
   16-register block transfer reaches at most `+0x3C`; `+0x58` is unreachable without a separate
   derived base, which form 3 tracks.)
5. **Callee-carried.** Every materialization of a bank constant in `r0–r3` is followed for 24
   instructions to a `BL/BLX`; the callee's first 64 instructions are checked for `[arg,#0x58]`
   on the still-unmodified argument register. Result: 0.

Additionally, every halfword/byte memory access with **displacement `0x58`** in either mode is
listed (53 position-level decodes) and its base is matched to the nearest bank materialization.
This is the "unknown base, known offset" safety net for a reader whose base is loaded from memory.

### 4.2 Controls (all asserted by the script)

| Control | Result |
|---|---|
| Synthetic A32 `mov r3,#0x10000000; ldrh r1,[r3,#0x58]; and r1,#0xE0` | found; EA `0x10000058` |
| Synthetic Thumb-2 literal `0x10000000` + `ldrh.w r1,[r3,#0x58]` + `and #0xE0` | found; EA `0x10000058` |
| Synthetic `+0x5c` negative | not the strap |
| **Real** `0x90016136` `mov.w r3,#0xF0000000` → `[r3,#0x10c]` and `0x900197FC` `mov.w r3,#0x10000000` → `[r3,#0x10c]` | both found; the same register offset through both bases (alias evidence, §5.5) |
| **Real** `0x90019CE8` → `[r3,#0x58]` | found (the one strap read) |
| **Real** FMGPIO literal at `0x9001706C` | `0xF0004048` (GPIO bank), not the strap |

The 86 materializations and the 11 bank-window accesses found by the forward scan show the
constant/effective-address machinery is exercised on real kernel code, not only on synthetic
words.

---

## 5. Results

### 5.1 The one reader: bit 3, not `[7:5]`

Image offset `0x11CE8` (VA `0x90019CE8`):

```
90019CE8  4ff07043   mov.w  r3, #0xF0000000        ; phys 0x10000000 alias
90019CEC  b3f85830   ldrh.w r3, [r3, #0x58]        ; read phys 0x10000058
90019CF0  1b07       lsls   r3, r3, #0x1c          ; bit 3 -> N
90019CF2  11d4       bmi    0x90019D18            ; bit 3 set -> return 0x6978
90019CF4  00f00700   and    r0, r0, #7
90019CF8  0628       cmp    r0, #6
90019CFA  05d8       bhi    0x90019D08
90019CFC  dfe800f0   tbb    [pc, r0]              ; 7-entry table at 0x90019D00
...
90019D18  46f67810   movw   r0, #0x6978           ; 27000
90019D1C  7047       bx     lr
```

The caller (`0x90019D1E`) reads `0xF0000087 & 7` and passes it:

```
90019D1E  b510       push   {r4, lr}
90019D20  4ff07044   mov.w  r4, #0xF0000000
90019D24  94f88700   ldrb.w r0, [r4, #0x87]
90019D28  00f00700   and    r0, r0, #7
90019D2C  fff7dcff   bl     0x90019CE8
```

The three table targets (`0x90019C78`, `0x90019BA8`, `0x90019CB0`) and the two other branches all
read PLL/clock registers in the same `0xF00003xx` window and call helpers at `0x90118A3C` /
`0x90118924` with computed counts; `0x6978` (27000) and `0x0BB8` (3000) are clock-scale values,
not storage codes. **Tentative role: a clock/PLL frequency selector keyed on strap bit 3** — the
same shape as the APP's reader #3 (`0x400466EC`: bit 3 + caller field + 7-entry table, T-165 §4.3),
which is consistent with a shared iCatch SDK helper ported to both OSes. The role is **PROVISIONAL**;
the field decode is **DIRECT**.

The reader has exactly one direct caller (`0x90019D2C`); that caller has three direct callers
(`0x90015C9A`, `0x900177A0`, `0x90020F9E`). No write to the strap halfword was found by the census
(scoped as in §7).

**Why this cannot pin the media field.** To consume `[7:5]` the code must read bit 7 (or the whole
halfword and mask `0xE0`); this reader reads the halfword, shifts left by 28 (keeping only bit 3 in
the sign flag) and branches. Bit 3 is outside `[7:5]`. For the six UPD strap values
`0x00/0x20/0x40/0x80/0xA0/0xC0`, bit 3 is **always 0**, so the observed branch is not taken for any
candidate strap value; the read conveys nothing about `[7:5]` even as a consistency check.

### 5.2 No media-field consumer

* **Zero** direct constants (`0x10000058`, `0xF0000058`) and zero `movw`+`movt` constructions.
* The effective-address census finds **exactly one** strap access (the bit-3 reader). There is no
  second `ldrh`/`ldr`/`ldrb`/`ldrd` at `0x10000058` or `0xF0000058`.
* Of the 53 halfword/byte accesses with displacement `0x58`, none other than the reader resolves
  to a bank base. The remaining sites are stack/struct accesses; a 400-instruction re-scan from
  every bank materialization (same dataflow, register killed on intervening writes) finds **no
  additional** strap access.
* The **field-extraction scan** finds 11 position-level `and #0xE0` decodes and 4 `ubfx #5,#3`
  decodes (some are mid-instruction false decodes); **none** lies within 0x40 bytes after any
  `0x58` access. The decisive argument is the reader census, not this scan: without a `0x58` read
  there is no `[7:5]` value to extract.
* **Callee-carried** strap bases: 0.

### 5.3 The `mediaType` strings are not the storage strap

| Site | String | What the code does |
|---|---|---|
| `0x902B733E` | `clkFreq:0x%x busWidth:0x%x mediaType:0x%x` | SDIO host HAL; source path `arch/arm/mach-spca6500/drivers/sdio/hal/hal_peripheral_sdio.c` (string `0x902B7188`). Fields come from the SDIO card/host state (clock, bus width, SD vs SDIO), not from `0x10000058`. |
| `0x902B5E12` / `0x902B5E37` / `0x902B5E4C` | `== FMGPIO Media Type Check Start ==` / `FMGPIO %d MediaType` / `====== Check Finish ======` | Function `0x90017018`: literal `0xF0004048` (physical `0x10004048`), `ldrb r3,[r2,r3]` with `r2 = idx>>3`, `asr r0,r3,r0`, `and #1`; the print path walks bytes `0xF0004049..0xF000404F`. This is a **GPIO input bitmap** reader/bit-test, likely the FM (function-module) pin strap, and it does not touch `0x10000058` or select a storage driver. No direct `BL` caller was found in the Image (a pointer word `0x90017019` exists in a data table, but its role is unresolved). |

Storage-type tokens are absent from the Image: `emmc` 0, `mmcblk` 0, `sdhci` 0, `spi-nor` 0,
`mmc_block` 0 (T-158), `media_type` 0, `flash_type` 0, `board_type` 0. The built-in command line
is only `rdinit=/etc/preinit` (`0x9032BD86`, zero-padded); `console=` (`0x9032EAF5`) and
`mtdparts=` (`0x9032EC9C`) are the kernel's parameter **names**, with no values; no
`root=/dev…`, `root=ubi…`, `ubi.mtd=`, `bootargs`, or `CONFIG_CMDLINE` value exists. The board's
platform-device strings include `icatchtek-nand` (once), `icatchtek-sdio`, `icatchtek-pwm`,
`spca6500_fm_gpio`; the NAND-only driver set is T-158's.

### 5.4 Board-config blobs and FAT volumes

| Blob | Range | Result |
|---|---|---|
| HDR1 "SUNP BURN HDR 1" | container `[0xA2C00,0xA3C00)` (4 KiB slot, 0x81 bytes non-zero) | signature; `+0x20 = 5`; `+0x40 = 0xFFFFFFFF`; `+0x74 = 0x07800000` (= volume A size); `+0x78 = 0x00A00000` (= volume B size); `+0x7C = 0x04000000`; `+0x80 = 1`; everything else zero. **No media-type token or identified media field**; the non-size scalars are UNKNOWN (T-001 §4 already graded them so). |
| HDR2 | `[0xA3C00,0xA3D20)` | signature plus opaque/encoded bytes; no media/storage token in plaintext. |
| HDR3 | `[0x9E1C120,0x9E1CA70)` | signature plus 21 component names, all `A:\RO_RES\…` payload parts; no media/storage token. |
| `firstburn` | `[0x82A3D20,0x82A3E20)` | `firstburn\n2084976\n9497344\n4194304\n33554432\n` — the zImage and squashfs sizes plus two UNKNOWN constants (T-001 §5.6); no media/storage token. |
| DRAMPAR3V | `[0x9E1CA70,0x9E1D16A)` | `DRAMPAR3V`/`DRAMPAR3` records (DRAM parameters); no media/storage token. |
| FAT volume A | `[0xA3D20,0x78A3D20)` (120 MiB) | root `RO_RES`; resource tree (icons, fonts, CV patterns, localization text). Full tree 2,544 live entries excluding `.`/`..` (2,718 including them, per `scripts/firmware-format/fat_parse.py --depth 6`); **no config-named file**. |
| FAT volume B | `[0x78A3D20,0x82A3D20)` (10 MiB) | root `USER_RES`; `LOG_DSC0.BIN`, `LOG_FMT0.BIN`, `UIDATA.BIN`, `RES_JPG`; no config. |

The 99 text-like files (`TXT`/`INI`/`CFG`/`CONF`/`JSON`/`XML`/`SH`, ≤64 KiB) were read in memory
and scanned for `nand/emmc/mmcblk/sdhci/spi-nor/mediaType/media_type/strap/bootargs/mtdparts/
ubi.mtd/root=`; **0 hits**. The rootfs `/etc` config (UBI/mtd mounts) is T-158's evidence; it names
the running system's NAND devices, not a strap value.

### 5.5 The virtual alias (positive evidence, not an invented map)

The kernel accesses the same physical register bank through **two bases**:

```
90016136  4ff07043  mov.w  r3, #0xF0000000
9001613A  f893210c  ldrb.w r2, [r3, #0x10C]
9001613E  f042020f  orr.w  r2, r2, #0xF
90016142  f883210c  strb.w r2, [r3, #0x10C]

900197FC  4ff05380  mov.w  r3, #0x10000000
90019800  f893210c  ldrb.w r2, [r3, #0x10C]
90019804  4011      ands   r1, r2
90019806  f883110c  strb.w r1, [r3, #0x10C]
```

Same offset `0x10C`, same read-modify-write pattern, once through `0x10000000` and once through
`0xF0000000`: the kernel demonstrably treats `0xF0000000` as the virtual alias of physical
`0x10000000`, so its view of the strap is `0xF0000058`. A 4-word descriptor at Image offset
`0x324304` (VA `0x9032C304`) reads `{0xF0000000, 0x00010000, 0x01000000, 0}` followed by
`{0xF1000000, 0x0003F000, 0x00010000, 0x0A}` — **consistent with** `struct map_desc`
(`virtual, pfn, length, type`; pfn `0x10000` = physical `0x10000000`, 16 MiB). This identification
is **PROVISIONAL**; the dual-base code above is the primary alias evidence and does not depend on
it.

---

## 6. Consequence for Finding F61 (precise)

F61 (`XHF-297`) is: *the AMPFS `A:/<file>` write and the UPD boot-file read compose at code level,
NAND-conditioned; the residual falsifier is a runtime strap read of `0x10000058` returning
`0x80/0xA0/0xC0`.* The kernel image contributes **nothing that narrows this**:

1. It has **no consumer of `[7:5]`**. The one strap read consumes bit 3 only, and bit 3 is
   identical (0) for every candidate strap value, so it is orthogonal to the falsifier.
2. Its **NAND-only driver set** (T-158) is compile-time board-OS-build evidence that Linux *uses*
   NAND; it does not state what the strap register reports at runtime, and F61's residual is a
   runtime-value question. The kernel would use NAND only if the board is wired/strapped for NAND,
   which is exactly the inference already carried by T-158 — not an in-image value.
3. No board blob in the container carries an **identified** media-type/board storage constant; the
   unidentified HDR1 scalars/opaque HDR2 bytes are not evidence either way (§5.4, §7 N3).

Therefore the kernel/board route is **exhausted**:

* **PASS-empty** — no consumer of the media field, no storage-type constant.
* F61's residual falsifier class (`strap ∈ {0x80,0xA0,0xC0}`) **stands as a named runtime fact**;
  it is neither removed nor shrunk by any held artifact.
* The only closure is the **owner-gated runtime read** of `[0x10000058] & 0xE0` on a running
  X-HF1 (or an equivalent primary board artifact that states the strap value). This is a hardware
  boundary and was not attempted. The bit-3 reader shows the register is live and readable through
  the kernel's `0xF0000058` alias; that is a feasibility observation, not a value.

---

## 7. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | Exactly one access to `0x10000058`/`0xF0000058` | 2,386,517 position-level decodes (Thumb at every halfword, A32 at every word); 86 bank materializations; 48-instruction forward interpretation plus a 400-instruction re-scan; callee scan | A base **held in a global pointer** or loaded from memory and never materialized as a constant; a base formed across a basic-block boundary farther than 48 instructions; a two-hop callee chain; computed/indirect dispatch. The word-aligned `0xF0000000`/`0x10000000` occurrences are code-alignment artefacts, constant tables and the map descriptor; none is consumed as a base, so an initialized global base has no support — but a runtime `ioremap` result is not formally excluded. |
| N2 | No `[7:5]` extraction after any strap read | the reader's body `[0x90019CE8,0x90019D1E)`; 11 `and #0xE0` + 4 `ubfx #5,#3` position-level sites with a 0x40-byte adjacency test | a mask applied to a value copied to memory and masked much later — excluded here because the reader does not store or pass the raw halfword; position-level mask sites include mid-instruction decodes. |
| N3 | No storage-type string/constant | whole-Image string census (≥4 printable bytes) and raw-token scan; container blobs | an encoded/obfuscated board field in HDR2/DRAMPAR3V or a stripped string (no evidence; no decoder). |
| N4 | No `mediaType`-driven storage selection | the two `mediaType` string sites and their containing routines | an unnamed field used as a selector without the string. The NAND-only build (T-158) makes such a selection moot: there is no second storage driver to select. |
| N5 | No DTB in the container | T-001 §8 (zero `DTB`/`uImage` matches) | a DTB outside the container (e.g., in the NAND U-Boot env, not held). |
| N6 | No compressed module payload in the Image | gzip/xz/zstd signatures 0; strings/ksymtab plaintext | the rootfs modules (none shipped: T-158 `modules.builtin`; no loadable storage module) are outside this artifact. |
| N7 | Mode coverage | Thumb-2 and A32, little-endian | big-endian or a third instruction mode is not scanned; the entry stub and string/literal evidence make both implausible, and no prior validated report uses them. |
| N8 | Static Image, not runtime | the Image is scanned unrelocated | runtime patching (`CONFIG_ARM_PATCH_PHYS_VIRT`), KASLR (not typical for this ARM build), or a bootloader-supplied different alias. The dual-base alias shows `0xF0000000` is live in this build. |

**Overall blind spot.** The strap **value** is not in any supplied image (T-041 N5, re-confirmed
here for the kernel: no write, one bit-3 read). Negative xref results are scoped to the scanned
Image, the two instruction modes, and the materialization/offset forms above; they are not a proof
about U-Boot, the boot ROM, or ThreadX.

---

## 8. Alternatives considered

1. **"The bit-3 reader is a media/storage selector."** Not supported: the body tests bit 3, then
   dispatches on a *caller-supplied* 3-bit index and computes clock counts from PLL registers; no
   storage driver, volume, or media branch is reachable. Its APP analogue (T-165 site 3) is a
   timing/count helper. **Main residual alternative**, named and falsifiable: if a caller passed a
   media-type index it would still not read `[7:5]`; the field is simply not extracted.
2. **"The FMGPIO `MediaType` routine is the strap."** Excluded as the strap reader: it reads
   physical `0x10004048` (GPIO bytes), not `0x10000058`; it returns/prints a bit and has no storage
   consumer found.
3. **"The SDIO `mediaType` print pins storage."** Excluded: the source path is the SDIO host HAL
   for the wifi module; the fields are SDIO clock/bus width/media type, and no block-MMC driver is
   built (T-158).
4. **"The NAND-only kernel build resolves F61 by itself."** It is the board-OS-build link T-158
   already counted; it does not observe the strap value, so it cannot remove the residual
   falsifier. Treating it as resolution would confuse "the OS uses NAND" with "the strap reports a
   libnand value".
5. **"An A32-only census is sufficient."** Excluded by the mode evidence (§2): the build is
   Thumb-2, and the one real strap reader is Thumb. An A32-only scan would have produced a false
   "no reader" (and would also have missed the real MMIO accesses).
6. **"A hidden global-pointer/ioremap reader exists."** No evidence: no global word holds the bank;
   the two const-arg `BL` sites with `0x10000000` are a masked register read-modify-write helper
   (`0x900192A2`, base `0xF0004000` → writes `0xF0004048`, the GPIO media-bitmap bank, **not** the
   strap) and a bitfield-mask update (`0x901FD540`, `0x10000000` used as a mask, not an address);
   no unknown-base `0x58` read sits near bank code. Retained as a blind spot (N1), not as a claim.

---

## 9. Function index (task-scoped; roles tentative unless stated)

Ranges are Image offsets/end-exclusive VAs; "callers" are direct `BL/BLX(imm)` sites found by the
whole-Image scan; the kernel has no committed function index, so counts are lower bounds.

| VA | extent | tentative role | evidence | direct callers |
|---|---|---|---|---|
| `0x90019CE8` | `[0x90019CE8,0x90019D1E)` | clock/PLL selector keyed on strap **bit 3** (PROVISIONAL) | `ldrh.w [0xF0000058]`; `lsls #0x1c; bmi` → `0x6978`; 7-entry TBB; callees read `0xF00003xx` | 1 (`0x90019D2C`) |
| `0x90019D1E` | `0x90019D1E…` (uses the return value past `0x90019D2C`) | wrapper: reads `0xF0000087 & 7`, calls the reader | raw words in §5.1 | 3 (`0x90015C9A`, `0x900177A0`, `0x90020F9E`) |
| `0x90017018` | `[0x90017018,0x9001706C)` | FMGPIO "MediaType" GPIO-bitmap bit-test/print | literal `0xF0004048`; `ldrb [idx>>3]`; `and #1`; strings `0x902B5E12…` | 0 direct `BL`; pointer word `0x90017019` at Image offset `0x2DA580` (role unresolved) |
| `0x9001E096` region | around `[0x9001E088,0x9001E0D4)` | SDIO HAL print `clkFreq/busWidth/mediaType` | string `0x902B733E`; source path `hal_peripheral_sdio.c` | shared printk helper |
| `0x9032C304` | data (16–32 B) | `map_desc`-consistent table: `0xF0000000` ← phys `0x10000000`, 16 MiB (PROVISIONAL) | words in §5.5; dual-base alias | referenced as data |

---

## 10. Remaining uncertainty and the single best next experiment

1. **The numeric strap value** is the only fact that decides F61's residual; this task shows no
   held offline artifact contains it.
2. The one reader's exact clock/PLL role is tentative; it does not affect the verdict.
3. The FMGPIO GPIO bitmap's bit semantics (which module/media the pins encode) are unresolved; it
   is not the `0x10000058` field and has no storage consumer found.

**Single best next experiment (and the only remaining route):** an **owner-gated runtime read** of
`[0x10000058] & 0xE0` on a running X-HF1 — or an equivalent primary board artifact (schematic/strap
table) that states the value — to close F61's falsifier. This is a hardware step, explicitly **not**
authorized or attempted here. There is no further offline experiment on this route: the kernel
Image, the APP (T-165), the UPD (T-156/T-158), the rootfs (T-158), the container blobs and the FAT
volumes have all been censused, and none carries the value.

---

## 11. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-169-kernel-media-census.md` |
| Assertions (9 claims, fail-closed; 20 s) | `scripts/disassembly/t169_kernel_media_census.py` |

```sh
python3 scripts/disassembly/t169_kernel_media_census.py      # all PASS; exit 0
```

Nothing was written under `firmware/`; the kernel was decompressed in memory only (no committed
Image); no file was executed, emulated, extracted or installed; no Linear/Notion record was
modified; the legacy repository was not read; T-168's and T-170's files were not touched.
