# T-218 — Is the F79 window `[0x40E00000, 0x40E60000)` executable on the ThreadX core?

**Task:** T-218 (Linear `XHF-385`), `disassembly-analyst`, 2026-11-24.
**Charter:** owner blanket offline-analysis permission (Linear `XHF-13`). Static, read-only,
offline. No device, no execution/emulation, no writes under `firmware/`, no extraction, no
Linear/Notion writes. Nothing here is promoted — the research lead owns canonical grades.
**Script:** `python3 -I scripts/disassembly/t218_xn_map.py` → **100 checks, 0 failed, exit 0**
(exit 2 on slice hash/size mismatch, exit 1 on a self-check failure). Output is deterministic
(two consecutive runs byte-identical). Script SHA-256:
`591b625d43e5959670ece32d117b7d480aa778557f2d6a8c1d17a29bab3eeee2` (re-check with `shasum -a 256`).

---

## 0. Outcome

**PASS (in-image mapping rule) / INCONCLUSIVE (runtime table entry).**

| Item | Result |
|---|---|
| Section that covers the whole range | **one 1 MiB section: index `0x40E`, `[0x40E00000, 0x40F00000)`** |
| Level-1 slot (physical) | `0x3F004000 + 4·0x40E` = **`0x3F005038`** (`TTBR0 = 0x3F00404A`, `TTBCR.N = 1`) |
| Descriptor from the **only in-image rule that reaches index `0x40E`** | **`0x40E15406`** — section, **`XN = 0` (bit 4 clear ⇒ executable by descriptor)**, `AP[2:0]=001` (PL1 RW / PL0 RW), `TEX=101 C=0 B=1 S=1`, `nG=0`, base = `0x40E` (identity) |
| Same attribute as the executing code | under the template, the same builders write **`0x40015406`** for the section that contains the running code (`0x40000000`) |
| Runtime value of `L1[0x40E]` | **NOT IN THE HELD BYTES.** The reachable reset paths do not write it; the two complete builders that would write it are dead in-slice; the table at `0x3F004000` therefore pre-exists both images (built by the pre-UPD boot ROM, which is not in `FPUPDATE.DAT`) |
| Memory type | **UNKNOWN**: `SCTLR.TRE=0` and `TEX[2]=1` route the type through `PRRR`/`NMRR`, and CPU0's `PRRR`/`NMRR` are never programmed by either held image (only the CPU1 fastboot restore writes `c10,c2`, from a runtime blob). XN is independent of this. |
| **F79 consequence (one line)** | **In-place execution is *possible* — the only in-image mapping rule sets XN=0 for the section, so F79 is not confined to redirection-to-existing-code; the runtime entry is Boot-ROM-built, so the end-to-end runtime link remains INCONCLUSIVE.** |

The distinction the task asked for is explicit throughout: **XN-set would not kill F79** (the
`blx` targets can be existing executable addresses in section `0x400`); XN-set would only close
the "write bytes, execute them in place" path. XN-clear would open direct injection into BSS.

---

## 1. Provenance and conventions

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B (`0x0A2A00`), SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| Source firmware 2.00 | SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (label only; not re-read) |
| Address model | `VA = 0x40000000 + file_offset` (**PROVISIONAL**, inherited); physical load address separate. All ranges end-exclusive. |
| Table location | `TTBR0 = 0x3F00404A` ⇒ L1 base `0x3F004000` (16 KiB, in the `0x3F000000` SRAM page), **below** both image bases |
| Decoding | A32 little-endian, raw-word reads; CP15 fields decoded from raw `opc1/CRn/CRm/opc2` bits; descriptor fields from raw masks (XN = bit 4, the ARMv7 short-descriptor section layout and Linux's `PMD_SECT_XN = 1<<4`); Capstone 5.0.7 as an independent mnemonic/operand cross-check on five load-bearing instructions |
| Not used | REA/Ghidra (the claims are raw-word and bit-field facts; the raw-binary Ghidra import adds no table-content evidence and its default analysis does not create the unreferenced builders), web, device, Linear/Notion |

Function names used only as labels come from the validated index
(`research/tooling/firmware-2.00-app-index.json`): `page_table_builder` `0x400010A0`,
`mmu_control_setup` `0x4000143C`, `cpu1_register_restore` `0x40007E58` / sibling `0x4000826C`.
The UPD has no index; its names below are descriptive only.

Claim grades are **PASS / FAIL / INCONCLUSIVE**; link grades are **DIRECT / DATA FLOW /
INDIRECT TARGET RESOLVED / UNKNOWN**.

---

## 2. Where the ThreadX core's MMU configuration lives

### 2.1 The reachable APP reset path (CPU0 turns the MMU on against an existing table)

```
0x40000EC0  EE101FB0  mrc  p15,0,r1,c0,c0,5     ; MPIDR (per-core stack sizing)
0x40000EF0  EB0000A2  bl   0x40001180           ; chip-rev gate + optional builder + TLB/I-cache
0x40000EF4  EB000160  bl   0x4000147C           ; -> 0x4000143C  MMU-enable body
0x40001184  E3A03201  mov  r3,#0x10000000
0x40001188  E5D33100  ldrb r3,[r3,#0x100]       ; chip-revision byte
0x40001190  18BD8010  popne {r4,pc}             ; != 0 -> skip builder and maintenance
0x40001198  EBFFFFC0  bl   0x400010A0           ; partial builder (entries 0 and 0x3F0 only)
0x400011A0  EE084F37  mcr  p15,0,r4,c8,c7,1     ; TLBI by MVA 0
0x400011A4  E3A0343F  mov  r3,#0x3F000000
0x400011A8  EE083F37  mcr  p15,0,r3,c8,c7,1     ; TLBI by MVA 0x3F000000
0x400011B0  EE073FD5  mcr  p15,0,r3,c7,c5,6     ; BPIALL
0x400011C4  EAFFFFE0  b    0x4000114C           ; cache maintenance / disable
```

`0x4000143C` (reached from the two veneers `0x4000147C`/`0x40001484`, raw
`E3A00001 EAFFFFED` / `E3A00002 EAFFFFEB`):

```
0x4000143C  E3063040  movw r3,#0x6040
0x40001440  EE013F30  mcr  p15,0,r3,c1,c0,1     ; ACTLR  <- 0x6040
0x40001448  E59F3024  ldr  r3,[pc,#0x24]        ; pool 0x40001474 = 0x3F00404A
0x4000144C  EE023F10  mcr  p15,0,r3,c2,c0,0     ; TTBR0  <- 0x3F00404A
0x40001450  E3800020  orr  r0,r0,#0x20
0x40001454  EE020F50  mcr  p15,0,r0,c2,c0,2     ; TTBCR  <- r0|0x20 (0x21 in both veneers)
0x40001458  E3A03001  mov  r3,#1
0x4000145C  EE033F10  mcr  p15,0,r3,c3,c0,0     ; DACR   <- 1
0x40001464  E59F300C  ldr  r3,[pc,#0xC]         ; pool 0x40001478 = 0x20C5187D
0x40001468  EE013F10  mcr  p15,0,r3,c1,c0,0     ; SCTLR  <- 0x20C5187D
0x40001470  E12FFF1E  bx   lr
```

`SCTLR = 0x20C5187D` ⇒ `M=1`, `C=1`, `I=1`, `XP=1`, **`TRE = 0` (bit 28)**.
`TTBCR = 0x21` ⇒ `N = 1` (TTBR0 covers `0x00000000..0x7FFFFFFF`), `PD1 = 1`.
So VA `0x40E00000` is translated through TTBR0, whose base is the table at `0x3F004000`.

**The critical fact:** this reachable path programs the *registers* but writes **only two
level-1 entries** — and only when `byte[0x10000100] == 0`:

```
0x400010A4  E3051615  movw r1,#0x5615           ; L2 large page for VA 0..64 KiB
0x400010E4  E5832000  str  r2,[r3]              ; L1[0]    <- 0x3F006001 (coarse table)
0x40001124  E5832FC0  str  r2,[r3,#0xFC0]       ; L1[0x3F0]<- 0x3F006401 (coarse table)
```

The two `str` bases are the pool words `0x40001134 = 0x3F004000`, `0x40001138 = 0x3F006001`,
`0x40001148 = 0x3F006401`. **Nothing in this path writes index `0x400..`, and therefore nothing
writes the `0x40E` slot `0x3F005038`.** After `0x40001468` the next fetch is `0x40001470`
(section `0x400`), so the table must already contain a valid `0x400` entry when the MMU comes on.

### 2.2 The complete in-image builders (present in both images, dead in both)

Both images carry a full table builder that constructs the whole L1 from scratch. They are the
image's *intent encoding* of the memory map; neither is reachable in its slice (§5.2).

**APP `0x400012D4`** (raw words):

```
0x400012D4  E92D4008  push {r3,lr}
0x400012D8  E3063040  movw r3,#0x6040
0x400012DC  EE013F30  mcr  p15,0,r3,c1,c0,1     ; ACTLR
0x400012E4  E59F30A0  ldr  r3,[pc,#0xA0]        ; pool 0x4000138C = 0x3F00404A
0x400012E8  EE023F10  mcr  p15,0,r3,c2,c0,0     ; TTBR0
0x400012EC  EBFFFF6B  bl   0x400010A0           ; entries 0 and 0x3F0 (coarse tables)
            ... zero L1[1..0xFF], write 0x10010417..0x10410417 at indices 0x100..0x104,
                zero 0x105..0x3EF, write 0x3F0, zero 0x3F1..0x3FF ...
0x40001364  F57FF06F  isb
0x40001368  EB0005E7  bl   0x40002B0C           ; N = DRAM size in MB
0x4000136C  EBFFFFB3  bl   0x40001240           ; identity sections 0x400..0x400+N-1
0x40001370  E3A03001  mov  r3,#1
0x40001374  EE033F10  mcr  p15,0,r3,c3,c0,0     ; DACR <- 1
0x4000137C  E59F3028  ldr  r3,[pc,#0x28]        ; pool 0x400013AC = 0x20C5187D
0x40001380  EE013F10  mcr  p15,0,r3,c1,c0,0     ; SCTLR (MMU on)
```

**APP identity writer `0x40001240`** (the load-bearing loop):

```
0x40001240  E3500B01  cmp  r0,#0x400            ; N <= 1024 MB
0x4000124C  E1200070  bkpt #0                   ; otherwise trap
0x40001250  E59F306C  ldr  r3,[pc,#0x6C]        ; pool 0x400012C4 = 0x0FC013FF
0x40001254  E0803003  add  r3,r0,r3
0x40001258  E1A02103  mov  r2,r3,lsl #2         ; loop end = 0x3F004FFC + 4N
0x4000125C  E59F3064  ldr  r3,[pc,#0x64]        ; pool 0x400012C8 = 0x3F004FFC
0x40001268  E1A01903  lsl  r1,r3,#0x12          ; (slot << 18) mod 2^32
0x4000126C  E3811B55  orr  r1,r1,#0x15400
0x40001270  E3811006  orr  r1,r1,#6             ; descriptor = (slot<<18)|0x15400|6
0x40001274  E5831000  str  r1,[r3]              ; L1[slot]
0x40001278  E1530002  cmp  r3,r2
0x4000127C  1AFFFFF8  bne  0x40001264           ; slots 0x3F005000 .. 0x3F004FFC+4(N-1)
0x400012B4  E3A03021  mov  r3,#0x21
0x400012B8  EE023F50  mcr  p15,0,r3,c2,c0,2     ; TTBCR <- 0x21
```

Because `slot = 0x3F004000 + 4·i`, `(slot<<18) mod 2^32 = i<<20` (the `0x3F004000<<18` term is
`0` modulo `2^32`), so the store is exactly `L1[i] = (i<<20) | 0x15406` for `i = 0x400..0x400+N-1`.

**UPD `0x400005C4` + writer `0x4000053C`** — same rule, slightly different template:

```
0x400005C4  E92D4008  push {r3,lr}
0x400005C8  E3063040  movw r3,#0x6040
0x400005CC  EE013F30  mcr  p15,0,r3,c1,c0,1     ; ACTLR
0x400005D4  E59F30B0  ldr  r3,[pc,#0xB0]        ; pool 0x4000068C = 0x3F00404A
0x400005D8  EE023F10  mcr  p15,0,r3,c2,c0,0     ; TTBR0
0x400005E0  E59F30AC  ldr  r3,[pc,#0xAC]        ; pool 0x40000694 = 0x1D406
0x400005E8  E5823000  str  r3,[r2]              ; L1[0] <- 0x1D406 (section, XN=0, RO)
            ... 0x10010417..0x10410417 at 0x100..0x104; zero fill ...
0x40000640  E59F2060  ldr  r2,[pc,#0x60]        ; pool 0x400006A8 = 0x3F015406
0x4000064C  E5832FC0  str  r2,[r3,#0xFC0]       ; L1[0x3F0] <- 0x3F015406 (section, XN=0)
0x40000668  EB01A5F4  bl   0x40069E40           ; N = same (byte[0x10015872]&0x1F)<<6
0x4000066C  EBFFFFB2  bl   0x4000053C           ; identity sections
0x40000674  EE033F10  mcr  p15,0,r3,c3,c0,0     ; DACR
0x40000680  EE013F10  mcr  p15,0,r3,c1,c0,0     ; SCTLR 0x20C5187D

0x4000054C  EE123F10  mrc  p15,0,r3,c2,c0,0     ; read TTBR0
0x40000550  E3C33D7F  bic  r3,r3,#0x1FC0        ; clear walk attributes
0x40000554  E3C3303F  bic  r3,r3,#0x3F
0x40000558  E2801B01  add  r1,r0,#0x400         ; end index = N + 0x400
0x4000055C  E3A02B01  mov  r2,#0x400            ; start index = 0x400
0x40000564  E1A0CA02  lsl  ip,r2,#0x14          ; index << 20
0x40000568  E38CCB55  orr  ip,ip,#0x15400
0x4000056C  E38CC006  orr  ip,ip,#6             ; (index<<20)|0x15406
0x40000570  E783C102  str  ip,[r3,r2,lsl #2]    ; L1[index]
0x40000578  E1520001  cmp  r2,r1
0x4000057C  1AFFFFF8  bne  0x40000564
0x400005B4  E3A03021  mov  r3,#0x21
0x400005B8  EE023F50  mcr  p15,0,r3,c2,c0,2     ; TTBCR <- 0x21
```

Both DRAM-size helpers are byte-identical: `0x40002B0C` (APP) and `0x40069E40` (UPD):
`E59F300C` `ldr r3,=0x10015000`; `E5D30872` `ldrb r0,[r3,#0x872]`; `E200001F` `and r0,r0,#0x1F`;
`E1A00300` `lsl r0,r0,#6`. `N` is therefore the DRAM size in MB, a multiple of 64 (0 or
`64..1984`); the APP guard allows `N <= 0x400` (1024 MB). **Any non-zero strap value puts
`0x40E` inside the identity span** (`0x40E - 0x400 = 14 < 64`); the effective partition from
T-201 (`mem=124 + icatmem=896 + sharemem=4 = 1024 MB`) implies `N = 1024`.

### 2.3 The reachable UPD path is the same shape

```
0x40000000  EA0000CE  b    0x40000340
0x40000340  EE101FB0  mrc  p15,0,r0,c0,c0,5     ; MPIDR
0x40000390  EB0000D7  bl   0x400006F4           ; -> 0x400006B4
0x400006F4  E3A00001  mov  r0,#1
0x400006F8  EAFFFFED  b    0x400006B4
0x400006C0  E59F3024  ldr  r3,[pc,#0x24]        ; 0x3F00404A
0x400006C4  EE023F10  mcr  p15,0,r3,c2,c0,0     ; TTBR0
0x400006C8  E3800020  orr  r0,r0,#0x20
0x400006CC  EE020F50  mcr  p15,0,r0,c2,c0,2     ; TTBCR
0x400006DC  E59F300C  ldr  r3,[pc,#0xC]         ; 0x20C5187D
0x400006E0  EE013F10  mcr  p15,0,r3,c1,c0,0     ; SCTLR
```

The UPD again enables the MMU against a **pre-existing** table; its builder `0x400005C4` is dead (§5.2).

### 2.4 CP15 write census (both slices, every aligned word)

MMU-relevant writes outside the CPU0 boot sites:

| Register | Sites | Function / meaning |
|---|---|---|
| `c2,c0,0` TTBR0 | `0x4000144C`, `0x400012E8`, `0x400005D8`, `0x400006C4`, `0x40007ED4`, `0x40008300`, `0x40E37C44` | boot enable (APP/UPD), dead builders, CPU1 restore/sibling, update helper |
| `c2,c0,1` TTBR1 | `0x40007EE0`, `0x40008308` | **CPU1 restore/sibling only** |
| `c2,c0,2` TTBCR | `0x40001454`, `0x400012B8`, `0x400005B8`, `0x400006CC`, `0x40007EEC`, `0x40008310`, `0x40E37C4C`, `0x40E37C78`, `0x40E38178`, `0x40E381C8` | boot, dead builders, CPU1 restore, update helper |
| `c3,c0,0` DACR | `0x4000145C`, `0x40001374`, `0x40000674`, `0x40007EF8`, `0x40008318`, `0x40E37C54` | boot, builders, CPU1 restore, update helper |
| `c10,c2,0` PRRR | **`0x40007F34`, `0x40008340` only** | CPU1 fastboot restore (from runtime blob) |
| `c10,c2,1` NMRR | **`0x40007F40`, `0x40008348` only** | CPU1 fastboot restore (from runtime blob) |

The four `c10,c2` sites are exact (whole-slice lexical scan, no other aligned word matches):
`0x40007F2C ldr r3,=0x40E48C60; 0x40007F30 ldr r3,[r3,#0xE4]; 0x40007F34 mcr c10,c2,0` and
`…[#0xE8]; 0x40007F40 mcr c10,c2,1`; the sibling uses `[r4+0xD4]/[r4+0xD8]`. The blob at
`0x40E48C60` is BSS above the slice end (`0x40E38400`) and is filled by
`memcpy(0x40E48C60, device-staging, 0xF4)` at `0x400079A0` (T-054). **CPU0's PRRR/NMRR are
never programmed by either held image.**

---

## 3. Derivation of the `0x40E` entry

### 3.1 Slot arithmetic

```
index      = 0x40E00000 >> 20                       = 0x40E
slot       = 0x3F004000 + 4*index                   = 0x3F005038
slot<<18   = 0x3F005038 << 18  (mod 2^32)           = 0x40E00000
descriptor = (0x40E00000 | 0x15400 | 6)             = 0x40E15406
```

Checked independently in the UPD form `(index<<20)|0x15406`. The two forms agree, so the
`slot<<18` shift neither overflowed nor lost a bit. `0x40E` is the 15th identity section
(`0x400 + 14`), and the writer covers `0x400..0x400+N-1` with `N ∈ {0, 64, 128, …, 1984}`;
any non-zero `N` covers it.

### 3.2 Descriptor decode (raw masks)

| Field | Bits | Value | Meaning |
|---|---|---|---|
| type | `[1:0]` | `0b10` | 1 MiB **section** |
| B / C | `[2]` / `[3]` | `1` / `0` | B=1, C=0 (TEX=101 routes the type through PRRR/NMRR, §4) |
| **XN** | **`[4]`** | **`0`** | **execute-never CLEAR ⇒ executable by descriptor** |
| domain | `[8:5]` | `0` | domain 0 |
| AP[1:0] | `[11:10]` | `0b01` | accessible at PL0 |
| TEX | `[14:12]` | `0b101` | `TEX[2]=1` (see §4) |
| AP[2] | `[15]` | `0` | writable at PL1 |
| S | `[16]` | `1` | shareable |
| nG | `[17]` | `0` | global |
| NS | `[19]` | `0` | secure |
| base | `[31:20]` | `0x40E` | PA `0x40E00000` (identity) |

`AP[2:0] = 001` ⇒ **PL1 RW, PL0 RW**. The same attribute word `0x15406` is used for the section
containing the code being executed (`0x40015406`), so under the template the window has exactly
the code section's execute attribute.

Negative control: `0x40E15416` decodes as section with `XN=1`; the bit test can fail. T-201's
S2 section `0x41315406` decodes with the identical fields.

### 3.3 Per-section answer

| Section | VA range | L1 slot (PA) | Template descriptor | XN | Execute? |
|---|---|---|---|---|---|
| **`0x40E`** | `0x40E00000–0x40EFFFFF` | `0x3F005038` | `0x40E15406` | **0 (clear)** | **yes, by descriptor** |

The task's `[0x40E00000, 0x40E60000)` and T-216's write window `[0x40E4DF02, 0x40E5DF12)` both
lie wholly inside this one section. The in-image tables are **section-granular for this VA
range** (no L2 page entries): there is no finer per-64 KiB attribute to report here.

**What this table is, and is not:** it is the descriptor that the only in-image construction
rule produces. It is *not* a read of the runtime table at `0x3F005038` — that read is impossible
from the held bytes (§5).

---

## 4. Memory type (why it stays UNKNOWN)

`SCTLR = 0x20C5187D` has `TRE = 0` (bit 28). With `TEX[2] = 1` and `TRE = 0`, the ARMv7
short-descriptor memory type is defined by **PRRR/NMRR**, not by the classic TEX/C/B table.
Neither held image programs CPU0's PRRR/NMRR (§2.4); their values are reset values or were set
by the pre-image stage. Therefore "Normal (cacheable/non-cacheable)" vs "Device/Strongly-ordered"
for `0x15406` is **UNKNOWN**.

Consequences, stated precisely:

* XN is independent of the memory type: `XN = 0` is the descriptor-level fact.
* If PRRR resolved `0x15406` to Device/Strongly-ordered, execution would be architecturally
  unpredictable *even with XN=0*. The same word is used for the executing code section, so a
  vendor-validated boot is evidence that it resolves to something executable-capable — but that
  is context, not a held-image fact, and is not used as a claim here.
* T-201's kernel-side `mem_types[0x0B].prot_sect = 0x2` (section, `TEX=0 C=0 B=0`, strongly
  ordered, XN=0) is the **Linux** core's view of the same physical partition; it is a separate
  table and is not evidence for the ThreadX core.

---

## 5. What the runtime table is: the honest boundary

### 5.1 The reachable paths do not write `L1[0x40E]`

* APP `0x400010A0` writes only `L1[0]` and `L1[0x3F0]` (§2.1); APP `0x4000143C` writes only
  CP15 registers.
* UPD `0x400006B4` writes only CP15 registers; its builder `0x400005C4` is dead (§5.2).
* The generic writer `0x400013B0` (`(index<<20)|r2`, `str r1,[r3,#4]!`) has four call sites
  (`0x40003044`, `0x400031D0`, `0x40003330`, `0x40003344`). Their `r2` literals are only
  `0x15406` / `0x1D406`, and their `r0` values come from the partition block `0x40D5DC40`
  (`mem=0x7C`, `icatmem=0x380`, `sharemem=4`), giving start slots `0x780` and `0x7FC` — never
  `0x40E`.
* The entry-0/mailbox writers (`0x4000184C`, `0x40001878`, `0x4000B798`, `0x4000B7D0`,
  `0x4030119C/A0/A4`) touch only offsets `0..5` of `0x3F004000` (T-018's CPU1-release mailbox),
  never `0x1038`.
* The value `0x3F005038` (the `0x40E` slot) does not appear as a data word anywhere in either
  slice, so no pointer table names it.

### 5.2 Both complete builders are dead in-slice

For each of APP `0x400012D4`, APP `0x40001240`, UPD `0x400005C4`, UPD `0x4000053C`, the script
scans every aligned word for (i) B/BL/BLX(immediate) targets, (ii) LDR-literal pool values,
(iii) MOVW/MOVT pairs, and (iv) any raw data word equal to the entry VA. Results:

| Entry | Branch refs | Literal refs | MOVW/MOVT | Raw word |
|---|---|---|---|---|
| APP `0x400012D4` | 0 | 0 | 0 | 0 |
| APP `0x40001240` | 1 (`0x4000136C`, inside the dead builder) | 0 | 0 | 0 |
| UPD `0x400005C4` | 0 | 0 | 0 | 0 |
| UPD `0x4000053C` | 1 (`0x4000066C`, inside the dead builder) | 0 | 0 | 0 |

(The reachable APP `0x400010A0` has exactly two callers, `0x40001198` and `0x400012EC`; the
reachable UPD `0x400006B4` is reached from the two veneers `0x400006F8`/`0x40000700`.)

### 5.3 Therefore the executed table pre-exists the images

`TTBR0 = 0x3F00404A` and `SCTLR.M = 1` are programmed by both reachable paths; the very next fetch
(`0x4000146C` in the APP, `0x400006E4` in the UPD) needs a valid L1 entry for its own section, and the APP's own BSS accesses (`0x40E4xxxx`, T-216) need a valid entry for `0x40E`.
Since no reachable in-image code writes those entries, **the table at `0x3F004000` is built
before both images**.

**The missing stage is the pre-UPD boot ROM (SoC first stage).** `FPUPDATE.DAT` carries: a
`0x200`-byte container header, then the updater itself at `[0x200, 0xA2C00)` — the container
map's "boot/loader code, 666,112 bytes, identical in all 4 versions" — then the FAT16 volumes,
the zImage, the SquashFS rootfs, the main APP, HDR3 and the DRAMPAR3V block. The FAT volumes
hold camera resource files (fonts, pixel tables, touch, strings, a DSP filter); the FAT parse
identified no boot stage/loader image there, and no other bare-metal or loader image is in the
supplied file. The ROM is not held.

**What would resolve it (all outside this task's permission):**

1. **Runtime read of the table entry**: read `PA 0x3F005038` (or `VA 0x3F005038` if the
   `0x3F000000` page is identity) on a booted unit. The UPD's own shell has a `dump` verb and
   the syscall list has `dkrd`/`dkrw`; this is a read-only device action and remains
   owner-gated.
2. A **Boot ROM dump** or any earlier-stage image (not present in the container).
3. The same read on a unit at a second firmware version would test whether the entry is stable.

### 5.4 A useful correction: the code-like tail at file offset `0xE37C00` is not in-place code

The last `0x800` bytes of the APP component (`file 0xE37C00–0xE38400`, which the flat
`VA = base+offset` convention labels `0x40E37C00`) look like a coherent A32 boot/cache routine.
They are **not executed at `0x40E37C00`**. An APP init/update path
(`0x400005E8`, reached from the state machine at `0x4000057C`/`0x4000059C`) copies them to the
`0x3F000000` SRAM window:

```
0x400005F4  E59F11B0  ldr  r1,[pc,#0x1B0]        ; pool 0x400007AC = 0x3F000000  (dest)
0x400005F8  E59F21A4  ldr  r2,[pc,#0x1A4]        ; pool 0x400007A4 = 0x3F000674  (dest end)
0x400005FC  E59FE1CC  ldr  lr,[pc,#0x1CC]        ; pool 0x400007D0 = 0x40E37C00  (source)
0x40000604  E79E0003  ldr  r0,[lr,r3]            ; copy 0x674 bytes
0x40000608  E7830001  str  r0,[r3,r1]
0x40000634  E59F3198  ldr  r3,[pc,#0x198]        ; pool 0x400007D4 = 0x00000B34
0x4000063C  E12FFF33  blx  r3                    ; low-VA service
```

Two further facts pin the template's link address at `0x3F000000`, not `0x40E37C00`:

* its switch table entry `0x40E37D70 = 0x3F0001AC` satisfies
  `0x3F0001AC = 0x40E37DAC − 0x40E37C00 + 0x3F000000` (the handler at blob offset `0x1AC`);
* `0x40E37C34` is used at runtime as a **state byte** (`0x40002380 ldr r4,=0x40E37C34;
  ldrb r3,[r4]`), i.e. the region is BSS after the copy, not executable image.

So "section `0x40E` contains code-like bytes" is not evidence of in-place execution; those
bytes execute (if at all) at `0x3F000000`, in section `0x3F0`. This also means no held code is shown
to execute *in place* in section `0x40E`: the index has no function entries in
`[0x40E00000, 0x40E37C00)`, and the bytes at `0x40E37C00+` are the relocation template. (The
three index entries at `0x40E37CA4`, `0x40E38234`, `0x40E3824C` are Ghidra **disassembler-layer**
boundaries, not validated functions; they lie inside the template.)

---

## 6. Consequence for F79

**In-place execution is possible — the only in-image mapping rule sets XN=0 for the `0x40E`
section — but the runtime entry is Boot-ROM-built and not read here, so the end-to-end runtime
link remains INCONCLUSIVE.**

* If the runtime `L1[0x40E]` is the template, a 16-byte `0x1027` write can fill the window with
  host bytes and a `blx` to a window address would fetch them: **direct code injection into
  BSS** is not excluded by the execute attribute.
* If the runtime entry is XN-set (data-only), the composition is unchanged for the *existing*
  path: the two pointer slots can still be overwritten with **existing executable addresses**
  (section `0x400`, where the APP runs), i.e. control-flow redirection to known code. XN-set
  would only close the in-place path.
* The memory-type caveat (§4) is separate and does not change XN; it would matter only if
  `0x15406` resolved to Device (execution unpredictable even with XN=0).
* Everything above is about the *fetch* permission. T-216's other missing links (the callback
  call path and the runtime slot values) remain as T-216 graded them.

---

## 7. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No reachable in-image code writes `L1[0x40E]` | the reachable APP/UPD reset paths, all L1-base literal users, the generic writer's 4 call sites, the entry-0/mailbox writers | a computed/relative table entry, runtime patching, an unheld earlier stage |
| N2 | Both complete builders are unreferenced | every aligned word: B/BL/BLX targets, LDR-literal pool values, MOVW/MOVT pairs, raw data words | a table of relative offsets, an entry derived arithmetically, Thumb code (the census is word-based; the MMU setup itself is A32 by the established convention) |
| N3 | No in-image XN-set 1 MiB section is constructed | the four section words actually materialised (`0x0`, `0x15406`, `0x1D406`, `0x3F015406`) and the enumerated L1 writers | a section word built by an unrecognised arithmetic form; another stage |
| N4 | No held code is shown to execute in place in section `0x40E` | index coverage 38.5%; the tail-template copy and its link address | an unindexed function in `0x40E00000–0x40E37BFF`; computed entries |
| N5 | CPU0 `PRRR`/`NMRR` are never programmed | both slices, every aligned word | a write from the Boot ROM; an unheld stage |
| N6 | The table at `0x3F004000` is not in the held bytes | TTBR0 bits + both slice extents | the runtime table's actual content; whether `VA 0x3F004000` aliases the table after boot (see below) |

**Blind spots, explicitly:** the runtime L1 table; the pre-UPD Boot ROM and any NAND-loaded
stage; the runtime value of PRRR/NMRR; the possibility that the pre-image table maps
`VA 0x40E` non-identically (the XN field of the descriptor is unaffected, but the physical
target would be); cache coherency of a host write to a page the core might map Normal-cacheable;
DMA and other bus masters; the other core's tables. The APP's later use of `0x3F004000` as a
CPU1-release mailbox (T-018) shows the table's `VA` alias is treated as writable RAM; the
physical base is fixed by TTBR0 bits regardless.

---

## 8. Claims

| ID | Claim | Grade |
|---|---|---|
| T218-1 | The reachable APP path enables the MMU with `TTBR0=0x3F00404A`, `TTBCR=0x21`, `DACR=1`, `SCTLR=0x20C5187D` (`TRE=0`), and writes only `L1[0]`/`L1[0x3F0]` (chip-rev 0 only) | **PASS** (DIRECT words) |
| T218-2 | The reachable UPD path does the same at `0x400006B4`; its complete builder is dead | **PASS** (DIRECT words) |
| T218-3 | The only in-image rule that reaches index `0x40E` is `L1[i] = (i<<20)|0x15406`, applied by APP `0x40001240` and UPD `0x4000053C` (the generic writer reaches only the partition windows 0x780/0x7FC) | **PASS** (raw words + arithmetic) |
| T218-4 | For `i=0x40E` the slot is `0x3F005038` and the descriptor is `0x40E15406` | **PASS** (two independent forms agree) |
| T218-5 | `0x40E15406` is a section with **XN=0** (executable), `AP=001`, `TEX=101 C=0 B=1 S=1`, base `0x40E` | **PASS** (mask decode + control `0x40E15416`→XN=1) |
| T218-6 | The same attribute is used for the executing code section `0x400` in the same builders | **PASS** |
| T218-7 | The complete builders (APP `0x400012D4`, UPD `0x400005C4`) are unreferenced in-slice | **PASS** (scoped lexical) |
| T218-8 | CPU0's `PRRR`/`NMRR` are not programmed by either held image; only the CPU1 restore writes `c10,c2`, from a runtime blob | **PASS** (scoped lexical) |
| T218-9 | The runtime `L1[0x40E]` is the template (and therefore XN=0 on silicon) | **INCONCLUSIVE** — the executed table is built by the unheld pre-UPD Boot ROM |
| T218-10 | Memory type of the section (Normal vs Device) | **INCONCLUSIVE** — `TRE=0`+`TEX[2]=1` ⇒ PRRR/NMRR; values not in-image |
| T218-11 | F79 in-place execution into the window | **INCONCLUSIVE overall**; **possible** by the only in-image rule (XN=0), and **not excluded** |
| T218-12 | The code-like APP tail `0xE37C00+` is a relocation template for `0x3F000000`, not in-place code in section `0x40E` | **PASS** (copy loop + link arithmetic + BSS usage) |

---

## 9. Reproduction

```sh
python3 -I scripts/disassembly/t218_xn_map.py          # full report
python3 -I scripts/disassembly/t218_xn_map.py --check   # checks only (100, 0 failed)
python3 -I scripts/disassembly/t218_xn_map.py --json    # {"section":"0x40e","slot":"0x3f005038","descriptor":"0x40e15406","XN":0,...}
```

The script re-hashes both slices through `xhalf.load_slice` before the first read
(exit 2 on mismatch), reads nothing outside them, writes nothing, and exits 1 on any failed
assertion. Two consecutive runs are byte-identical. Check groups: provenance; APP reset chain;
reachable gate; partial builder; reachable MMU enable; full builder; identity-writer arithmetic;
`0x40E` slot/descriptor (two forms); descriptor decode + XN controls; UPD builder/writer/reset;
reference census; generic-writer call sites; entry-0/mailbox writers; PRRR/NMRR census; XN-set
negative; window containment; tail-template evidence; Capstone cross-check; slice extents.

---

## 10. Validator focus

1. Re-derive `slot = 0x3F004000 + 4·0x40E = 0x3F005038` and both descriptor forms
   (`(slot<<18)|0x15400|6` and `(0x40E<<20)|0x15406`) from the raw words at `0x40001268–0x40001274`
   and `0x40000564–0x40000570`.
2. Confirm `XN = bit 4` and that `0x40E15406 & 0x10 == 0`; confirm the control `0x40E15416` sets it.
3. Confirm the reachable APP path's only table stores are `0x400010E4` (entry 0) and
   `0x40001124` (entry `0x3F0`), and that `0x4000143C` writes only CP15 registers.
4. Confirm the four full-builder reference censuses (branch/literal/MOVW-MOVT/raw word) and
   the `0x3F005038`-as-data negative.
5. Confirm the four `c10,c2` sites are inside `cpu1_register_restore`/sibling and load from
   `0x40E48C60+0xE4/E8` / `[r4+0xD4/D8]`; confirm the UPD has none.
6. Confirm the tail-template arithmetic (`0x3F0001AC = 0x40E37DAC − 0x40E37C00 + 0x3F000000`)
   and the `0x40E37C34` state-byte use.
7. Check the scoping in §7: the runtime table, Boot ROM, PRRR/NMRR values, the VA↔PA alias of
   `0x3F000000`, and cache/DMA effects are **not** claimed.

---

## 11. Explicit non-claims

This report does **not** establish: the runtime content of `L1[0x40E]` or of any other entry;
that the pre-APP table is the in-image template; that the pre-APP stage maps `VA 0x40E`
identically to `PA 0x40E`; that CPU0's PRRR/NMRR resolve `0x15406` to Normal memory; that any
held code executes in place in section `0x40E`; that the F79 callback path runs after a `0x1027`
write; or anything about the device. It establishes the in-image mapping rule, the descriptor
and its XN bit, exactly where the executed table must come from, and what would settle the last
link.

No canonical grade is changed here; promotion remains with the research lead after independent
validation.
