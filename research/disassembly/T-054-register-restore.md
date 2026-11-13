# T-054 — Register-restore and memory-attribute investigation (X half / X-HF1, 2.00 APP/UPD)

**Task:** T-054 (fresh investigator; no prior T-054 output existed — verified before writing).
**Question:** does the application's register-restore machinery affect the memory attributes used by
the existing boot handoff, or is its behaviour limited to a separate execution context?
**Scope:** offline, read-only static analysis of exactly the two approved 2.00 slices. No extraction,
execution/emulation, device interaction, payload/loader construction, or writes under `firmware/`.
No network. `FPUPDATE.DAT` was not imported or treated as code. The prohibited repository
(`yiweig/fujifilm-firmware-playground`) was not used in any form.
**Outputs:** this report; `scripts/disassembly/t054_lib.py`, `t054_restore.py`, `t054_reach.py`
(deterministic, read-only; exit codes in §9). No shared findings, board, README or prior report was
modified.
**REA:** not used. The decisive facts here are exact A32 words, CP15 field encodings, a 0xF4-byte
structure origin and branch/literal/MOVW censuses — all decidable from raw bytes, own decoders and a
second disassembler (Capstone 5.0.7) used only as a second opinion. An ephemeral REA/Ghidra target
would add a naming gloss (exactly the F14 hazard) without independent evidence.

## 0. Inputs, conventions, method

| Item | Value | Verified |
|---|---|---|
| APP `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed at every script start, matches |
| UPD `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 B (`0xA2A00`), SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | recomputed, matches |
| Source 2.00 label | SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | from `findings/confirmed.md` items 12/16; not re-read here |

Conventions: `f` = slice-relative offset; **`VA = 0x40000000 + f` is the PROVISIONAL link mapping, not a
physical map**; `orig(APP) = f + 0x8FE3D20`, `orig(UPD) = f + 0x000200`; every range is end-exclusive
`[start, end)`; instruction words are little-endian A32.

Method: every consequential word is read raw and asserted; CP15 fields are decoded from
`cond/opc1/L/CRn/Rt/coproc/opc2/CRm` bit fields (`t054_lib.cp15`), never from a mnemonic gloss. Branch
targets (including `BLX(imm)` `H<<1`), LDR-literal slots, MOVW/MOVT immediates and the mailbox arithmetic
are recomputed. Controls that could have failed are listed in §9. Capstone 5.0.7 is a second decoder on
the same words only.

Range ledger for the functions discussed (VA / f / original, all end-exclusive). The ranges are
**code bodies**: the last word is the final instruction and the next byte is a literal-pool word or the
next function. Literal pools follow each body contiguously and are cited by their own addresses where
used; they are data, not claimed as code.

| Label | VA (code body) | f | orig | Role (evidence grade) |
|---|---|---|---|---|
| AMP dispatcher `0x4000148C` | `[0x4000148C,0x40001770)` | `[0x148C,0x1770)` | `[0x8FE51AC,0x8FE5490)` | CPU1 mailbox loop / Linux-fastboot launch (CONFIRMED as code) |
| restore A `0x40007E58` | `[0x40007E58,0x40007FA8)` | `[0x7E58,0x7FA8)` | `[0x8FEBB78,0x8FEBCC8)` | CPU1 "disable MMU" + CPU-context restore + `bx` entry (CONFIRMED as code) |
| restore B `0x4000826C` | `[0x4000826C,0x40008390)` | `[0x826C,0x8390)` | `[0x8FEBF8C,0x8FEC0B0)` | sibling restore from DRAM-top slot (CONFIRMED as code) |
| release initiator `0x40007D80` | `[0x40007D80,0x40007E4C)` | `[0x7D80,0x7E4C)` | `[0x8FEBAA0,0x8FEBB6C)` | MMIO CPU1 release + `0x20B`/`0x30B` handshake (CONFIRMED as code) |
| context loader `0x400078E8` | `[0x400078E8,0x40007D38)` | `[0x78E8,0x7D38)` | `[0x8FEB608,0x8FEBA58)` | device read + `memcpy(0x40E48C60,..,0xF4)` (CONFIRMED) |
| `F` `0x40007264` | `[0x40007264,0x40007478)` | `[0x7264,0x7478)` | `[0x8FEAF84,0x8FEB198)` | fastboot header/blob loader (CONFIRMED as code) |
| `G` `0x40007760` | `[0x40007760,0x400077BC)` | `[0x7760,0x77BC)` | `[0x8FEB480,0x8FEB4DC)` | fastboot kernel cmdline builder (CONFIRMED by strings) |
| fastboot stage `0x40003200` | `[0x40003200,0x40003408)` | `[0x3200,0x3408)` | `[0x8FE6F20,0x8FE7128)` | primary/app-side fastboot stage; calls G only when `MPIDR[1:0] != 1` (CONFIRMED as code) |

---

## 1. Bottom line

| Question | Answer | Grade |
|---|---|---|
| **A1** execution context | `0x40007E58` is reached only through `BL 0x400014E0` inside the AMP dispatcher `0x4000148C`, whose body is entered only when **`MPIDR[1:0] != 0`** and only after the mailbox has been written with `0x20B` (by the release initiator `0x40007D80`). The routine logs `"[CPU1]disable mmu"`, acknowledges with `0x30B`, clears `SCTLR.M`, restores CP15 state and `bx`es to `[struct+0x10]`. It is a **CPU1 (Aff0 non-zero) fastboot-context restore**, not a CPU0 boot helper. | **PASS** |
| **A2** saved-structure contents | A **0xF4-byte blob** at `0x40E48C60` (0x10-byte prefix + context): entry PC at `+0x10`; CP15 fields at `+0xBC..+0xF0`. The sibling uses the same layout with the base shifted by `-0x10` (`entry +0x00`, CP15 `+0xAC..+0xE0`). | **PASS** |
| **A3** origin | `0x40E48C60` is filled by `memcpy(dst=0x40E48C60, src=staging, 0xF4)` in `0x400078E8`, from a 0x200-byte block read through an **indirect device method** at an address derived from writable globals `[0x40E48C20]/[0x40E48C24]`. The sibling's base is DRAM-top `0x5FC04100` (mailbox+0x100) and has **no in-slice writer**. Exact device/source: **UNKNOWN**. | **PASS** (bounded trace) / **UNKNOWN** (device identity) |
| **A4** CP15 registers restored | TTBR0, TTBR1, TTBCR, DACR, DFSR, DFAR, IFSR, IFAR, PRRR, NMRR, CBAR, CONTEXTIDR, ACTLR, SCTLR — each from a named struct field (table §2). | **PASS** |
| **A5** value class | All values are **runtime-saved / earlier-stage inputs** from the blob. None is a constant in the routine; no in-slice writer of the fields except the 0xF4-byte `memcpy`. | **PASS** |
| **A6** reset vs AMP vs USB | Reset path: no PRRR/NMRR and no MPU writes. AMP path: writes PRRR/NMRR from the runtime blob. USB boot path (primary/app core running ThreadX, items 17–18): no reference to the restore chain; the only PRRR/NMRR writers in the image are the two CPU1 routines. **Meaningful difference confirmed.** | **PASS** |
| **B** reachability before the USB handoff | Direct: only the two AMP call sites. Literal: zero. MOVW/MOVT: zero. Table-mediated: no table word found. USB dispatcher window `[0x401E1200,0x401E2100)`: **zero** branch targets in the fastboot/AMP region and zero literal/MOVW references; but the window contains **68 `blx rN` indirect calls**, so absence is a scoped negative. No ordering edge is demonstrated, and the restore is terminal (`bx r4`/`bx r5`), not a configure-and-return step. | **PASS** (scoped negative) / **INCONCLUSIVE** (universal absence) |
| **C1** PRRR/NMRR and MPU operations | PRRR `mcr p15,0,r3,c10,c2,0` and NMRR `mcr p15,0,r3,c10,c2,1` confirmed field-by-field. The `c6` writes are `c6,c0,0`/`c6,c0,2` = **DFAR/IFAR, not MPU**; zero `c6` writes with `CRm != 0` in either slice. The seed's "MPU regions (e.g. `0x40007F10`)" is **rejected**. | **PASS** (with correction) |
| **C2** static value determination | **Cannot** be established: the values live in runtime memory (BSS `0x40E48C60` and DRAM-top `0x5FC04100`), one of them filled from an indirect device read. | **FAIL** (as a static-determination question) |
| **C3** descriptor bits vs effective attributes | The descriptors (e.g. `0x3F005415`: TEX=0b101, C=0, B=1, S=1, XN=0) are unchanged by the routine; the routine changes PRRR/NMRR and the translation-regime registers (TTBR0/1, TTBCR, DACR), which affect how those bits resolve — on the core that executes it. | **PASS** |
| **C4** boot-path-specific attribute change | **None established.** The only PRRR/NMRR writes execute on a core with `MPIDR[1:0] != 0`, inside a routine that never returns to a boot continuation; the CPU0 USB handoff path has no writer. | **PASS** (scoped negative) |
| **C5** runtime dependencies | Blob contents and provenance, the indirect device method, the two geometry globals, whether the AMP path runs at all, per-core CP15 banking, restored page tables, and the restored entry code. | **PASS** (listed) |

**One-sentence result:** the register-restore machinery is a **CPU1 fastboot resume path** that installs
PRRR/NMRR (and the full MMU context) from a runtime device-loaded blob and transfers control to that
blob's entry; it is not reachable from, and cannot modify the attributes of, the CPU0 USB boot handoff,
whose PRRR/NMRR (reset values) remain **UNKNOWN**.

---

## 2. Bounded call graph (deliverable i)

Edge labels: **DIRECT** = contiguous/decoded branch; **DATA FLOW** = value produced at one site and
consumed at another; **INDIRECT TARGET RESOLVED** = register target computed from a named field;
**UNKNOWN** = runtime/earlier-stage object not in the slices.

```
reset 0x40000EC0 (both cores)
  -> 0x40000F3C mrc p15,0,r0,c0,c0,5  (MPIDR)                 DIRECT
  -> 0x40000F40 ands r0,#3 ; 0x40000F44 bne 0x40000F4C        DIRECT
       Aff0 == 0: 0x40000F48 b 0x40000F7C  -> ThreadX/app path  DIRECT
       Aff0 != 0: 0x40000F4C ldr r0,=[0x40000F78]=0x40000060
                  0x40000F58 bxne r0                            INDIRECT TARGET RESOLVED
                  [0x40000060] = 0x4000148C (file word)          DATA FLOW
  -> 0x4000148C AMP dispatcher
       0x40001494 mrc MPIDR ; 0x40001498 tst #3 ; 0x4000149C bne 0x14AC
                                                              DIRECT (second, independent gate)
       0x400014B4 r4 = 0x40D5DC40 (pool 0x40001778)
       0x400014C0 ldm r4,{r1,r3} ; sum<<20 ; +0x40000000 ; +0x4000
                                                              DATA FLOW (mailbox = 0x5FC04000)
       0x400014D4 r2 = [mailbox] ; 0x400014D8 cmp r2,r6(0x20B)  DIRECT
       0x400014E0 bl 0x40007E58                                DIRECT  <-- ONLY caller of restore A
       0x400014E4 log ; 0x400014EC b .                         DIRECT (self-trap after return)
       0x400014F4 cmp r2,#0x208 ; 0x400014FC bl 0x4000826C     DIRECT  <-- ONLY caller of restore B
       0x40001500 b 0x400014C0                                 DIRECT (re-poll)
       0x40001508 cmp #0x200 -> 0x40001568 Linux ATAG boot     DIRECT (separate branch of same loop)

restore A 0x40007E58
  -> r4 = [0x40E48C60+0x10]  (entry PC; 0 -> "bad PC" + return -1)   DATA FLOW
  -> 0x40007E6C log "[CPU1]wait cpu0 wakeup cpu1 to fastboot ..." ; wfe ; dsb
  -> 0x40007E7C log "[CPU1]cpu0 wakeup cpu1 to fastboot ..."
  -> 0x40007E88/0x40002B38 and 0x40007E94/0x40002B68 -> mailbox 0x5FC04000  DATA FLOW
  -> 0x40007EAC str 0x30B,[mailbox] ; isb                    DIRECT
  -> 0x40007EB4 bl 0x400026F0  (whole-cache maintenance)     DIRECT
  -> 0x40007EC0 mrc SCTLR ; bic #1 ; mcr SCTLR (MMU off)     DIRECT
  -> 0x40007ED4..0x40007F70 14 x (ldr field ; mcr CP15)      DIRECT  (table §2)
  -> dsb ; isb ; r0=1 ; r1=0x40E48C70 ; 0x40007F88 bx r4     INDIRECT TARGET RESOLVED (entry field)

restore B 0x4000826C
  -> r4 = ((DRAM_lo+DRAM_hi)<<20)+0x40004100 = 0x5FC04100    DATA FLOW
  -> r5 = [r4]  (entry; 0 -> return -1)                       DATA FLOW
  -> logs ; 0x400082E0 str 0x308,[mailbox]                    DIRECT
  -> 0x400082F0 mrc SCTLR ; bic #1 ; mcr SCTLR               DIRECT
  -> 0x40008300..0x40008368 14 x (ldr field ; mcr CP15)       DIRECT
  -> dsb ; isb ; r0=1 ; r1=r4 ; 0x4000837C bx r5              INDIRECT TARGET RESOLVED (entry field)

primary/app-side fastboot stage (why a blob exists; code itself excludes only MPIDR[1:0]==1)
  0x40003200  fastboot stage
    -> 0x400032B4 bl 0x40007760 (G)                           DIRECT
  G 0x40007760
    -> 0x40007770 bl 0x40007264 (F)                           DIRECT
  F 0x40007264
    -> device header read at sl+0x20000 (magic 0x1F)         UNKNOWN (indirect method)
    -> device blob   read at sl+0x40000                      UNKNOWN
       (sl = [0x40E48C24] + [0x40E48C20])
    -> 0x400073C4 bl 0x40007D80                               DIRECT
  release 0x40007D80
    -> 0x40007D84 bl 0x400078E8 (loader)                      DIRECT
    -> 0x400078E8: 0x40007978 r6=0x40E48C60 ; 0x40007998 len=0xF4
       0x400079A0 bl 0x40008B8C (memcpy)                      DIRECT / DATA FLOW
    -> 0x40007DC4 str 0x40000000,[0x100002F4]  (release/reset MMIO)  DIRECT
    -> 0x40007DF0 str 0x20B,[mailbox] ; poll until 0x30B      DIRECT
  (execution then continues on the released core at reset -> AMP dispatcher -> restore A)
```

**Entry-edge census (whole APP slice, raw A32 decode; `t054_reach`):**

| Target | Direct `B/BL/BLX(imm)` callers | Literal word (4-aligned) | MOVW/MOVT pair |
|---|---|---|---|
| `0x40007E58` restore A | **one**: `BL 0x400014E0` | 0 | 0 |
| `0x4000826C` restore B | **one**: `BL 0x400014FC` | 0 | 0 |
| `0x4000148C` AMP dispatcher | **none** (entered via the `[0x40000060]` hook `bxne r0`) | 2: `0x40000060`, `0x4030129C` | 0 |
| `0x40007D80` release | one: `BL 0x400073C4` | 0 | 0 |
| `0x400078E8` loader | one: `BL 0x40007D84` | 0 | 0 |
| `0x40007264` F | one: `BL 0x40007770` | 0 | 0 |
| `0x40007760` G | one: `BL 0x400032B4` | 0 | 0 |
| `0x40003200` fastboot stage | two `B`: `0x400080D4`, `0x40008414` | 0 | 0 |
| `0x40002FEC` ampPMCore | four `BL`: `0x40008088`, `0x400083FC`, `0x40008420`, `0x400084A8` | 0 | 0 |

`0x4030129C` is a literal-pool word (not an instruction) holding `0x4000148C`, adjacent to a
`0x3F004000` pool word in the `ipc_power`/CPU1-release region identified in item 18; it is a
**data-flow** edge (CPU0 tells the secondary core where to start), not a branch. The `MMIO`
write at `0x100002F4 = 0x40000000` in the release initiator is a hardware release mechanism whose effect
is outside the slice — **UNKNOWN** as an execution link.

Blind spots for §2: computed/indirect `blx`, function-pointer tables with values formed at runtime,
`MOVW/MOVT` pairs separated by more than two instructions, instruction modes other than A32, and callers
outside the slices. A "not found" here is a bounded negative.

---

## 3. Register-source table (deliverable ii)

Structure A base `0x40E48C60` (entry at `+0x10`). Every load is `ldr r3,[r3,#off]` with the base re-loaded
from the pool at `0x40007FA8`; the `mcr` immediately follows. Value class is **runtime-saved** for all
rows (the structure is a device-loaded blob, §4).

| CP15 write (VA) | Raw word | opc1,L | CRn | CRm | opc2 | Struct field | ARM name (A-profile) | Value class |
|---|---|---|---|---|---|---|---|---|
| `0x40007ED4` | `EE023F10` | 0,0 | 2 | 0 | 0 | `+0xC4` | TTBR0 | runtime-saved |
| `0x40007EE0` | `EE023F30` | 0,0 | 2 | 0 | 1 | `+0xC8` | TTBR1 | runtime-saved |
| `0x40007EEC` | `EE023F50` | 0,0 | 2 | 0 | 2 | `+0xCC` | TTBCR | runtime-saved |
| `0x40007EF8` | `EE033F10` | 0,0 | 3 | 0 | 0 | `+0xD0` | DACR | runtime-saved |
| `0x40007F04` | `EE053F10` | 0,0 | 5 | 0 | 0 | `+0xD4` | DFSR | runtime-saved |
| `0x40007F10` | `EE063F10` | 0,0 | 6 | 0 | 0 | `+0xD8` | **DFAR** (not MPU) | runtime-saved |
| `0x40007F1C` | `EE053F30` | 0,0 | 5 | 0 | 1 | `+0xDC` | IFSR | runtime-saved |
| `0x40007F28` | `EE063F50` | 0,0 | 6 | 0 | 2 | `+0xE0` | **IFAR** (not MPU) | runtime-saved |
| `0x40007F34` | `EE0A3F12` | 0,0 | 10 | 2 | 0 | `+0xE4` | **PRRR** | runtime-saved |
| `0x40007F40` | `EE0A3F32` | 0,0 | 10 | 2 | 1 | `+0xE8` | **NMRR** | runtime-saved |
| `0x40007F4C` | `EE8F3F10` | **4**,0 | 15 | 0 | 0 | `+0xEC` | CBAR | runtime-saved |
| `0x40007F58` | `EE0D3F30` | 0,0 | 13 | 0 | 1 | `+0xF0` | CONTEXTIDR | runtime-saved |
| `0x40007F64` | `EE013F30` | 0,0 | 1 | 0 | 1 | `+0xC0` | ACTLR | runtime-saved |
| `0x40007F70` | `EE013F10` | 0,0 | 1 | 0 | 0 | `+0xBC` | SCTLR | runtime-saved |

Also, **not** a restore field: `0x40007EC8 EE013F10` (`mcr p15,0,r3,c1,c0,0`) writes `SCTLR & ~1`
(MMU off) with `r3` derived from the *current* SCTLR at `0x40007EC0` — a state transition, not a
struct value.

Structure B base `0x5FC04100` (entry at `+0x00`; same layout shifted by `-0x10`):

| CP15 write (VA) | Raw word | CRn/CRm/opc2 | Struct field | name |
|---|---|---|---|---|
| `0x40008300` | `EE023F10` | 2/0/0 | `+0xB4` | TTBR0 |
| `0x40008308` | `EE023F30` | 2/0/1 | `+0xB8` | TTBR1 |
| `0x40008310` | `EE023F50` | 2/0/2 | `+0xBC` | TTBCR |
| `0x40008318` | `EE033F10` | 3/0/0 | `+0xC0` | DACR |
| `0x40008320` | `EE053F10` | 5/0/0 | `+0xC4` | DFSR |
| `0x40008328` | `EE063F10` | 6/0/0 | `+0xC8` | DFAR |
| `0x40008330` | `EE053F30` | 5/0/1 | `+0xCC` | IFSR |
| `0x40008338` | `EE063F50` | 6/0/2 | `+0xD0` | IFAR |
| `0x40008340` | `EE0A3F12` | 10/2/0 | `+0xD4` | PRRR |
| `0x40008348` | `EE0A3F32` | 10/2/1 | `+0xD8` | NMRR |
| `0x40008350` | `EE8F3F10` | 15/0/0 opc1=4 | `+0xDC` | CBAR |
| `0x40008358` | `EE0D3F30` | 13/0/1 | `+0xE0` | CONTEXTIDR |
| `0x40008360` | `EE013F30` | 1/0/1 | `+0xB0` | ACTLR |
| `0x40008368` | `EE013F10` | 1/0/0 | `+0xAC` | SCTLR |

**Why c6 is not MPU (C1 core):** on the A profile, `p15,0,Rt,c6,c0,0` is DFAR and
`p15,0,Rt,c6,c0,2` is IFAR. MPU-style programming (R profile/PMSA) uses `c6` with `CRm != 0`; the two
slices contain **zero** `c6` writes with `CRm != 0` (precise field decode over every 4-byte word). The
routine also writes PRRR/NMRR, which are VMSA (A-profile) registers, and CBAR (`opc1=4,c15,c0,0`,
Cortex-A7/A15), so the A-profile identification is internally coherent. The seed's "MPU regions
(e.g. `0x40007F10`)" is a **field-level misidentification** and is rejected.

---

## 4. Saved-structure origin trace (deliverable iii)

```
0x40E48C60  (BSS, f=0xE48C60 > slice end 0xE38400: NOT in the supplied file)
   ^ 0xF4-byte memcpy
   |   0x40007998  mov r2,#0xF4
   |   0x4000799C  mov r0,r6        ; 0x40007978 ldr r6,=[0x40007D48]=0x40E48C60
   |   0x40007994  mov r1,r7        ; r7 = malloc(0x200) staging buffer
   |   0x400079A0  bl 0x40008B8C    ; memcpy(dst=0x40E48C60, src=r7, len=0xF4)
   |   0x40007984  mov r1,#0x200 ; 0x40007988 mov r2,sl ; 0x4000798C mov r0,r7
   |   0x40007990  blx r3            ; r3 = [0x40021AF0] (device read method)
   |
   +-- staged 0x200-byte block at sl+0x40000   (sl = [0x40E48C24] + [0x40E48C20])
   +-- staged 0x200-byte header at sl+0x20000, first u32 must equal 0x1F
       (0x40007964 cmp r3,#0x1f)                    UNKNOWN device/format
```

* The blob address and the device method are **runtime**: `[0x40E48C20]/[0x40E48C24]` (BSS) and the
  method returned by `0x40021AF0`. Their values are not in the slice.
* Only offsets `+0x00..+0xF3` are copied. `+0xF4` is a **separate** field (a `malloc` pointer stored at
  `0x40007AC4`), outside the 0xF4-byte blob.
* Observed strings in the enclosing loader (DETECTED, not proof of use): `"xopen failed:%d\n"`,
  `"lzo: header error - this file is not compressed by lzopack\n"`, `"%s root=/dev/mtdblock1
  rootfstype=squashfs mtdparts=icattech-nand:..."`, `"%s fastboot_create=1 fastbootmem=0x%x"`,
  `"fastBoot"`, `"fastBootPrepare"`, `"[CPU1]wait cpu0 wakeup cpu1 to fastboot ...\n"`,
  `"[CPU1]cpu0 wakeup cpu1 to fastboot ...\n"`, `"[CPU1]disable mmu\n"`, `"[error]bad PC %s %d\n"`.
  These establish the **subsystem identity** (CPU1 fastboot/Linux), not the blob's provenance.
* The sibling structure at `0x5FC04100` (`= mailbox + 0x100`, mailbox `0x5FC04000`) has **no in-slice
  writer**; its producer is outside the slices (UNKNOWN).

**Consequence for A5:** the restored values are *earlier-stage inputs*, not constants and not values
sampled from the live CPU in this routine. Whether the blob was produced by a save of a live CPU, by a
build-time tool, or by the updater is **not** decided by these bytes.

---

## 5. Reachability vs the USB boot handoff (deliverable iv)

Path under test (items 32–33): `bRequest 0xFD / 0x4F7` → state 6 at `0x401E1F40` → wrapper
`0x401EB1EC` → static stub `0x401ED070` → `blx pbaseBuf`. The question is whether any restore can be
shown to run **before** that handoff and change the attributes it uses.

**5.1 Positive structure of the restore path.** The restore A/B routines are entered only from the AMP
dispatcher body, which is doubly gated on `MPIDR[1:0] != 0`:
`0x40000F40 ands r0,#3; 0x40000F44 bne 0x40000F4C` (reset hook) and `0x40001494 mrc MPIDR;
0x40001498 tst r3,#3; 0x4000149C bne 0x400014AC` (inside the routine). Even if some other path called
`0x4000148C` on a core with `MPIDR[1:0] == 0`, the body would not be entered and the two `bl` sites
would not execute. This is an instruction-level fact, independent of the reset hook.

**Cross-core corroboration (PROVISIONAL, liveness argument):** the initiator `0x40007D80` posts `0x20B`
and then loops `dsb; sev; delay` (`0x40007DFC..0x40007E08`) polling for `0x30B`; the restorer begins
with `wfe` (`0x40007E74`) and writes `0x30B` at `0x40007EAC`. A single core executing both would
deadlock (it would block in the poll loop before reaching the `wfe`/acknowledgement), so the two
necessarily run on different cores if the code runs as written. This corroborates the MPIDR gate; it is
not a substitute for it.

**5.2 Edge classes.**

| Class | Result for `0x40007E58`/`0x4000826C` |
|---|---|
| Direct `B/BL/BLX(imm)` | exactly two sites, both inside `0x4000148C` (`0x400014E0`, `0x400014FC`) |
| Literal-loaded function pointer | **none** (0 hits for either address, 4-aligned) |
| MOVW/MOVT construction | **none** (0 pairs; detector positive/negative controls pass) |
| Table-mediated dispatch | no table word found; **blind spot**: computed table dispatch |
| Runtime/computed callback | none observed; the routine itself makes an *outbound* computed `bx r4`/`bx r5` |
| Calls outside the slices | the AMP body's entrance is in-slice (reset hook / `ipc_power`); the hardware release via MMIO `0x100002F4` is outside the slices — **UNKNOWN** |

**5.3 USB dispatcher window `[0x401E1200,0x401E2100)`.** All `B/BL` targets are inside `0x401E1xxx`
except two ordinary calls (`0x4001851C`, `0x40020ECC`); **zero** targets fall in the fastboot/AMP region
`[0x40000000,0x40009000)`. Literal and MOVW/MOVT references to the restore chain: zero. However, the
window contains **68 `blx rN`** indirect calls (Capstone; a raw `0x012FFF30` mask over-counts to 81 by
including data words) and 2 `ldr pc,` forms. Those are the blind spots that prevent "impossible" from
being claimed.

**5.4 Timing / terminality.** Neither restore returns to a boot continuation:
* After `bl 0x40007E58` the 0x20B path logs and executes `b .` at `0x400014EC` (self-trap).
* After `bl 0x4000826C` the 0x208 path executes `b 0x400014C0` (re-poll).
* The routines themselves end in `bx r4` / `bx r5` to a runtime entry; the following instruction
  (`b .` at `0x40007F8C`; `mov r0,#0` at `0x40008380`) is only reachable if the *entry* returns via
  `bx lr`, which would land at the call site (`0x400014E4` / `0x40001500`), not at a boot continuation.

So the only way the restore could precede the USB handoff is as a **separate, earlier execution of the
CPU1 fastboot path**, not as a configuration step on the CPU0 path. No edge connects the two in the
slices; even if one existed, §6 explains why it would not change CPU0's attributes.

**B verdict:** **PASS** for the scoped negative "no demonstrated path from the USB state-6 dispatcher to
the restore routines"; **INCONCLUSIVE** for the universal claim "it can never run before the handoff"
because of the 68 indirect calls and out-of-slice callers.

---

## 6. Memory-attribute analysis (deliverable v)

**6.1 What the routine actually changes.**

| Register | Encoding | Effect on attributes |
|---|---|---|
| PRRR | `mcr p15,0,r3,c10,c2,0` = `EE0A3F12` | primary region remap: how `TEX[2:0]`/C/B encodings with `TRE=0` map to memory types (incl. the `TEX[2]=1` shared/normal cases) |
| NMRR | `mcr p15,0,r3,c10,c2,1` = `EE0A3F32` | normal-memory remap (inner/outer cacheability) |
| TTBR0/TTBR1/TTBCR/DACR | `c2,c0,0/1/2`, `c3,c0,0` | translation regime: which tables, which address split, and (DACR) PL0/PL1 permissions |
| SCTLR | `c1,c0,0` | MMU/caches/alignment, `TRE` (bit 28) among others |
| CBAR, CONTEXTIDR, ACTLR | `c15,c0,0` opc1=4, `c13,c0,1`, `c1,c0,1` | implementation-defined base, ASID/context, auxiliary control — not descriptor bits |
| DFAR/IFAR/DFSR/IFSR | `c6,c0,0/2`, `c5,c0,0/1` | fault state, not attributes |

**6.2 Descriptor bits vs effective attributes.** The in-image descriptors (e.g. `0x3F005415`:
64 KB large page, `XN=0`, `AP[2:0]=0b001`, `TEX=0b101`, `C=0`, `B=1`, `S=1`) are inputs. With
`SCTLR.TRE=0` and `TEX[2]=1`, the effective memory type is selected through PRRR/NMRR. The restore
routine does **not** rewrite descriptors; it rewrites the *remap registers*, the translation base and
`SCTLR` (including `TRE`, which selects whether PRRR/NMRR are consulted at all). On the core that
executes it, that can change effective attributes for the same VA/descriptor. For the CPU0 boot
handoff, none of these is touched.

**6.3 Can the installed values be established statically?** **No** (C2 = FAIL):
* Structure A: `0x40E48C60` is outside the supplied slice; its 0xF4-byte content is copied from a
  staging buffer filled by an **indirect device read** (`[0x40021AF0]`) at a runtime-derived address.
* Structure B: `0x5FC04100` is DRAM-top memory, computed from writable globals; no in-slice writer.
* No in-slice constant store to any of the fields (`+0xAC..+0xF0` in A, `+0xAC..+0xE0` in B) exists.

**6.4 Is there a boot-path-specific memory-attribute change?** **No evidence** (C4 = PASS as a scoped
negative):
* The only PRRR/NMRR writes in the APP slice are the four sites `0x40007F34/40` and `0x40008340/48`
  (precise `opc1=0, L=0, CRn=10, CRm=2` decode). Both routines execute only on a core with
  `MPIDR[1:0] != 0`.
* The UPD slice has **zero** CP15 `c10` accesses and **zero** `c6` writes (it has two `c6` *reads* of
  IFAR/DFSR at `0x4007F020` and DFAR/DFSR at `0x4007F034` in a fault-report routine).
* The CPU0 USB dispatcher window has no reference to the restore chain (§5).
* PRRR/NMRR are per-core CP15 system-control state (architectural statement); the MCRs execute on the
  core running the routine. Consequently they cannot change the primary core's resolution of the
  `0x3F000000`/`0x40000000` windows. **If one rejects the per-core premise, this consequence weakens to
  PROVISIONAL**, but the code-level separation (no writer on the CPU0 path) still stands.

**6.5 What remains a runtime/earlier-stage dependency (C5).** The blob bytes (all 14 CP15 values), the
device method and address, the two geometry globals, whether the AMP fastboot path runs at all, per-core
CP15 banking, the restored page tables, and the restored entry code. The reset values of PRRR/NMRR for
CPU0 remain **UNKNOWN**, so the effective cacheability of the boot window remains **INCONCLUSIVE**, as
T-051/T-052 concluded. This task narrows *who could change them*; it does not supply the values.

---

## 7. Exact instruction words, targets and ranges (deliverable vi)

Selected load-bearing words (all verified raw and cross-checked with Capstone; the full asserted list is
in `t054_restore.py`):

| VA | f | word | Capstone text | recomputation |
|---|---|---|---|---|
| `0x40000F3C` | `0x0F3C` | `EE100FB0` | `mrc p15,#0,r0,c0,c0,#5` | MPIDR (`CRn=0,CRm=0,opc2=5,opc1=0`) |
| `0x40000F40` | `0x0F40` | `E2100003` | `ands r0,r0,#3` | — |
| `0x40000F44` | `0x0F44` | `1A000000` | `bne 0x40000F4C` | PC `0x40000F4C`; imm24=0 |
| `0x40000F4C` | `0x0F4C` | `E59F0024` | `ldr r0,[pc,#0x24]` | slot `0x40000F4C+8+0x24 = 0x40000F78` |
| `0x40000F58` | `0x0F58` | `112FFF10` | `bxne r0` | — |
| `0x40000060` | `0x0060` | `4000148C` | (data) | hook target |
| `0x40001494` | `0x1494` | `EE103FB0` | `mrc p15,#0,r3,c0,c0,#5` | MPIDR |
| `0x4000149C` | `0x149C` | `1A000002` | `bne 0x400014AC` | PC `0x400014A4`; imm24=2 → `+8` |
| `0x400014D8` | `0x14D8` | `E1520006` | `cmp r2,r6` | — |
| `0x400014E0` | `0x14E0` | `EB001A5C` | `bl 0x40007E58` | PC `0x400014E8`; imm24=`0x1A5C`; `+0x6970` |
| `0x400014FC` | `0x14FC` | `EB001B5A` | `bl 0x4000826C` | PC `0x40001504`; imm24=`0x1B5A`; `+0x6D68` |
| `0x40007E58` | `0x7E58` | `E92D4038` | `push {r3,r4,r5,lr}` | — |
| `0x40007E5C` | `0x7E5C` | `E59F3144` | `ldr r3,[pc,#0x144]` | slot `0x40007E64+0x144 = 0x40007FA8` |
| `0x40007E60` | `0x7E60` | `E5934010` | `ldr r4,[r3,#0x10]` | entry |
| `0x40007EAC` | `0x7EAC` | `E5853000` | `str r3,[r5]` | `r3=0x30B` (`E300330B`) |
| `0x40007EC8` | `0x7EC8` | `EE013F10` | `mcr p15,#0,r3,c1,c0,#0` | MMU off |
| `0x40007F34` | `0x7F34` | `EE0A3F12` | `mcr p15,#0,r3,c10,c2,#0` | PRRR |
| `0x40007F40` | `0x7F40` | `EE0A3F32` | `mcr p15,#0,r3,c10,c2,#1` | NMRR |
| `0x40007F4C` | `0x7F4C` | `EE8F3F10` | `mcr p15,#4,r3,c15,c0,#0` | CBAR (`opc1=4`) |
| `0x40007F88` | `0x7F88` | `E12FFF14` | `bx r4` | entry |
| `0x40007F8C` | `0x7F8C` | `EAFFFFFE` | `b 0x40007F8C` | self-trap |
| `0x4000826C` | `0x826C` | `E92D4070` | `push {r4,r5,r6,lr}` | — |
| `0x40008294` | `0x8294` | `E5945000` | `ldr r5,[r4]` | entry |
| `0x400082DC` | `0x82DC` | `E3A03FC2` | `mov r3,#0x308` | — |
| `0x40008340` | `0x8340` | `EE0A3F12` | `mcr p15,#0,r3,c10,c2,#0` | PRRR |
| `0x4000837C` | `0x837C` | `E12FFF15` | `bx r5` | entry |
| `0x40007998` | `0x7998` | `E3A020F4` | `mov r2,#0xF4` | memcpy length |
| `0x400079A0` | `0x79A0` | `EB000479` | `bl 0x40008B8C` | memcpy |
| `0x40007DC4` | `0x7DC4` | `E58322F4` | `str r2,[r3,#0x2F4]` | `r3=0x10000000,r2=0x40000000` |
| `0x40007DEC` | `0x7DEC` | `E300320B` | `movw r3,#0x20B` | imm16=`0x20B` |
| `0x40007DF4` | `0x7DF4` | `E300430B` | `movw r4,#0x30B` | imm16=`0x30B` |

**Recomputed auxiliary values.**
* Mailbox `(([0x40D5DC40] + [0x40D5DC44]) << 20) + 0x40000000 + 0x4000` with in-file
  `0x40D5DC40 = 0xFC`, `0x40D5DC44 = 0x100` → `0x5FC04000`. The same globals feed the AMP loop's
  `ldm r4,{r1,r3}` at `0x400014C0` (pool `0x40001778 = 0x40D5DC40`).
* `0x400078E8` `ldr r6,[pc,#0x3C8]` at `0x40007978` → slot `0x40007980+0x3C8 = 0x40007D48` →
  `0x40E48C60`; then `memcpy(0x40E48C60, r7, 0xF4)`.
* Every end-exclusive range in §0 contains the cited last word and excludes the next byte (the scripts
  assert the last word of each table; e.g. restore A's last body word is `0x40007FA4 E8BD8038`).

---

## 8. Verdicts per scoped question (deliverable viii)

| ID | Scoped question | Verdict | Basis / residual |
|---|---|---|---|
| A1 | What context invokes `0x40007E58`? | **PASS** | only `BL 0x400014E0` inside the AMP body; body gated `MPIDR[1:0] != 0` twice; mailbox `0x20B`; the `sev`/`wfe` + `0x30B` handshake implies a different core from the initiator; `"[CPU1]disable mmu"`; `bx` entry. Processor-state nuance: `SCTLR.M` is cleared without an intervening ISB and execution continues in the same routine, so the sequence assumes the routine's VA is usable as a physical address (identity mapping) or implementation prefetch coverage — runtime/UNKNOWN. |
| A2 | What does the saved structure contain? | **PASS** | 0xF4-byte blob; entry `+0x10`; CP15 at `+0xBC..+0xF0` (A) / `+0xAC..+0xE0` (B); table §3. |
| A3 | Where does it originate? | **PASS** (bounded) / **UNKNOWN** (device) | `memcpy(0x40E48C60, staging, 0xF4)` at `0x400079A0`; staging filled by an indirect device read at a runtime address (`[0x40E48C20/24]` + `0x20000`/`0x40000`, header magic `0x1F`); sibling base `0x5FC04100` has no in-slice writer. |
| A4 | Which CP15 registers, from which fields? | **PASS** | table §3; `c6,c0,0/2` are DFAR/IFAR, not MPU. |
| A5 | Constants, runtime-saved, or earlier-stage? | **PASS** | runtime-saved/earlier-stage: all fields come from the blob; no constant stores. |
| A6 | Reset vs AMP vs USB differences? | **PASS** | reset: no PRRR/NMRR/MPU writes; AMP: PRRR/NMRR from blob; USB (CPU0): no reference. UPD: no c10, no c6 writes. |
| B | Can restore run before the USB handoff? | **PASS** (scoped negative) / **INCONCLUSIVE** (universal) | direct/literal/MOVW all bounded negatives; no ordering edge; terminal transfers; 68 indirect `blx` in the USB window are the blind spot. |
| C1 | Characterise PRRR/NMRR and MPU ops | **PASS** (with correction) | PRRR/NMRR confirmed; c6 writes are DFAR/IFAR; zero `c6` writes with `CRm != 0`; seed's MPU claim rejected. |
| C2 | Can the installed values be established statically? | **FAIL** | both structures are runtime memory; one is device-loaded; no in-slice constant writer. |
| C3 | Descriptor bits vs effective attributes | **PASS** | descriptors untouched; PRRR/NMRR + TTBR/TTBCR/DACR change how they resolve, on the executing core. |
| C4 | Any boot-path-specific attribute change established? | **PASS** (scoped negative) | none; only CPU1 fastboot writers; per-core CP15. |
| C5 | Which conclusions need runtime/earlier-stage data? | **PASS** | §6.5 list. |

---

## 9. Artifacts, controls and exit codes (deliverable ix)

| Script | Result | Exit |
|---|---|---|
| `scripts/disassembly/t054_lib.py` | hash verification, A32 branch (incl. `BLX` `H<<1`), LDR-literal, LDR-imm, MOVW/MOVT (`imm4:imm12`), CP15 field decoders, self-test | import-only |
| `scripts/disassembly/t054_restore.py` | **314/314 checks, 0 failures** — AMP gates/targets, both restore tables (words + fields + struct offsets), loader `memcpy`, release handshake, mailbox arithmetic, log strings, terminal control | **0** |
| `scripts/disassembly/t054_reach.py` | **84/84 checks, 0 failures** — whole-slice direct/literal/MOVW censuses, USB-window scan and blind-spot count, precise CP15 `c10`/`c6` census (APP+UPD), negative/positive controls | **0** |

**Controls that could have failed (and did during development, in my harness only):**
* `BLX(imm)` `H<<1`: control `0xFBFBFBFF` at `0x402A49D0` must decode to `0x401A39D6`; all cited
  `B/BL` sites are additionally re-read with Capstone.
* LDR-literal: the first implementation compared bits `[23:20]` to `0xF`; the correct predicate is
  `1001b`. Caught by the `0x40002B38 → 0x40002B50 → 0x40D5DC40` control.
* MOVW/MOVT: the first implementation used the modified-immediate `imm3:imm8` split; `MOVW/MOVT` use
  `imm4:imm12`. Caught by the `0xE3003B34 → 0xB34` control.
* Release `movw #0x20B`: expectation typo (`0xE300330B` vs actual `0xE300320B`) — fixed from the bytes.
* **Negative controls:** `0xE1A00000` (MOV) is not a branch and not CP15; a MOVW without MOVT forms no
  target; the ASCII word `0x2E66695F` at UPD `f=0x94FD8` (`usb_app_if.c` context) is not a CP15 access;
  raw whole-slice `c10`/`c6` scans are shown to be contaminated by data (59 `c10` raw hits vs 4 real
  sites; 30 `c6` MCR raw hits vs 4 real sites), so only field-exact assertions are used.
* **Positive controls:** the literal scanner finds the real `0x4000148C` references at `[0x40000060]`
  and `0x4030129C`; a synthetic `movw/movt` pair decodes to `0x40007E58`.

**Corrections to the seed / prior report (consequence-bearing):**
1. T-052's "APP slice programs `c6` elsewhere (register-restore routine)" is factually right that the
   routine writes `c6`, but the implication that this is MPU programming is **wrong**: `c6,c0,0` and
   `c6,c0,2` are DFAR/IFAR. There is still **no MPU programming evidence** anywhere in either slice.
2. "dozens more" `c6` writes in `0x40007E58..`: the two routines contain exactly **four** `c6` writes
   (two each); the larger counts come from raw scans over data.
3. The restore routine's role (T-052 §6 suggested tracing it) is now established as **CPU1 fastboot**,
   not an undifferentiated "register restore"; strings and the mailbox protocol decide it.

---

## 10. Proposed shared-findings text (for the lead; not applied here)

> **T-054 — CPU1 fastboot register restore and memory attributes.** The APP slice contains a
> **CPU1-side fastboot resume path**. Its restore routines `0x40007E58` (structure base `0x40E48C60`)
> and `0x4000826C` (base `0x5FC04100` = DRAM-top mailbox `0x5FC04000` + `0x100`) are reached **only**
> by `BL 0x400014E0` / `BL 0x400014FC` inside the AMP dispatcher `0x4000148C`, whose body is gated on
> `MPIDR[1:0] != 0` (`0x40001498/9C`) and on mailbox commands `0x20B`/`0x208`. Restore A logs
> `"[CPU1]disable mmu"`, writes `0x30B` to the mailbox, clears `SCTLR.M`, restores TTBR0/TTBR1/TTBCR/
> DACR/DFSR/DFAR/IFSR/IFAR/**PRRR**/**NMRR**/CBAR/CONTEXTIDR/ACTLR/SCTLR from named fields of a
> **0xF4-byte blob**, and `bx`es to `[blob+0x10]`. The blob at `0x40E48C60` is filled by
> `memcpy(0x40E48C60, staging, 0xF4)` in `0x400078E8`, from a 0x200-byte block read through an
> indirect device method at a runtime address derived from `[0x40E48C20/24]` (a 0x200-byte header at
> `+0x20000` must begin with `0x1F`). The release initiator `0x40007D80` is reached only via
> `0x400073C4` ← `0x40007264` ← `0x40007760` ← `0x400032B4` in the primary/app-side fastboot stage, writes
> `0x40000000` to MMIO `0x100002F4`, posts `0x20B`, and waits for `0x30B`. **No direct, literal,
> MOVW/MOVT or table edge connects this chain to the USB state-6 dispatcher `0x401E1F40`; the USB
> window has zero branch targets in the fastboot/AMP region (68 `blx rN` indirect calls are the blind
> spot).** The `c6` writes in both restore routines are `c6,c0,0`/`c6,c0,2` = **DFAR/IFAR, not MPU**;
> the slice has zero `c6` writes with `CRm != 0`. PRRR/NMRR are written from the runtime blob, whose
> values (and the blob's producer) are **UNKNOWN**; the UPD slice has zero CP15 `c10` accesses and zero
> `c6` writes. **The CPU0 boot-path PRRR/NMRR therefore remain the reset values (UNKNOWN), and
> cacheability of the `0x3F000000` boot window remains INCONCLUSIVE.** This is a separate execution
> context (Aff0 non-zero); it establishes no boot-path-specific memory-attribute change and nothing
> about RAM-only execution or cold recovery.

**Do not promote:** "the restore routine sets the boot path's attributes"; "PRRR/NMRR values are
known"; "the blob is a trusted/live CPU save"; "the AMP fastboot path runs on the camera"; "the
`0x100002F4` write proves the secondary core executed"; "cacheable/executable Normal memory".

---

## 11. Runtime dependencies (deliverable vii)

1. Blob bytes at `0x40E48C60` (all 14 CP15 fields) and at `0x5FC04100`.
2. The indirect device method returned by `0x40021AF0` and the address derived from
   `[0x40E48C20] + [0x40E48C24] + {0x20000, 0x40000}`.
3. The two DRAM-geometry globals `[0x40D5DC40]`/`[0x40D5DC44]` (in-file `0xFC`/`0x100`, writable at
   `0x40002B54`/`0x40002B84`) that set the mailbox base.
4. Whether the AMP/fastboot path executes at all (core count, affinity, mailbox traffic, the
   `ipc_power` command).
5. Per-core CP15 banking (PRRR/NMRR/TTBR/TTBCR/DACR/SCTLR are per-processor; architectural).
6. The restored translation tables and the restored entry code.
7. The processor-state assumption after `SCTLR.M` is cleared (identity/VA=PA or prefetch coverage).
8. `BKPT`/fault routing is not involved here, but the reset values of PRRR/NMRR for CPU0 remain
   **UNKNOWN**.

---

## 12. One conclusion and the next static question

**Conclusion:** the restore machinery is a **CPU1 fastboot context restore**: it installs PRRR/NMRR and
the full MMU context from a runtime, device-loaded 0xF4-byte blob and jumps to that blob's entry. It is
gated on `MPIDR[1:0] != 0`, has exactly two entry edges (both inside `0x4000148C`), and has no
demonstrated connection to the CPU0 USB state-6 dispatcher. It therefore does **not** change — and is not
shown to precede — the memory attributes used by the boot handoff; the boot-path PRRR/NMRR and the
cacheability of `0x3F000000` remain **UNKNOWN/INCONCLUSIVE**.

**Does any further static question remain on this topic?** Only one, and it is narrow: **the producer and
format of the 0xF4-byte fastboot blob** (what writes `[0x40E48C20/24]`-relative offsets `+0x20000` and
`+0x40000`, and what the `0x1F` header denotes). That is a storage/earlier-stage question outside these
two slices and outside T-054's approved scope; it does not affect the memory-attribute verdict. If the
lead wants a static follow-up, the bounded form is: "find the writer/reader-method registration of
`0x40021AF0` and the initialization of `[0x40E48C20]/[0x40E48C24]` in the APP slice." Everything else
here is closed by the two entry-edge censuses and the field-exact CP15 tables.

---

## 13. Blind spots and alternative interpretations

| Alternative | Assessment |
|---|---|
| `0x40007E58` is a general CPU0 context switch | **Refuted**: sole entry edges are inside the AMP body; the body re-checks `MPIDR[1:0] != 0`; logs say `[CPU1]`. |
| The `c6` writes are MPU programming | **Refuted** field-for-field: `c6,c0,0/2` = DFAR/IFAR; zero `c6` writes with `CRm != 0`. |
| PRRR/NMRR are global, not per-core | Architectural premise (per-processor CP15 system control). If rejected, C4 weakens to PROVISIONAL; the "no writer on the CPU0 path" fact is unaffected. |
| The restore can run before the USB handoff and return | **Refuted** as a return-to-boot step: `bx r4`/`bx r5` are terminal for the routine; the post-call paths self-trap or re-poll. A *separate earlier* CPU1 execution is not excluded, but it changes only CPU1. |
| The blob is a live CPU save | **Not established**: the routine only *reads* it; its writer is outside the slice. It could be produced by a save, a build tool, or a loader. |
| The `0x100002F4` write proves the secondary core executed | **Refuted as inference**: it is a store; the hardware effect and the core's actual execution are outside the slices (UNKNOWN). |
| A not-found caller means "never called" | **Rejected**: 68 `blx rN` in the USB window, out-of-slice callers and computed tables are explicit blind spots; negatives are scoped to the specified scans. |

**Blind spots:** indirect/computed branches and function-pointer tables with runtime-formed values;
`MOVW/MOVT` pairs separated by more than two instructions; instruction modes other than A32; callers
outside the two slices; runtime-written page tables; the device method and blob provenance; whether the
camera executes the AMP path; per-core architecture details beyond the stated A-profile premise.
