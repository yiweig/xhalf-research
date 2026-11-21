# T-134 — ThreadX mailbox views `0x3F00x000` and Linux views `0xF100x000`: same physical block?

**Task:** T-134 (disassembly-analyst). **Question (falsifiable):** do the ThreadX virtual views
`0x3F001000`/`0x3F002000` (receive/reply mailboxes, Finding F58) and the Linux virtual views
`0xF1001000`/`0xF1002000` (Finding F57) map to the **same physical hardware block**?

**Charter.** Operates under the owner-approved **narrow T-056 exception #2** (2026-11-20) for exactly
this question. The T-056 STOP otherwise stands: no untargeted APP or UPD disassembly, the UPD slice
was **not** touched, and nothing here investigates host reachability (L1/L2), completion on hardware
(L8), persistence/storage (L9) or execution (L10).

**Status:** investigative. **Pending independent validation (T-135).** Nothing is promoted; canonical
grades are the lead's.

**Result in one paragraph — PASS-alias.** Both artifacts contain their core's translation data and
both resolve the mailbox views to **physical address `0x3F002000`** (and `0x3F001000`, `0x3F000000`,
`0x3F003000`). The ThreadX APP sets `TTBR0 = 0x3F00404A`, `TTBCR = 0x21`, `DACR = 1`,
`SCTLR = 0x20C5187D` (MMU on) and its in-image page-table builder installs, for VA
`0x3F000000..0x3F00FFFF`, a **64 KB large-page descriptor `0x3F005415` whose base field is
`0x3F000000`** — i.e. an identity mapping. The Linux 2.00 Image's machine `map_io` handler
`spca6500_map_io` calls `iotable_init(spca6500_internal_map, 2)`, and `spca6500_internal_map[1]` is
`{virtual 0xF1000000, pfn 0x0003F000, length 0x00010000, type 0x0A}` — i.e. VA
`0xF1000000..0xF100FFFF` = **PA `0x3F000000..0x3F00FFFF`**. The two windows therefore cover the same
64 KB physical block and the four mailbox views coincide **exactly**, which retires T-132's L7.5.
The independent GIC data point is *explained* by the same table: `map_desc[0]` maps
`0xF0000000 -> PA 0x10000000`, so Linux's `GICD_SGIR` at `0xF0401F00` is ThreadX's `0x10401F00`
(δ = `0xE0000000`). One inherited residual remains and is named (T134-C11): the *runtime* content of
ThreadX's first-level table on silicon where the in-image builder is skipped — that is T-051's
pre-existing open item, not a new one, and it is not specific to the mailbox.

---

## 0. Provenance, tools, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT` (immutable; not modified) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, original `[0x8FE3D20,0x9E1C120)`, 14,910,464 B (`0xE38400`) |
| APP SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed**, matches the pin) |
| zImage slice | `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, 2,084,976 B, SHA-256 `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` (**recomputed**) |
| Decompressed Image | gzip at slice `0x3193`; 3,486,368 B, SHA-256 `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` (**recomputed**) |
| Imagery | decompressed only into the pre-approved temp dir `…/T/opencode/zimage-alias-t134/`; **not committed** |
| Function index | `research/tooling/firmware-2.00-app-index.json` SHA-256 `323f6ed0…b322a5` (not needed: every APP site here is reached from the reset path, not from the index) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash-pinned slice, A32 `branch_target`, LDR-literal census); Capstone 5.0.7 **interactive exploration only** — no verdict depends on it; own Thumb-2 branch / PC-literal / ThumbExpandImm decoders inside the task script |
| REA | not used: `GHIDRA_INSTALL_DIR` is unset and the target is a headerless slice; no REA evidence ID is relied on |

**Address models.** APP: `VA = 0x40000000 + slice_offset` (PROVISIONAL-strong repository convention,
physical load address separate). Image: `VA = 0x90008000 + file_offset` (T-130 §1.3, validated by
T-131; re-corroborated here by `create_mapping`'s own `PAGE_OFFSET = 0x90000000` constant). Every range
is **end-exclusive** `[start, end)`. Original container offset for APP = `0x8FE3D20 + slice_offset`.

**Reproduction.**

```sh
python3 scripts/disassembly/t134_alias.py        # 111 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t134_alias.py -v     # per-assertion listing
```

The script re-hashes both inputs, decompresses and re-hashes the Image, fails closed with exit 2 on
any mismatch, exits 1 on any FAIL, and writes nothing.

---

## 1. Claim table

| ID | Claim | Verdict | Evidence |
|---|---|---|---|
| **T134-C1** | Both inputs are the hash-pinned 2.00 artifacts; the APP is A32/LE with an MMU-init reset path and the Image is Thumb-2 Linux 3.18.11 with `PAGE_OFFSET = 0x90000000` | **PASS** | §0, §2.1, script C1 |
| **T134-C2** | ThreadX runs with the MMU **on**: `TTBR0 = 0x3F00404A` (table `0x3F004000`), `TTBCR = 0x21` (N=1, PD1=1), `DACR = 1`, `SCTLR = 0x20C5187D`; no other TTBR0/TTBCR writer exists on the CPU0 path in the slice | **PASS** | §3.1 |
| **T134-C3** | The in-image builder installs, for VA `0x3F000000..0x3F00FFFF`, a second-level **64 KB large-page** descriptor `0x3F005415` with base bits `[31:16] = 0x3F00` ⇒ **VA `0x3F002000` → PA `0x3F002000`** (identity) | **PASS** | §3.2, §3.3 |
| **T134-C4** | That descriptor is the **only** encoding of first-level slot `0x3F0` in the artifact; it is installed by the reset-path builder (gated on chip-rev byte `u8[0x10000100]==0`) and by the unreferenced full-table builder `0x400012D4` | **PASS** (conditionality recorded) | §3.4 |
| **T134-C5** | Linux maps VA `0xF1000000..0xF100FFFF` → **PA `0x3F000000..0x3F00FFFF`** via `spca6500_map_io → iotable_init(spca6500_internal_map, 2)`; map_desc field order `{virtual, pfn, length, type}`, `phys = pfn << 12` | **PASS** | §4 |
| **T134-C6** | **The answer:** ThreadX `0x3F001000`/`0x3F002000` and Linux `0xF1001000`/`0xF1002000` are the **same physical blocks** (`PA 0x3F001000` / `PA 0x3F002000`), so T-132's L7.5 is resolved in favour of the alias | **PASS-alias** (one inherited residual, C11) | §5 |
| **T134-C7** | The GIC data point is explained by the same table: `map_desc[0]` `0xF0000000 -> PA 0x10000000` (16 MB, `MT_DEVICE`), δ = `0xE0000000`; `0xF0401F00 - δ = 0x10401F00`; Linux passes `gic_init_bases(0, 0x20, 0xF0401000, 0xF0402000)` | **PASS** | §6 |
| **T134-C8** | Independent kallsyms decode names the load-bearing objects without relying on shape inference: `iotable_init`, `create_mapping`, `spca6500_map_io`, `spca6500_internal_map`, `mem_types`, `gic_init_bases` | **PASS** (corroboration) | §4.4 |
| **T134-C9** | Scoped negatives: no APP reference to `0x11000000`/`0x11002000` (literal or adjacent MOVW/MOVT); no APP reference to the Linux mailbox VAs; only one `0xF1000000` map_desc in the machine-table region; the array is exactly 2 entries | **PASS (scoped)** | §7.1 |
| **T134-C10** | Decoder controls and falsifiability: the A32 BLX `H<<1` control (`0xFBFBFBFF → 0x401A39D6`), a real Thumb BL control, ThumbExpandImm controls, the level-dependent descriptor rule, and a pfn-mutation test that makes the alias assertion fail | **PASS** | §7.2 |
| **T134-C11** | **Residual:** the *runtime* content of the ThreadX first-level table when the in-image builder is skipped (chip-rev ≠ 0) is not in the artifact; it is inherited from an earlier stage | **INCONCLUSIVE** (inherited from T-051) | §7.3 |

**Explicit non-claims.** This report does not establish: that the transport executes on device; that
either core actually runs the code paths shown; host reachability; payload-buffer (`ipcAlloc`)
validity in the other core's address space; cache coherency of the shared window; storage or
execution. It also does not claim that a hardware bridge between two register blocks is *impossible*
— it shows that none is *needed*.

---

## 2. Method

* Every load-bearing fact is a **raw 32-bit word**, a **field extracted from it by an explicit mask**,
  or **integer arithmetic** on those fields. Disassembly was used to find and read code; no verdict
  rests on a mnemonic. Roles are named either by an on-image `__func__`-style string (APP) or by an
  independent kallsyms decode (Linux), and the behaviour of each named function was checked against
  its name.
* Verdicts: **PASS** (supported as stated), **FAIL** (contradicted), **INCONCLUSIVE**.
* Chain-link grades: **DIRECT** (bytes/instruction in this artifact), **DATA FLOW**, **INDIRECT-RESOLVED**, **UNKNOWN**.

### 2.1 Range ledger (end-exclusive)

| Label | VA | APP slice offset | original container |
|---|---|---|---|
| APP reset → builder → MMU enable | `[0x40000EC0,0x40000EF8)` | `[0x0EC0,0x0EF8)` | `[0x8FE4BE0,0x8FE4C18)` |
| APP conditional builder `0x400010A0` | `[0x400010A0,0x40001128)` | `[0x10A0,0x1128)` | `[0x8FE4DC0,0x8FE4E48)` |
| builder literal pool | `[0x4000112C,0x4000114C)` | `[0x112C,0x114C)` | `[0x8FE4E4C,0x8FE4E6C)` |
| chip-rev gate + maintenance `0x40001180` | `[0x40001180,0x400011C8)` | `[0x1180,0x11C8)` | `[0x8FE4EA0,0x8FE4EE8)` |
| full-table builder `0x400012D4` | `[0x400012D4,0x4000138C)` | `[0x12D4,0x138C)` | `[0x8FE4FF4,0x8FE50AC)` |
| MMU enable `0x4000143C` | `[0x4000143C,0x4000147C)` | `[0x143C,0x147C)` | `[0x8FE515C,0x8FE519C)` |
| mailbox senders (T-132 §3.3) | `[0x40052A48,0x40052B90)` | `[0x52A48,0x52B90)` | `[0x9036768,0x90368B0)` |

Linux Image (`VA = 0x90008000 + file`):

| Label | VA | file offset |
|---|---|---|
| `spca6500_map_io` | `[0x9031F2F8,0x9031F304)` | `[0x3172F8,0x317304)` |
| `spca6500_internal_map` (2 entries) | `[0x9032C304,0x9032C324)` | `[0x324304,0x324324)` |
| `iotable_init` | `[0x9031E648,0x9031E6D8)` | `[0x316648,0x3166D8)` |
| `create_mapping` | `[0x9031E3BC,0x9031E60C)` | `[0x3163BC,0x31660C)` |
| `spca6500_init_irq` | `[0x9031F2D8,0x9031F2F8)` | `[0x3172D8,0x3172F8)` |
| `mem_types` (16 × 0x14) | `[0x9033C95C,0x9033C95C+0x140)` | `[0x33495C,0x334A9C)` |
| kallsyms: addresses / names / markers / tokens / index | `0x9032AD40`… | `0x232D40`, `0x251B60`, `0x2A9CB0`, `0x2A9EA0`, `0x2AA230` |

Function extents in the Image are kallsyms next-symbol bounds (heuristic but tight for these small
functions); the APP extents were decoded here.

---

## 3. (a) ThreadX VA→PA

### 3.1 MMU state on the CPU0 path — **PASS**

Reset entry (the only place TTBR0/TTBCR are programmed for CPU0):

```
40000EC0  EE101FB0  mrc  p15,0,r1,c0,c0,5      ; MPIDR (not MIDR: c0,c0,0 would be MIDR)
40000EC4  E300D000  movw sp,#0
40000EC8  E343DF01  movt sp,#0x3F01            ; sp = 0x3F010000 - (MPIDR&3)<<11
...
40000EF0  EB0000A2  bl   0x40001180            ; page-table builder path (conditional)
40000EF4  EB000160  bl   0x4000147C            ; MMU enable, r0 = 1
...
40000F3C  EE100FB0  mrc  p15,0,r0,c0,c0,5      ; second MPIDR read
40000F40  E2100003  ands r0,r0,#3
40000F44  1A000000  bne  0x40000F4C            ; Aff0 != 0 -> AMP dispatcher (CPU1/Linux path)
40000F48  EA00000B  b    0x40000F7C            ; Aff0 == 0 -> ThreadX application path
```

MMU enable body (`0x4000143C`, entered with `r0 = 1` from `0x4000147C`):

| Site | Word | Effect |
|---|---|---|
| `0x4000143C` | `E3063040` + `EE013F30` | `mcr p15,0,r3,c1,c0,1` = ACTLR `0x6040` |
| `0x40001448/4C` | `E59F3024` / `EE023F10` | `r3 = [0x40001474] = 0x3F00404A`; **TTBR0** |
| `0x40001450/54` | `E3800020` / `EE020F50` | `r0 |= 0x20`; **TTBCR = 0x21** |
| `0x4000145C` | `EE033F10` | **DACR = 1** (client, all domains) |
| `0x40001464/68` | `E59F300C` / `EE013F10` | `r3 = [0x40001478] = 0x20C5187D`; **SCTLR** |

Consequences that matter here:

* `TTBR0 = 0x3F00404A` → base (bits[31:7]) **`0x3F004000`**; that address is inside the very window
  this report is about, i.e. the page table maps itself.
* `TTBCR = 0x21` → `N = 1` (TTBR0 covers `VA 0x00000000..0x7FFFFFFF`, `PD1 = 1`). `VA 0x3F002000` is
  below `0x80000000`, so it is translated through **TTBR0** and cannot be redirected by TTBR1.
  (The second veneer `0x40001484` uses `r0 = 2` → `TTBCR = 0x22`: same `N = 1`, so the conclusion is
  insensitive to which veneer is taken.)
* `SCTLR.M = 1` → the MMU is **enabled** at this point; later code executes under these tables.

**Write census (scoped):** the slice contains exactly five `MCR c2,c0,0` (TTBR0) words —
`0x400012E8` (the full-table builder, unreferenced in-slice), `0x4000144C` (this reset path),
`0x40007ED4` and `0x40008300` (the two **CPU1** context restores that install TTBR0/TTBR1/PRRR/NMRR
from a runtime device-loaded blob, T-054/F38 — reachable only when `MPIDR&3 != 0`), and `0x40E37C44`
(a data cell). Nothing on the CPU0 path re-programs TTBR0 after the reset sequence.

**Honest-caveat check (the charter asked):** the F38 blob-fed MMU configuration is real, but it is
the **CPU1** restore (`0x40007E58`/`0x4000826C`), entered from the AMP dispatcher only after the
Aff0≠0 gate and after the mailbox word `0x20B`. It does not touch CPU0's TTBR0, and the ThreadX
application runs on CPU0 (T-018; T-130 §4.5). It is therefore **not** a source of the table used by
the ThreadX mailbox code. What remains shared with it is only T-051's general point that the *contents*
of the `0x3F004000` table for VAs other than 0 and `0x3F000000` are established before the image runs
(see T134-C11).

### 3.2 The builder and the descriptor — **PASS**

`0x400010A0` (reached from `0x40001180`, chip-rev gated, and from the full builder `0x400012D4`):

```
400010A0  E3A03000  mov  r3,#0
400010A4  E3051615  movw r1,#0x5615             ; leaf word for VA 0x00000000 -> PA 0
 loop A   0x3F006000..0x3F00603C := 0x00005615  (16 words)
          0x3F006040..0x3F0063FC := 0
400010D8  ldr r3,=[0x40001134]=0x3F004000      ; first-level table
400010DC  ldr r2,=[0x40001138]=0x3F006001
400010E4  E5832000  str r2,[r3]                 ; L1[0x000] = coarse table 0x3F006000
 loop C   0x3F006400..0x3F00643C := 0x3F005415  (16 words; r1 = [0x4000113C])
          0x3F006440..0x3F0067FC := 0
4000111C  ldr r2,=[0x40001148]=0x3F006401
40001124  E5832FC0  str r2,[r3,#0xFC0]          ; L1[0x3F0] = coarse table 0x3F006400
```

Descriptor decode (own bit-level decode):

| Word | Level | Type | Base | Notes |
|---|---|---|---|---|
| `0x3F006001` | 1st | coarse table | `0x3F006000` | bits[1:0]=01 **at level 1** |
| `0x3F006401` | 1st | coarse table | `0x3F006400` | bits[1:0]=01 **at level 1** |
| `0x00005615` | 2nd | **64 KB large page** | `0x00000000` | bits[1:0]=01 at level 2 |
| `0x3F005415` | 2nd | **64 KB large page** | **`0x3F000000`** | bits[1:0]=01, base bits[31:16]=`0x3F00` |

The 16 identical level-2 words are the standard 64 KB large-page replication (one group = 16 entries
= 64 KB); only entries 0..15 of the 256-entry table are written, which is why the mapping is exactly
`[0x3F000000,0x3F010000)` and `VA 0x3F010000` (entry 16) faults. Attribute bits are not re-derived
here; the validated decode in T-051 §4.2 reads this same word as `XN=0, AP=0b001, TEX=0b101, C=0,
B=1, S=1`.

### 3.3 VA→PA arithmetic for the mailbox views — **PASS**

```
VA 0x3F002000
  first-level index   = 0x3F002000 >> 20            = 0x3F0        -> table 0x3F004000 + 4*0x3F0 = 0x3F004FC0
  L1[0x3F0]           = 0x3F006401                                 -> coarse table at 0x3F006400
  second-level index  = (0x3F002000 >> 12) & 0xFF   = 0x002        -> 0x3F006400 + 4*2 = 0x3F006408
  leaf                = 0x3F005415  (large page, group 0, base bits[31:16] = 0x3F00)
  PA                  = 0x3F000000 | (0x3F002000 & 0xFFFF) = 0x3F002000
```

The same arithmetic gives `VA 0x3F001000 → PA 0x3F001000` (L2 index 1) and
`VA 0x3F000000/0x3F003000 → PA 0x3F000000/0x3F003000`. Boundary control: `VA 0x3F010000` is L2
entry 16, cleared by the zero loop.

### 3.4 Provenance and conditionality of the descriptor — **PASS (with a recorded residual)**

* The only occurrence of the word `0x3F005415` in the 14.9 MB slice is the builder's pool slot
  `0x4000113C`. **No other descriptor for L1[0x3F0] exists in the artifact** — no alternative mapping
  (e.g. to PA `0x11000000` or PA 0) is encoded anywhere.
* The builder is reachable: `0x40000EF0 → 0x40001180 → 0x400010A0`, gated on
  `u8[0x10000100] == 0` (`0x40001184/88/8C/90`); the full builder `0x400012D4` calls the same
  function at `0x400012EC` and is unreferenced in-slice (T-051 §4.2).
* The window must be mapped for the image to run at all: SP `0x3F010000`, banked stacks
  `0x3F00F000..0x3F010000`, page table `0x3F004000`, boot handoff `0x3F00D000`, staging
  `0x3F000000..0x3F004000` all sit inside it.

So the artifact's *only* statement about this window is identity, written by both of its builders.
What it cannot show from bytes alone is the **runtime table content on silicon where the chip-rev gate
skips the builder** — that is T134-C11 (INCONCLUSIVE), inherited unchanged from T-051.

---

## 4. (b) Linux VA→PA (bounded: the mailbox physical base only)

### 4.1 The table — `spca6500_internal_map` (2 × 16 B at `0x9032C304`)

| idx | virtual | pfn | ⇒ PA | length | type |
|---:|---:|---:|---:|---:|---:|
| 0 | `0xF0000000` | `0x00010000` | `0x10000000` | `0x01000000` (16 MB) | `0` (`MT_DEVICE`) |
| **1** | **`0xF1000000`** | **`0x0003F000`** | **`0x3F000000`** | **`0x00010000` (64 KB)** | `0x0A` |

Raw words at `0x9032C304`: `F0000000 00010000 01000000 00000000 F1000000 0003F000 00010000 0000000A`.
The next symbol (`main_extable_sort_needed`, `0x9032C324`) begins immediately after, so the array is
exactly 32 bytes — matching the `nr = 2` argument below.

### 4.2 The caller — `spca6500_map_io` (`0x9031F2F8`)

```
9031F2F8  4801      ldr  r0,[pc,#4]        ; r0 = [0x9031F300] = 0x9032C304
9031F2FA  2102      movs r1,#2             ; nr = 2
9031F2FC  F7FF B9A4 b.w  0x9031E648        ; tail call -> iotable_init
9031F300  9032C304  (literal)
```

* The branch's `S/imm10/J1/J2/imm11` fields resolve to `0x9031E648` (= `iotable_init`, §4.4) under both
  the B.W and BL field sets. Observation, not load-bearing: halfword-2's opcode nibble is `0b10`
  (B.W) with bit 12 = 1, which is non-canonical for the T4 form; the offset fields are unaffected and
  the next symbol starts at `0x9031F304`, so the sequence is a tail call with its literal pool
  immediately after it. Recorded so a validator can re-check the encoding rather than inherit a
  mnemonic.

### 4.3 Field order and `phys = pfn << 12` — `iotable_init` / `create_mapping`

`iotable_init` (`0x9031E648`) matches Linux 3.18's `iotable_init` field by field: it allocates
`nr × 0x28` bytes of static_vm (`0x9031E65C/5E`), then per entry

* `0x9031E670` `bl 0x9031E3BC` — `create_mapping(md)` once per entry;
* `0x9031E674` `ldr r3,[r5,#-0x10]` = `md->virtual`; `0x9031E68E..6A0` `PAGE_ALIGN(length + (va & 0xFFF))`;
* `0x9031E6A2` `LDR r3,[r5,#-0x1C]` = `md->pfn`, `0x9031E6A8` `LSLS r3,r3,#0xC` → `vm->phys_addr`;
* `0x9031E6B6` `ORR.W r3,r3,#0x40000000` (`VM_ARM_STATIC_MAPPING`) + `(type << 20)` — static_vm
  bookkeeping, not a second translation.

`create_mapping` (`0x9031E3BC`) confirms the `map_desc` layout by use:

| Site | Instruction | Meaning |
|---|---|---|
| `0x9031E3C4` | `ldr r3,[r0]` | `md->virtual` |
| `0x9031E3D6` | `ldr r2,[r0,#4]` | `md->pfn` |
| `0x9031E3E8` | `ldr r1,[r4,#0xC]` | `md->type` |
| `0x9031E430` | `ldr r3,[r4,#8]` | `md->length` |
| `0x9031E426/28/2A` | `ldr r5,[r4]` ; `lsl.w r6,r8,#0xC` | `phys = md->pfn << 12` |
| `0x9031E41C` | `movs r7,#0x14` | `mem_types[]` stride 20 B |
| `0x9031E420` | `ldr r2,=[0x9031E5F0]=0x9033C95C` | `mem_types` base |
| `0x9031E3DA` | `cmp.w r3,#0x8F000000` | TASK_SIZE check (ThumbExpandImm decoded) |
| `0x9031E3F0` | `cmp.w r3,#0x90000000` | PAGE_OFFSET check |

### 4.4 Names (independent corroboration, kallsyms)

The Image carries an intact kallsyms (`num_syms = 31617` at file `0x251B50`, names
`[0x251B60,0x2A9CA2)`, markers at `0x2A9CB0`, token table `0x2A9EA0`, token index `0x2AA230`,
address array `0x232D40`). Decoding it yields, at the addresses used above:

| VA | symbol | independently checked |
|---|---|---|
| `0x9031E648` | `iotable_init` | map_desc loop + static_vm build (§4.3) |
| `0x9031E3BC` | `create_mapping` | `pfn<<12`, `mem_types[type]` |
| `0x9032C304` | `spca6500_internal_map` | the 2-entry array |
| `0x9031F2F8` | `spca6500_map_io` | the `iotable_init(...,2)` caller |
| `0x9033C95C` | `mem_types` | the table indexed by `type` |
| `0x90325D0C` | `gic_init_bases` | the GIC calibration (§6) |

The address↔name alignment was *not* assumed: it was fixed by requiring the names at `0x9031E648`
and `0x9031E3BC` to match the shapes decoded first (`iotable_init`, `create_mapping`), and it then
also matched `mem_types`. kallsyms is corroboration only; every verdict above stands on the raw
bytes.

**Result (b):** Linux VA `0xF1000000..0xF100FFFF` = **PA `0x3F000000..0x3F00FFFF`** (DIRECT: static
data + code, no runtime input).

---

## 5. The alias — **PASS-alias**

| Role | ThreadX view | ThreadX PA | Linux view | Linux PA | Same? |
|---|---|---|---|---|---|
| T→L request block | `0x3F000000` | `0x3F000000` | `0xF1000000` | `0x3F000000` | **yes** |
| T→L reply block (L7.4/L7.5) | **`0x3F001000`** | `0x3F001000` | **`0xF1001000`** | `0x3F001000` | **yes** |
| L→T request block (SGI 14) | **`0x3F002000`** | `0x3F002000` | **`0xF1002000`** | `0x3F002000` | **yes** |
| L→T reply block (SGI 15) | `0x3F003000` | `0x3F003000` | `0xF1003000` | `0x3F003000` | **yes** |

Both sides map a **64 KB** block at **PA `0x3F000000`** — the same size, the same base, and the same
four 4 KB sub-blocks. T-132's L7.5 ("that block is the Linux `0xF1001000` receive window") is
therefore **DIRECT** on the Linux side and **DIRECT-if-installed** on the ThreadX side:

* what the Linux kernel does with `0xF1002000` is fixed by static data and code (no runtime input);
* what the ThreadX image does with `0x3F002000` is fixed by its own descriptor and builder, with the
  single inherited condition in T134-C11 (runtime table content on chip-rev ≠ 0).

The alternative that T-132 could not exclude — "two separate register blocks with a hardware bridge" —
is **no longer required** by any observation, because both cores' own translation data name the same
physical block. (It is not positively excluded either; nothing in these two artifacts would reveal a
bridge that also maps memory consistently.)

---

## 6. (c) Corroboration: the GIC data point and the interlock

### 6.1 The second-peripheral pattern is the same table

* ThreadX's SGI helper writes `GICD_SGIR` at `0x10401000 + 0xF00 = 0x10401F00` (27 `LDR`-literal sites
  for `0x10401000` in the APP); the APP's own full-table builder maps
  `VA 0x10400000 → PA 0x10400000` (section word `0x10410417`, base bits[31:20] = `0x104`).
* Linux's `spca6500_init_irq` (`0x9031F2D8`) loads `0xF0401000` / `0xF0402000` from its pool
  (`0x9031F2F0/F4`) and calls `gic_init_bases(0, 0x20, 0xF0401000, 0xF0402000)` (`0x9031F2E2..E6`).
* `map_desc[0]`'s translation is `0xF0000000 - 0x10000000 = 0xE0000000`, so
  `0xF0401F00 - 0xE0000000 = 0x10401F00`: **the two cores address the same physical GICD**, and the
  previously unexplained base delta is exactly the table entry.

This is more than corroboration of a base: it is a case where two independently authored tables agree
on a physical address and the hardware behaviour (SGIs work) confirms the agreement. The mailbox pair
shows the same structural agreement, which is why the identity reading of `0x3F005415` is the natural
one rather than a coincidence.

### 6.2 The stamp/check interlock

Unchanged from T-132 §3.5 and consistent with the alias: the receiver stamps magic `0x4950432D` at
`+4` of its own receive block (`0x3F002004` / `0x3F003004`) and the sender verifies it at
`0xF1002004` / `0xF1003004`. With both views at the same PA, "stamp here, check there" is a plain
shared-memory handshake rather than a dual-port register pair.

---

## 7. Scoped negatives, controls and blind spots

### 7.1 Negatives — **PASS (scoped)**

| Search | Result | Scope / blind spots |
|---|---|---|
| APP `LDR`-literal sites for `0x11000000`, `0x11002000` | **0** | literal-pool encoding only; a base computed by arithmetic, or an indirect pointer from a table, is not covered |
| APP adjacent MOVW/MOVT pairs building `0x11000000`/`0x11002000` | **0** | adjacent same-Rd pairs only (T-082 defect noted in `xhalf.py` is avoided by using `imm4:imm12`); non-adjacent pairs not covered |
| APP `LDR`-literal sites for `0xF1001000`, `0xF1002000` | **0** | re-confirms T-132 §9.2 |
| APP words equal to `0x3F005415` | **1** (`0x4000113C`) | whole slice, aligned 32-bit words |
| APP `MCR c2,c0,0` (TTBR0) writers | **5** (2 CPU1, 1 unreferenced builder, 1 reset path, 1 data) | whole slice; a *runtime-patched* instruction would not show |
| Linux `0xF1000000` words in the machine-table region | **1** (`map_desc[1].virtual`) | `[0x9032C000,0x90340000)`; a runtime-built entry would not show |
| Linux map_desc array length | 2 entries (next symbol at `+0x20`) | — |

**Scoped observation** (not used as evidence, recorded so the alternative is not re-proposed): the
same Image pre-seeds further vendor `map_desc` entries at `0x9033CD7C` / `0x9033CD8C` with virtual
`0xF1100000` / `0xF1500000` (type `0x0A`, PFNs filled at runtime from kernel command-line
parameters). A frame at PA `0x11000000` would therefore appear at **`0xF1100000`**, not at
`0xF1002000`.

### 7.2 Controls that could have failed — **PASS**

* **A32 branch decoder** (used for every APP target): `0xFBFBFBFF` at `0x402A49D0` must give
  `0x401A39D6` (BLX `H<<1`); the same word without the `H<<1` term gives `0x401A39D4` — the control
  can fail, and does when the term is dropped.
* **Thumb-2 branch decoder**: a real BL (`F7FF FEA4` at `0x9031E670`) must give `0x9031E3BC`.
* **ThumbExpandImm**: `0x04F → 0x4F`, `0x40F → 0x8F000000`, `0x410 → 0x90000000` (these constants are
  how `TASK_SIZE`/`PAGE_OFFSET` were recovered rather than assumed from the mnemonic).
* **Descriptor level-dependence**: `0x3F006401` also ends in `0b01` but is a first-level *coarse
  table*; the large-page rule is applied only to the level-2 leaf. `0x3F005416` (which would end in
  `0b10`, the 4 KB small-page form) is correctly not treated as a large page.
* **Falsifiability of the alias**: substituting `pfn = 0x11000` in `map_desc[1]` makes the C6
  equality fail (`0x11002000 ≠ 0x3F002000`). The verdict is therefore decided by the array contents,
  not by framing.

### 7.3 The residual — T134-C11 (INCONCLUSIVE)

T-051 established that the first-level table's content for VAs other than 0 and `0x3F000000` is
established before the images run, and that the only *reachable* in-slice builder runs solely on the
`u8[0x10000100] == 0` path. The same condition governs the `0x3F0` slot: on silicon where the gate
fails, the slot's runtime descriptor is inherited from an earlier stage not present in the artifact.
This report shows the image's only encoding is the identity descriptor and that the Linux BSP
independently places the block at the same PA, but it cannot observe the runtime value. **Precise
missing artifact:** the earlier-stage (ROM / first-stage loader) image that populates the table at
`0x3F004000`, or a runtime read of `L1[0x3F0]`.

Two further limits, stated so they are not mistaken for new findings: the *memory type* of the
ThreadX window (T-051 A3: `PRRR`/`NMRR` never programmed in-slice → INCONCLUSIVE) is not re-derived
here, and nothing here shows cross-core cache coherency of the 0x70-byte payloads.

---

## 8. Chain-link table (T-125 §6 / F56 / F57 / F58, L7 only)

| # | Link | Prior grade | T-134 |
|---|---|---|---|
| L7.1 | Linux `ioctl(0x8200)` carries `{channel 0xFFFF, handle 0, name}` | DIRECT | unchanged |
| L7.2 | ThreadX SGI-14 ISR receives at `0x3F002000` into `+0xF10`, posts `sem[0]` | DIRECT | unchanged |
| L7.3 | `procInquiry` resolves `"ampfs"` → index **5** | DIRECT | unchanged |
| L7.4 | Reply leaves via `0x3F001000` + SGI 13 | DIRECT | unchanged |
| **L7.5** | **That block is the Linux `0xF1001000`/SGI-13 receive window** | **PROVISIONAL** | **PASS-alias**: same PA (`0x3F001000`); Linux side DIRECT, ThreadX side DIRECT-if-installed (residual C11) |
| L7.6 | Linux returns index 5 to the caller | DIRECT | unchanged |
| L7.7 | AMPFS requests use handle 5 → `ampFsdMain` | DIRECT | unchanged |
| L7.8 | Server parses ops 10/11/12 in the `ampmount` layout | DIRECT | unchanged |
| L7.9 | Accepted write → `lseek64`/`write` (final method indirect) | DIRECT/INDIRECT | unchanged |
| L7.10 | Reply `{op, ret}` returns synchronously through the mailbox | DIRECT | unchanged |
| L7.11 | Write reaches persistent storage | UNKNOWN | unchanged (out of scope) |
| L7.12 | Any external host can reach AMPFS | UNKNOWN | unchanged (out of scope) |

**Net effect:** the last PROVISIONAL link inside the AMPFS transport endpoint is retired. The offline
chain F56 → F57 → F58 is now DIRECT end-to-end **except** for (i) the ThreadX table's runtime content
in the chip-rev≠0 case (C11, shared with all ThreadX mappings) and (ii) the non-address properties
noted in §7.3. L8/L9/L10 are untouched.

---

## 9. Corrections / refinements to earlier reports (for the lead; not applied to their files)

1. **T-132 §3.5** ("no SoC memory map or MMU translation table is in this artifact"; base delta
   "explained by nothing here"): now explained. `0x3F00x000` and `0xF100x000` are the same PA, and the
   `0xE0000000` GICD delta is `map_desc[0]`'s `0xF0000000 -> 0x10000000` translation.
2. **T-051 §2/§4.2**: the in-slice `0x3F005415` descriptor is not merely "PROVISIONAL (descriptor)";
   it is the **only** encoding of that slot, and the Linux BSP independently states the same PA. The
   descriptor row can be upgraded to "CONFIRMED (as the image's installed mapping), runtime content
   conditional" — the lead's call.
3. **T-132 §12 fallback** ("if no MMU table is in the APP slice, look at the UPD slice"): not needed
   for this question; the UPD slice was not touched.

---

## 10. Function index (new, task-scoped)

APP (roles from in-image `__func__`/behaviour; extents decoded here):

| VA | size | role | evidence | confidence | direct callers |
|---|---:|---|---|---|---|
| `0x400010A0` | `0x88` | page-table builder for VA 0 and `0x3F000000` | pool words, two loops, `L1[0x3F0]` store | DIRECT | `0x40001198`, `0x400012EC` |
| `0x40001180` | `0x48` | chip-rev gate + TLB/I-cache maintenance before the builder | `ldrb [0x10000100]`, `popne` | DIRECT | `0x40000EF0` |
| `0x400012D4` | `0xB8` | full-table builder (device sections + builder call) | section word `0x10010417`, 5 stores | DIRECT | none in slice (T-051) |
| `0x4000143C` | `0x40` | MMU enable (TTBR0/TTBCR/DACR/SCTLR) | CP15 words | DIRECT | `0x40001480`, `0x40001488` |

Linux (kallsyms-derived extents; roles confirmed by behaviour):

| VA | extent | role | confidence |
|---|---|---|---|
| `0x9031F2F8` | `[0x9031F2F8,0x9031F304)` | `spca6500_map_io` — `iotable_init(internal_map, 2)` | DIRECT |
| `0x9032C304` | `[0x9032C304,0x9032C324)` | `spca6500_internal_map` — 2-entry `map_desc[]` | DIRECT |
| `0x9031E648` | `[0x9031E648,0x9031E6D8)` | `iotable_init` — per-entry `create_mapping` + static_vm | DIRECT |
| `0x9031E3BC` | `[0x9031E3BC,0x9031E60C)` | `create_mapping` — `pfn<<12`, `mem_types[type]` | DIRECT |
| `0x9031F2D8` | `[0x9031F2D8,0x9031F2F8)` | `spca6500_init_irq` — `gic_init_bases(0,0x20,0xF0401000,0xF0402000)` | DIRECT |
| `0x9033C95C` | `0x9033C95C + 0x140` | `mem_types` (16 × `{prot_pte, prot_pte_s2, prot_l1, prot_sect, domain}`) | DIRECT |

---

## 11. Remaining uncertainty and the single best next experiment

**Unresolved, in priority order**

1. **T134-C11** — runtime content of ThreadX's `L1[0x3F0]` on silicon where `u8[0x10000100] != 0`
   (missing: the earlier-stage image that populates `0x3F004000`).
2. **Memory type / coherency** of the shared 64 KB on each side (ThreadX `TEX=101,C=0,B=1,S=1` with
   `PRRR`/`NMRR` unprogrammed; Linux type `0x0A`, `mem_types[10]`). The *address* alias is settled;
   the *attribute* pair is not, and a mismatched attribute can break 0x70-byte payload delivery while
   leaving the 4-byte handshake working.
3. Payload-buffer addresses (`ipcAlloc`/shared-window) — out of scope here (T-132 §6.2).

**Single best next experiment (static and bounded):** decode the **memory-type resolution** for the
same 64 KB block on both sides — read `PRRR`/`NMRR` reset values the platform must be using (or show
none is programmed anywhere in either stage), and decode `mem_types[10]`'s `prot_pte`/`prot_sect`
against the Linux window actually created for a 4 KB-granularity 64 KB mapping. That is the only
remaining property of this block that can still break the transport, it uses the same two approved
artifacts, and it needs no hardware.

Cheaper corroboration for C11, if wanted first: check whether the **UPD** slice's full builder
(`0x400005C4`, T-051) encodes the same identity descriptor — a one-word check that would show the
vendor's table content for this slot is invariant across images (needs a separate, narrow charter;
the UPD slice was not opened here).

---

## 12. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-134-threadx-mailbox-alias.md` |
| Assertions (111 checks) | `scripts/disassembly/t134_alias.py` |

```sh
python3 scripts/disassembly/t134_alias.py     # T-134 alias: 111 PASS, 0 FAIL ; exit 0
```

Nothing was written under `firmware/`; no firmware bytes or decompressed Image are committed; no code
was executed; no Linear/Notion record was modified; the legacy `fujifilm-firmware-playground`
repository was not read.
