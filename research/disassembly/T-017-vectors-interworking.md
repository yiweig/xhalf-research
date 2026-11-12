# T-017 — `0x4000114C`, the `0x10000100` byte, A32/Thumb interworking, vector-handler distinctness

**Task:** T-017 (owner-authorized 2026-11-11: read-only static analysis of the two already-extracted
2.00 executables). **Date:** 2026-11-11.
**Binary under analysis (B):** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`,
14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`
— **re-verified at the start of this task by `shasum -a 256` and re-checked inside the analysis script
before any read** (the script exits 2 on mismatch).
**Context binary (A):** `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B,
SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` — re-verified, not analysed.
**Constraints observed:** no extraction, no execution/emulation, no device/USB/flashing work, no writes
under `firmware/`; `findings/validation.md` read only; no shared findings edited.

**Address convention.** `VA = 0x40000000 + file_offset` is the **link-time/virtual** mapping
(PROVISIONAL (strong), anchored on the documented `VBAR = 0x40000000` write; see T-016 §16.4).
**The physical load address is UNKNOWN.** Every address below is given as runtime/VA and file offset;
the file offset is arithmetic within this image, not a claim about the container or flash.

**Decoders.** Capstone 5.0.7, `CS_ARCH_ARM`, `CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN` (v8-superset A32),
Python 3.14.6. Supplementary: REA `rea-agents` 6.7.0 → Ghidra 12.1.4, language **`ARM:LE:32:v7`**
(REA's raw-binary default), provider profile digest
`110a282fd367f8a438843a1c2da247081cb2c534baf5a4386d5899de1c88a842`.
The four banked-MSR words at `0x40000EE0..0x40000EEC` are undefined to Ghidra v7/v8 but decode in
Capstone (documented T-015/T-016 gap); the census below does not depend on Ghidra for those words.

**What this task does NOT cover:** ThreadX/AMP identification (T-018), any function naming, the whole
14.9 MB image, or any claim about physical memory.

---

## 1. Claim table

| ID | Claim | Verdict | Instruction-level evidence (VA / file) | Tool + setting |
|---|---|---|---|---|
| **T017-1** | Both inputs match the recorded sizes and SHA-256; nothing under `firmware/` changed | **PASS** | `shasum -a 256` before analysis; script re-hashes and aborts on mismatch | `shasum`, Python `hashlib` |
| **T017-2** | `0x4000114C` is an in-image function whose body is `0x4000114C..0x4000117F` plus a tail-called block at `0x40002684..0x400026A7`; it has exactly **two** static callers, `0x400011C4` (tail `b`) and `0x40001204` (`bl`) | **PASS** | body: `push {r4,lr}` `mov r4,r0` `mrc p15,0,r3,c1,c0,0` … `pop {r4,lr}` `b 0x40002684`; callers found by an exhaustive word-scan of the whole image for direct branches to the target and for 32-bit words equal to it | Capstone + own branch decoder; REA `procedure_info`/`procedure_callers` agree |
| **T017-3** | Instruction content of `0x4000114C` is cache-control maintenance: clear SCTLR bits `0x1804`, ISB, invalidate I-cache, clean+invalidate D-cache by set/way, and a second set/way sweep when `r0 == 0` | **PASS** (instruction content) / **PROVISIONAL** (why it is called here) | `0x40001154 mrc p15,0,r3,c1,c0,0`; `0x40001158 bic r3,r3,#0x1800`; `0x4000115C bic r3,r3,#4`; `0x40001160 mcr p15,0,r3,c1,c0,0`; `0x40001168 bl 0x40002720` (`mcr p15,0,r0,c7,c5,0`); `0x4000116C bl 0x40002618`; `0x40001170 cmp r4,#0`; `0x40001174 popne {r4,pc}`; `0x4000117C b 0x40002684` | Capstone; REA pseudocode independently renders `coproc_movefrom_Control()` / `coproc_moveto_Control(uVar & 0xffffe7fb)` |
| **T017-4a** | `0x10000100` has exactly **five** static accessor sites in the image, all byte **reads** | **PASS** | `0x40001188`, `0x4000C650`, `0x4001C200`, `0x400293CC`, `0x40047184` — all `ldrb` from base `0x10000000` + `0x100` | own const-prop scan (whole image) **and** REA `xrefs(0x10000100)` return the same five addresses |
| **T017-4b** | No **write** site to `0x10000100` exists in the image | **PASS (negative, method-bounded)** — a runtime-computed write is not excluded | every `str`/`strb` whose base resolves to `0x10000000` was enumerated; nearest write is `0x400471BC strb r2,[r3,#0x25]` = `0x10000025`, a different offset | own scan + REA xrefs (no write-kind site) |
| **T017-5** | The firmware's own (name, address) table pairs `0x10000100` with the string **"Chip revision ID"**, alongside `GLOB 0x100002FC`, `CPU 0x10001FFC`, `CDSP 0x100020FC`, `CQ 0x100110FC`, `DMA 0x100037FC`, `STORAGE 0x100047FC`, `USB 0x10005FFC`, `AUDIO 0x10006FFC`, `FRONT 0x100090FC`, `DISP 0x1000AFFC`, `FD 0x1000BCFC` | **PASS (observed data) / peripheral identity UNKNOWN** | table at `0x40B307D0` (file `0xB307D0`): 12 consecutive `{char*, u32}` pairs (`0x40B307D0..0x40B3082F`), then the string blob begins at `0x40B30830`; strings inline in the image | Capstone/`xxd`-equivalent byte reads; script §E2c plus a continuation check |
| **T017-6** | Control flow in the reset path depends on the byte: **non-zero ⇒ skip** the maintenance sequence in `0x40001180` | **PASS** | `0x40001184 mov r3,#0x10000000`; `0x40001188 ldrb r3,[r3,#0x100]`; `0x4000118C subs r4,r3,#0`; `0x40001190 popne {r4,pc}` (skips `dmb`, `bl 0x400010A0`, both TLB invalidates, cache ops and the tail `b 0x4000114C`) | Capstone; REA xref + `procedure_info` |
| **T017-7** | **A32-only is SAFE-WITH-EXCEPTIONS over the censused region**: 0 `BLX`-immediate, 0 resolved in-image branch targets with bit0 = 1, 2 resolved in-image indirect targets (both 4-aligned), **24 unresolved** indirect register transfers | **PASS (bounded)** | see §4; e.g. `0x40000F58 bxne r0` → `0x4000148C` (even); `0x4000102C blx r3` → `0x4000103C` (even); no `BLX #imm` in the set | Capstone recursive descent, N = 6 call edges |
| **T017-8** | The vector table is a standard 8-entry A-profile table with A32 `b` entries; word 7 is inline `sub lr,lr,#4`; the six non-reset targets are `0x40000230 / 0x40000250 / 0x40000280 / 0x400002B0 / 0x400002E4 / 0x400018A0` | **PASS** | words `0xEA000089`, `0xEA000090`, `0xEA00009B`, `0xEA0000A6`, `0xEA0000B2`, `0xEA000620`; word 7 = `0xE24EE004` | Capstone + own `B` decoder (PC+8 bias) |
| **T017-9** | The six handlers are **not** six independent bodies and do **not** collapse to one stub: 6/6 normalized bodies differ, forming 3 classes — (i) a four-instance fault/SVC capture template dispatching through a shared tail at `0x400002EC` with a handler id in `r1`, (ii) a two-instruction `bkpt` trap, (iii) a full IRQ handler | **PASS (distinctness gate met: 3 classes)** | §5; `0x40000230/0x250/0x280/0x2B0` end in `b 0x400002EC`; `0x400002E4 mov r1,#5; bkpt #0`; `0x400018A0` is a long handler | Capstone; REA `inspect_native_instruction(0x40000230)` = `undecodable` (reachability artifact, see §6) |
| **T017-10** | Ghidra/REA cannot see exception-only code: `0x40000230` is reported `undecodable` with `procedure: null` although it decodes cleanly | **PASS (tool behaviour)** | REA `inspect_native_instruction(0x40000230)` status `undecodable`, `bytes: null`; Capstone decodes `str r0,[sp,#0x10]` etc. | REA 6.7.0 / Ghidra 12.1.4 vs Capstone |
| **T017-11** | A 52-byte block at `0x40E37C00` is byte-identical to `0x400011C8..0x400011FC` (a second copy of the SCTLR/MMU teardown sequence near the image end) | **DETECTED** (bytes; no call claim) | `0x400011C8..0x400011FC` == `0x40E37C00..0x40E37C34`, both `103f11ee…1eff2fe1`; a literal at `0x40002154` holds `0x40E37C00` but is dereferenced at `+4`, not branched to | byte comparison |
| **T017-12** | T-018's four addresses: `0x4000148C` and `0x400037E8` and `0x4001F8CC` are inside the censused instruction set (`0x4000148C` is a registered function entry); `0x40003498` is **not** — its only static reference is a literal word at `0x40003B80` | **PASS** | `0x4000148C` reached via the two-level chain at `0x40000F58`; `0x400037E8` via `b` at `0x40001034`; `0x4001F8CC` via `b` at `0x40003B48`; `0x40003498` has no direct branch, only the word at `0x40003B80` | Capstone census; own branch/literal scan |
| **T017-13** | What peripheral/block `0x10000xxx` is, and whether the MMU-on accesses reach the same physical location | **INCONCLUSIVE** | no device ID, no page table in the image (`TTBR0 = 0x3F00404A` is below the image); the name table gives labels only; the reset-path read is physical only if `0x40000EC0` is a cold reset | byte/instruction analysis exhausts what is available |
| **T017-14** | Why the reset path calls `0x4000114C` (pre-MMU flush vs teardown vs power-down preparation) | **INCONCLUSIVE** | both readings fit the same 13 instructions; the second static caller (`0x400011FC`) is unreferenced, so it cannot arbitrate | instruction analysis + xref scan |

These are the honest INCONCLUSIVE items. Nothing in this task produced a **FAIL**; the two self-caught
resolver bugs (§10) were fixed before any claim was made.

---

## 2. (a) What is at `0x4000114C`?

### 2.1 Body

`0x4000114C` / file `0x114C`, 13 instructions to `0x4000117C`; the function continues at `0x40002684`
via a tail branch (Ghidra reports one non-contiguous function: `[0x4000114C,0x4000117F)` +
`[0x40002684,0x400026A7)`, 88 bytes, 6 basic blocks).

```
0x4000114C f=0x114C  10402de9  push  {r4,lr}
0x40001150 f=0x1150  0040a0e1  mov   r4,r0
0x40001154 f=0x1154  103f11ee  mrc   p15,0,r3,c1,c0,0      ; r3 = SCTLR
0x40001158 f=0x1158  063bc3e3  bic   r3,r3,#0x1800         ; clear bits 11 (Z) and 12 (I)
0x4000115C f=0x115C  0430c3e3  bic   r3,r3,#4              ; clear bit 2 (C, D-cache)
0x40001160 f=0x1160  103f01ee  mcr   p15,0,r3,c1,c0,0      ; SCTLR <- ...
0x40001164 f=0x1164  6ff07ff5  isb   sy
0x40001168 f=0x1168  6c0500eb  bl    0x40002720            ; mcr p15,0,r0,c7,c5,0; dsb; isb; bx lr
0x4000116C f=0x116C  290500eb  bl    0x40002618            ; set/way loop: stride 0x40000000, stop 0x2000
0x40001170 f=0x1170  000054e3  cmp   r4,#0
0x40001174 f=0x1174  1080bd18  popne {r4,pc}             ; param != 0 -> return
0x40001178 f=0x1178  1040bde8  pop   {r4,lr}
0x4000117C f=0x117C  400500ea  b     0x40002684            ; second set/way loop: stride 0x20000000, stop 0x8000
```

`0x40002684` (file `0x2684`): `mov r0,#2`; `mcr p15,0,r0,c7,c14,2`; `adds r0,r0,#0x20000000`; … ;
`dsb sy`; `bx lr`. So the popped `lr` makes that block return directly to `0x4000114C`'s caller.

**Instruction content (supported):** disable D-cache, I-cache and branch prediction in SCTLR, then
invalidate I-cache (`c7,c5,0`) and clean+invalidate D-cache by set/way (`c7,c14,2`), with a second
set/way sweep selected by the parameter. Ghidra's decompiler independently renders SCTLR read/write with
mask `0xffffe7fb` (= `~0x1804`) and the same `coprocessor_moveto(0xf,0,2,…)` loop.

**Purpose (plausible, not established):** it sits on the reset path immediately *before* the CP15 MMU
setup at `0x4000143C` (called at `0x40000EF4`), which is the natural place to flush and disable caches
before enabling the MMU. A second, unreferenced caller (`0x400011FC`, §2.2) performs the same sequence
followed by an MMU disable/TLBIALL, which fits a teardown path instead. **Both readings are consistent
with the same instructions; neither is proven.** Alternative considered and not excluded: a
suspend/power-down preparation path that happens to run early in this boot flow.

### 2.2 Who reaches it

Exhaustive word scan of the whole 14.9 MB image for direct branch instructions whose computed target is
`0x4000114C`, plus for 32-bit words equal to `0x4000114C` (function-pointer slot):

| Site (VA / file) | Instruction | Caller function | Notes |
|---|---|---|---|
| `0x400011C4` / `0x11C4` | `e0ffffea b 0x4000114C` | `0x40001180` | tail call after `pop {r4,lr}`; REA lists the same site as `UNCONDITIONAL_CALL` (Ghidra's tail-call convention) |
| `0x40001204` / `0x1204` | `d0ffffeb bl 0x4000114C` | `0x400011FC` | `push {r3,lr}; mov r0,#0; bl …; pop {r3,lr}; b 0x400011C8` |

No word in the image equals `0x4000114C`, so there is no static function-pointer slot for it.

**`0x400011FC` itself has no static reference**: no direct branch anywhere and no 32-bit word equal to
`0x400011FC` (or `0x400011FD`). It is either dead code, reached through a table of relative offsets, or
installed by runtime patching. Not resolvable statically here.

**`0x40001180` has exactly one static caller:** `0x40000EF0` (`bl`) in the reset routine.

So: **on the reset path, `0x4000114C` is reached only through `0x40001180`'s tail call**, and the
`0x400011FC → 0x4000114C → 0x400011C8` sequence is a currently-unreferenced teardown chain.

**Role grades:** cache/MMU control-register manipulation — **supported** (high confidence, instruction
content); "flush/disable before MMU enable on the boot path" — **plausible** (moderate); "shutdown
helper" — **plausible** for the `0x400011FC` chain, **unknown** as the reason the reset path uses it.

---

## 3. (a) The byte at `0x10000100`

### 3.1 Accessor census (five sites, all reads)

| # | Site (VA / file) | Instruction | Base construction | Effect on control flow |
|---|---|---|---|---|
| 1 | `0x40001188` / `0x1188` | `0031d3e5 ldrb r3,[r3,#0x100]` | `0x40001184 mov r3,#0x10000000` (`E3A03201`) | `subs r4,r3,#0`; `popne {r4,pc}` at `0x40001190` ⇒ **byte ≠ 0 returns early**, skipping `dmb`, `bl 0x400010A0`, TLB invalidate of MVA 0 and `0x3F000000`, `c7,c5,6`, barriers and the tail `b 0x4000114C` |
| 2 | `0x4000C650` / `0xC650` | `0021d205 ldrbeq r2,[r2,#0x100]` | `0x4000C64C moveq r2,#0x10000000` | guarded by `cmp [global],#0xFF`; when taken, the byte is **stored into that global** (`strbeq r2,[r3]` at `0x4000C654`) — an accessor that caches the value |
| 3 | `0x4001C200` / `0x1C200` | `0031d3e5 ldrb r3,[r3,#0x100]` | `0x4001C1FC mov r3,#0x10000000` | `cmp r3,#0`; `popeq {r3,r4,r5,r6,r7,pc}` at `0x4001C20C` ⇒ **byte == 0 returns early**; the body then runs an init sequence (`ldr r0,[r6,#0xC]`; `bl 0x4002DB24`; byte write to `[r6,#0x28]`) — no device identity claimed |
| 4 | `0x400293CC` / `0x293CC` | `0021d3e5 ldrb r2,[r3,#0x100]` | `0x400293C8 mov r3,#0x10000000` | `cmp r2,#0`; `popne {r4,pc}` ⇒ **byte ≠ 0 returns early**; the body then read-modify-writes `0x10000180`/`0x10000184` |
| 5 | `0x40047184` / `0x47184` | `0021d3e5 ldrb r2,[r3,#0x100]` | `0x40047180 mov r3,#0x10000000` | `cmp r2,#0`; `bxeq lr` ⇒ **byte == 0 returns early**; the body then read-modify-writes `0x10000025`, `0x100003A0`, `0x10000021` |

Two independent methods agree on exactly these five: (i) my own whole-image scan (every single-transfer
access with `imm12 == 0x100`, base resolved backwards to `0x10000000`), and (ii) REA
`xrefs(0x10000100)`, which returns `0x40001188, 0x4000C650, 0x4001C200, 0x400293CC, 0x40047184`.
All five are `L=1, B=1` (`ldrb`).

**No write site.** Every enumerated store with base `0x10000000` targets a different offset; the nearest
is `0x400471BC strb r2,[r3,#0x25]` (`0x10000025`). A write performed through a pointer computed at run
time, by another image, or by another core is **not** excluded.

### 3.2 What the firmware itself says about the address

Immediately after a string blob at `0x40B307A0` there is a dense array of `{char*, u32}` pairs
(`0x40B307D0`, file `0xB307D0`):

```
0x40B307D0  'Chip revision ID'  -> 0x10000100
0x40B307D8  'GLOB'              -> 0x100002FC
0x40B307E0  'CPU'               -> 0x10001FFC
0x40B307E8  'CDSP'              -> 0x100020FC
0x40B307F0  'CQ'                -> 0x100110FC
0x40B307F8  'DMA'               -> 0x100037FC
0x40B30800  'STORAGE'           -> 0x100047FC
0x40B30808  'USB'               -> 0x10005FFC
0x40B30810  'AUDIO'             -> 0x10006FFC
0x40B30818  'FRONT'             -> 0x100090FC
0x40B30820  'DISP'              -> 0x1000AFFC
0x40B30828  'FD'                -> 0x1000BCFC
```

The pairs end at `0x40B3082F`; from `0x40B30830` the storage is a string/format blob (e.g.
`"%s:%…"` at `0x40B30830`, `"Chip revision ID"` at `0x40B30839`).

This is **the firmware's own label for the address**. It is direct evidence for *intended meaning*
("chip revision ID"), not for the peripheral's identity. Note `0x100002F0` — read in the reset path at
`0x40000F60` — is 12 bytes below `GLOB 0x100002FC`, i.e. the same address block.

### 3.3 Is it MMIO? What can and cannot be concluded

- **Observed:** the byte is read with ordinary `ldrb` instructions from a base built by a MOV immediate
  (`0x10000000`) plus offset `0x100`. Nothing in the instruction stream marks it as device memory.
- **MMU/cache state at the reset-path read:** **no SCTLR write occurs before `0x40001188`.** The reset
  entry `0x40000EC0` reads MIDR, sets the stacks and the banked SPs, then calls `0x40001180` at
  `0x40000EF0`; the first SCTLR write on the path is `0x40001160` (`mcr p15,0,r3,c1,c0,0`) *inside the
  routine the read gates*, and the full MMU setup is later still (`0x40001468`). If `0x40000EC0` is a
  cold reset (the stack/VBAR/MMU setup sequence and the MIDR-based sizing strongly suggest it), then at
  `0x40001188` the MMU and caches are in architectural reset state and `0x10000100` is a **physical**
  address. That reading is **PROVISIONAL**: if some earlier stage jumped here with the MMU already
  enabled, the access is virtual and the physical target is unknown.
- **Cannot be concluded:** which peripheral or bus the `0x10000xxx` block belongs to; whether it is a
  plain register file, a syscon, or memory shared with another agent; whether the later MMU-on accesses
  reach the same physical location (no page table is available — TTBR0 points outside the image).
  **No peripheral identity is claimed.**
- **Not a software flag.** The evidence supports a read-only hardware revision value that *functions as a
  gate*, not a variable the software initialises. Two functions run only when it is zero
  (`0x40001180`, `0x400293C0`) and two only when it is non-zero (`0x4001C1F8`, `0x40047180`) — a
  revision-dependent workaround pattern, which is consistent but not proof of that purpose.

---

## 4. (b) Interworking census

### 4.1 Method (operational definition of "reset-reachable")

Recursive-descent disassembly from:

* reset entry `0x40000EC0` (target of vector word 0),
* the six non-reset vector targets `0x40000230 / 0x40000250 / 0x40000280 / 0x400002B0 / 0x400002E4 / 0x400018A0`,
* the inline FIQ body at `0x40000020` (vector word 7 is `sub lr,lr,#4`).

Rules: **a `BL`/`BLX`/vector edge increments depth** (N = 6); `B` and conditional branches do not.
Fall-through is decoded inline; branch targets are queued. Indirect `BX`/`BLX` targets are resolved only
from straight-line definitions of the register (`MOV`/`MVN` imm, `MOVW`/`MOVT`, `LDR` literal, and one
`LDR` dereference of a resolvable base — which is what resolves the documented
`[0x40000F78]=0x40000060 → [0x40000060]=0x4000148C` hook). Unresolved indirect targets are counted and
**not** followed. A `BX lr`, `pop {…,pc}`, `ldm {…,pc}` or `movs pc,lr` ends a block.

**Size of the analysed set:** 260 function entries, 11,590 instructions, 1,937 blocks, not truncated.
Entries by depth: d0=8, d1=42, d2=87, d3=62, d4=29, d5=18, d6=14. This is a small, bounded slice of the
14.9 MB image and the verdict below applies **only** to it.

### 4.2 Transfers found (unique decode sites)

| Kind | Count |
|---|---|
| `B` (unconditional) | 538 |
| conditional `B<cond>` (BEQ 404, BNE 394, BLS 131, BHI 84, BHS 51, BLT 29, BLO 26, BGE 13, BGT 4, BLE 3) | 1,139 |
| `BL` (direct call) | 840 |
| `BX lr` (return) | 99 |
| `BX rX` (indirect) | 3 |
| `BLX rX` (indirect call) | 30 |
| **`BLX #imm` (Thumb call)** | **0** |

### 4.3 The decisive items

* **No `BLX` immediate anywhere in the reachable set.** A compiler-generated ARM→Thumb call is
  necessarily `BLX #imm`; there are none.
* **Only two indirect targets resolve in-image, both 4-aligned (ARM):**
  * `0x40000F58` / `0xF58` `10ff2f11 bxne r0` → `0x4000148C` (the reset hook), even;
  * `0x4000102C` / `0x102C` `33ff2fe1 blx r3` → `0x4000103C` (literal at `0x40001038` = `0x4000103C`), even.
* **No `ldr pc,[pc,#imm]`** in the set, so no PC-relative jump table can switch state.
* **The only PC write other than `bx lr` / `pop {…,pc}` / `ldm {…,pc}`** is `0x400019BC movs pc,lr` in
  the IRQ handler — itself an exception return (the T bit comes from the restored SPSR). All
  `MSR CPSR_c` immediates in the set
  have T (0x20) = 0 (`0x93`, `0x9f`, `0x13`, `0x92`); `cpsie i` / `cpsid i` do not touch T.
* **24 indirect register transfers remain unresolved** (function pointers read from memory), so they
  cannot be decided statically. This is the "exceptions" in the verdict, and the list is in the script
  output (§F). None of them is accompanied by any other Thumb evidence.

### 4.4 Verdict (scope stated)

> **A32-only: SAFE-WITH-EXCEPTIONS** for the reset- and vector-reachable set as defined in §4.1
> (260 function entries, 11,590 instructions, N = 6): no `BLX` immediate, no resolved in-image branch
> target with bit0 = 1, no `ldr pc` jump table, no T-bit set by `MSR`. **Exceptions:** 24 indirect
> register transfers whose target is loaded from memory; each could in principle be an ARM or a Thumb
> entry. No evidence of Thumb code was found anywhere in the censused set.

**Do not extrapolate this to the whole image.** The whole-image pattern scan (DETECTED level only)
returns 9,369 `BX`-pattern, 42,100 `BLX`-register-pattern and 2,723 `BLX`-immediate-pattern words, but
that is a byte census over data and literal pools: the sampled `BLX #imm` hits (`0x401626FC`,
`0x405C88C0`) sit inside data tables and are not code. **T-018 must not assume A32-only outside the
censused set without running the same census on the code it touches.**

---

## 5. (c) Vector handlers — distinctness (gated, short-circuited where possible)

### 5.1 Table

| Word | Exception | Target (VA / file) | Body extent | First-block classification |
|---|---|---|---|---|
| 0 | Reset | `0x40000EC0` / `0xEC0` | known (T-015) | boot |
| 1 | Undefined | `0x40000230` / `0x230` | 8 insns → `b 0x400002EC` | save r0/SPSR/LR to the exception stack, `mov r1,#1`, dispatch to shared tail |
| 2 | SVC | `0x40000250` / `0x250` | 12 insns → `b 0x400002EC` | `push {r0,r1}`; builds `0x3F00F818` and stores `r2,r3,lr` there; `mov r1,#2`; dispatch |
| 3 | Prefetch abort | `0x40000280` / `0x280` | 12 insns → `b 0x400002EC` | same 6-insn save prefix; reads **IFAR/IFSR** (`mrc p15,0,r2,c6,c0,2`; `mrc p15,0,r3,c5,c0,1`); `mov r1,#3` |
| 4 | Data abort | `0x400002B0` / `0x2B0` | 13 insns → `b 0x400002EC` | same prefix but `sub lr,lr,#8`; reads **DFAR/DFSR** (`c6,c0,0`; `c5,c0,0`); `clrex`; `mov r1,#4` |
| 5 | Reserved/Hyp | `0x400002E4` / `0x2E4` | 2 insns | `mov r1,#5`; `bkpt #0` — a deliberate trap, not a handler |
| 6 | IRQ | `0x400018A0` / `0x18A0` | long, multiple exits | counter `[0x40D5DC58]++`; `str 0,[0x3F00F90C]`; `mov r0,sp`; conditional `msr cpsr_c,#0x93/#0x9f`; `bl 0x40003CA0`; context save/restore; `movs pc,lr` exception return |
| 7 | FIQ | inline at `0x4000001C` / `0x1C` | `sub lr,lr,#4`, continues at `0x40000020` | counted as a seed in the census; not otherwise analysed |

### 5.2 Distinctness result

All six non-reset bodies are textually different (6/6 distinct by normalized mnemonic+operand
comparison). Semantically they form **three classes**:

1. **fault/SVC capture template** — four instances (`0x230`, `0x250`, `0x280`, `0x2B0`) that save a
   frame, load a handler id into `r1` and branch to one shared tail at `0x400002EC`. The four differ in
   the save layout (SVC uses a fixed save area at `0x3F00F818`) and in whether the CP15 fault status and
   fault address registers are captured (the two aborts do; undefined and SVC do not).
2. **trap** — `0x400002E4`, two instructions, `bkpt #0`.
3. **IRQ** — `0x400018A0`, a real interrupt entry with a counter, a write to a below-image address, a
   processor-mode switch and an exception return.

**Gate result: 3 ≥ 3, so (c) was carried to a first-block classification and stopped there.** No
subsystem is identified. The shared tail at `0x400002EC` manipulates SPSR/APSR and builds a register
frame (`bfine`, `stm r0,{r4..fp}`, `stm r0,{sp,lr}`), i.e. a common report/dispatch path; what it
reports was not pursued.

**Note for T-018:** the IRQ handler is where an RTOS/AMP arrangement would show, and `0x400018A0` is now
classified only as "IRQ entry with a counter at `0x40D5DC58` and a write to `0x3F00F90C`". The counter
address is inside the image (file `0xD5DC58`, in its upper region); whether that location is RAM at run
time is not established. Do not interpret it without T-018's own evidence.

---

## 6. New tool limitations (beyond the documented Ghidra banked-MSR gap, not re-derived)

1. **Exception-only code is invisible to Ghidra's default analysis, and REA reports it as
   `undecodable`, not as "not analysed".** `inspect_native_instruction(0x40000230)` returned
   `status: "undecodable"`, `bytes: null`, `procedure: null`, while the four bytes decode cleanly as
   `e58d0010 str r0,[sp,#0x10]` (Capstone). This is the same D3 trap T-016 recorded for
   `0x40000F4C/0x40000F28`, now demonstrated for *all six* vector entries: they are reachable only on
   exceptions, so no analysis created instructions there. **Never read `undecodable` as "invalid
   encoding"; force a per-word decode.**
2. **REA classifies the reset tail branch as a call.** `procedure_callers(FUN_4000114c)` returns
   `["0x40001180","0x400011fc"]` with the `0x400011C4` edge typed `UNCONDITIONAL_CALL`, although the
   instruction is `e0ffffea b 0x4000114c`. The caller list is right; do not infer that a `BL` exists at
   `0x400011C4`.
3. **Ghidra's function body for a tail-called function is non-contiguous and looks impossible at first
   sight.** `FUN_4000114c` is 88 bytes with `span_bytes = 5468` and ranges
   `[0x4000114C,0x4000117F)` + `[0x40002684,0x400026A7)`. That is correct (tail call), not corruption.
4. **`xrefs` on an address outside the mapped block still works, but the list carries no kinds.**
   `xrefs(0x10000100)` returned the five sites without saying read vs write; the read/write decision had
   to come from the instruction bytes (`L` bit). Do not infer direction from the xref list.
5. **Capstone does not distinguish data from code.** Two `blx rX` sites in the reachable set resolve to
   words read out of memory that happen to be instruction encodings (`0xF57FF06F`, `0xF57FF01F`). They
   are odd and look like Thumb pointers; they are data. Any "low bit = Thumb" test must additionally
   require the target to be in-image and plausible as a code entry.

---

## 7. Newly resolved function/block index

Format follows `function-index.md`. Roles are **tentative labels**, not names.

| Runtime | File | Tentative role | Evidence (instruction level) | Confidence | Xrefs observed | Callers observed | Callees observed |
|---|---|---|---|---|---|---|---|
| `0x4000114C` | `0x114C` | cache/MMU control-register maintenance (disable caches, invalidate/clean) | SCTLR `bic #0x1800`, `bic #4`, `mcr c1,c0,0`, `isb`, `mcr c7,c5,0`, set/way `c7,c14,2` loop, second loop if `r0==0` | **high** (content) / plausible (boot-role) | 2 (1 tail `b`, 1 `bl`) | `0x40001180`, `0x400011FC` | `0x40002720`, `0x40002618`, tail `0x40002684` |
| `0x400011FC` | `0x11FC` | teardown wrapper (flush caches, then disable MMU/TLBIALL) | `mov r0,#0`; `bl 0x4000114C`; `pop {r3,lr}`; `b 0x400011C8` | moderate (content) / **unknown** (reachability) | **0 static references** | none found | `0x4000114C` (tail) `0x400011C8` |
| `0x400011C8` | `0x11C8` | disable MMU + invalidate TLB all + ACTLR write | `mrc c1,c0,0`; `clrex`; `bic r3,r3,#0x20000001`; `mcr c1,c0,0`; `isb`; `mcr c8,c7,0`; `isb`; `dsb`; `mov r3,#0x6000`; `mcr c1,c0,1`; `isb`; `dsb`; `bx lr` | **high** (content) | 1 | `0x4000120C` (tail from `0x400011FC`) | none |
| `0x40E37C00` | `0xE37C00` | **duplicate** of `0x400011C8` (52 B identical) | byte-for-byte equality `0x400011C8..0x400011FC` == `0x40E37C00..0x40E37C34` | **DETECTED** (bytes); purpose unknown | literal at `0x40002154` holds `0x40E37C00` but is dereferenced (`+4`), not branched to | none established | none |
| `0x40002720` | `0x2720` | invalidate I-cache (all) + barriers | `mcr p15,0,r0,c7,c5,0`; `dsb`; `isb`; `bx lr` | high (content) | 2 | `0x40001168`, `0x4000274C` | none |
| `0x40002618` | `0x2618` | clean+invalidate D-cache by set/way (stride `0x40000000`, stop `0x2000`) | `mcr p15,0,r0,c7,c14,2`; `adds r0,r0,#0x40000000`; loop; `dsb`; `bx lr` | high (content) | 3 | `0x4000116C`, `0x40001224`, `0x400026F4` | none |
| `0x40002684` | `0x2684` | second set/way sweep (stride `0x20000000`, stop `0x8000`) | same pattern with `#0x20000000` | high (content) | 4 | `0x4000117C`, `0x400026FC`, `0x40002A40`, `0x40002A9C` | none |
| `0x400002EC` | `0x2EC` | shared fault-report/dispatch tail for vectors 1–4 | `mrs r3,spsr`; `mrs r2,apsr`; `and r3,r3,#0x1F`; `cmp r3,#0x10`; `moveq r3,#0x1F`; `eor`; `tst`; `bfine`; frame build | moderate (role), high (shared by 4 handlers) | 4 `b` sites: `0x4000024C`, `0x4000027C`, `0x400002AC`, `0x400002E0` (the `bkpt` at `0x400002E8` is followed contiguously by the tail, but no flow is claimed from it) | vectors 1–4 | unknown |
| `0x400018A0` | `0x18A0` | IRQ entry | counter `[0x40D5DC58]++`; `str 0,[0x3F00F90C]`; mode switch `0x93/0x9F`; `bl 0x40003CA0`; save/restore; `movs pc,lr` | **high** (exception-entry identity), low (purpose) | 1 (vector word 6) | vector table | `0x40003CA0`, unresolved |

Newly noted string/data points used as evidence (not analysed further):

* name/address table `0x40B307D0` (file `0xB307D0`), 12 pairs, quoted in §3.2;
* literal `0x40002154` (file `0x2154`) = `0x40E37C00`;
* the four banked-MSR words decode inside the reachable set (Capstone) — no new tooling issue.

---

## 8. Result and grade summary

| Question | Result | Grade |
|---|---|---|
| (a) `0x4000114C` | Cache/MMU control maintenance: disable D/I-cache and branch prediction in SCTLR, invalidate I-cache, clean+invalidate D-cache by set/way, parameter-selected second sweep. Two static callers (`0x40001180` tail, `0x400011FC` `bl`); `0x400011FC` has no static caller. | **PASS** for instruction content; **PROVISIONAL** for boot-path purpose |
| (a) `0x10000100` | Five `ldrb` reads, no write site found. Labelled `"Chip revision ID"` by the image's own name/address table. Non-zero skips the reset-path cache/TLB maintenance; three other init paths are gated with alternating polarity. | **PASS** for accessors and control-flow dependence; **UNKNOWN** for peripheral identity and physical mapping |
| (b) Interworking | A32-only **SAFE-WITH-EXCEPTIONS** over 260 entries / 11,590 instructions (N = 6): 0 `BLX #imm`, 0 odd in-image branch targets, 2 even in-image indirect targets, 24 unresolved indirect transfers. Not extrapolated to the whole image. | **PASS (bounded)** |
| (c) Vector handlers | 6/6 distinct bodies, 3 semantic classes (four-instance fault template + `bkpt` trap + full IRQ). Distinctness gate met; stopped after first-block classification. | **PASS (bounded, no subsystem claim)** |

---

## 9. Reproducible artifacts

| Artifact | SHA-256 | Notes |
|---|---|---|
| `scripts/disassembly/t017_vectors_interworking.py` | `8df95e59b4af261d0d1afd5c27f4445630894850dfda1d72bf8d9a75ca86d12c` | deterministic (two consecutive runs produced byte-identical output); read-only (`open(...,'rb')`), writes only stdout; exits 2 on input hash/size mismatch |
| Output of the script (≈650 lines, not committed) | `d0eb546425abfb9d1e267f8335b658916a5c6ec9801c60bb252db664a8c9bee1` | sections A–H: verification, vector table/heads, handler bodies, `0x4000114C`, flag accessors, census, whole-image DETECTED counts, negative controls |

```
python3 scripts/disassembly/t017_vectors_interworking.py            # ~5 s, exit 0
```

REA settings actually applied: `open_binary` `{format:"raw-binary", architecture:"arm",
entry_point:"0x40000000", provider_id:"ghidra"}` → reported `ARM:LE:32:v7`, Ghidra 12.1.4,
mapping `[0x40000000,0x40E383FF]`, digest re-checked equal.
Used: `address_name("0x4000114c")` → `FUN_4000114c` (evidence id `ev_7ff8d7d2…f749ed`),
`procedure_info`, `procedure_callers`, `procedure_callees`, `procedure_pseudo_code`,
`inspect_native_instruction` (`0x4000114C` decoded; `0x40000230` `undecodable`), `xrefs("0x10000100")`.
`close_binary` → no snapshot retained.

---

## 10. Failures and self-audit (kept deliberately)

Four bugs in my own resolver were caught because a surprising intermediate result did not fit the
bytes, and are recorded so the next user of this script knows why it looks the way it does:

1. **Stale-value resolution.** The first version walked backwards past the most recent definition of a
   register when that definition was not resolvable, returning an older value. It reported
   `0x40002144 blx r3` → `0x40E37C00` although `r3` is redefined at `0x40002138` by `ldr r3,[r3,#4]`.
   Fixed by stopping at the first definition.
2. **`CMP` treated as a write.** `bits 15:12` of `cmp r0,#0` is 0, which the generic "Rd" test read as
   "writes r0"; this masked the `[0x40000F4C]→0x40000060→0x4000148C` chain. Fixed with an explicit
   writer whitelist.
3. **Conditional mnemonics not matched.** `bxne`, `blxeq`, `popne {…,pc}` were not recognised as
   branches/returns in the first version, so `0x40000F58` never entered the hook at `0x4000148C` and
   conditional returns were not terminating blocks. Fixed by condition-stripping the mnemonic, with an
   S-bit-form exception list (`movs`, `ands`, …).
4. **Odd out-of-image value counted as Thumb.** A resolved value with bit0 = 1 but outside the image
   (`0xF57FF06F`) is a data word, not a Thumb target. Fixed by requiring in-image for Thumb evidence.

The "in-image odd literal value" test was also **rejected as a Thumb test**: 105 such values exist in
the reachable set and they point at printable strings (`0x40ADA32D` → `"sys_sp%08x cur_thr%08x…"`),
i.e. byte-aligned data addresses. It is retained only as a negative control. (Incidental DETECTED
observation for T-018, not analysed here: that string exists at `0x40ADA32D`, file `0xADA32D`.)

---

## 11. Proposed changes to shared findings (for the lead; not applied)

**`findings/hypotheses.md` — new H10 (proposed exact wording):**

> **H10 — `0x10000100` is a chip revision byte in a system-control block — PROVISIONAL (strong for the
> label; UNKNOWN for the peripheral).** The image contains a `{char*, u32}` table at `0x40B307D0`
> whose first entry is `"Chip revision ID" → 0x10000100`, followed by twelve entries in all (`GLOB`,
> `CPU`, `CDSP`, `CQ`, `DMA`, `STORAGE`, `USB`, `AUDIO`, `FRONT`, `DISP`, `FD`) with addresses
> `0x1000_0xxx`–`0x1001_10FC`. Exactly five
> code sites read the byte (`0x40001188`, `0x4000C650`, `0x4001C200`, `0x400293CC`, `0x40047184`, all
> `ldrb`); no write site was found. The reset path reads it at `0x40001188` *before* the first SCTLR
> write, i.e. (if this is a cold reset) with MMU and caches disabled — evidence for a physical address,
> not a virtual alias. Two init paths run only when the byte is zero, two only when it is non-zero.
> **Falsifiable check:** identify the `0x10000xxx` block from a public SoC register map or from a second
> image that names it differently; or show a write to `0x10000100` in another extracted component.

**`findings/confirmed.md` — proposed addition (T-017, to be validated):**

> **17. A32-only is safe-with-exceptions over reset/vector-reachable code (T-017, bounded).** In
> candidate B, a recursive-descent census from the reset entry, the six non-reset vector targets and the
> inline FIQ body (260 function entries, 11,590 instructions, depth ≤ 6 BL/BLX edges) found no `BLX`
> immediate, no in-image branch target with bit0 = 1, and two resolved in-image indirect targets, both
> 4-aligned (`0x40000F58 → 0x4000148C`, `0x4000102C → 0x4000103C`). 24 indirect register transfers
> remain unresolved. The claim is scoped to that set; a whole-image byte-pattern scan is DETECTED only
> and does not support a global A32-only statement. `0x4000114C` is a cache/MMU control-register
> maintenance routine with two static callers (`0x40001180`, `0x400011FC`); the six non-reset vector
> targets form three classes of handler (four-instance fault template + `bkpt` trap + IRQ), not six
> independent handlers.

**Correction to `research/disassembly/function-index.md` (suggested, not applied):** add the
`0x4000114C`/`0x400011FC`/`0x400011C8` entries from §7, and note that `0x40001180` has exactly one
static caller (`0x40000EF0`).

---

## 12. Single best next experiment for T-018

**Question:** does the IRQ entry at `0x400018A0` and the T-018 entry points reach a scheduler-like
dispatch (ThreadX/AMP), and is the A32-only assumption still true where they go?

**Experiment (bounded, read-only):** run the same census of §4.1 with **`0x4000148C`, `0x400037E8` and
`0x4001F8CC` added to the existing seeds**, N = 4, and report (i) any `BLX #imm` and (ii) any in-image
odd branch target. Separately, resolve the pointer slot at `0x40003B80` to determine who reaches
`0x40003498` — the current census does **not** reach it, because its only static reference is that
literal word and it is entered through a computed/pointer call. Only then read the IRQ handler's callee
`0x40003CA0` and the counter at `0x40D5DC58`.

**Decoding prerequisites T-018 inherits:**

1. Do **not** use Ghidra/REA function discovery to decide whether the vector entries are code; they are
   `undecodable` by default analysis (T017-10). Force per-word decode or use Capstone.
2. `0x4000148C` is reached through a two-level pointer chain; a one-level literal resolver misses it
   (this bit me in this task — see §10). `0x40003498` is reached only via a pointer, not a direct branch.
3. The A32-only verdict covers only the 260-entry set of §4.1. `0x40003498`, and anything beyond depth 6,
   is **uncensused**; do not inherit "A32-only" for it.
4. `0x40001F8CC` is mid-function (`ldr r3,[pc,#4]`), not a function entry; expect `procedure_*` on it to
   fail or to return the containing function.
