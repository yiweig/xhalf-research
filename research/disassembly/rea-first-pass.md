# T-015 — first REA pass on candidate B, with candidate A as decoder smoke test

**Task:** T-015 (owner-approved 2026-11-11). **Date:** 2026-11-11.
**Inputs:** `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (A) and
`firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (B), both materialized under this task and
verified byte-identical to their in-place ranges. Provenance: `research/disassembly/extraction-manifest.md`.
**Constraints observed:** static/offline only; no byte of firmware executed; no device/USB work; nothing
extracted beyond the two approved files; `firmware/original/2.00/FPUPDATE.DAT` re-hashed after all work —
unchanged (`3c1c6629…5d68`, 165,795,434 B, mtime `Nov 11 09:30:15 2026`).

**Binary identity for every finding below**

| | A "updater" | B "main application" |
|---|---|---|
| File | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Size | 666,112 B | 14,910,464 B |
| SHA-256 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Architecture (assumed for decode) | ARM A32, little-endian | ARM A32, little-endian |
| Load base (ASSUMPTION, H9a) | file offset 0 ↔ `0x40000000` | file offset 0 ↔ `0x40000000` |
| Reset entry (runtime / file) | `0x40000340` / `0x540` | `0x40000EC0` / `0xEC0` |

**Grade vocabulary:** `AGENTS.md` — CONFIRMED / PROVISIONAL / UNKNOWN / DETECTED. A decoder setting is
not a silicon claim.

---

## 1. REA connectivity and skill record (verified before import)

| Item | Observed |
|---|---|
| Skill | `reverse-engineer-anything` **available and loaded**; the server reports expected skill version 42 |
| MCP server | `rea` **6.7.0** (`rea-agents` 6.7.0), SDK `2.3.1`, negotiated protocol `2025-11-25`, client `opencode 2.2.7` |
| Tool catalog | **207 MCP tools**, `tools_sha256 = af39310c9591bb981893ec0d2188b1bcf6e9cc8ba3ac513d5bbefc8ddcb85639` |
| Analysis provider | **Ghidra 12.1.4** (headless; JDK 25.0.5; native decompiler reports mach-o arm64 matching darwin/arm64) |
| Provider binding | `selection_source: request`, `provider_id: ghidra`; one imported Program per session |
| REA tools actually used | `binary_session`, `open_binary`, `inspect_native_load_image`, `binary_overview`, `inspect_native_instruction`, `read_bytes`, `procedure_info`, `procedure_callees`, `procedure_callers`, `procedure_pseudo_code`, `address_to_file_offset`, `list_segments`, `close_binary` |

No connection error occurred. `open_binary` accepted both files as `format: "raw-binary"`,
`architecture: "arm"`, `entry_point: "0x40000000"`, `provider_id: "ghidra"`. The REA session was closed
after the pass without a snapshot (`close_binary` → `null`); session-scoped Evidence IDs are therefore not
retained, and reproduction relies on the recorded import settings plus the scripts in §8.

### 1.1 Import settings — exactly as REA applied them

| | A | B |
|---|---|---|
| Format | `raw-binary` (BinaryLoader) | `raw-binary` (BinaryLoader) |
| REA `architecture` | `arm` | `arm` |
| **Language ID reported** | **`ARM:LE:32:v7`** | **`ARM:LE:32:v7`** |
| Compiler spec | `default` | `default` |
| Base / entry passed | `0x40000000` | `0x40000000` |
| Verified mapping | `[0x40000000, 0x400A29FF]`, 666,112 B, file offset 0 | `[0x40000000, 0x40E383FF]`, 14,910,464 B, file offset 0 |
| Segment (end exclusive) | `[0x40000000, 0x400A2A00)` rwx | `[0x40000000, 0x40E38400)` rwx |
| Input digest re-checked by REA | matches | matches |

**Import caveat (documented, not a finding).** In REA's raw-binary mode the `entry_point` value is
**both** the address where file offset 0 is mapped **and** the execution seed. We passed the image base
`0x40000000` so the mapping is correct; the real reset entry is reached by the vector-table word at
`0x40000000` (`b 0x40000EC0` for B, `b 0x40000340` for A). Seeding at the vector table is therefore
semantically the reset path, not an arbitrary choice.

**The v8-superset requirement.** REA's MCP surface exposes only `architecture: "arm"` — no caller-selectable
language — and it selects `ARM:LE:32:v7`. The session's own limitation text says variants such as
"Thumb-only, Cortex-M … and other processor variants are unsupported". Because of this, the full
64-instruction window could **not** be produced by REA alone (§1.3). A supplementary Ghidra 12.1.4
headless run with the **`ARM:LE:32:v8`** language (a v8-superset A32 decoder, tooling choice only) and a
Capstone 5.0.7 v8-superset decode were used, with the results stated as such throughout.

### 1.2 REA's own analysis (v7) — what it could and could not do

- B imported and analyzed: 29,031 procedures, 37,647 string objects under Ghidra's default analysis
  (heuristic discovery; **not** a claim about real function count).
- Word 0 of B: `ae0300ea` → `b 0x40000ec0`; an incoming `UNCONDITIONAL_JUMP` from `0x40000000` is
  recorded at `0x40000EC0`.
- Procedure `FUN_40000ec0` exists but has **one basic block, 32 bytes / 8 instructions**
  (`0x40000EC0..0x40000EDF`). `procedure_callees(FUN_40000ec0)` returned **`[]`**.
- Its decompilation terminates:

  ```
  /* WARNING: Control flow encountered bad instruction data */
  void FUN_40000ec0(void) {
    undefined4 in_cr0;
    coproc_movefrom_Identification_registers(5,in_cr0);
    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  ```

- Cause: the four words at `0x40000EE0..0x40000EEC` (`03f321e1 02f22de1 02f325e1 02f327e1`) are
  `msr sp_irq, r3` / `msr sp_fiq, r2` / `msr sp_abt, r2` / `msr sp_und, r2`. Both Ghidra
  **`ARM:LE:32:v7`** and **`ARM:LE:32:v8`** mark them `<undefined>`. Capstone 5.0.7 and Apple LLVM 21
  (`--triple=armv7ve-none-eabi` / `armv8a-none-eabi`) decode them as the banked MSRs above; baseline
  `armv7-none-eabi` rejects them (`<unknown>`). This is the **V-D1 tooling** situation, now localised to the
  Ghidra ARM language rather than to the bytes: it is a decoder gap, not evidence against A32.

### 1.3 Ghidra 12.1.4 headless, `ARM:LE:32:v8` (supplementary, bounded)

Command (no auto-analysis, no functions created, project deleted):

```
analyzeHeadless <temp>/t015-ghidra t015proj \
  -import firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
  -processor ARM:LE:32:v8 -loader BinaryLoader -loader-baseAddr 0x40000000 \
  -noanalysis -scriptPath scripts/disassembly/ghidra -postScript DumpA32Ranges.java \
  -deleteProject
```

Reported `LANGUAGE=ARM:LE:32:v8`, `COMPILER_SPEC=default`. (Ghidra's Program-level "image base" prints
`0` for raw imports; the bytes are nonetheless mapped at `0x40000000` — every disassembly address is
`0x40000xxx` — because `-loader-baseAddr 0x40000000` sets the BinaryLoader base.) A sequential range
disassembly stops at the first bad word (0xEE0), so the script also forced **per-word** decoding. Result for
`0x40000EC0..0x40000FBC`: Ghidra v8 agrees with Capstone on **60 of 64 words**; the four banked MSRs are
`<undefined>` and the data word at `0x40000F78` is decoded as an instruction by both (see §3.1). Script
SHA-256: `daf9b1cefe431c0686f6805cbad8dc5190f2168b162efa2c431b6d3e4bfd3ee3` (final, incl. per-word pass).

---

## 2. Smoke test (candidate A only) — PASS

**Question:** does A's vector table + reset entry decode coherently under the chosen setting?

**REA (`ARM:LE:32:v7`, base `0x40000000`):**

| Address | File | Bytes | REA text |
|---|---|---|---|
| `0x40000000` | `0x000` | `ce0000ea` | `b 0x40000340` |
| `0x40000340` | `0x340` | `b01f10ee` | `mrc p15,0x0,r1,cr0,cr0,0x5` |
| `0x40000344` | `0x344` | `00d000e3` | `movw sp,#0x0` |
| `0x40000348` | `0x348` | `01df43e3` | `movt sp,#0x3f01` |
| `0x4000034C` | `0x34C` | `010011e3` | `tst r1,#0x1` |
| `0x40000350` | `0x350` | `02db4d12` | `subne sp,sp,#0x800` |
| `0x40000354` | `0x354` | `013b4de2` | `sub r3,sp,#0x400` |
| `0x40000358` | `0x358` | `d2f021e3` | `msr cpsr_c,#0xd2` |
| `0x4000035C` | `0x35C` | `03d0a0e1` | `cpy sp,r3` (= `mov sp,r3`) |
| `0x40000360` | `0x360` | `013b83e2` | `add r3,r3,#0x400` |
| `0x40000364` | `0x364` | `413e43e2` | `sub r3,r3,#0x410` |
| `0x40000368` | `0x368` | `103043e2` | `sub r3,r3,#0x10` |
| `0x4000036C` | `0x36C` | `110002f1` | `cps #17` |

- `procedure_info(FUN_40000340)`: **12 basic blocks**, 348-byte body across four ranges, entry contained.
- Vector-table bytes read via `read_bytes(0x40000000, 32)`:
  `ce0000ea 8f0000ea 920000ea 990000ea 9c0000ea a00000ea b90000ea 04e04ee2` — exactly the T-012 bytes.
- **Reachability note:** REA created only word 0 as an instruction; words 1–7 of the table are not
  auto-created because nothing in the seeded flow branches to them (they are only taken on exceptions).
  This is an analysis-reachability artifact, **not** a decode failure: Capstone decodes all seven as `B`
  to 4-aligned in-image targets (`0x40000248, 0x40000258, 0x40000278, 0x40000288, 0x4000029C,
  0x40000304`), and word 7 is handler code (`sub lr,lr,#4`).

**Verdict: PASS.** Word 0 lands exactly on `0x40000340` with the correct PC+8 bias; the reset entry is a
coherent privileged A32 boot sequence; the same setting that fails on B's banked-MSR block has no failure
here because A's stub does not use that encoding. This validates the decoder setting and the import
procedure before the B analysis.

---

## 3. Targeted question — B reset routine at `0x40000EC0`, first 64 words

### 3.1 Decode provenance for the window

- 64 words at file `0x0EC0..0x0FC0`, decoded linearly with **Capstone 5.0.7**, `CS_ARCH_ARM`,
  `CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN` (v8-superset A32).
- **63 code words + 1 data word.** The word at `0x40000F78` is a literal-pool entry (`0x40000060`), not an
  instruction; Capstone/Ghidra both linear-decode it as `andmi r0,r0,r0,rrx` and it is marked DATA here.
  **Window convention:** this is 64 *words* (256 bytes). If "64 instructions" is read as 64 executable
  instructions, the 64th is `0x40000FC0` (`mov r1,#0`), which continues the same straight-line block and
  lies just past the analyzed window; it was inspected only to confirm the routine does not end at `0xFBC`.
- Independent agreement: REA/Ghidra v7 on words 1–8; Ghidra v8 forced per-word on 60/64 words; LLVM 21
  (T-014 differential, re-run in this task) on the four banked MSRs. The only textual difference is
  `0x40000F70`: Ghidra prints `adr lr,0x40000f5c`, Capstone prints `sub lr,pc,#0x1c` — same semantics.
- The listing below uses runtime addresses; file offset = runtime − `0x40000000` throughout.

```
0x40000EC0  b01f10ee  mrc   p15,#0,r1,c0,c0,#5      ; MIDR
0x40000EC4  00d000e3  movw  sp,#0
0x40000EC8  01df43e3  movt  sp,#0x3f01             ; sp = 0x3F010000
0x40000ECC  031011e2  ands  r1,r1,#3
0x40000ED0  81d54de0  sub   sp,sp,r1,lsl #11
0x40000ED4  073c4de2  sub   r3,sp,#0x700
0x40000ED8  022b4de2  sub   r2,sp,#0x800
0x40000EDC  103043e2  sub   r3,r3,#0x10
0x40000EE0  03f321e1  msr   sp_irq,r3              ; v8-only encoding (Ghidra: undefined)
0x40000EE4  02f22de1  msr   sp_fiq,r2              ; v8-only encoding
0x40000EE8  02f325e1  msr   sp_abt,r2              ; v8-only encoding
0x40000EEC  02f327e1  msr   sp_und,r2              ; v8-only encoding
0x40000EF0  a20000eb  bl    0x40001180
0x40000EF4  600100eb  bl    0x4000147C
0x40000EF8  0020a0e3  mov   r2,#0
0x40000EFC  00270de5  str   r2,[sp,#-0x700]
0x40000F00  fc260de5  str   r2,[sp,#-0x6FC]
0x40000F04  f8260de5  str   r2,[sp,#-0x6F8]
0x40000F08  f4260de5  str   r2,[sp,#-0x6F4]
0x40000F0C  673e4de2  sub   r3,sp,#0x670
0x40000F10  ef2f0ee3  movw  r2,#0xEFEF
0x40000F14  ef2f4ee3  movt  r2,#0xEFEF            ; r2 = 0xEFEFEFEF
0x40000F18  6f0e4de2  sub   r0,sp,#0x6F0
0x40000F1C  042080e4  str   r2,[r0],#4             ; stack poison loop
0x40000F20  030050e1  cmp   r0,r3
0x40000F24  fcffff1a  bne   0x40000F1C
0x40000F28  240200eb  bl    0x400017C0
0x40000F2C  003000e3  movw  r3,#0
0x40000F30  003044e3  movt  r3,#0x4000            ; r3 = 0x40000000
0x40000F34  103f0cee  mcr   p15,#0,r3,c12,c0,#0    ; VBAR = 0x40000000
0x40000F38  6ff07ff5  isb   sy
0x40000F3C  b00f10ee  mrc   p15,#0,r0,c0,c0,#5     ; MIDR again
0x40000F40  030010e2  ands  r0,r0,#3
0x40000F44  0000001a  bne   0x40000F4C
0x40000F48  0b0000ea  b     0x40000F7C              ; MIDR[1:0] == 0 path
0x40000F4C  24009fe5  ldr   r0,[pc,#0x24]           ; r0 = *(0x40000F78) = 0x40000060
0x40000F50  000090e5  ldr   r0,[r0]                 ; r0 = *(0x40000060) = 0x4000148C
0x40000F54  000050e3  cmp   r0,#0
0x40000F58  10ff2f11  bxne  r0                      ; computed branch to hook
0x40000F5C  0102a0e3  mov   r0,#0x10000000
0x40000F60  f01290e5  ldr   r1,[r0,#0x2F0]          ; r1 = *(0x100002F0), MMIO
0x40000F64  000051e3  cmp   r1,#0
0x40000F68  02f02003  wfeeq
0x40000F6C  fbffff0a  beq   0x40000F60              ; poll until non-zero
0x40000F70  1ce04fe2  sub   lr,pc,#0x1C             ; lr = 0x40000F5C
0x40000F74  11ff2fe1  bx    r1                      ; computed call through MMIO pointer
0x40000F78  60000040  <DATA> 0x40000060             ; literal pool
0x40000F7C  0102a0e3  mov   r0,#0x10000000
0x40000F80  012a80e3  orr   r2,r0,#0x1000           ; r2 = 0x10001000
0x40000F84  4135a0e3  mov   r3,#0x10400000
0x40000F88  013a83e3  orr   r3,r3,#0x1000           ; r3 = 0x10401000
0x40000F8C  181dd3e5  ldrb  r1,[r3,#0xD18]          ; read 0x10401D18
0x40000F90  400011e3  tst   r1,#0x40
0x40000F94  0500001a  bne   0x40000FB0
0x40000F98  a213d0e5  ldrb  r1,[r0,#0x3A2]          ; read 0x100003A2
0x40000F9C  000051e3  cmp   r1,#0
0x40000FA0  0200001a  bne   0x40000FB0
0x40000FA4  0410a0e3  mov   r1,#4
0x40000FA8  a013c0e5  strb  r1,[r0,#0x3A0]          ; write 0x100003A0
0x40000FAC  fcffffea  b     0x40000FA4              ; spin
0x40000FB0  0110a0e3  mov   r1,#1
0x40000FB4  a013c0e5  strb  r1,[r0,#0x3A0]
0x40000FB8  0210a0e3  mov   r1,#2
0x40000FBC  6010c0e5  strb  r1,[r0,#0x60]           ; write 0x10000060
```

### 3.2 Every direct transfer in the window

| Site (runtime / file) | Kind | Target (runtime / file) | In-image? |
|---|---|---|---|
| `0x40000EF0` / `0x0EF0` | `BL` (call) | `0x40001180` / `0x1180` | **yes** |
| `0x40000EF4` / `0x0EF4` | `BL` (call) | `0x4000147C` / `0x147C` | **yes** |
| `0x40000F28` / `0x0F28` | `BL` (call) | `0x400017C0` / `0x17C0` | **yes** |
| `0x40000F44` / `0x0F44` | `BNE` (branch) | `0x40000F4C` / `0x0F4C` | yes |
| `0x40000F48` / `0x0F48` | `B` (branch) | `0x40000F7C` / `0x0F7C` | yes |
| `0x40000F58` / `0x0F58` | `BXNE r0` (computed) | `r0 = *(0x40000060) = 0x4000148C` / `0x148C` | **yes** |
| `0x40000F6C` / `0x0F6C` | `BEQ` (branch) | `0x40000F60` / `0x0F60` | yes |
| `0x40000F74` / `0x0F74` | `BX r1` (computed call) | `r1 = *(0x100002F0)`; `0x100002F0` is **outside** the image | **no** (MMIO) |
| `0x40000F94` / `0x0F94` | `BNE` (branch) | `0x40000FB0` / `0x0FB0` | yes |
| `0x40000FA0` / `0x0FA0` | `BNE` (branch) | `0x40000FB0` / `0x0FB0` | yes |
| `0x40000FAC` / `0x0FAC` | `B` (branch) | `0x40000FA4` / `0x0FA4` | yes (infinite loop) |

**Direct callee answer:** three `BL` targets — `0x40001180`, `0x4000147C`, `0x400017C0` — all in-image at
file offsets `0x1180`, `0x147C`, `0x17C0`. Two computed transfers additionally resolve: `bxne r0` →
`0x4000148C` (in-image, pointer chain in §3.4) and `bx r1` → a pointer read from MMIO `0x100002F0`
(outside the image; target unknown statically).

### 3.3 First basic block(s) of each callee

**`0x40001180` (file `0x1180`) — decodes in REA v7 as `FUN_40001180` (2 basic blocks, 72-byte body).**

```
0x40001180  10402de9  push  {r4,lr}
0x40001184  0132a0e3  mov   r3,#0x10000000
0x40001188  0031d3e5  ldrb  r3,[r3,#0x100]     ; read 0x10000100
0x4000118C  004053e2  subs  r4,r3,#0
0x40001190  1080bd18  popne {r4,pc}            ; early return if nonzero
0x40001194  5ff07ff5  dmb   sy
0x40001198  c0ffffeb  bl    0x400010A0
0x4000119C  4ff07ff5  dsb   sy
0x400011A0  374f08ee  mcr   p15,#0,r4,c8,c7,#1 ; invalidate unified TLB by MVA, r4 = 0
0x400011A4  3f34a0e3  mov   r3,#0x3F000000
0x400011A8  373f08ee  mcr   p15,#0,r3,c8,c7,#1 ; invalidate TLB by MVA, 0x3F000000
0x400011AC  0030a0e3  mov   r3,#0
0x400011B0  d53f07ee  mcr   p15,#0,r3,c7,c5,#6 ; instruction-cache maintenance
0x400011B4  4ff07ff5  dsb   sy
0x400011B8  6ff07ff5  isb   sy
```

Shape: entry block ends at the conditional return `popne {r4,pc}` (`0x40001180..0x40001190`); fall-through
block does barrier + CP15 cache/TLB maintenance. REA's decompiler independently renders the CP15 operations
as `DataMemoryBarrier`, `Invalidate_unified_TLB_by_MVA`, `Instruction_cache`, `DataSynchronizationBarrier`,
`InstructionSynchronizationBarrier`.

**`0x4000147C` (file `0x147C`) — two-instruction veneer.**

```
0x4000147C  0100a0e3  mov r0,#1
0x40001480  edffffea  b   0x4000143C
0x40001484  0200a0e3  mov r0,#2      ; second entry, not called in this window
0x40001488  ebffffea  b   0x4000143C
```

Target of the veneer, `0x4000143C` (file `0x143C`):

```
0x4000143C  403006e3  movw r3,#0x6040
0x40001440  303f01ee  mcr  p15,#0,r3,c1,c0,#1   ; ACTLR <- 0x6040
0x40001444  6ff07ff5  isb  sy
0x40001448  24309fe5  ldr  r3,[pc,#0x24]        ; r3 = *(0x40001474) = 0x3F00404A
0x4000144C  103f02ee  mcr  p15,#0,r3,c2,c0,#0   ; TTBR0 <- 0x3F00404A
0x40001450  200080e3  orr  r0,r0,#0x20
0x40001454  500f02ee  mcr  p15,#0,r0,c2,c0,#2   ; TTBCR <- r0|0x20 (r0 = 1 or 2)
0x40001458  0130a0e3  mov  r3,#1
0x4000145C  103f03ee  mcr  p15,#0,r3,c3,c0,#0   ; DACR <- 1 (all domains: client)
0x40001460  6ff07ff5  isb  sy
0x40001464  0c309fe5  ldr  r3,[pc,#0xC]         ; r3 = *(0x40001478) = 0x20C5187D
0x40001468  103f01ee  mcr  p15,#0,r3,c1,c0,#0   ; SCTLR <- 0x20C5187D
0x4000146C  6ff07ff5  isb  sy
0x40001470  1eff2fe1  bx   lr
```

Shape: no branches; the veneer's only effect is `r0` (1 or 2), which the shared body ORs into TTBCR.
The routine returns via `bx lr`; the literal pool at `0x40001474/78` is data.

**`0x400017C0` (file `0x17C0`).**

```
0x400017C0  3c309fe5  ldr  r3,[pc,#0x3C]        ; r3 = *(0x40001804) = 0x10402000
0x400017C4  002093e5  ldr  r2,[r3]
0x400017C8  010012e3  tst  r2,#1
0x400017CC  1eff2f11  bxne lr                   ; early return if guard bit set
0x400017D0  0120a0e3  mov  r2,#1
0x400017D4  002083e5  str  r2,[r3]               ; [0x10402000] = 1
0x400017D8  ff20a0e3  mov  r2,#0xFF
0x400017DC  042083e5  str  r2,[r3,#4]            ; [0x10402004] = 0xFF
0x400017E0  20109fe5  ldr  r1,[pc,#0x20]         ; r1 = *(0x40001808) = 0xE0E0E000
0x400017E4  20209fe5  ldr  r2,[pc,#0x20]         ; r2 = *(0x4000180C) = 0xE0E0E0E0
0x400017E8  002c03e5  str  r2,[r3,#-0xC00]       ; [0x10401400] = 0xE0E0E0E0
0x400017EC  fc2b03e5  str  r2,[r3,#-0xBFC]       ; [0x10401404]
0x400017F0  f82b03e5  str  r2,[r3,#-0xBF8]       ; [0x10401408]
0x400017F4  f42b03e5  str  r2,[r3,#-0xBF4]       ; [0x1040140C]
0x400017F8  e81b03e5  str  r1,[r3,#-0xBE8]       ; [0x10401418] = 0xE0E0E000
0x400017FC  e42b03e5  str  r2,[r3,#-0xBE4]       ; [0x1040141C]
0x40001800  1eff2fe1  bx   lr
0x40001804  00204010  <DATA> 0x10402000          ; literal pool
0x40001808  e0e0e000  <DATA> 0xE0E0E000
0x4000180C  e0e0e0e0  <DATA> 0xE0E0E0E0
```

Shape: entry block ends at the conditional `bxne lr`; the fall-through block is straight-line and returns
via `bx lr`. All three absolute targets (`0x10402000`, `0x10402004`, `0x10401400..1C`) are **outside** the
image, i.e. a memory-mapped register window under the assumed base.

### 3.4 Literal pool and the H9a dereference test

The only literal load in the window is at `0x40000F4C`:

| Step | Value | File offset at base `0x40000000` | In-image? |
|---|---|---|---|
| pool word at `0x40000F78` (file `0xF78`) | `0x40000060` | `0x60` | **yes** |
| dereference `[0x40000060]` (file `0x60`) | `0x4000148C` | `0x148C` | **yes** |
| `bxne r0` target | `0x4000148C` | `0x148C` | **yes**, and decodes as a function prologue `push {r4,r5,r6,r7,r8,sl,lr}` |

This is a genuine two-step pointer chain: a literal in executable code points at an in-image pointer slot,
which holds an in-image code address that is then branched to. It is not an in-range coincidence check on
one value; both levels are in-image and the final target is a plausible function entry. The slot itself sits
at file `0x60`, immediately after the `"SPCA6500 V000"` / `"DRAM CODE"` banner and its NOP padding
(`0x58`, `0x5C` are `0xE320F000` NOPs; `0x60` holds the pointer; `0x64..0x6C` are NOPs) — a designed
pointer/banner block, not an incidental data word.

**Alternative-base test (same two constants):**

| Assumed base | `0x40000060` file offset | in-image? | word read there | `0x4000148C` file offset | in-image? | chain coherent? |
|---|---|---|---|---|---|---|
| **`0x40000000`** | `0x60` | **yes** | `0x4000148C` | `0x148C` | **yes** | **yes** |
| `0x3F000000` (nearest T-012 competitor) | `0x1000060` | **no** (image is `0xE38400`) | n/a | `0x100148C` | **no** | **no** |
| `0x3FF00000` (adversarial −1 MiB shift) | `0x100060` | yes | `0x118080B3` | `0xD19080B3` | **no** | **no** |
| `0x40100000` (+1 MiB shift) | `0xFFF00060` | **no** (below base) | n/a | — | — | **no** |

Two independent absolute values in the window also agree with `0x40000000`:

1. **VBAR write at `0x40000F34`:** `r3` is built as `0x40000000` and written to CP15 `c12,c0,0` (VBAR in
   ARMv7-A/v8-A A32), followed by `isb`. The image's own 7-entry vector table is at file offset 0. Under a
   different base the vector table would not be at `0x40000000`.
2. **Stack top `0x3F010000`** (pre-existing T-012 datum) and the **TTBR0 = `0x3F00404A`** loaded by
   `0x4000143C`: both sit below `0x40000000`, consistent with DRAM/translation tables below the image.

### 3.5 H9a verdict

**PASS — the dereference evidence SUPPORTS the `0x40000000` base; it no longer rests on pointer statistics
alone.** The chain `[0x40000F78] = 0x40000060 → [0x40000060] = 0x4000148C → bxne` is coherent at
`0x40000000` (file offsets `0x60` and `0x148C`, final target a function prologue) and fails at the nearest
statistical competitor `0x3F000000` and at a ±1 MiB shift. The VBAR write independently pins the vector
table to `0x40000000`.

**Grade: still PROVISIONAL, not CONFIRMED.** This is a *linking-base* result inferred from self-consistent
constants; no physical memory access, loader, MMU table walk or execution was observed. It is strong enough
to recommend that `hypotheses.md` H9a be re-worded from "statistical only, not proven by a dereference"
to "supported by one demonstrated in-image pointer dereference chain and an explicit VBAR constant; still
not physically proven". The falsifier that would overturn it: a demonstrated loader/partition table placing
this image elsewhere, or the pointer slot at file `0x60` not being read as a pointer at run time.

---

## 4. Function index (bounded; tentative roles only)

Roles are inferred from instruction-level evidence and are **not** symbol names. "Callers" are those
observed in the decoded window; an exhaustive cross-reference pass is deliberately out of budget.

| Address / file | Tentative role (label, not fact) | Evidence (instruction-level) | Callers observed | Callees observed | Confidence |
|---|---|---|---|---|---|
| `0x40000EC0` / `0x0EC0` | **Reset handler / early boot** | vector word 0 `b 0x40000EC0`; MIDR read; banked SP writes; `VBAR = 0x40000000`; MMIO handshake | `0x40000000` (word 0, JUMP) | `0x40001180`, `0x4000147C`, `0x400017C0`; computed `0x4000148C` | **high** (identity), moderate (sequence) |
| `0x40001180` / `0x1180` | **Cache/TLB maintenance helper** | CP15 `c8,c7,1` (TLB invalidate by MVA) ×2; `c7,c5,6`; DMB/DSB/ISB; early flag at `0x10000100` | `0x40000EF0` | `0x400010A0`, `0x4000114C` | moderate |
| `0x4000147C` / `0x147C` | **CPU-variant veneer → MMU setup** | `mov r0,#1`; `b 0x4000143C`; sibling entry `r0=2` at `0x40001484` | `0x40000EF4` | `0x4000143C` | moderate |
| `0x4000143C` / `0x143C` | **CP15 MMU/control-register setup** | ACTLR `0x6040`; TTBR0 `0x3F00404A`; TTBCR; DACR=1; SCTLR `0x20C5187D` | veneers `0x4000147C`, `0x40001484` | none | **high** (MMU config), low (policy) |
| `0x400017C0` / `0x17C0` | **One-time init of MMIO block `0x10402000`** | guard bit test; writes `1`, `0xFF`; six config words to `0x10401400..1C` | `0x40000F28` | none | moderate (idempotent init), low (device) |
| `0x4000148C` / `0x148C` | **Variant-specific init continuation (hook)** | pointer chain from `[0x40000060]`; `push {r4,r5,r6,r7,r8,sl,lr}`; MIDR re-read; `bl 0x400074AC` | computed `bxne` at `0x40000F58` | `0x400074AC` | moderate (entry is real), low (purpose) |

**Not named / not claimed:** no function is given a descriptive symbol; no subsystem identity, RTOS, AMP
role, or core assignment is asserted.

**DETECTED (observation only, H9c not pursued):** the reset routine polls the MMIO word at `0x100002F0`
with `wfe` and calls it once non-zero, and separately checks a pointer slot at `0x40000060` before a
MIDR-dependent path. This is *consistent with* a boot handoff to another component or agent, but it does
**not** identify ThreadX, an AMP arrangement, or which core runs what.

---

## 5. Architecture status after this pass

| Claim | Status | Basis |
|---|---|---|
| A32, little-endian, over the decoded windows | **CONFIRMED** (`confirmed.md` item 13) | unchanged; REA/Ghidra/LLVM all decode the same A32-LE |
| Core version (ARMv7VE vs ARMv8-A A32) — **H9b** | **UNKNOWN** | four banked MSRs need ≥v7VE; no sampled instruction separates v7VE from v8-A |
| Decoder languages used | `ARM:LE:32:v7` (REA) and `ARM:LE:32:v8` (Ghidra headless) | both are **tooling settings**, not silicon claims |
| Ghidra ARM language supports banked MSR | **NO** (observed) | v7 and v8 both mark `e121f303 e12df202 e125f302 e127f302` undefined |

---

## 6. Contradictions, tool limitations, and corrections

1. **REA cannot answer the full window alone.** REA's raw-binary import selects `ARM:LE:32:v7` and exposes
   no language parameter; the reset routine's banked-MSR block is undefined to Ghidra, so REA reports a
   32-byte function, zero callees, and a `halt_baddata()` decompilation. **REA-alone verdict for the
   targeted question: INCONCLUSIVE.** The combined decode above is PASS because the bytes are
   independently decoded by Capstone 5.0.7 and (for 60/64 words) Ghidra `ARM:LE:32:v8`.
2. **Ghidra v8 also fails on the same four words.** This is a Ghidra ARM-language gap, not evidence
   against ARMv8-A; Apple LLVM 21 `armv7ve`/`armv8a` and Capstone decode them. Do not read the Ghidra
   `<undefined>` as a byte-level contradiction of T-014's V-D1 result.
3. **`procedure_callees(FUN_40000ec0) = []` is an artifact of the truncation**, not evidence that the reset
   routine makes no calls. Likewise `procedure_callers` = `[]` even though `0x40000000` branches to the
   reset entry: the reference is an `UNCONDITIONAL_JUMP`, not a call edge.
4. **REA reported `0x4000147C` as "undecodable"** in an address lookup. That is because Ghidra never
   decoded the `bl` at `0x40000EF4` (the caller was truncated), so no function was created there. The bytes
   are valid A32: `bl 0x4000147C` is decoded by Ghidra v8 forced per-word and the target is a 2-instruction
   veneer. Do not mistake "no procedure" for "invalid instruction".
5. **Data island inside the window.** The 64-word window is 63 code words + the literal-pool word at
   `0x40000F78` (`0x40000060`); the block table in `scripts/disassembly/decode_reset_window.py` splits
   there. Any "64 instructions" count that treats the pool word as code is off by one.
6. **Import seed ≠ reset entry.** REA's raw `entry_point` is the mapping origin and the analysis seed. We
   used `0x40000000`; the reset entry `0x40000EC0` is reached through word 0. This affects which words
   Ghidra auto-creates (e.g. vector words 1–7 are not created in either image) but not the mapping.
7. **Correction to an in-task working note:** the literal at `0x40001804` is `0x10402000` (an MMIO address),
   not `0x40200000`. Only the corrected value is used above.
8. **No memory map is claimed beyond** "image byte 0 ↔ `0x40000000` (assumed)", stack top `0x3F010000`,
   TTBR0 `0x3F00404A`, and MMIO windows `0x10000xxx` / `0x10401xxx` / `0x10402xxx` observed in this window.

---

## 7. What T-016 should check (independent of this narrative)

1. Recompute both extracted-file SHA-256 values and the source gate from `extraction-manifest.md`; confirm
   the two ranges and that no other bytes were written.
2. Decode file bytes `0x0EC0..0x0FC0` with any v8-superset A32 decoder and confirm the three `BL` targets
   (`0x1180`, `0x147C`, `0x17C0`), the two `B` targets (`0xF7C`, `0xFA4`), and the literal pool word
   `0xF78 = 0x40000060`.
3. Confirm `0x40000060` contains `0x4000148C`, that `0x4000148C` begins `stmdb sp!,{r4,r5,r6,r7,r8,r10,lr}`,
   and reproduce the base-sensitivity arithmetic (§3.4) independently.
4. Re-run an LLVM differential on the four banked-MSR words and confirm Ghidra v7 **and** v8 mark them
   undefined — i.e. the gap is the Ghidra language, not the encoding.
5. Check the smoke-test caveat: A's vector words 1–7 are not auto-created as instructions in REA; confirm
   from raw bytes that they are still `B` instructions, not data.
6. Verify that the original `FPUPDATE.DAT` hash and mtime are unchanged after T-015.

---

## 8. Reproduction

```
# extraction (writes only the two approved files; refuses to clobber differing output)
python3 scripts/disassembly/extract_candidates.py

# window decode, callee heads, H9a chain and base-sensitivity table
python3 scripts/disassembly/decode_reset_window.py

# supplementary Ghidra v8 per-word decode (no auto-analysis, project deleted)
mkdir -p <temp>/t015-ghidra
/Users/yiweigao/Downloads/ghidra_12.1.4_PUBLIC/support/analyzeHeadless <temp>/t015-ghidra t015proj \
  -import firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
  -processor ARM:LE:32:v8 -loader BinaryLoader -loader-baseAddr 0x40000000 \
  -noanalysis -scriptPath scripts/disassembly/ghidra -postScript DumpA32Ranges.java -deleteProject
```

Script hashes at the time of this report:

| Script | SHA-256 |
|---|---|
| `scripts/disassembly/extract_candidates.py` | `816f0360186e3db63f99bf45c2a5a93376a88d19c49c9349ad16369958e44ee7` |
| `scripts/disassembly/decode_reset_window.py` | `1999bc1f7ccaa80108dcd556fcc004e9ec0b40a4a71f0a8f287d16d2d55a2492` |
| `scripts/disassembly/ghidra/DumpA32Ranges.java` | `daf9b1cefe431c0686f6805cbad8dc5190f2168b162efa2c431b6d3e4bfd3ee3` |

**Known environment:** Python 3.14.6, Capstone 5.0.7, Ghidra 12.1.4, JDK 25.0.5, Apple clang/LLVM 21.0.0,
macOS 26.6.2 / arm64. No byte of firmware was executed.
