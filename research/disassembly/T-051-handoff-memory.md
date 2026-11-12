# T-051 — Handoff, memory regions, validation and processor state of the copy-and-jump boot mechanism (2.00)

**Task:** T-051 (fresh investigator; no prior T-051 output).
**Scope:** offline, read-only static analysis of exactly two approved slices. No extraction, no
execution/emulation, no device interaction, no payload/loader construction, no writes under
`firmware/`. No network. `FPUPDATE.DAT` was not imported or treated as code.
**Outputs:** this report; `scripts/disassembly/t051_lib.py`, `t051_map.py`, `t051_handoff.py`,
`t051_state.py` (all deterministic, read-only; exit codes in §9).
**Not used:** REA/Ghidra (no ephemeral target was needed), the t044/t045 hand decoders (own decoder,
BLX(imm) `H<<1` handled and controlled), any historical report as evidence for a new claim.

## 0. Inputs, conventions, method

| Item | Value | Verified |
|---|---|---|
| APP `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed at every script start, matches |
| UPD `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 B, SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | recomputed, matches |
| Source firmware 2.00 (label only) | SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | from `findings/confirmed.md` items 12/16; not re-read here |

Conventions: `f` = slice-relative offset; **`VA = 0x40000000 + f` is the PROVISIONAL link mapping, not a
physical map**; `orig(APP) = f + 0x8FE3D20`, `orig(UPD) = f + 0x000200`; every range is end-exclusive
`[start, end)`; instruction words are little-endian A32. `+0xNN` is a byte offset in the RAM struct named
in the sentence. Segment names (`DRAMPAR3`, `pispImemBuf=%x`, …) are *observed strings*, not proof of
behaviour.

Method: raw-word reads + Capstone 5.0.7 as disassembler; every consequential arithmetic step is recomputed
in `t051_*` with independent checks:

* branch targets recomputed by an own decoder and cross-checked against Capstone on `B`, `BL` **and**
  `BLX(imm)` with the `H<<1` term (the known t044/t045 defect is covered by a control: `0xFBFBFBFF` at
  `0x402A49D0` must yield `0x401A39D6`, exactly +2 vs the naive decoder);
* every LDR-literal slot resolved to its stored value (the raw `0x3F…` value census is float-contaminated;
  see §5.2, so only resolved sites are used);
* short-descriptor first/second-level fields decoded from raw bits (type nibble determines
  coarse-table/section/large-page — an early mis-decode of `0x5615` as a small page was caught and fixed,
  see §8.1);
* CP15 fields decoded from raw bit fields (`opc1, CRn, CRm, opc2`), not from mnemonic text.

---

## 1. Bottom line

| Question | Answer | Grade |
|---|---|---|
| **A1** region purpose | `0x3F000000` is the application's 64 KB boot RAM window: **stack top at `0x3F010000`** in *both* images, **first-level page table at `0x3F004000`** (`TTBR0=0x3F00404A` in both), a **16 KB staging block `0x3F000000..0x3F004000`** (0x200 header + 0x3E00 payload), and the **five-word handoff at `0x3F00D000`**. The handoff is `{pispBuf, size, pbaseBuf, dramParPtr, dramParLen}`: words 0–2 drive the stub's DMA copy and `blx`; words 3–4 are the `"DRAMPAR3"` DRAM-parameter image pointer/length consumed by the updater's restore task. | **PASS** (purpose), **PROVISIONAL** (VA↔PA) |
| **A2** init routines | Identifiable and reachable: reset stack setup (`0x40000EC0`/`0x40000340`); cache/TLB maintenance (`0x4000114C`, `0x40001180`, `0x40002924`, `0x400029D8`) plus the address-translation/cache helpers (`0x4002A7BC`, `0x4002A890`); MMU enable (`0x4000143C` APP, `0x400006B4` UPD); page-table builder (`0x400010A0` APP, **conditional**). Two fuller table-builders (`0x400012D4` APP, `0x400005C4` UPD) have **no reference anywhere in their slice**. No MPU (CP15 c6) write in any inspected range. | **PASS** |
| **A3** attribute assumptions | Descriptor bits are established (both mapped 64 KB windows: 64 KB large page, `XN=0`, `TEX=0b101 C=0 B=1 S=1`; `AP=0b001` for the `0x3F000000` window, `AP=0b101` for the VA-0 window). Their *meaning* is **not** established: `SCTLR.TRE=0` and `TEX[2]=1` route the memory type through `PRRR`/`NMRR` (c10,c2,0/1), which **neither image programs** in any inspected range. So "Normal executable RAM" vs "Device" is unresolved at the memory-type level. | **PASS** (bits) / **INCONCLUSIVE** (cacheability) |
| **A4** external dependencies | First-level table content (for every VA except 0 and `0x3F000000`), the DRAM-size strap `u8[0x10015872]&0x1F`, `PRRR`/`NMRR` reset values, the chip-revision byte `0x10000100`, the runtime device method, heap range, and `BKPT` handling. Physical placement remains UNKNOWN; no memory map is invented here. | **PASS** (identified) |
| **A5** APP vs UPD agreement | Same stack top, TTBR0 base, TTBCR/DACR/SCTLR values, handoff layout and stub protocol. They **differ** in: which table builder is reachable (APP has a conditional in-slice one; UPD's is unreferenced), the APP stub's extra low-VA call to `0x00000B34` (absent in UPD), the provenance of handoff `+0xC/+0x10` (APP: USB `0x4F3` buffer; UPD: globals outside the slice), and the presence of the strict `"DRAMPAR3"` consumer in UPD only. | **PASS** (differences enumerated) |
| **B1** who writes `+0x28/+0x2C/+0x3C` | `+0x28` ← payload u32[0]; `+0x2C` ← payload u32[4] (and `payload[12]≪8` on the `0x4F1` path); `0x4F4/0x4F5` swap them and skip the early stores; `+0x3C` ← payload u32[8] on `0x4F7`, with `0 → 0x40000000` in state 6. Store census matches T-045/T-046 exactly (3/4/2 stores). | **PASS** |
| **B2** conditional paths | sub-command guard `wIndex ∉ {0x4F4,0x4F5}`; 7-entry dispatch with `cmp #6` bound; state-6 zero-default for `+0x3C`; device-read return value tested but **log-only (no abort)**. | **PASS** |
| **B3** checks | APP dispatcher performs **no** range/alignment/length check on the three values. The only checks are inside the shared stub's address-translation helpers (`>0x3FFFFFFF`, 64-byte alignment, an upper limit read from a runtime strap), and they are **assert-shaped, not guards**: both failure paths call `0x40007148` (log → `bkpt #0`) and then **continue** to the translation (single epilogue). The APP `0x4F3` path's `memcpy` to `0x3F000200` uses the host-derived size as its length with **no in-window cap**, whereas the UPD consumer caps at `0x3E00`. | **PASS** (as description) |
| **B4** static field relationships | `+0x28/+0x2C/+0x3C →` wrapper args `r0/r2/r3 →` handoff `+0/+4/+8 →` stub DMA src/len-1/dst and `blx r4` (raw word 8). `+0xC/+0x10` (= struct `+0x34/+0x38`, the `0x4F3` RX buffer/size) `→` handoff `+0xC/+0x10 →` UPD copy to `0x3F000200` after `"DRAMPAR3"` check. | **PASS** (DATA FLOW), values UNKNOWN |
| **B5** host/runtime-dependent | The four payload u32s; heap base `[+0x20]`; `[+0x34]/[+0x38]`; device-read bytes and length; DMA acceptance of an address below `0x40000000`; whether `bkpt` traps. | **UNKNOWN** (by construction) |
| **C** execution state | Established: MMU+I/D-cache on (`SCTLR=0x20C5187D`), `VBAR=0x40000000`, D-cache clean/invalidate of `[base,base+0x800)`, DMA, I-cache invalidate of the same range (`c7,c5,1`/`c7,c5,7`, DSB/ISB), `cpsid i`, handoff write, `blx`. **Not** established: the mapping/attributes of `pbaseBuf`, any cache maintenance of the *payload* range, cross-core visibility of the handoff, and the low-VA `0x00000B34` target. The stub itself clears `CPSR.I` (re-enables IRQ) before the copy. | **PASS** (positive list) / **INCONCLUSIVE** (sufficiency) |

**One-sentence result:** the files establish *what state the mechanism sets up and what it merely assumes*;
they do **not** establish that any host-influenced destination is mapped, executable as Normal memory, or
that the copy succeeds — and the two preconditions the stub "checks" do not divert control.

---

## 2. Memory-region inventory (deliverable 1)

All VAs are link VAs (`VA = 0x40000000 + f`). "PA" is only quoted where a descriptor or the image's own
arithmetic encodes it; it is not a physical-placement claim.

| Region | What the bytes show | Evidence (VA / f / orig) | Grade |
|---|---|---|---|
| **`0x3F010000`** | Boot/exception stack top in **both** images: `movw sp,#0 ; movt sp,#0x3F01`; APP then `sp -= (MPIDR&3)<<11`, UPD `sp -= 0x800` if `MPIDR&1`. | APP `0x40000EC4/EC8` f `0x0EC4/0EC8`; UPD `0x40000344/0348` f `0x0344/0348` | **CONFIRMED** (instruction) |
| **`0x3F00F000..0x3F010000`** | Banked exception stacks. APP: `sp_irq=sp-0x710`, `sp_fiq=sp_abt=sp_und=sp-0x800` (`msr sp_irq/sp_fiq/sp_abt/sp_und`). UPD: mode-switch construction `cps #0xD2/#0x11/#0x17/#0x1B/#0x13`, IRQ stack at `sp-0x400`, then FIQ/ABT/UND at 0x10 intervals (`sp-0x420/-0x430/-0x440`). `0x3F00F000`/`0x3F00F800`/`0x3F00FC10` also appear as literal pool values in later UPD code. | APP `0x40000ED4..0x40000EEC`; UPD `0x40000354..0x4000038C` | **CONFIRMED** (arithmetic) |
| **`0x3F004000`** (16 KB) | First-level translation table: `TTBR0 = 0x3F00404A` in **both** images (base `0x3F004000`, attribute bits `0x4A`). APP's builder writes the table's slots at `0x3F004000` (entry 0) and `0x3F004FC0` (entry `0x3F0` = VA `0x3F000000`). The two second-level tables sit **inside** the table page at `0x3F006000`/`0x3F006400`, i.e. first-level entries `0x800`/`0x900`; that is only harmless because `TTBCR.N=1` leaves TTBR0 slots `0x800..0xFFF` unused (VA `≥0x80000000` goes to TTBR1). | APP `0x40001474`/`0x400012E4`; UPD `0x4000068C`/`0x400006EC`; builder `0x400010D8..0x40001124` | **CONFIRMED** (as TTBR0 base) |
| **`0x3F006000`, `0x3F006400`** | Second-level (coarse) tables referenced by the two first-level descriptors `0x3F006001` / `0x3F006401`; filled with 16 × `0x00005615` and 16 × `0x3F005415`; remainder zeroed to `0x3F0063FC` / `0x3F0067FC`. | APP `0x400010A0..0x40001128` | **CONFIRMED** (bytes) |
| **`0x3F000000..0x3F004000`** (16 KB) | Staging block. APP: `memcpy(0x3F000000, base+0x800, 0x4000)` (state 6); UPD: `memcpy(0x3F000000, buf+0x800, 0x4000)` and metadata words at `+0x1F8/+0x1FC`. Payload convention: 0x200 header + 0x3E00 payload = exactly up to the page table at `0x3F004000`. | APP `0x401E1FB0..0x401E1FBC`; UPD `0x4000F1F0..0x4000F200`, `0x4000F220/F22C`; APP `0x4F3` copy at `0x401E1C38..0x401E1C68` | **CONFIRMED** (writes) |
| **`0x3F000200`** | Stage-2 destination: header/payload base used by the APP `0x4F3` copy (memset `0x3E00` then memcpy `size`) and by the UPD `"DRAMPAR3"` restore (`len ≤ 0x3E00`, zero-fill to `0x3F004000`). 20 literal users in UPD, i.e. a shared block, not boot-only. | APP `0x401E1C50/1C64`; UPD `0x400012A8/1340/135C/1370` (+16 more) | **CONFIRMED** (address) |
| **`0x3F00D000..0x3F00D014`** (5 words) | Boot handoff. Written by the loader wrapper immediately before `blx`; read by the stub (`+0/+4/+8`) and, in UPD, by the startup restore task (`+0xC/+0x10`). No in-image initializer; BSS/DRAM content at reset UNKNOWN. Sits `0x3000` below the stack top, i.e. inside the stack's downward growth space — whether that is safe is a runtime property. | writers APP `0x401EB37C..0x401EB394`, UPD `0x4001233C..0x40012354`; readers APP `0x401ED070`, UPD `0x400123DC`, `0x400012C0` | **CONFIRMED** (writers/readers) |
| **`0x3F000000` as a page** | In-slice descriptor `0x3F005415` = 64 KB **large page**, base `0x3F000000`, `XN=0`, `AP[2:0]=0b001`, `TEX=0b101`, `C=0`, `B=1`, `S=1`. Encoded PA is identical to the VA (`VA & ~0x40000000 = 0x3F000000` either way). | APP `0x400010E0/113C/1124` | **PROVISIONAL** (descriptor; runtime table content conditional) |
| **`0x00000000..0x0000FFFF`** | Same builder maps the low 64 KB to PA 0 (large page `0x5615`, `XN=0`, `AP[2:0]=0b101`). This is exactly what the APP stub's unconditional `blx 0x00000B34` needs; the UPD stub has no such call. | APP `0x400010A4/10E4/1138`; stub `0x401ED130` | **PROVISIONAL** (descriptor + conditional builder) |

Other observations from the value census (not needed for the boot question, recorded so they are not
mistaken for new findings): the `0x3F00_xxxx` window is used by many unrelated app subsystems
(`0x3F00E000`, `0x3F003000`, `0x3F002000`, `0x3F00C518`, `0x3F00F910`, …). A raw word scan for
"0x3F00…" mixes addresses with IEEE-754 constants: of the 158 resolved APP LDR-literal values in that
numeric window, 44 are ≥ `0x3F800000` (`0x3F800000` = 1.0f, `0x3FF00000` = 1.0d hi word, `0x3FE921FB` =
π/2 fraction, …). Only resolved sites tied to a specific instruction are used for claims.

---

## 3. Handoff data-flow graph (deliverable 2)

Edge labels: **DIRECT** = contiguous instruction sequence; **DATA FLOW** = value produced at one site and
consumed at another with both sites named; **INDIRECT TARGET RESOLVED** = register target computed from a
named field; **UNKNOWN** = runtime object/host value not in the slice.

```
host bRequest 0x70 (state 2)
  -> 0x401E159C mov r0,#0x10000 ; 0x401E15A0 blx [0x401E202C]=0x40020D28
  -> 0x401E15A8 str r0,[0x40FD0D50+0x20]                      DIRECT
        heap base  = [struct+0x20]  (0x10000 bytes)            DATA FLOW (producer runtime)

host bRequest 0xFD (state 3)  path selection
  -> 0x401E1B00 sub r3,wIndex,#0x4F4 ; cmp #1 ; bls 0x401E1B4C  DIRECT (guard)
  -> 0x401E1B20 str payload[0] -> struct+0x28                     DIRECT
  -> 0x401E1B30 str payload[4] -> struct+0x2C                     DIRECT
  -> 0x401E1B44 ldr r5,[struct+0x28]  (r5 := pispBuf)              DIRECT
  -> 0x401E1B54 cmp r6,#6 ; ldrls pc,[pc,r6,lsl#2]                 DIRECT (7-entry table)
       +0x4F1 -> 0x401E1B7C : struct+0x2C := payload[12]<<8        DIRECT
       +0x4F4 -> 0x401E1CA8 : +0x2C := payload[0]; +0x28 := payload[4]  DIRECT (swapped)
       +0x4F5 -> 0x401E1CE4 : same as 0x4F4                         DIRECT
       +0x4F7 -> 0x401E1D20 :
          0x401E1D60 add r0,payload,#8 ; 0x401E1D74 str r0 -> struct+0x3C   DIRECT
          0x401E1D98/1DA0 state byte 0x40D79B21 := 6               DIRECT

state 6  (0x401E1F40)
  -> 0x401E1F58 ldr r3,[struct+0x3C] ; cmp #0 ; ldreq/moveq/stre q 0x40000000  DIRECT (default)
  -> 0x401E1F5C mov r0,#1 ; 0x401E1F70 blx [0x401E20DC]=0x40021C7C   INDIRECT TARGET RESOLVED (id)
  -> 0x401E1F7C ldr r3,[r0,#0x60]                                     INDIRECT TARGET RESOLVED (slot)
  -> 0x401E1F80/88 r1 = [struct+0x20]+0x800 ; r0=0xA ; r2=-1          DATA FLOW
  -> 0x401E1F90 blx r3                                                UNKNOWN method
  -> 0x401E1F94 cmp r0,#0 ; beq +2 ; (log only)                        DIRECT (non-fatal check)
  -> 0x401E1FA8..1FBC memcpy(0x3F000000, [struct+0x20]+0x800, 0x4000)  DIRECT/DATA FLOW
  -> 0x401E1FC8/1FD4 r0=[+0x28] r1=[+0x20] r2=[+0x2C] r3=[+0x3C]        DATA FLOW
  -> 0x401E1FD8 blx 0x401EB1EC                                        DIRECT

loader wrapper 0x401EB1EC
  -> r8=arg0(pisp) r6=arg1(base) r5=arg2(size) r7=arg3(pbase)          DIRECT
  -> 0x401EB300..338 DMA-copy static 0x401ED070 -> [base,base+0x800)   DIRECT (T-045/T-046)
  -> 0x401EB344 I-cache invalidate [base,base+0x800)                   DIRECT
  -> 0x401EB358 cpsid i                                               DIRECT
  -> 0x401EB37C..394 str r8->+0, r5->+4, r7->+8,
                        [0x40FD0D84]=[struct+0x34]->+0xC,
                        [0x40FD0D88]=[struct+0x38]->+0x10             DIRECT / DATA FLOW
  -> 0x401EB398 blx r6                                                 INDIRECT TARGET RESOLVED (base)

struct+0x34 / +0x38  (0x4F3 path, 0x401E1BF0/1BFC)
  = heap buffer + host-derived size of the 0x4F3 bulk-RX                 DATA FLOW (producer runtime)
  -> memcpy(0x3F000200, buf, size) after memset(0x3F000200,0,0x3E00)     DATA FLOW

static stub 0x401ED070 (now at base)
  -> 0x401ED070 ldr r3,=0x3F00D000 ; 0x401ED078..080 r5=[+4] r4=[+8] r0=[+0]   DIRECT
  -> 0x401ED088 blx 0x4002A7BC (phys of pispBuf)                       DIRECT (assert + translation)
  -> 0x401ED094 blx 0x4002A890 (phys of pbaseBuf + D-cache op)         DIRECT
  -> 0x401ED0E8/0EC/0F0 DMA 0x48=src, 0x4C=dst, 0x50=len-1              DIRECT
  -> 0x401ED130 blx 0x00000B34                                         UNKNOWN (low-VA service)
  -> 0x401ED140 msr cpsr_c, CPSR&0x7F  (clears I)                      DIRECT
  -> 0x401ED144 cmp r4,#0x40000000 ; beq -> blx 0x40000200             DIRECT (special case)
  -> 0x401ED154 blx r4  (raw handoff[+8])                              INDIRECT TARGET RESOLVED (raw)
  -> 0x401ED158 b . (self-trap if the payload returns)                 DIRECT

UPD startup task 0x4000125C
  -> 0x40001298/12A4 [0x10001300] != 0 -> skip whole restore            DIRECT (gate)
  -> 0x400012A8..12BC memcmp(0x3F000200, "DRAMPAR3", 8)                 DIRECT
  -> 0x400012C0..1304 handoff +0xC/+0x10 -> validated ptr/len           DIRECT + DATA FLOW
  -> 0x40001340 memcpy(0x3F000200, ptr, len) ; 0x40001354 memset to 0x3F004000  DIRECT
handoff +0xC/+0x10 in UPD = [0x400A2F20]/[0x400A2F24]                   UNKNOWN (BSS beyond slice)
```

**Field summary (APP struct `0x40FD0D50`, values confirmed by store census):**

| Field | Producer | Consumer | Grade |
|---|---|---|---|
| `+0x20` | `0x401E15A8` = malloc(0x10000) | `0x401E1F80/1FA8/1FCC` | CONFIRMED (producer), runtime value |
| `+0x28` | `0x401E1B20`, `0x401E1CCC`, `0x401E1D08` | wrapper arg `r0` → handoff `+0` | CONFIRMED |
| `+0x2C` | `0x401E1B30`, `0x401E1B90`, `0x401E1CB8`, `0x401E1CF4` | wrapper arg `r2` → handoff `+4` | CONFIRMED |
| `+0x34` | `0x401E1BFC` (`0x4F3` buffer), `0x401E1C78` | handoff `+0xC` via `0x40FD0D84` | CONFIRMED |
| `+0x38` | `0x401E1BF0` (`0x4F3` size) | handoff `+0x10` via `0x40FD0D88` | CONFIRMED |
| `+0x3C` | `0x401E1D74`; zero-default `0x401E1F6C` | wrapper arg `r3` → handoff `+8` → `blx` | CONFIRMED |

Store census in `[0x401E1200,0x401E2100)` (raw Capstone operand scan): `#0x28` → `{0x1E1B20, 0x1E1CCC,
0x1E1D08}`, `#0x2C` → `{0x1E1B30, 0x1E1B90, 0x1E1CB8, 0x1E1CF4}`, `#0x3C` → `{0x1E1D74, 0x1E1F6C}`,
`#0x34` → `{0x1E1BFC, 0x1E1C78}`, `#0x38` → `{0x1E1BF0}`, `#0x20` → `{0x1E15A8}`. No other writer of
these offsets in the window.

---

## 4. Instruction and processor-state evidence (deliverable 3)

**Range ledger for every window cited below** (`f` slice-relative, `orig` source-file, both end-exclusive):

| Window | VA | f | orig | Role |
|---|---|---|---|---|
| R1 | `0x40000EC0..0x40000F38` | `0x0EC0..0x0F38` | `[0x8FE4BE0,0x8FE4C58)` | APP reset: stacks, maintenance, MMU enable, VBAR |
| R2 | `0x400010A0..0x4000112C` | `0x10A0..0x112C` | `[0x8FE4DC0,0x8FE4E4C)` | APP page-table builder (conditional) |
| R3 | `0x40001180..0x400011C8` | `0x1180..0x11C8` | `[0x8FE4EA0,0x8FE4EE8)` | chip-rev gate, TLB/I-cache maintenance |
| R4 | `0x400012D4..0x40001388` | `0x12D4..0x1388` | `[0x8FE4FF4,0x8FE50A8)` | APP full-table init (unreferenced in-slice) |
| R5 | `0x4000143C..0x40001474` | `0x143C..0x1474` | `[0x8FE515C,0x8FE5194)` | APP MMU enable body |
| R6 | `0x401E1B00..0x401E1B48` | `0x1E1B00..0x1E1B48` | `[0x91C5820,0x91C5868)` | bRequest `0xFD` guard + early stores |
| R7 | `0x401E1B4C..0x401E1B7C` | `0x1E1B4C..0x1E1B7C` | `[0x91C586C,0x91C589C)` | sub-command dispatch + table |
| R8 | `0x401E1D20..0x401E1DA4` | `0x1E1D20..0x1E1DA4` | `[0x91C5A40,0x91C5AC4)` | `0x4F7` handler |
| R9 | `0x401E1F40..0x401E1FE0` | `0x1E1F40..0x1E1FE0` | `[0x91C5C60,0x91C5D00)` | state 6 |
| R10 | `0x401EB1EC..0x401EB39C` | `0x1EB1EC..0x1EB39C` | `[0x91CEF0C,0x91CF0BC)` | loader wrapper |
| R11 | `0x401ED070..0x401ED174` | `0x1ED070..0x1ED174` | `[0x91D0D90,0x91D0E94)` | static stub |
| R12 | `0x4002A7BC..0x4002A888` | `0x2A7BC..0x2A888` | `[0x900E4DC,0x900E5A8)` | source-address translation helper |
| R13 | `0x4002A890..0x4002A958` | `0x2A890..0x2A958` | `[0x900E5B0,0x900E678)` | destination translation + D-cache helper |
| R14 | `0x40007148..0x4000715C` | `0x7148..0x715C` | `[0x8FEAE68,0x8FEAE7C)` | assert (log + `bkpt #0`) |
| R15 | `0x40000340..0x400003BC` | `0x0340..0x03BC` | `[0x540,0x5BC)` | UPD reset + VBAR |
| R16 | `0x400006B4..0x400006E8` | `0x06B4..0x06E8` | `[0x8B4,0x8E8)` | UPD MMU enable body |
| R17 | `0x400012C0..0x4000138C` | `0x12C0..0x138C` | `[0x14C0,0x158C)` | UPD `"DRAMPAR3"` restore |
| R18 | `0x4001232C..0x40012358` | `0x1232C..0x12358` | `[0x1252C,0x12558)` | UPD wrapper tail |
| R19 | `0x400123DC..0x400124C8` | `0x123DC..0x124C8` | `[0x125DC,0x126C8)` | UPD stub |
| R20 | `0x40088178..0x400881B0` | `0x88178..0x881B0` | `[0x88378,0x883B0)` | UPD byte-compare used by the consumer |

### 4.1 Reset-time state (both images)

| Item | VA / f / orig | Words | Result |
|---|---|---|---|
| APP stack init | `0x40000EC4/EC8` f `0x0EC4/0EC8` orig `[0x8FE4BE4,0x8FE4BEC)` | `E300D000` `E343DF01` | `sp = 0x3F010000` |
| APP per-core displacement | `0x40000EC0/ECC/ED0` | `EE101FB0` (MPIDR `c0,c0,5`), `E2111003`, `E04DD581` | `sp -= (MPIDR&3)<<11` |
| APP banked stacks | `0x40000ED4..0x40000EEC` | `E24D3C07`, `E24D2B02`, `E2433010`, `E121F303`, `E12DF202`, `E125F302`, `E127F302` | `sp_irq=sp-0x710`, `sp_fiq=sp_abt=sp_und=sp-0x800` |
| UPD stack init | `0x40000344/0348` orig `[0x540,0x54C)` | `E300D000` `E343DF01` | `sp = 0x3F010000` |
| UPD banked stacks | `0x4000034C..0x4000038C` | `E3110001`, `124DDB02`, `E321F0D2`, `F1020011/0017/001B/0013` | `-0x800` if `MPIDR&1`, then IRQ at `sp-0x400` and FIQ/ABT/UND at 0x10 intervals |
| VBAR | APP `0x40000F2C..0x40000F38`; UPD `0x400003B0..0x400003BC` | `E3003000` `E3443000` `EE0C3F10` (`c12,c0,0`) `F57FF06F` | `VBAR = 0x40000000` |
| MMU enable | APP `0x4000143C..0x40001470`; UPD `0x400006B4..0x400006E8` | `E3063040`+`EE013F30` (`c1,c0,1` ACTLR=0x6040); `E59F…`→`EE023F10` (`c2,c0,0` TTBR0); `E3800020`+`EE020F50` (`c2,c0,2` TTBCR); `E3A03001`+`EE033F10` (`c3,c0,0` DACR=1); `EE013F10` (`c1,c0,0` SCTLR) | `TTBR0=0x3F00404A`, `TTBCR=0x21` (`0x22` on the `r0=2` veneer), `DACR=1`, `SCTLR=0x20C5187D` |

`SCTLR = 0x20C5187D` → `M=1`, `C=1`, `I=1`, `Z=1`, `XP=1`, **`TRE=0`**, `A=0`. `TTBCR=0x21` → `N=1`
(`TTBR0` covers `0x00000000..0x7FFFFFFF`), `PD1=1`. `TTBR0` low bits `0x4A` are cacheability/shareability
attributes of the *table walk*; they are not interpreted beyond the base (`0x3F004000`).

### 4.2 The page-table builder (`0x400010A0`, APP only, conditional)

```
0x400010A0  mov r3,#0 ; movw r1,#0x5615
loop A      r2 = 0x3F000000 + 0x6000 + r3 ; str r1,[r2] ; r3 += 4 ; until 0x40
            => 0x3F006000..0x3F00603C = 0x00005615 (16 words)
0x400010C0  r3=[0x4000112C]=0x3F00603C ; r2=[0x40001130]=0x3F0063FC
loop B      str 0,[r3,#4]! until r3==r2
            => 0x3F006040..0x3F0063FC = 0
0x400010D8  r3=[0x40001134]=0x3F004000 ; r2=[0x40001138]=0x3F006001
0x400010E4  str r2,[r3]          ; first-level entry 0 = coarse table @0x3F006000
0x400010E8  loop C: 0x3F000000+0x6400+r3 (r3=0..0x3C) = 0x3F005415
            => 0x3F006400..0x3F00643C = 0x3F005415 (16 words)
0x40001104  loop D: zero 0x3F006440..0x3F0067FC
0x4000111C  r2=[0x40001148]=0x3F006401
0x40001124  str r2,[r3,#0xfc0]   ; first-level entry 0x3F0 = coarse table @0x3F006400
```

Descriptor decode (own bit-level decoder, asserted):

| Word | Level | Type | Base | XN | AP[2:0] | TEX | C | B | S |
|---|---|---|---|---|---|---|---|---|---|
| `0x3F006001` | 1st | coarse table | `0x3F006000` | – | – | – | – | – | – |
| `0x3F006401` | 1st | coarse table | `0x3F006400` | – | – | – | – | – | – |
| `0x00005615` | 2nd | **64 KB large page** | `0x00000000` | 0 | `0b101` (PL0 RO) | `0b101` | 0 | 1 | 1 |
| `0x3F005415` | 2nd | **64 KB large page** | `0x3F000000` | 0 | `0b001` (PL0 RW) | `0b101` | 0 | 1 | 1 |

`bits[1:0]==0b01` at the second level is a **large page**, not a small page; the 16 identical entries are
the large-page slot replication (the aligned first entry of each 16-entry group defines the region).

**Deliberate table-page reuse (positive evidence for `TTBCR.N=1`):** the second-level tables at
`0x3F006000`/`0x3F006400` *are* first-level slots `0x800`/`0x900` of the same 16 KB table. With
`TTBCR.N = 1`, TTBR0 covers only `0x00000000..0x7FFFFFFF`, so slots `0x800..0xFFF` are unused and may hold
level-2 tables. If `TTBCR.N` were 0 the builder would corrupt the TTBR0 entries for VA `0x80000000+`; the
image therefore **depends on** the `N=1` configuration it writes at `0x40001450`/`0x400006C8`.
Reachability of the builder: two `BL` callers only — `0x40001198` (inside `0x40001180`) and `0x400012EC`
(inside `0x400012D4`); no literal word reference and no MOVW/MOVT pair. `0x40001180` runs the builder (and the TLB/I-cache
maintenance `c8,c7,1` on MVA 0 and MVA `0x3F000000`, then `c7,c5,6`) **only when the byte at
`0x10000100` is zero** (`ldrb r3,[0x10000000+0x100] ; subs r4,r3,#0 ; popne`).

**`0x400012D4` (full table init) has no direct branch, no literal word and no MOVW/MOVT pair naming it
anywhere in the APP slice.** `0x400005C4` (UPD equivalent) has **no such reference in the UPD slice**. Consequence: outside the
chip-rev-==0 path, the first-level table at `0x3F004000` — and therefore the mapping of every VA except
0 and `0x3F000000` — is established **before** these images.

### 4.3 Cache/barrier/maintenance sequence around the copy

APP wrapper order (f `0x1EB2FC..0x1EB398`):

```
0x401EB300 mov r1,#0x800 ; mov r0,r6 ; blx 0x4002A890   D-cache clean/invalidate [base,base+0x800)
                                                        (0x4002A890 -> bl 0x400029C0 -> op 0 dispatch
                                                         0x400028E4 table -> 0x40002A44; returns
                                                         r4 & ~0x40000000 at 0x4002A954)
0x401EB310..338  DMA copy static 0x401ED070 -> base      (T-045/T-046 direction)
0x401EB33C..348  r0=r6 ; r1=#0x800 ; blx 0x400029D8     -> bl 0x400029D0 (op 3) ; b 0x40002924
                 0x40002924 loop: mcr p15,0,r0,c7,c5,1
                                  mcr p15,0,r0,c7,c5,7   (stride 0x20)
                 0x400029AC/B0: DSB ; ISB
0x401EB34C mov r0,#1 ; blx 0x40055E88                  helper, role UNKNOWN
0x401EB358 cpsid i                                     CPSR.I := 1
0x401EB35C mov r0,#0 ; blx 0x40002374                  helper, role UNKNOWN
0x401EB37C..394 handoff writes +0..+0x10               (no barrier between store and blx)
0x401EB398 blx r6                                      enter the stub
```

UPD is the mirror (`0x4001219C`, cache helpers `0x4007E8CC` / `0x4008202C`, same `c7,c5,1`/`c7,c5,7`
words at `0x40081FAC/B0`, DSB/ISB at `0x40082000/04`).

Inside the stub (`0x401ED070`): MMIO `0x10000064 |= 0x40`, `0x10003008` bit0 clear; DMA
src/dst/len:regs; completion poll `ldrb [r2] ; tst #1 ; beq`; then `0x10003000 := 1`; `blx 0x00000B34`;
`msr cpsr_c, CPSR & 0x7F`; `cmp pbase,#0x40000000` → conditional `blx 0x40000200`; `blx pbase`; `b .`.

`msr cpsr_c` detail: the word is `E121F003` with `mrs` word `E10F3000`. `MRS` bit 22 (`R`) = 0, so the
source is **CPSR**, not SPSR/APSR (Capstone prints `apsr`). `and #0x7F` keeps bits `[6:0]` and therefore
**clears `I`** (IRQ enable) while preserving `F`, `T` and the mode field `M[4:0]`. So the wrapper masks
IRQ and the very first executed stub code re-enables it.

### 4.4 Address translation used by the stub (and what "check" means there)

`0x4002A7BC` (source) and `0x4002A890` (destination, plus D-cache op) have the same shape:

```
cmn r0,#0xC0000001      ; carry set iff addr >= 0x40000000
bhi  validate           ; addr > 0x3FFFFFFF
   (fall-through)  ->  log/assert (0x400070D8, code 0x22) -> test again -> 0x4002A870 (0x40007148)
validate:  bl 0x40002B0C  (returns (u8[0x10015872]&0x1F)<<6, a DRAM size in MB units)
           cmp addr, (ret+0x400)<<20 ; bhs -> assert path
           tst addr,#0x3F          ; bne -> assert path
           (same pair for addr+len-1)
0x4002A874 mov r0,r4 ; mov r1,r5 ; bl 0x400029C8 (dest variant: cache op)
0x4002A880 bic r0,r4,#0x40000000
0x4002A884 pop {…,pc}          <-- the only epilogue in [0x4002A7BC,0x4002A888)
```

`0x40007148` = `push {r3,lr}` → log string `0x40AE8A0A` → `bl 0x40021A08` → **`bkpt #0`** → `pop`. There is
**no early return**: every "failure" branch ends at the same translation and the same single epilogue.
Therefore:

* the alignment/range checks are **diagnostics, not guards**;
* `0x3F000000` (below `0x3FFFFFFF`) takes the assert path and is nevertheless translated to `0x3F000000`
  (`bic #0x40000000` is a no-op for it). The same holds for any address `< 0x40000000`;
* the only hard-coded bound is `(strap+0x400)<<20`, i.e. a runtime value.

### 4.5 The UPD `"DRAMPAR3"` consumer (validation reference point for B3)

UPD `0x4000125C` startup task, gate + pre-check + restore:

```
0x40001298 r3=[0x400013AC]=0x10001000 ; 0x4000129C ldr r3,[r3,#0x300]   ; 0x10001300
0x400012A4 bne 0x40001388                     ; non-zero -> skip everything
0x400012A8..12BC memcmp(0x3F000200, 0x4008F1AD, 8) ; beq 0x40001380 ("DRAM Param error" path)
0x400012C0 r3=0x3F00D000 ; r5=[+0xC] (ptr) ; r4=[+0x10] (len)
   checks: len!=0 and ptr!=0 (0x12DC/12E0)
           len <= 0x3E00                    (0x12E8/12EC)
           ptr & 3 == 0                     (0x12F0/12F4)
           (ptr>>28)&~2 == 8                (0x12F8..1304)   -> ptr in 0x8xxxxxxx / 0xAxxxxxxx
           ((ptr+len)>>28)&~2 == 8          (0x1308..1318)   -> end address in the same range
0x4000131C r0=ptr ; r1=0x4008F1AD ; r2 = 8 (sanitised end nibble) ; bl 0x40088178 (memcmp)
0x40001328 bne skip
0x40001340 memcpy(0x3F000200, ptr, len) ; 0x40001354 memset(0x3F000200+len, 0, 0x3E00-len)
```

`upd[0x8F1AD:0x8F1B5] == b"DRAMPAR3"`; the adjacent strings are `DRAM Param at %x, %x\n`,
`Restore DRAM Param\n`, `DRAM Param error\n` (DETECTED). The memcmp at `0x40088178` is a byte loop
(`str r4,[sp,#-4]! ; mov r3,#0 ; … ldrb r4,[r0,r3] … cmp r4,ip … cmp r3,r2 ; bne`).

**Asymmetry (B3):** the APP `0x4F3` path writes the same block to `0x3F000200` after
`memset(0x3F000200, 0, 0x3E00)` but copies `size = [struct+0x38]` bytes — the same host-derived value used
for the allocation and the bulk RX — with no `0x3E00` cap in the inspected block
(`0x401E1C38..0x401E1C68`). Whether the value is bounded before this block (USB stack, allocator) is
outside the inspected window.

---

## 5. Guards, conditionals and runtime dependencies (deliverable 4)

### 5.1 Guarded

| Guard | Site | Effect |
|---|---|---|
| `wIndex ∈ {0x4F4,0x4F5}` | `0x401E1B00..0B10` | skips the two early stores and enters dispatch with `r5=0` |
| sub-command bound `cmp r6,#6` | `0x401E1B54/58` | 7-entry table; other values go to `0x401E1DA8` |
| `+0x3C == 0` | `0x401E1F58..1F6C` | substitutes `0x40000000` |
| device-read return | `0x401E1F94/98` | **log only**; no abort, `memcpy` and loader still run |
| `0x10001300 == 0` | `0x40001298/12A4` | gates the whole UPD DRAM-param restore |
| `0x3F000200 == "DRAMPAR3"` | `0x400012A8..12BC` | pre-check of the staging block |
| UPD handoff `+0xC/+0x10` | `0x400012DC..1318` | nonzero, `≤0x3E00`, 4-aligned, in `0x8/Axxxxxxx` |
| `memcmp(...,"DRAMPAR3",8) == 0` | `0x4000131C..132C` | gate for the copy |
| `pbase == 0x40000000` | `0x401ED144/148` | extra `blx 0x40000200` before the jump |
| stub address preconditions | `0x4002A7BC` / `0x4002A890` | **assert-shaped** (see §4.4) — diagnostic only |

### 5.2 Not guarded (values accepted as-is)

`+0x28`, `+0x2C`, `+0x3C` (any u32; only `0x3C` has a zero-default); the `0x4F3` allocation/RX/copy size;
the size passed to the stub's DMA loop (only "odd → +1", chunked at 1 MB, no total bound).

### 5.3 Dependencies on earlier stages, runtime state, or unavailable documentation

1. **First-level table content** for all VAs except 0 and `0x3F000000`. Both images rely on it; the only
   *reachable* in-slice writer of the APP table (`0x400010A0`) runs solely on the `0x10000100 == 0` path,
   and the fuller builders (`0x400012D4` APP, `0x400005C4` UPD) have no direct branch, no literal word and
   no MOVW/MOVT pair naming them anywhere in their slice. Without that table the MMU enable at
   `0x4000143C`/`0x400006B4` would take an unknown translation.
2. **DRAM size strap** `u8[0x10015872]&0x1F` (functional limit in both translation helpers).
3. **`PRRR`/`NMRR`** reset values (memory type of `TEX[2]=1` descriptors).
4. **Chip-revision byte `0x10000100`** (selects the APP builder/maintenance path).
5. **Runtime device method** `[obj+0x60]` (bytes at `base+0x800`, read length `-1`) — UNKNOWN.
6. **Heap**: whether `malloc(0x10000)` and the `0x4F3` buffer return `≥0x40000000`, and in which alias.
7. **`BKPT` fault routing** at `0x40007148` (does the assert abort, spin, or return?).
8. **Low-VA service at `0x00000B34`** (APP stub only): a physical/mapped low-memory routine not in the
   slice.
9. **Cross-core consumption** of `0x3F00D000`: no D-cache maintenance after the five stores; same-core
   visibility is plausible, cross-core is not established.
10. **Interrupt state**: `cpsid i` at `0x401EB358` is undone by the stub's `msr cpsr_c` (`I=0`); whether an
    IRQ can be taken during the copy/jump depends on the interrupt controller setup, which is not in scope.

---

## 6. Alternative interpretations and blind spots (deliverable 5)

| Alternative | Assessment |
|---|---|
| **`0x3F000000` is an MMIO/device window, not RAM** | **Refuted for the stack/page-table use** (sp arithmetic, TTBR0 base, the `0x4000` memcpy, and the `"DRAMPAR3"` block all require writable storage). Retained for the *memory type*: `TEX=0b101` with `TRE=0` selects the type through `PRRR`/`NMRR`, which the images never program, so whether the mapping is Normal (cacheable or non-cacheable) or Device is unresolved. If the implementation's reset values resolve this encoding to Device, execution from the window would be architecturally unpredictable; if to Normal, it is cacheable. "RAM by role" therefore does not prove "Normal memory by attribute". |
| **The 64 KB window is physically `0x3F000000`** | Consistent with the in-slice descriptor (`base=0x3F000000`) and with the "clear bit 30" DMA arithmetic (no-op for `<0x40000000`). It is **PROVISIONAL**: the descriptor runs only on the `0x10000100==0` path, and the pre-existing table is not in the slice. No physical map is asserted. |
| **`pispBuf = 0x3F000000` is rejected by the stub** | **Refuted as a rejection.** The precondition fails, but the failure path is a log + `bkpt` and then the *same* translation; there is no early return (single epilogue at `0x4002A884`). What is unknown is whether the `bkpt` is fatal at runtime and whether the DMA accepts the resulting addresses. |
| **The `0x4F3` copy is the same operation as the `0x4F7` boot** | Not supported: `0x4F3` writes `0x3F000200` directly from the heap RX buffer; `0x4F7` arms state 6 which reads device #1 into `base+0x800`, copies to `0x3F000000`, and enters the stub. They share the `0x3F000000..0x3F004000` block and the 0x200/0x3E00 split, nothing else. |
| **Handoff `+0xC/+0x10` are for the stub** | Refuted: the stub reads only `+0/+4/+8`; `+0xC/+0x10` are read by the UPD startup task. |
| **The low `0x00000B34` call is a normal in-image function** | Refuted (no such VA in either image); it requires a low-address mapping or an MMU-off state at that point — a real processor-state assumption. |

Blind spots (explicit): computed/interior pointers (`base+offset` `0x3F00D000` consumers), other cores,
earlier stages (ROM/loader/partition table not in the inputs), runtime-written page tables, parameter-passed
structures, `PRRR`/`NMRR` reset state, the `0x400012D4`/`0x400005C4` builders' callers outside the slices,
the `memcpy`/`memset` bodies (`0x4000CDF0`, `0x40008B8C`, `0x400881B4`, `0x40088230` bodies not audited here),
and the two wrapper helpers `0x40055E88`/`0x40002374`. Negative statements are scoped to the inspected
windows, not to the images as a whole.

---

## 7. What static analysis of these slices cannot establish (deliverable 7)

1. That the runtime translation table at `0x3F004000` equals the in-slice builder's output, or that
   `VA 0x3F000000 → PA 0x3F000000` at the moment the boot path runs.
2. The memory type/cacheability of `0x3F000000`, of the code at `0x40000000`, or of any host-supplied
   `pbaseBuf` (needs `PRRR`/`NMRR` and the full table).
3. That `pbaseBuf` is mapped, executable, or writable when `blx` executes; the images never validate it
   against the table.
4. That the DMA controller accepts the translated addresses in any particular case, or that the DMA
   completes as polled.
5. The provenance/identity of device #1 and the byte content it delivers (device method UNKNOWN).
6. Whether the `bkpt` in `0x40007148` is fatal at runtime.
7. Whether any earlier stage persists, rebuilds, or clears the handoff between the writer and the consumer.
8. Anything about core count, affinity enforcement beyond the `MPIDR&3`/`MPIDR&1` masks, or cross-core
   ordering.
9. Whether the `0x4F3` size is bounded anywhere outside the inspected block.

---

## 8. Self-checks, corrections and controls

* **Early mis-decode corrected:** I first read `0x5615`/`0x3F005415` as small-page descriptors and the
  `0x3F006000/6400` tables as aliasing one page each. `bits[1:0]==0b01` at the second level is a **64 KB
  large page**; the 16 identical entries are slot replication and the base is `bits[31:16]`. The harness
  now asserts the large-page type and base explicitly.
* **Early over-claim corrected:** I first recorded the stub's translation helpers as "returning 0 on
  failure". They do not — the check paths call `0x40007148` and fall through to the single epilogue at
  `0x4002A884` after `bic r0,r4,#0x40000000`. The harness now asserts "exactly one epilogue" and the
  post-check translation, and §4.4/§6 state the weaker, correct conclusion.
* **Decoder control:** the `BLX(imm)` `H=1` word `0xFBFBFBFF` at `0x402A49D0` yields `0x401A39D6`
  (= naive `…D4` + 2). All cited `B`/`BL` sites are additionally cross-checked against Capstone.
* **Census control:** the raw `0x3F…` value scan is shown to be float-contaminated (44 of 158 resolved
  APP values ≥ `0x3F800000`); only LDR-literal *resolved* sites tied to a decoded instruction are used.
* **Negative controls that could have failed:** the UPD stub is asserted to contain **no** `0x00000B34`
  literal; the UPD consumer is asserted to contain each of its six checks; the store census is asserted to
  contain *only* the known offsets in the window.
* **Not a proof by count:** 293 assertions pass, but the claims that matter (DMA acceptance, mapping at
  runtime, `bkpt` behaviour, host values) are explicitly *not* covered by any assertion and are graded
  UNKNOWN.

---

## 9. Artifacts and exit codes (deliverable, with failures)

| Script | Result | Exit |
|---|---|---|
| `scripts/disassembly/t051_lib.py` | helpers (hash, A32, branch incl. BLX H, literal, CP15 fields) | import-only |
| `scripts/disassembly/t051_map.py` | 84 checks, 0 failures — regions, stacks, MMU values, builder, descriptor decode, reachability, literal census | **0** |
| `scripts/disassembly/t051_handoff.py` | 144 checks, 0 failures — producer/consumer graph, store census, stub checks, UPD consumer, assert-path semantics | **0** |
| `scripts/disassembly/t051_state.py` | 65 checks, 0 failures — reset state, cache sequence, barrier absence, PRRR/NMRR & MPU absence, descriptor bits | **0** |

Failures during development (all fixed in the *scripts*, none in another agent's files): a stale
`W==1` condition in the LDR-literal decoder; a wrong expectation of the BLX control target; a wrong
`+0x10` store order in the handoff window (the block is `str,str,str,str,ldr,ldr,str,blx`); and the two
substantive corrections in §8. No firmware or shared findings file was modified.

---

## 10. Proposed shared-findings text (for the lead; not applied here)

> **Memory regions and processor state of the 2.00 copy-and-jump boot path (T-051).** Both supplied images
> place the boot/exception stacks at the top of the `0x3F000000` 64 KB window (`sp = 0x3F010000`, APP
> `-2 KB/(MPIDR&3)`, UPD `-0x800` if `MPIDR&1`), put the first-level translation table at `0x3F004000`
> (`TTBR0 = 0x3F00404A`, `TTBCR = 0x21`, `DACR = 1`, `SCTLR = 0x20C5187D` → MMU/D-cache/I-cache on,
> `TRE=0`), and stage boot data at `0x3F000000` (16 KB: 0x200 header + 0x3E00 payload). The five-word
> `0x3F00D000` handoff is `{pispBuf, size, pbaseBuf, dramParPtr, dramParLen}`: words 0–2 feed the stub's
> DMA source/length/destination and the raw `blx` target; words 3–4 are the `"DRAMPAR3"` DRAM-parameter
> image pointer/length that the updater's startup task validates (nonzero, `≤0x3E00`, 4-aligned, pointer
> and end address in `0x8xxxxxxx`/`0xAxxxxxxx`, 8-byte tag compare) and copies to `0x3F000200`, gated on
> `0x10001300 == 0`. The APP USB `0x4F7` path supplies handoff words 0–2 from bRequest `0xFD` payload u32s
> (`+0x28/+0x2C/+0x3C`, `0` → `0x40000000`), with sub-command-dependent mappings for `0x4F1/0x4F4/0x4F5`;
> words 3–4 come from the `0x4F3` heap buffer/size (`struct+0x34/+0x38`). **No dispatcher-side validation
> of those values exists.** The only checks are in the shared stub's address-translation helpers
> (`>0x3FFFFFFF`, 64-byte alignment, a runtime upper limit) and they are assert-shaped: they call
> `0x40007148` (log → `bkpt #0`) and then perform the same translation through the function's single
> epilogue. Cache preparation is real but narrow: D-cache clean/invalidate of `[buffer, buffer+0x800)`
> before the stub DMA, I-cache invalidate of the same range after it (`c7,c5,1`/`c7,c5,7`, DSB/ISB), then
> `cpsid i`, the five handoff stores (no barrier between store and `blx`), and `blx`. The stub re-enables
> IRQ (`msr cpsr_c` with `CPSR&0x7F`) before the copy and calls a low-VA routine at `0x00000B34` (APP
> only). **What remains UNKNOWN:** the runtime content of the `0x3F004000` table for every VA except 0 and
> `0x3F000000` (the only in-slice builder runs on the `0x10000100==0` path; the APP full builder
> `0x400012D4` and UPD `0x400005C4` are unreferenced in their slices), the memory type selected through
> `PRRR`/`NMRR` (never programmed in the inspected ranges), whether `pbaseBuf` is mapped/executable, DMA
> acceptance, device #1's identity, and whether `bkpt` is fatal. This establishes the *state the mechanism
> sets up and assumes*, not that any host-influenced destination is executable.

**Do not promote:** "0x3F000000 is proven physical DRAM"; "the stub rejects out-of-range addresses";
"0x3F000000 staging is the stub's source by construction"; "the loader prepares the payload range";
"host bytes are executed"; "RAM-only execution is feasible".

---

## 11. One recommended next step (deliverable 8)

**Resolve the runtime first-level table for `VA 0x40000000` and `VA 0x3F000000` by finding the code that
publishes it before the reset path runs.** Concretely, in the APP slice: find the caller of
`0x400012D4` (or of `0x40001240`) that is *not* the unreachable chain, and identify what writes the
section entries at `0x3F005000..` (index `0x400`+) — the slot for `VA 0x40000000` — plus who writes
`PRRR`/`NMRR` if anyone does. This is a bounded static question (one call-graph walk + one store census on
a 16 KB table page), it is the load-bearing gap for both A3 and C, and it does not require hardware,
extraction, or execution. If no in-slice writer exists, the answer is a scoped negative that moves the
dependency to the earlier stage — which is itself the decision-relevant result.

Secondary (cheaper, and only if the above closes): decode `0x40055E88` and `0x40002374` (the two wrapper
helpers called immediately before the handoff writes) to see whether they quiesce DMA/interrupt sources —
this determines whether the loader's "state preparation" is complete or merely cache-coherent.
