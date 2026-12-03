# T-289 — C' the one-shot PA-0 read: the payload mode (static design only)

**Task:** T-289 (Linear `XHF-491`, project `P-XHF-2` H13). **Status: static design + offline
verification only.** The owner's direction of 2026-12-02 is explicit — *"Design C' — static design +
independent validation only. Do NOT run anything live."* No device, no USB, no camera, no network, no
extraction, no `tools/` or `tests/` write, no Linear/Notion write, no git commit. Nothing here is a
promotion; the lead owns canonical grades and the tool change.

**Deliverables:**

| Item | Value |
|---|---|
| This report | `research/disassembly/T-289-cprime-design.md` |
| Image + interpreter + classifier + fit | `scripts/disassembly/t289_cprime_image.py` — **62/62 checks**, exit 0 (1 = a self-check failed, 2 = the pinned tool or capstone is missing) |
| Measured-state evidence | `scripts/disassembly/t289_cprime_evidence.py` — **79/79 checks**, exit 0 (2 = an input hash differs) |
| Proposed image | **106 words / 424 B**, entry `0x40E4EF10`, end `0x40E4F0B8`, SHA-256 **`2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337`** |
| Placement | layout B, 27 × 16-B blocks `[0x40E4EF10, 0x40E4F0C0)`, **8 B margin** (the T-261 footprint) |
| Tool mode | **proposed, not applied**: mode 4, `--memread-cprime`, no host address (see §13) |

Both scripts are deterministic (two consecutive runs byte-identical), hash-gated and fail-closed.
`VA = 0x40000000 + slice_offset` is the inherited link convention (**PROVISIONAL**); all ranges are
end-exclusive `[start, end)`. The slice is the pinned 2.00 APP (`80350bd2…d923`), read only for the
builder/helper words; the CP15 values come from the two committed mode-0 captures; the layout budget
comes from the pinned tool source.

**Grades:** **PASS** = mechanically re-derived from committed bytes or a quoted architectural rule;
**PROVISIONAL** = reasoned, not measured; **UNKNOWN** = the held evidence cannot decide, with the
check that would settle it named.

---

## 0. Inputs and provenance

| Item | Value |
|---|---|
| `research/captures/memread-stage1b-capture-2026-12-01.txt` | SHA-256 `aad828f7c94a569d4400dea949adb3e93b8af8d3071de1f8a76379ab7e5ec7aa` (26 blocks) |
| `research/captures/memread-stage1c-capture-2026-12-01.txt` | SHA-256 `811c45082f1f13260196785aba4e1280358ac20e7f407835415817c24e9b0315` (26 blocks) |
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| `tools/h12/sidc-payload.py` (read only) | SHA-256 `6e690fa431f1d5855b4f07ce42cddc87e728df4e22f891acc1fa173c91b794e0` |
| Prior art relied on | **T-161** (the `0xB34` low-VA call), **T-218** (the window/XN map, the CP15 enable body), **T-249/T-258/T-261** (the payload skeleton, the output region, the layout-B span), **T-283/T-280/T-286** (the zero-pop k=1 trigger, n=2), **T-285** (the L1 map annotation, the in-image map/unmap pair), **F101/XHF-487** (the reset builder's PA-0 table live), **T-226/T-227** (TRE=0 semantics, the A7 TRM), **T-134** (the ThreadX/Linux mailbox alias), **T-017** (the vector/interworking context) |
| Architectural sources re-read for this task | **DDI0406C.c** (the PDF at the T-226 URL): B3.3.1 p. B3-1319/1320, B3.5.1 p. B3-1327, B3.7.1 p. B3-1356/1357 (Table B3-6), B3.7.4 p. B3-1362/1363, B3.10 p. B3-1381–1384, B3.10.5/6 p. B3-1389, B3.11.1 p. B3-1392, B3.11.2 p. B3-1393, B4.1.42 p. B4-1556/1557 (Table B4-3), B4.1.106 p. B4-1651, B4.1.154 p. B4-1729–1731, B4.2.2 p. B4-1746, Table B4-35 p. B4-1744; **DDI0464F** (Cortex-A7 MPCore TRM r0p5) §3.7, §4.2.3 Table 4.4, §4.3.31 Table 4.60 — read from the 2020 Internet Archive captures of ARM's infocenter HTML |
| Not used | REA/Ghidra (no instruction-level question remained that the raw words and clang did not settle); the legacy playground repository; a live round |

Every capture byte is re-parsed by the evidence script, not trusted from the runbook prose. The
runbook's §31–33 decode agrees with the bytes except where §15 notes a gloss.

---

## 1. Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T289-1** | The measured ThreadX-core MMU state is re-derived from the two captures: `MIDR 0x410FC075` (Cortex-A7 r0p5), `MPIDR 0x80000000` (MP-Extension format, `U=0` ⇒ multiprocessor, processor 0), `CTR 0x84448003`, `SCTLR 0x20C5187D` (`TRE=0`, `AFE=1`, `HA=0`), `TTBR0 0x3F00404A` (base `0x3F004000`, N=1, `IRGN=RGN=WB-WA`, `S=1`), `TTBCR 0x21` (`PD1=1`), `DACR=1` (domain 0 Client). 14/15 words identical across the two boots; only `TTBR1` bit 7 moved. | **PASS** |
| **T289-2** | The PA-0 L2 table (`0x3F006000..0x3F00603C`, 16 × `0x00005615`, F101 live) decodes to a **64 KB large page at PA 0**, `XN=0`, `TEX=101 C=0 B=1 S=1` (Normal WB-WA under `TRE=0`, T-226), `AP[2:1]=10` ⇒ **PL1 read-only / PL0 no access**, `AP[0]=1` ⇒ access flag set. | **PASS (bits)** |
| **T289-3** | On this core the architecturally required maintenance for a same-PE translation-table update to be seen by the walk is **store → DSB → TLB invalidate → DSB → ISB**; a D-cache clean is **not required** because the core includes the Multiprocessing Extensions (measured `MPIDR[31]=1` RAO + `ACTLR.SMP=1`; DDI0406C B3.3.1 p. B3-1320, B3.10 p. B3-1384 "not required with the Multiprocessing Extensions"), and the firmware's own map/unmap pair omits it. The design nevertheless includes a `DCCMVAU` (clean to PoU) as belt-and-braces. | **PASS (architectural) / the clean is conservative** |
| **T289-4** | The proposed image is instruction-complete, fits the proven layout-B span (**106 words / 424 B / 27 blocks / 8 B margin**), is byte-identical under a second encoder (clang), and every branch/literal target recomputes from the encoded stream. | **PASS (static)** |
| **T289-5** | A second invocation (`n=2`, the deterministic JPG read-open + stat-open, T-283) is a **NO-OP**: it increments the counter and tail-calls, and touches **no** CP15 register, no table word and does not mask interrupts. Interpreter scenario C2 + the guard-removal negative control. | **PASS (model)** |
| **T289-6** | The first round's outcomes (PASS / INCONCLUSIVE / REFUSED / FAIL / ANOMALY) and their byte patterns are pre-declared as pure functions and exercised on synthetic captures. | **PASS (static)** |
| **T289-7** | End-to-end on-device execution, and the content of PA 0. | **UNKNOWN** — this task runs nothing; the round is the test. |
| **T289-8** | That PA `0..0xFFFF` is fully bus-populated (no hole that returns an external abort on read). | **UNKNOWN** — the descriptor cannot guarantee the bus responds; see §8. |

**One sentence:** the precondition is met and the design is complete — 106 words that mask interrupts,
re-check the measured MMU state and the dormant PA-0 table, map `L1[0]` with the firmware's own
descriptor and the architectural maintenance, read the first 352 B of PA 0 through the mapping,
restore and verify `L1[0]=0`, restore the CPSR and tail-call the installed k=1 worker — with the
firmware's own map/unmap pair as the primary precedent and every deviation argued from DDI0406C.

---

## 2. The measured machine (re-read, not recalled)

`t289_cprime_evidence.py` parses the 26-block captures, checks `RES_COUNT=15` and recomputes
`RES_SUM` over the fifteen words (`0x94240D69` in 1b, `0x94240DE9` in 1c — the `0x80` delta is
`TTBR1` bit 7), and prints:

| # | Register | 1b | Decode |
|---:|---|---|---|
| 0 | CPSR | `0x6000001F` | System mode (0x1F), I=0, F=0 — the hook context |
| 1 | MIDR | `0x410FC075` | ARM, part 0xC07, r0p5 = **Cortex-A7** |
| 2 | MPIDR | `0x80000000` | bit31 **RAO=1** (MP-Extension format), `U`(bit30)=**0** ⇒ multiprocessor, `MT`(bit24)=0, Aff0=0 |
| 3 | CTR | `0x84448003` | format ARMv7; CWG=4, ERG=4, **DminLine=4 (64 B)**, **L1Ip=`0b10` (VIPT)**, **IminLine=3 (32 B)** |
| 4 | CLIDR | `0x0A200023` | separate L1 I/D, unified L2, LoC=2 |
| 5 | SCTLR | `0x20C5187D` | M=1, C=1, I=1, **TRE=0**, **AFE=1**, **HA=0**, XP=1 |
| 6 | ACTLR | `0x00006040` | L1PCTL=11, **SMP=1** (set before caches/MMU, the A7 requirement) |
| 7 | TTBR0 | `0x3F00404A` | base `0x3F004000` (N=1, x=13), **IRGN[1:0]=`01` WB-WA**, **RGN[1:0]=`01` WB-WA**, S=1, NOS=0, IMP=0 |
| 8 | TTBR1 | `0x00004002` / `0x00004082` | base `0x4000`; bit 7 varies boot-to-boot (unused: `PD1=1`) |
| 9 | TTBCR | `0x00000021` | N=1 (8 KB TTBR0 table, VA < `0x80000000`), PD0=0, **PD1=1** (TTBR1 disabled) |
| 10 | DACR | `0x00000001` | domain 0 Client — permission checks apply |
| 11 | PRRR | `0x00098AA4` | not consulted (`TRE=0`, T-226); recorded |
| 12 | NMRR | `0x44E048E0` | not consulted; recorded |
| 13 | VBAR | `0x40000000` | the APP vector base (T-017) |
| 14 | CONTEXTIDR | `0` | ASID 0; all descriptors are global (`nG=0`) |

The `MPIDR` decode is the instruction-accurate point that matters: in ARMv7 **with** the
Multiprocessing Extensions bit[31] is RAO and **U is bit[30]** (DDI0406C B4.1.106, p. B4-1651). So
`0x80000000` is *not* "U=1/uniprocessor" (a common misreading, and the one behind T-249's "MPIDR 0 or the core
ID" expectation) — it is the MP-Extension format marker with `U=0`, i.e. a multiprocessor system, processor
0. That is direct evidence for the core property the maintenance argument needs (§4), and it also
keeps the CPU1 question open rather than dismissing it.

---

## 3. Why the read is safe as Normal memory

**The positive evidence.** The only in-image writer of a VA-0 mapping is the reset builder
`0x400010A0` (T-051/T-161/T-218): it fills the L2 at `0x3F006000` with 16 × `0x00005615`, writes
`L1[0] = 0x3F006001`, and is reached from the reset path `0x40000EC0 → 0x40001180` (gated on
`byte[0x10000100] == 0`). F101 measured the 16 words live in RAM. Decoding `0x00005615`
(B3.5.1 p. B3-1327, Figure B3-5):

* `bits[1:0]=01` 64 KB large page; `base[31:16]=0x0000` ⇒ **PA 0**;
* `XN=bit15=0` executable; `TEX=101, C=0, B=1, S=1` ⇒ **Normal, Outer+Inner WB-WA** under `TRE=0`
  (T-226; Table B3-10 row `1BB`, Table B3-11);
* `AP[2]=bit9=1`, `AP[1:0]=bits[5:4]=01` ⇒ with `SCTLR.AFE=1` the **AP[2:1] model** applies
  (B3.7.1 p. B3-1356/1357, Table B3-6): `AP[2:1]=10` ⇒ **PL1 read-only, PL0 no access**;
  `AP[0]=1` is the **access flag** (B3.7.4 p. B3-1362) — the descriptor cannot generate an
  Access-flag fault, and with `HA=0` the hardware never writes it back. **A read causes no table
  write** (T-258 §3.3 made this point for the `0x3F005415` page; it holds here too).

**The 0xB34 evidence that PA 0 is code, not MMIO.** T-161 established, from two independent call
sites (`0x401ED134` in the DMA loader stub and `0x4000063C` in the in-slice backdoor/recovery
loader), that the firmware loads the literal `0x00000B34` and `blx`es it: a *call* that returns,
into the low 64 KB, immediately after writing code there. A `blx` that returns is executed
instruction memory. The SoC's peripherals are in the `0x10000000` window (the live L1 `0x100..0x104`
Device sections, T-285), and the app never places MMIO at PA 0. So the page holds executable
ROM/resident code, which is exactly what a Normal, cacheable, read-only leaf needs. The decisive
point is simpler than the memory-type taxonomy: the firmware *executes* through this same descriptor
(`XN=0`), so the page is code memory by use, and the descriptor's type is the Normal WB-WA that the
read relies on.

**Contrary evidence, stated.**
1. **The builder is chip-rev gated** (`byte[0x10000100]==0`). If it was skipped, the *live* table is
   the Boot-ROM's. F101 shows the builder's L2 fill *is* present in RAM, so the mapping we install
   via `L1[0]=0x3F006001` is bit-for-bit the builder's table; what is not established is whether the
   builder *ran this boot*. That does not matter for the payload: we point at the same L2 either way.
2. **What `0xB34` does is not decoded** (T-161 C8, INCONCLUSIVE). The call shape (a range operation
   immediately before executing just-written code) makes a by-MVA code-cache maintenance service the
   strong hypothesis — irrelevant to whether PA 0 is code memory.
3. **An external abort is still possible** if part of PA `0..0xFFFF` is not bus-populated. A
   descriptor cannot prevent a bus error. This is the real residual (§8), and the round is the test.
4. **The page is read-only at PL1**, so a stray write faults rather than corrupting ROM — a safety
   property, but also the reason the mapping cannot be used to patch PA 0.

---

## 4. The maintenance sequence: the firmware's own precedent, then the architecture

### 4.1 The firmware's exact sequences (re-derived from the slice)

Clear helper `0x40001840` (T-285 §5.3), ten words:

```
0x40001840  F57FF05F  dmb sy
0x40001844  E59F201C  ldr  r2,=0x3F004000
0x40001848  E3A03000  mov  r3,#0
0x4000184C  E5823000  str  r3,[r2]          ; L1[0] = 0
0x40001850  F57FF04F  dsb sy
0x40001854  EE083F37  mcr  p15,0,r3,c8,c7,1 ; TLBIMVA (MVA 0, ASID 0)
0x40001858  EE073FD5  mcr  p15,0,r3,c7,c5,6 ; BPIALL
0x4000185C  F57FF04F  dsb sy
0x40001860  F57FF06F  isb sy
0x40001864  E12FFF1E  bx   lr
```

Map helper `0x4000186C`, eleven words: the same shape with `LDR r2,=0x0001D406` (a 1 MiB identity
section, `AP[2:1]=10`, `XN=0`, Normal WB-WA) instead of `MOV r3,#0`. The reset path itself
(`0x400011A0/A8/B0`) does `TLBIMVA(0)`, `TLBIMVA(0x3F000000)`, `BPIALL`. **No cache clean appears
anywhere in the firmware's translation-table maintenance.** That is the primary precedent for what
the silicon accepts.

### 4.2 What the architecture requires

* **Table walks are a separate observer.** "A write to the translation tables … is only guaranteed to
  be seen by a translation table walk caused by an explicit load or store after the execution of both
  a **DSB** and an **ISB**" (DDI0406C B3.10, *TLB maintenance operations and the memory order model*,
  p. B3-1384). The walker does not snoop the store buffer; the DSB is the drain.
* **The clean rule is conditioned on the Multiprocessing Extensions.** The same page: "For an ARMv7
  implementation that does not include the Multiprocessing Extensions … if the translation tables are
  held in Write-Back Cacheable memory, the caches must be cleaned to the point of unification after
  writing to the translation tables and before the DSB." And the example sequence annotates the clean
  line: *"This operation is not required with the Multiprocessing Extensions."*
* **Why:** with the MP Extensions "translation table walks must access data or unified caches … of
  other agents participating in the coherency protocol, according to the shareability attributes
  described in the TTBR" (B3.3.1, p. B3-1320). The measured `TTBR0` walk attributes are
  **Inner WB-WA, Outer WB-WA, Outer Shareable** (§2), so the walk reads the very L1 D-cache the store
  wrote. This core includes the MP Extensions (DDI0464F §3.7; `MPIDR[31]=1` RAO; `ACTLR.SMP=1`).
* **Fault→valid needs no invalidation.** "Because a TLB never holds any translation table entry that
  generates a Translation fault … a change from a Translation table entry that causes a Translation
  fault … to one that does not fault does not require any TLB or branch predictor invalidation"
  (B3.10.1, p. B3-1381). So the **map** step's `TLBIMVA` is insurance against a stale entry from an
  earlier mapping (the in-image map helper could have run, §5.3 of T-285), not an architectural
  requirement. The *unmap* direction is the opposite: the TLB may hold the valid entry we just
  created, so it **must** be invalidated.
* **TLB invalidation completion:** "A TLB maintenance operation is only guaranteed to be complete
  after the execution of a DSB instruction", and "an ISB … causes the effect of all completed TLB
  maintenance operations … to be visible to all subsequent instructions" (B3.10, p. B3-1384).
* **No break-before-make needed.** The strong recommendation applies to changes of memory type,
  cacheability, or a writable output address (B3.10, p. B3-1382). `0 → page-table-pointer → 0` is not
  such a change; and a fault→valid transition is explicitly exempt (above).

### 4.3 The sequence this design uses

Per direction (map and unmap), with `r3 = 0x3F004000` and `r0 = 0`:

```
STR  r2, [r3]        ; L1[0] <- 0x3F006001 (map) / 0 (unmap)
DCCMVAU r3           ; clean the 64-B descriptor line to the PoU  (see below)
DSB  SY              ; the store is complete; the walker sees it (B3-1384)
MOV  r0, #0
TLBIMVA r0           ; invalidate the VA-0 entry (MVA 0, ASID 0)
DSB  SY              ; the invalidation is complete
ISB  SY              ; it is visible to all subsequent instructions
```

The clean sits **before** the DSB, matching the ARM example (`STR; Clean; DSB; Invalidate TLB; DSB;
ISB`, B3-1384); a clean after the DSB would also be ordered, but the documented order is the one
used.

**Which point does the clean target?** The PoU. On this core the walk reads the L1 D-cache itself
(B3.3.1 with the MP Extensions), so the store is already visible there after the DSB; the clean is a
no-op if the line is clean, and if some implementation detail made the walk bypass the L1 the clean to
the PoU (the L2, the level the L1 D and the unified L2 meet) is exactly the operation B3-1384 names
for the non-MP case. **Clean to PoC (`DCCMVAC`) is not used**: no other agent reads this table, and
persisting a descriptor to DRAM for a mapping that lives for microseconds is pointless.

**Why `DCCMVAU` and not `DCCMVAC`:** `DCCMVAU` = clean by MVA to **PoU** (`c7,c11,1`, Table B4-35
p. B4-1744), the operation the firmware's own code-range helper uses (`0x40002874`, T-161 C9).

**TLBIMVA vs TLBIALL — the choice.** `TLBIMVA` (`c8,c7,1`, Table B4-36 p. B4-1746) with `Rt = 0`
(MVA 0, ASID 0) invalidates the entry that translates VA 0 — including any cached intermediate
table-pointer entry for L1 index 0 (B3.10.6, p. B3-1389). It is **local** (not the `IS` broadcast
form), exactly as the firmware's helpers and reset path use it. Reasons:
1. the mapping we create is a 64 KB large page whose base VA is 0; the entry's MVA is 0, so a single
   MVA-0 invalidation covers the whole `[0, 0x10000)` window and the L1 table-pointer entry;
2. `TLBIALL` would also work but flushes the entire local TLB (including the running code's section
   and the `0x3F0` window), a needless perturbation for a one-shot read;
3. the descriptors are **global** (`nG=0`), and "with global entries in the TLB, the supplied ASID
   value is not checked" (B4.2.2 p. B4-1747);
4. no broadcast is warranted: §10 argues no other core walks this table, and broadcasting would
   perturb CPU1 for no gain.

**Deviations from the firmware's own sequence, each argued:**

| Deviation | Why |
|---|---|
| **No DMB before the store** | The helpers' leading `DMB` orders *prior* accesses; the ARM example is `STR` first, and the refusal checks' reads are already program-ordered by the branch dependency. Harmless either way; omitted for budget. |
| **Added `DCCMVAU`** | Not architecturally required with the MP Extensions (B3-1384), but one word, a no-op if clean, and exactly the non-MP fallback operation. Belt-and-braces for a one-shot consequential action. |
| **No `BPIALL`** | Branch predictors cache no translation data; a **data**-only mapping cannot affect instruction fetch, and B3-1381 says a fault→valid change needs no branch-predictor invalidation. The helpers' `BPIALL` follows their *section* map because that low page is also executed; ours is read only. |
| **The builder's `0x3F006001`, not the helper's `0x1D406`** | Both map PA 0 with identical attributes (`0x1D406` decodes to a 1 MiB section, `AP=101`, `TEX/C/B=101/0/1`, `XN=0`). The owner's precondition is the reset-path table (16 × `0x5615`), and `0x3F006001` is the reset path's own word — so the installed mapping is bit-identical to what the reset path writes. |

**One more in-firmware precedent:** the MMU-enable body `0x4000143C` puts an `ISB` after the ACTLR
(`0x40001444`) and after the SCTLR write (`0x40001460`) — the firmware already uses the
CP15-write→ISB idiom this sequence relies on.

---

## 5. The image

### 5.1 The words

106 words, entry `A = 0x40E4EF10`, end `0x40E4F0B8`. Generated by
`scripts/disassembly/t289_cprime_image.py` (hand encoder), cross-checked with clang
`-target armv7-none-eabi` byte-for-byte, decoded back by an independent decoder *and* by capstone
(a second decoder), with every branch/literal target re-derived from the encoded stream. `ip` is
`r12`.

```
 0  40e4ef10  E59FC184  ldr  ip,[pc,#0x184]     ; ip = OUT (literal)
 1  40e4ef14  E58C0018  str  r0,[ip,#0x18]      ; save r0 (the FS record)
 2  40e4ef18  E58C101C  str  r1,[ip,#0x1c]      ; save r1 (the k=1 node)
 3  40e4ef1c  E59C3020  ldr  r3,[ip,#0x20]      ; counter
 4  40e4ef20  E2833001  add  r3,r3,#1
 5  40e4ef24  E58C3020  str  r3,[ip,#0x20]
 6  40e4ef28  E59F2170  ldr  r2,[pc,#0x170]     ; SEED+1
 7  40e4ef2c  E1530002  cmp  r3,r2
 8  40e4ef30  1A000054  bne  0x40E4F088          ; n != 1 -> exit (NO CP15 TOUCH)
 9  40e4ef34  E10F2000  mrs  r2,cpsr            ; the entry CPSR
10  40e4ef38  E58C2038  str  r2,[ip,#0x38]      ; RES_CPSR
11  40e4ef3c  F10C00C0  cpsid if                ; mask IRQ+FIQ
12  40e4ef40  E59C0004  ldr  r0,[ip,#4]         ; mode
13  40e4ef44  E59C1008  ldr  r1,[ip,#8]         ; arg0
14  40e4ef48  E59C200C  ldr  r2,[ip,#0xc]       ; arg1
15  40e4ef4c  E3500004  cmp  r0,#4              ; mode 4 only
16  40e4ef50  13A020E0  movne r2,#0xe0
17  40e4ef54  1A000048  bne  0x40E4F07C          ; -> store(code)
18  40e4ef58  E3510000  cmp  r1,#0              ; arg0 == 0 (VA 0)
19  40e4ef5c  13A020E0  movne r2,#0xe0
20  40e4ef60  1A000045  bne  0x40E4F07C
21  40e4ef64  E3520E16  cmp  r2,#0x160          ; arg1 == 0x160
22  40e4ef68  13A020E0  movne r2,#0xe0
23  40e4ef6c  1A000042  bne  0x40E4F07C
24  40e4ef70  EE122F10  mrc  p15,0,r2,c2,c0,0   ; TTBR0
25  40e4ef74  E59F3128  ldr  r3,[pc,#0x128]     ; 0x3F00404A (the whole measured word)
26  40e4ef78  E1520003  cmp  r2,r3
27  40e4ef7c  13A020E2  movne r2,#0xe2
28  40e4ef80  1A00003D  bne  0x40E4F07C
29  40e4ef84  EE122F50  mrc  p15,0,r2,c2,c0,2   ; TTBCR
30  40e4ef88  E3520021  cmp  r2,#0x21
31  40e4ef8c  13A020E2  movne r2,#0xe2
32  40e4ef90  1A000039  bne  0x40E4F07C
33  40e4ef94  EE132F10  mrc  p15,0,r2,c3,c0,0   ; DACR
34  40e4ef98  E3520001  cmp  r2,#1
35  40e4ef9c  13A020E2  movne r2,#0xe2
36  40e4efa0  1A000035  bne  0x40E4F07C
37  40e4efa4  E59F1108  ldr  r1,[pc,#0x108]     ; L2 base 0x3F006000
38  40e4efa8  E3052615  movw r2,#0x5615
39  40e4efac  E3A00010  mov  r0,#16
40  40e4efb0  E4913004  ldr  r3,[r1],#4
41  40e4efb4  E1530002  cmp  r3,r2
42  40e4efb8  13A020E4  movne r2,#0xe4
43  40e4efbc  1A00002E  bne  0x40E4F07C
44  40e4efc0  E2500001  subs r0,r0,#1
45  40e4efc4  1AFFFFF9  bne  0x40E4EFB0          ; all 16 words checked
46  40e4efc8  E59F30D8  ldr  r3,[pc,#0xd8]     ; TTB 0x3F004000
47  40e4efcc  E5932000  ldr  r2,[r3]            ; L1[0]
48  40e4efd0  E58C2034  str  r2,[ip,#0x34]      ; RES_OBS_L1 (before the compare)
49  40e4efd4  E3520000  cmp  r2,#0
50  40e4efd8  13A020E3  movne r2,#0xe3
51  40e4efdc  1A000026  bne  0x40E4F07C          ; refuse: a mapping is already live
52  40e4efe0  E59F20C4  ldr  r2,[pc,#0xc4]      ; 0x3F006001
53  40e4efe4  E5832000  str  r2,[r3]            ; L1[0] = the reset builder's word
54  40e4efe8  EE073F3B  mcr  p15,0,r3,c7,c11,1  ; DCCMVAU: clean the line to PoU
55  40e4efec  F57FF04F  dsb  sy
56  40e4eff0  E3A00000  mov  r0,#0
57  40e4eff4  EE080F37  mcr  p15,0,r0,c8,c7,1  ; TLBIMVA(0)
58  40e4eff8  F57FF04F  dsb  sy
59  40e4effc  F57FF06F  isb  sy
60  40e4f000  E28C0040  add  r0,ip,#0x40        ; dest = OUT+0x40
61  40e4f004  E3A01000  mov  r1,#0              ; src = VA 0
62  40e4f008  E3A0C000  mov  ip,#0              ; checksum accumulator
63  40e4f00c  E3510E16  cmp  r1,#0x160
64  40e4f010  2A000003  bhs  0x40E4F024          ; end-exclusive
65  40e4f014  E4912004  ldr  r2,[r1],#4         ; THE TARGET READ
66  40e4f018  E4802004  str  r2,[r0],#4
67  40e4f01c  E08CC002  add  ip,ip,r2
68  40e4f020  EAFFFFF9  b    0x40E4F00C
69  40e4f024  E1A0200C  mov  r2,ip             ; sum
70  40e4f028  E59FC06C  ldr  ip,[pc,#0x6c]      ; OUT
71  40e4f02c  E58C202C  str  r2,[ip,#0x2c]      ; RES_SUM
72  40e4f030  E3A00058  mov  r0,#0x58           ; 88 words
73  40e4f034  E58C0028  str  r0,[ip,#0x28]      ; RES_COUNT
74  40e4f038  E59F2070  ldr  r2,[pc,#0x70]      ; "READ"
75  40e4f03c  E58C2030  str  r2,[ip,#0x30]      ; RES_MAGIC
76  40e4f040  E3A02001  mov  r2,#1
77  40e4f044  E58C2024  str  r2,[ip,#0x24]      ; RES_STATE = 1
78  40e4f048  E3A02000  mov  r2,#0
79  40e4f04c  E5832000  str  r2,[r3]            ; L1[0] = 0  (restore)
80  40e4f050  EE073F3B  mcr  p15,0,r3,c7,c11,1  ; DCCMVAU
81  40e4f054  F57FF04F  dsb  sy
82  40e4f058  E3A00000  mov  r0,#0
83  40e4f05c  EE080F37  mcr  p15,0,r0,c8,c7,1  ; TLBIMVA(0)
84  40e4f060  F57FF04F  dsb  sy
85  40e4f064  F57FF06F  isb  sy
86  40e4f068  E5932000  ldr  r2,[r3]            ; verify the read-back
87  40e4f06c  E58C203C  str  r2,[ip,#0x3c]      ; RES_L1_POST (before the compare)
88  40e4f070  E3520000  cmp  r2,#0
89  40e4f074  13A020E5  movne r2,#0xe5
90  40e4f078  0A000000  beq  0x40E4F080          ; success skips the refusal store
91  40e4f07c  E58C2024  str  r2,[ip,#0x24]      ; the shared refusal store
92  40e4f080  E59C2038  ldr  r2,[ip,#0x38]      ; the saved entry CPSR
93  40e4f084  E121F002  msr  cpsr_c,r2          ; restore
94  40e4f088  E59C0018  ldr  r0,[ip,#0x18]      ; saved r0
95  40e4f08c  E59C101C  ldr  r1,[ip,#0x1c]      ; saved r1
96  40e4f090  E59FF000  ldr  pc,[pc,#0]         ; tail-call the installed worker
97  40e4f094  E320F000  nop
98  40e4f098  4005B90C  .word TAIL              ; zp_image() patches -> 0x4005B8C4
99  40e4f09c  40E4EB00  .word OUT
100 40e4f0a0  5A5A0001  .word SEED+1
101 40e4f0a4  3F00404A  .word TTBR0 (measured)
102 40e4f0a8  3F004000  .word TTB
103 40e4f0ac  3F006001  .word L1E (the reset builder's L1[0])
104 40e4f0b0  52454144  .word "READ"
105 40e4f0b4  3F006000  .word L2 base
```

Every instruction is one word; the seven-word pool is `[0x40E4F09C, 0x40E4F0B8)`. Branch and literal
targets were recomputed from the encoded stream (script A1); clang assembled the same mnemonics to
the same 424 bytes (A2).

### 5.2 The steps and checks, in order, and what each rules out

| # | Check | Refusal | What it rules out |
|---:|---|---|---|
| 1 | `counter+1 == SEED+1` | (exit) | a second invocation doing the request again |
| 2 | save the entry CPSR | — | losing the pre-mask I/F state |
| 3 | `mode == 4` | `0xE0` | an unprepared region (mode 0) or a mode-0/1/2/3 request |
| 4 | `arg0 == 0` | `0xE0` | any other source VA — the payload cannot be pointed elsewhere |
| 5 | `arg1 == 0x160` | `0xE0` | a different length — the read is fixed |
| 6 | `TTBR0 == 0x3F00404A` (the whole word) | `0xE2` | a different table base **or** different walk attributes (the clean argument depends on them) |
| 7 | `TTBCR == 0x21` | `0xE2` | TTBR0 walks disabled / a different VA split |
| 8 | `DACR == 1` | `0xE2` | domain 0 not a Client (permission checks skipped) |
| 9 | all 16 words at `0x3F006000..0x3F00603C == 0x00005615` | `0xE4` | a different L2 — the read would go somewhere else |
| 10 | `L1[0] == 0` (recorded at `+0x34`) | `0xE3` | overwriting a live mapping (e.g. the low-VA service path's) |
| 11 | the map + maintenance | — | — |
| 12 | copy `[0, 0x160)` to `OUT+0x40`, accumulate the sum | — | — |
| 13 | `RES_COUNT=88`, `RES_SUM`, `RES_MAGIC`, `RES_STATE=1` | — | a partial capture |
| 14 | the unmap + maintenance | — | — |
| 15 | the read-back `L1[0] == 0` (recorded at `+0x3C`) | `0xE5` | a restore that did not land |
| 16 | restore the CPSR, tail-call | — | returning with interrupts masked |

The refusal codes are written to the **result block only** — a refusal performs **no table write and
no MMU change**, which is what "refusing (no writes)" must mean; the output region is the payload's
own RAM and the only place a code can be reported.

**The magic/checksum are deliberately not checked.** The request's address-affecting words (mode,
arg0, arg1) are exact-compared; a corrupted request that changes any of them is refused, and an
unprepared (zero) region is refused by `mode != 4`. The T-249 skeleton's `"REQ\0"` magic costs **six
words** (five instructions + one pool word) and the `mode+args+SALT` checksum **eleven**; together
they would take the image to 123 words / 492 B = **31 blocks**, four past the proven 27-block span
(§6.2). Restoring only the magic gives 112 words / 448 B = 28 blocks. Dropping both is the budget
decision; the cost is that a stale-but-well-formed mode-4 request from an earlier round would be
accepted, which the tool's P0/P1 baseline + read-back discipline already excludes. If the lead
prefers the full skeleton, the minimal-fit alternative is a 28-block span starting at `0x40E4EF00`
(8 B above object 1's short-name field, *unproven*) or 16 B past the proven span end
(`0x40E4F0D0`, still 0x18 below object 1's `+0x400` block) — both are placement changes, not
instruction changes. **This design keeps the proven 27-block span.**

### 5.3 The result block (unchanged layout, new field meanings)

| OUT+ | Field | Meaning |
|---|---|---|
| `0x00` | REQ_MAGIC | host-written (`0x52455100`), not checked |
| `0x04/08/0C/10/14` | mode/arg0/arg1/arg2/check | host request (mode 4, 0, `0x160`, 0, `0x5A5A5BBE`) |
| `0x18/1C` | SAVE_R0/R1 | the AllocNode arguments (restored for the worker) |
| `0x20` | COUNTER | seed+n; the guard acts only at seed+1 |
| `0x24` | RES_STATE | 1, or `0xE0/0xE2/0xE3/0xE4/0xE5` |
| `0x28` | RES_COUNT | 88 |
| `0x2C` | RES_SUM | the 32-bit sum over exactly the 88 copied words |
| `0x30` | RES_MAGIC | `0x52454144` "READ" |
| `0x34` | **RES_OBS_L1** | the `L1[0]` word seen before the write (must be 0) |
| `0x38` | **RES_CPSR** | the entry CPSR (must be `0x6000001F`) |
| `0x3C` | **RES_L1_POST** | the `L1[0]` word read back after the restore (must be 0) |
| `0x40..1A0` | DATA | the 88 captured words of PA `0x000..0x15F` |

`RES_OBS_L1` is stored **before** the compare, and `RES_L1_POST` before its compare, so a `0xE3` or
`0xE5` always carries the offending word (the T-261 `RES_DESC` discipline).

---

## 6. AAPCS, placement and fit

### 6.1 Register discipline

* Only `r0-r3` and `r12` are written (script B4 scans every destination); **no stack instruction**
  (B3), so `sp`/`lr` and `r4-r11` are untouched — the T-249/T-261 contract.
* `r0`/`r1` are saved at entry and reloaded before the tail, so the installed worker sees the
  AllocNode arguments it expects. `r2`, `r3`, `r12` and the flags are caller-saved (AAPCS).
* The CPSR's I/F bits are the only processor state changed during the body; the full entry CPSR is
  saved at `+0x38` and written back with `msr cpsr_c` **before** the tail.
* `r12` is reused three times and the image documents it: `OUT` at entry, the checksum accumulator in
  the copy loop, `OUT` again from the pool at `rdone`.
* The tail is `ldr pc,[pc,#0]` + `nop` + `.word 0x4005B90C`, the shape the tool's
  `_check_image_memread`/`zp_image()` expect.

### 6.2 Fit against the tool's budget (read from the pinned tool)

| Quantity | Value |
|---|---|
| Entry `A` | `0x40E4EF10` (window offset `0x100E`; `A % 4 == 0`) |
| Image | **424 B = 106 words**, `[0x40E4EF10, 0x40E4F0B8)` |
| Span | `[0x40E4EF10, 0x40E4F0C0)` = `0x1B0` = **27 × 16-B blocks** (the tool's `MR_CODE_SPAN`) |
| Margin | **8 B** (two words; the tool zero-pads the 27th block) |
| Upper boundary | object 1's `+0x400` block `0x40E4F0E8` → **0x30 B clear** |
| Lower boundary | object 1's short-name field ends `0x40E4EEF8` → the span starts `0x18 B` above it |
| Output | `[0x40E4EB00, 0x40E4ECA0)` = `0x1A0`; data at `+0x40` ⇒ **`0x160` B capacity = exactly 88 words** |

The image is **exactly the T-261 footprint** (106 words, 424 B, same entry and end), so the F87/F88
live-proven placement applies unchanged. The tail literal is at word 98 (`0x40E4F098`), occurs once,
and is followed by `OUT` — the `zp_image()` / `_check_image_zeropop` contract:
`words[tail-2..tail+1] == [ldr pc, nop, TAIL, OUT]` (script B1/B2).

---

## 7. The zero-pop k=1 contract and n == 2

**The slot.** The k=1 `AllocNode` hook grain is window offset `0x124A` (VA `0x40E4F14C`, `VFS+0x8AC`);
`AllocNode` does `ldr r3,[VFS+0x8AC]; blx r3` on every successful file open (T-280/T-283). The round
uses the established P0–P4 shape:

* **P0** OpenSession; two identical `0x124A` reads; two identical output-region reads (the baseline).
* **P0b** GetObjectHandles, then one `0x1008` per handle until the reply `fileType == 0x3801` (JPG);
  that object's `0x1008` is the dentry warm-up.
* **P1** write the 27 image blocks + the 26 request blocks and read both back.
* **P2** RMW-arm the **merged gadget** `0x40002740` (dword 3 from the fresh read) and fire one
  `0x1008`. This is the gadget's **first-ever invocation** (0 indexed callers, no branch/literal
  reference); it does `DCCSW` + `ICIALLU` and returns `0x2000`. The request pre-state must not move.
* **P3** RMW-arm the payload `0x40E4EF10` and fire one `0x1008`; capture the 26 output blocks.
* **P4** RMW-restore the installed worker `0x4005B8C4` and verify.

The restore is done first in the driver's `finally` block, so a host-side abort cannot leave a host
pointer in the slot across a power cycle (on a camera hang, a battery pull clears the RAM).


**n == 2.** One `0x1008` on a JPG reaches **two** k=1 AllocNode invocations — the header read's open
and the stat's open (T-283, DIRECT) — both sequential and both on the same LIFO node. The payload's
first nine words implement the guard:

* invocation 1: `counter 0x5A5A0000 → 0x5A5A0001`, acts;
* invocation 2: `0x5A5A0001 → 0x5A5A0002`, `bne` to `exit` — **before** `cpsid`, before any CP15
  register, before any table access; it writes only `+0x18/+0x1C/+0x20` and tail-calls.

So the second invocation is a NO-OP with respect to the MMU by construction, not by luck. The
interpreter proves it (C2: zero `L1[0]` stores, empty TLB, no `cpsid` in the event log, result block
untouched, tail called), and removing the guard makes the second invocation re-run (C4a), i.e. the
guard is load-bearing. The saved `r1` after the round is invocation 2's node — still a k=1 pool node,
which the round's entry checks require (T-283 C4).

---

## 8. The worst case, and the mitigations

**The shape.** The single dangerous read is `ldr r2,[r1],#4` at `0x40E4F014` (and its 87 siblings).
If the walk fails (the table is not what the pre-checks saw), or PA 0 raises an external abort, the
core takes a synchronous Data Abort at PL1. Exceptions are not masked by CPSR.I/F, so the abort
vector at `VBAR=0x40000000` (`0x40000010`, the Data Abort slot of the APP's own table) runs with
`L1[0]` still set. What
that handler does — report/reset or loop — is **UNKNOWN** (T-017 studied the table but not this
path's runtime behaviour). The two observable worst cases are:

1. **unclean reboot** (the T-261/T-258 abort class): RAM is re-initialised, so `L1[0]` and the
   output region are gone;
2. **hang**: a battery pull; RAM-only state, cleared on power-up.

**A TOCTOU window, stated.** Between the `L1[0] == 0` check (word 47) and the store (word 53) another
agent could map `L1[0]`; our store would then clobber it and our unmap would clear it. Interrupts are
masked, so the writer would have to be another core taking the low-VA service path in that
microsecond window; no such concurrent writer is known (the service path is a boot/loader path, not a
steady-state one). An `LDREX`/`STREX` pair would make the check-and-set atomic and turn a lost race
into a refusal, at ~4 words and one exclusives dependency; it is **not** used here because the
budget is exactly at the proven span and the race is hypothetical. If the lead wants it, the `L1[0]`
block is the place, and the image would grow to 110 words (440 B) — 28 blocks, i.e. the
placement alternative of §6.2.

**No persistent write.** The payload writes only `[0x40E4EB00, 0x40E4ECA0)` (its own output), the
four header words it always writes, and the `L1[0]` table word — all volatile RAM. It never touches
the SD card, internal storage, the `+0x890` hook slot, or PA 0 (which is PL1 read-only). The
pre-existing in-RAM FS state can be left inconsistent for the remainder of that boot if the abort
interrupts an unmount in flight; a remount re-reads the card. The tool's P4 restore-first `finally`
covers host-side aborts; a camera hang cannot be covered by software.

**Mitigations, in order of strength:**
1. **All checks precede the map** — a wrong CPU state or a wrong table refuses with a code and no
   table write.
2. **The mapping premise is the firmware's own** — the exact L2 the reset builder wrote (F101 live),
   the exact L1 word the builder writes, the measured walk attributes; nothing is inferred about the
   descriptor we install.
3. **The window is minimal and unmasked** — between the map's `ISB` and the unmap's `STR` there are
   three setup instructions and a six-instruction copy loop; no calls, no other CP15 writes, no reentrancy (IRQ/FIQ
   masked). The unmap is the first thing after the read.
4. **The unmap is verified** — the read-back must be 0, and the `TLBIMVA(0)+DSB+ISB` is what makes
   the walker see it (the interpreter's C4d shows the read-back alone cannot prove that; §5's
   sequence does both).
5. **The state word** (`+0x24`) reports the outcome when the payload *returns*. Its honest limit: it
   cannot be read after a hang or an abort — there is no way to observe RAM then — so it is a
   post-mortem for refusals, not a breadcrumb through the risky window. A mid-sequence phase word
   would add words (the budget has one spare) without a scenario in which it survives; the design
   does not pretend otherwise.
6. **`RES_OBS_L1` / `RES_L1_POST`** make a `0xE3`/`0xE5` self-diagnosing without a second round.

**The budget failure mode:** if the image did not fit, the right answer is to say so (this report
does, in §6.2/§5.2) and give the minimal-fit alternative — never to shrink a check silently.

---

## 9. Cache effects

The mapping is **Normal WB-WA** (`TEX=101 C=0 B=1`, `TRE=0`, T-226/B3.8.2), so the 352-B read
allocates lines in the L1 D-cache (and possibly the L2). After the unmap those lines remain. Why that
is harmless:

* **No aliasing.** For data caches "the behavior of accesses from the same observer to different VAs,
  that are translated to the same PA with the same memory attributes, is fully coherent", properties
  "consistent with implementing all caches that can handle data accesses as Physically-indexed,
  physically-tagged (PIPT) caches" (B3.11.1, p. B3-1392). There is no VA-tagged stale copy to hit
  through another mapping.
* **The content is stable and read-only.** PA 0 is ROM/resident code; the leaf is `PL1 RO`
  (`AP[2:1]=10`), so nothing in this invocation can dirty those lines. The cached lines are therefore
  neither stale nor dirty.
* **They are inert.** With `L1[0]=0` there is no VA that reaches them; they are evicted normally and
  no maintenance is needed. Cleaning them would write ROM content back for nothing.
* **The instruction side.** `CTR.L1Ip = 0b10` ⇒ the L1 **I-cache is VIPT** (Table B4-3), not PIPT as
  the brief's "PIPT caches" shorthand implies (the *data* side is the PIPT-behaving one). This does
  not matter here: the payload never executes from VA 0, and the boot's `0xB34` call already left
  I-cache lines for the same stable PA. The dangerous VIPT case — a VA remapped to a *different* PA
  with stale instructions — does not arise: we map VA 0 to the same PA 0 the firmware's own path
  uses, and we unmap it before returning. A later stage that re-maps VA 0 elsewhere must do its own
  I-cache maintenance; that is outside this payload.

---

## 10. The other core

**Per-core state.** `TTBR0`, `TTBR1`, `TTBCR`, `DACR` and the TLBs are banked per core (B4.1.154
p. B4-1729: "If the implementation includes the Security Extensions, this register is Banked"). Our
write to the shared `0x3F004000` table changes only *the table*; a core that does not point TTBR0 at
it never walks it, and our maintenance is local (non-`IS`).

**Does CPU1 walk it?**
* CPU0's path is the ThreadX one: `0x40000F3C mrc MPIDR; ands #3; bne 0x40000F4C` — Aff0≠0 goes to
  the AMP/Linux path (T-134 §3.1). CPU1's path restores **its own** `TTBR0/TTBR1/TTBCR/DACR/PRRR/NMRR`
  from the runtime blob at `0x40E48C60+` (`cpu1_register_restore 0x40007E58` / sibling, sites
  `0x40007ED4/0x40007EEC/0x40007EF8`; T-218 §4). So CPU1's TTBR0 is a different, runtime value — not
  established to be `0x3F00404A`.
* Linux maps its own views: `spca6500_internal_map[1] = {0xF1000000, pfn 0x3F000, 0x10000, 0x0A}` ⇒
  VA `0xF1000000` → PA `0x3F000000`, and `PAGE_OFFSET = 0x90000000` (T-134 C5/C6). Its page tables
  are Linux's, in the Linux `mem=` window — not `0x3F004000`.
* `TTBCR=0x21` is CPU0's register: it disables **TTBR1** walks (`PD1=1`) and has nothing to do with
  CPU1's TTBR0. The argument must not lean on it for CPU1; it doesn't.

**Residual, stated honestly.** CPU1's actual `TTBR0` lives in a runtime blob and is **UNKNOWN**.
Even in the worst case — CPU1 points at the same table — the transient entry is *benign*:
`L1[0]=0x3F006001` → 16 valid large pages at PA 0 with `AP=101`, `XN=0`, PL1 read-only. A
concurrent CPU1 walk of VA `[0,1 MiB)` would map PA 0 read-only, not fault, and the restore is
microseconds later. Linux uses no VA in `[0, 1 MiB)` (its vectors are high, `0xFFFF0000`, on ARMv7;
**PROVISIONAL** — not re-derived here). And CPU1's TLB is its own: our local `TLBIMVA` does not
invalidate it, which is the right choice precisely because CPU1 did not allocate that entry. The one
case that would need care is CPU1 sharing the table *and* using low VAs concurrently; no held
evidence shows that, and the fallback is benign.

---

## 11. Pre-declared outcomes for the first round

The classifier (`t289_cprime_image.py`, §6) is a pure function over (capture words, state, n):

| Outcome | Condition |
|---|---|
| **PASS** | `state=1`, `count=88`, `sum` = the host's own sum, `magic="READ"`, `+0x34=0`, `+0x3C=0`, and **all eight words at `0x00..0x1C` are B/BLX (`(w & 0x0E000000)==0x0A000000`) or LDR-pc (`(w & 0x0FFFF000)==0x059FF000`)** — an A32 vector table at PA 0, i.e. ROM/SRAM confirmed. `+0x38` should be `0x6000001F` (informational if not: it is the measured hook context). |
| **INCONCLUSIVE** | all-zero, all-`0xFFFFFFFF`, or a short-period repeat (period ≤ 4, ≤ 2 distinct words) over the first 32 words — unwritten/open-bus-like memory; or 6–7/8 vector-shaped slots; or a code-like body with no vector table (report the words, re-round); or `state=0` (the payload ran but published nothing — a non-first invocation or an interrupted write); or `n=0` (the hook never fired). |
| **REFUSED** | `state ∈ {0xE0,0xE2,0xE3,0xE4,0xE5}` — the payload refused before any table write; `+0x34`/`+0x3C` carry the word that caused `0xE3`/`0xE5`. `0xE2` means the live CPU state is not the twice-measured one: re-derive, do not retry. |
| **FAIL** | no capture: hang or reboot before/at the read — the §8 class. Record the phase from the log (pre-pop / post-pop) and whether the reboot followed the pop; power-cycle; state is volatile. |
| **ANOMALY** | `state=1` but `count/sum/magic` disagree, or the capture changed after the reseat, or a code block changed at the merged pop. Stop, capture the numbers, no retry. |

The contract text should travel with every outcome: *"`RES_OBS_L1`/`RES_L1_POST` are evidence, not a
confirmation of the template. A `0xE3` says a low mapping was already live (the U1 question of
T-285 §5.3); a `0xE4` says the L2 is not the builder's fill; a `0xE5` says the restore did not land
and the camera must be power-cycled, not reseated. None is a silent pass."*

**Expected shape, not a prediction:** a real ARMv7 vector table at PA 0 is eight branch or LDR-pc
words; the boot ROM's reset slot is almost certainly `B`. The eight bytes after `0x20` are the first
look.

---

## 12. The full-dump plan (a **later, separate** decision)

* **Rounds:** `0x10000 / 0x160 = 186` full rounds + a 64-B tail = **187 rounds** (the 187th is
  `[0xFFC0, 0x10000)`).
* **Per round:** host writes the request pre-state (counter back to `SEED`), arms the slot, fires
  one JPG `0x1008`, captures the 26 output blocks, restores the slot. The payload maps and unmaps
  `L1[0]` **twice per round** ⇒ **374 table writes** over the dump.
* **The merged gadget is needed only when the image is (re)written/executed for the first time.**
  Subsequent rounds reuse the installed image and the same I-cache lines; only the request block
  changes, so P2 and the image install can be skipped. (If the harness re-installs or re-arms the
  merged gadget every round it is harmless but doubles the trigger count.)
* **Why 0x160 and not more:** the output region `[0x40E4EB00,0x40E4ECA0)` has data capacity
  `0x1A0 − 0x40 = 0x160`; that is the T-261/T-268-proven cap. Between the output end and the code
  span there are **`0x270` = 624 B of *unlabeled* BSS** (`0x40E4ECA0..0x40E4EF10`, T-285
  `SPAN-APP-BSS`/UNKNOWN), so a 976-B/round region would cut the dump to **68 rounds** — but it is
  *unproven* space, and extending the output there is a T-255-style placement decision (a collision
  census + a live round), not a free win. **The first dump should use the proven 352 B/round.**
* **Risk accumulation:** the per-round abort risk is the same as round 1; 187 rounds multiply the
  exposure. Mitigations: stop on the first non-PASS; make each round's request/read-back
  self-verifying; never combine a dump round with a host file operation. No content within the page
  can fault once the descriptor is in place (PL1 RO, `AF=1`); the residual is a bus-level external
  abort on a hole (§8).
* **The payoff is bounded and concrete:** round 8 (`[0xB00,0xC60)`) contains **`0xB24` at offset
  `0x24` and `0xB34` at offset `0x34`** — the T-161 service pair — so ~9 rounds would decode the
  low-VA service body that T-161 named as the last missing H12 link.

---

## 13. The tool mode (proposed; the lead builds it, nothing here is applied)

1. **Constants block** after the T-261 block: `M4READ=False`, `MR4_ARG0=0`, `MR4_ARG1=0x160`,
   `MR4_IMAGE_WORDS=[the 106 words]`, `MR4_IMAGE_LEN=424`,
   `MR4_IMAGE_SHA256="2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337"`, and
   `use_m4_image()` setting `MR_IMAGE_*`, `MR_MAX_ENTRIES=0`, `MR_POOL_WORDS=7`.
2. **`_check_image_memread`** gains an `M4READ` branch: length 424, `MR_DATA_OFF + 4*88 <=
   MR_OUT_LEN`, no host address, the existing tail and code-span checks (the `ldr pc; nop; TAIL; OUT`
   sequence holds).
3. **CLI:** `--memread-cprime` implies `--memread-b`; it selects mode 4 with the fixed
   `(arg0,arg1)=(0,0x160)`; any `--src`/`--len` that disagrees is refused with rc 2 (the mode takes
   **no** host address).
4. **Plan:** `plan_memread` prints the mode-4 header; the request pre-state is
   `mr_prestate_blocks(4, 0, 0x160)` (checksum `0x5A5A5BBE` if the field is kept); the plan hash is
   new and re-pinned; the seven sealed plan hashes and the four check-image invariants must stay byte-identical.
5. **Sweep:** a mode-4 branch replaces the echo check: `counter == seed+n` (n from the driver; the
   round expects **2**), `state == 1`, `count == 88`, `sum` over the 88 words, `magic`, `+0x34 == 0`
   (hard), `+0x3C == 0` (hard), `+0x38 & 0x1F == 0x1F` (hard; the hook is PL1 System) and
   `+0x38 == 0x6000001F` (informational), `count >= 1`. Refusal codes map to **REFUSED**, not
   ANOMALY.
6. **Zero-pop:** `--zeropop --memread-cprime` installs the image at layout B and patches the single
   `TAIL` literal to `0x4005B8C4` (`zp_image()`); the existing `idx+1 == OUT` and ldr-pc/nop checks
   hold.
7. **Do not** change any existing plan/check-image hash; the mode is opt-in and non-default.

---

## 14. What remains UNKNOWN, and the check that would settle it

1. **The content of PA 0** — the round is the first look. (The full dump.)
2. **Whether PA `0..0xFFFF` is fully bus-populated** — an external abort on a hole is possible. Settle
   by the round's FAIL/ANOMALY shape and, if needed, a read of the page in 4-KB chunks so the failing
   offset is localised.
3. **Whether the reset builder ran this boot** (chip-rev gate `[0x10000100]==0`) — F101 proves the L2
   fill is present, so the mapping is the builder's word either way; the *history* question is settled
   by one baked read of `byte[0x10000100]` (T-285's secondary experiment).
4. **CPU1's actual TTBR0** (runtime blob `0x40E48C60`) and the true core count — `MPIDR` says
   multiprocessor (U=0), the SoC is dual-A7 (T-227-2); CPU1's table value needs a CPU1-side read or a
   blob capture. Until then §10's benign-fallback argument stands.
5. **What `0xB34` does** (T-161 C8) — round 8 of the dump decodes its first instructions.
6. **The abort handler's behaviour** on a Data Abort from this context — T-017 mapped the vectors; a
   live abort (only possible on a round) would tell. If it resets, the FAIL class is "unclean
   reboot"; if it loops, "hang".
7. **Whether the D-cache clean is strictly necessary** — architecturally not (MP Extensions), but the
   A7 TRM does not repeat the ARM ARM's walk-cache rule; the clean is kept as insurance. The check
   that would settle it is a variant round without the `DCCMVAU` (not proposed: no gain, added risk).
8. **The tool plan hash** for mode 4 — the lead derives it after applying the amendment.

---

## 15. Corrections proposed (lead-owned; nothing promoted)

| # | Record | As written | After this task |
|---|---|---|---|
| 1 | **T-261 §8.2** | "There is no `S` bit in an L2 descriptor: bits[31:16] are the base … with `TRE=0` the `1BB` row makes `TEX[0]` the shareable bit" | **WRONG.** The 64 KB large-page descriptor carries `S` at **bit[10]** (DDI0406C B3.5.1 p. B3-1327, Figure B3-5: `XN TEX[2:0] nG S AP[2] SBZ AP[1:0] C B 0 1`). `0x3F005415` has `S=1` **and** `TEX[0]=1`; the memory type/shareability conclusions are unchanged, only the field position. |
| 2 | **T-285 §0/T285-3/T285-4, DISC-2** | `AP=001` = "PL1 RW / **PL0 RW**"; Failure F99's "PL0 no access" called wrong | **WRONG under the measured `SCTLR.AFE=1`.** With `AFE=1` the AP[2:1] model applies and `AP[0]` is the access flag (B3.7.1 Table B3-6; B3.7.4): `AP[2:1]=00` ⇒ **PL1 RW / PL0 no access**; `AP[2:1]=10` ⇒ PL1 RO / PL0 no access. Failure F99's PL0 statement was right; T-285's "correction" was the error. No H12 conclusion changes; the labels do. |
| 3 | **The C' brief's "PIPT caches"** | "lines … stay in the PIPT caches" | Half-true: the **data** caches behave in the way the architecture describes as consistent with PIPT (B3.11.1), but the measured `CTR.L1Ip=0b10` says the **L1 I-cache is VIPT** (B4.1.42 Table B4-3). §9 argues the VIPT side is irrelevant here. |
| 4 | **Runbook §31, MPIDR gloss** | "MPIDR 0x80000000 (CPU0, a multiprocessor cluster)" | The gloss is **right**, but for a different reason than T-249's "MPIDR 0 or the core ID" expectation: with the MP Extensions bit[31] is RAO and U is bit[30] (B4.1.106 p. B4-1651); `0x80000000` ⇒ MP-format, **U=0 (multiprocessor)**, processor 0. Worth pinning so the next reader does not "correct" it to uniprocessor. |
| 5 | **T-249 §9** | "MPIDR 0 or the core ID" (expected) | The measured value is `0x80000000`; record it as the MP-format marker. |
| 6 | **T-161 §3.1** | "TEX / C / B / S / nG = 5 / 0 / 1 / 1 / 0" and `AP=101` | **Correct** (re-derived here). No change. |

---

## 16. Reproduction

```sh
python3 -I scripts/disassembly/t289_cprime_image.py      # 62/62, exit 0
python3 -I scripts/disassembly/t289_cprime_evidence.py   # 79/79, exit 0
```

Script SHA-256: image `3233dee134d3265c678c6e33949fd0879215971b6323e08bbca471ff2bee89a6`,
evidence `1333a66aed4b0b3e37830371c0008b430d97b65b7fbbccb8eff24d85e3858474`. Both are
deterministic (two runs byte-identical), open only the pinned files, write nothing in the
repository (the image script uses a private temp dir for the clang cross-check), and fail closed: the image script exits 2 if the tool's SHA-256 differs; the evidence script exits 2 if any
capture/slice/tool hash differs, and 1 on a failed check. The image script's clang cross-check needs
`clang` on PATH; without it the check fails (exit 1) rather than silently skipping.

---

## 17. Handoff

* **Result/grade: PASS (static design).** The image is instruction-complete and interpreter-verified;
  the measured state is re-derived; the maintenance is argued from the firmware's own precedent and
  DDI0406C; the fit is exact; the n=2 no-op is proven; the outcomes are pre-declared. **T289-7/T289-8
  stay UNKNOWN** — the round is the test, and an on-device run is a separate owner decision.
* **Paths:** this report; `scripts/disassembly/t289_cprime_image.py` (62 checks);
  `scripts/disassembly/t289_cprime_evidence.py` (79 checks). Image SHA-256 `2f583e99…c3337`
  (424 B, 106 words).
* **Key decisions:** (1) the reset builder's `0x3F006001` (not the helper's `0x1D406`); (2) full-word
  `TTBR0` check (it certifies the walk attributes the clean argument depends on); (3) `DCCMVAU` to
  the PoU + local `TLBIMVA(0)` (no clean to PoC, no broadcast); (4) the magic/checksum dropped to fit
  the proven 27-block span, with the full-skeleton alternative costed; (5) the guard before `cpsid`
  so n=2 touches no CP15 state.
* **Remaining UNKNOWNs:** PA 0's content; full bus population of the page; CPU1's TTBR0/core count;
  `0xB34`'s body; the abort handler's behaviour; the tool plan hash.
* **Single best next experiment:** **apply the §13 mode (a separate lead task), re-pin its plan hash,
  and run the first-round proposal behind the owner gate** — one merged pop, one payload pop, 88 words
  of PA 0 into the unchanged output region, with the abort clause and the four outcome texts of §11
  fixed in advance. The second round is already free: round 8 of the same image decodes `0xB24/0xB34`
  and would retire T-161's last static link.
