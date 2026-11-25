# T-226 — DDI0406C TEX-remap semantics for section descriptor `0x40E15406`

**Task:** XHF-395 (T-226). **Question:** with `SCTLR.TRE = 0`, is the short-descriptor
`TEX[2:0]/C/B` encoding interpreted directly (not remapped through `PRRR`/`NMRR`), and if so what
memory type is `TEX=101, C=0, B=1, S=1`? **Scope:** external documentation research only. No device,
no firmware extraction, no disassembly, no Linear/Notion writes. Firmware-side facts
(`SCTLR = 0x20C5187D` with `TRE = 0`, the descriptor value, the identity-section loop) are taken
from the repo reports cited below and are **not** re-derived here.

**Verdict: PASS.** `TRE = 0` ⇒ direct interpretation; the type is **Normal memory, Inner and Outer
Write-Back Write-Allocate, Shareable (Inner Shareable)** — **not** Device. The candidate reading in
the task prompt ("Device memory, Shared") is **refuted**; the T-221 reading is confirmed.

---

## 0. Source of record

| Item | Value |
|---|---|
| Manual | *ARM Architecture Reference Manual, ARMv7-A and ARMv7-R edition*, **ARM DDI 0406C.c** (ID051414), © 1996–2014 |
| Copy read | PDF, 2,736 pp., `https://www.macs.hw.ac.uk/~hwloidl/Courses/F28HS/Docu/DDI0406C_C_arm_architecture_reference_manual.pdf`; section/table/page numbers below are the printed ones |
| Cross-check | ARM online HTML rendering of DDI0406**C.b** (`support.arm.com/documentation/ddi0406/cb/...`). Same wording; its HTML table numbers differ (**Table 12.10/12.11/12.12** = printed **B3-10/B3-11/B3-12**). DDI0406C.d is PDF-only and was not separately read. |
| Note | No clause differs between C.b and C.c in the passages quoted (both checked for B3.8.1–B3.8.3, B4 PRRR/SCTLR). |

---

## 1. Does TEX remapping apply when `SCTLR.TRE = 0`? — **No (architecturally direct)**

**`B3.8.1 Overview of memory region attributes for stage 1 translations` (p. B3-1366):**

> "The Short-descriptor translation table format can use either of these approaches, selected by the
> `SCTLR.TRE` bit:
> **TRE == 0**  Remap disabled. The `TEX[2:0]`, `C`, and `B` bits in the translation table descriptor
> define the memory region attributes. *Short-descriptor format memory region attributes, without TEX
> remap* on page B3-1367 describes this encoding."

**`B3.8.2 Short-descriptor format memory region attributes, without TEX remap` (p. B3-1367):**

> "When using the Short-descriptor translation table formats, TEX remap is disabled when `SCTLR.TRE`
> is set to 0."

**`B4 … SCTLR, TRE, bit[28]` (p. B4-1708):**

> "0  TEX remap disabled. `TEX[2:0]` are used, with the `C` and `B` bits, to describe the memory region
> attributes.
> 1  TEX remap enabled. `TEX[2:1]` are reassigned for use as bits managed by the operating system. The
> `TEX[0]`, `C` and `B` bits, with the MMU remap registers, describe the memory region attributes."

`PRRR`/`NMRR` are inputs to the attribute computation **only** in the `TRE = 1` scheme (`B3.8.3`, p.
B3-1368: "TEX remap is enabled when `SCTLR.TRE` is set to 1 … The `TEX[0]`, `C`, and `B` bits of the
translation table descriptors define the memory region attributes, by indexing `PRRR` and `NMRR`"),
and their architectural status is defined as follows:

**`B4 … Architectural status of PRRR and NMRR` (p. B4-1702):**

> "The function of these registers is architecturally defined only when the processor is using the
> Short-descriptor translation table formats and either:
> • `SCTLR.TRE` is set to 1
> • `SCTLR.TRE` is set to 0 and the processor has not invoked any IMPLEMENTATION DEFINED mechanism using
> MMU remap.
> Otherwise … their behavior is IMPLEMENTATION DEFINED …"

### 1a. The one honest caveat (quoted, not resolved by inference)

**`B3.8.3 … SCTLR.TRE, SCTLR.M, and the effect of the TEX remap registers` (p. B3-1371):**

> "When TEX remap is disabled, because the `SCTLR.TRE` bit is set to 0:
> • the effect of the MMU remap registers can be IMPLEMENTATION DEFINED
> • the interpretation of the fields of the `PRRR` and `NMRR` registers can differ from the description
> given earlier in this section.
> VMSAv7 requires that the effect of these registers is limited to remapping the attributes of memory
> locations. These registers must not change whether any cache hardware or MMUs are enabled. The
> mechanism by which the TEX remap registers have an effect when the `SCTLR.TRE` bit is set to 0 is
> IMPLEMENTATION DEFINED. The ARMv7 architecture requires that **from reset, if the IMPLEMENTATION
> DEFINED mechanism has not been invoked**:
> • If the PL1&0 stage 1 MMU is enabled and is using the Short-descriptor format translation tables, the
> architecturally-defined behavior of the `TEX[2:0]`, `C`, and `B` bits must apply, without reference to
> the TEX remap functionality. …
> Possible mechanisms for enabling the implementation defined effect of the TEX remap registers when
> `SCTLR.TRE` is set to 0 include:
> • a control bit in the `ACTLR`, or in a CP15 c15 register
> • changing the behavior when the `PRRR` and `NMRR` registers are changed from their IMPLEMENTATION
> DEFINED reset values."

So the correct statement is: **with `TRE = 0` the descriptor bits are authoritative by architecture,
unless the core exposes one of the listed IMPLEMENTATION DEFINED opt-ins.** This is narrower than T-218's
"routes the type through PRRR/NMRR" and wider than a flat "PRRR cannot matter".

---

## 2. What type is `TEX=101, C=0, B=1, S=1`? — **Normal, Write-Back/Write-Allocate, Shareable**

Descriptor `0x40E15406` decoded with the short-descriptor section format (values as reported in T-218):

| Field | Bits | Value | Meaning |
|---|---|---|---|
| `[1:0]` | 1:0 | `10` | Section (1 MiB) |
| `B` | 2 | 1 | see below |
| `C` | 3 | 0 | see below |
| `XN` | 4 | 0 | executable by descriptor |
| Domain | 8:5 | `0000` | domain 0 |
| `AP[1:0]` | 11:10 | `01` | — |
| `TEX[2:0]` | 14:12 | `101` | see below |
| `AP[2]` | 15 | 0 | `AP[2:0]=001`, PL1 RW |
| `S` | 16 | 1 | shareable |
| `nG` | 17 | 0 | — |
| `NS` | 19 | 0 | Secure |
| base | 31:20 | `0x40E` | identity |

**`B3.8.2`, Table B3-10 "TEX, C, and B encodings when TRE == 0" (p. B3-1367/1368), row:**

> "`1BB` | `A` | `A` | **Cacheable memory: `AA` = Inner attribute, `BB` = Outer attribute** | **Normal** | S bit"

with `BB = TEX[1:0] = 01` (Outer) and `AA = {C,B} = 01` (Inner), resolved by **Table B3-11 "Inner and
Outer cache attribute encoding" (p. B3-1368):**

> "`01`  Write-Back, Write-Allocate"

**`B3.8.2 … Shareability and the S bit, without TEX remap` (p. B3-1368):**

> "• Is ignored if the entry refers to Device or Strongly-ordered memory.
> • For Normal memory, determines whether the memory region is Shareable or Non-shareable:
> `S==1`  Normal memory region is Shareable."

**`A3.5.5 Normal memory` (p. A3-133):**

> "In a VMSA implementation, Normal memory that has the Shareable attribute but not the Outer Shareable
> attribute assigned is described as having the **Inner Shareable** attribute."

`TRE = 0` also means the `NOSn` outer-shareable fields cannot apply (B3.8.3, p. B3-1371: "The values of
the `NOSn` fields in the `PRRR` have no effect if … the `SCTLR.TRE` bit is set to 0 and the
IMPLEMENTATION DEFINED mechanism has not been invoked").

**Result:** `0x40E15406` ⇒ **Normal memory, Outer Write-Back Write-Allocate, Inner Write-Back
Write-Allocate, Shareable (Inner Shareable)**, `XN=0`, PL1 RW.

**The prompt's candidate "Device memory, Shared" is wrong**, and so is any reasoning that treats
`C=0` as "non-cacheable". Under `TRE = 0` the individual `C`/`B` bits do **not** carry their ARMv5-style
meaning; `TEX[2]=1` makes the whole entry a cacheable-Normal encoding
("When `TEX[2] == 1`, the translation table entry describes Cacheable memory, and the rest of the
encoding defines the Inner and Outer cache attributes: `TEX[1:0]` Define the Outer cache attribute.
`C, B` Define the Inner cache attribute." — B3.8.2, p. B3-1368).

---

## 3. Consequences

### 3a. Is the memory type statically decidable from the held firmware bytes? — **Yes, with three named qualifications**

1. **Architectural default applies.** `TRE = 0` + short-descriptor ⇒ B3.8.1/B3.8.2 tables, independent of
   any register the image never writes.
2. **IMPLEMENTATION DEFINED opt-in not excluded by the descriptor** (B3.8.3, p. B3-1371; B4-1702). It is a
   property of the core/SoC (`ACTLR`, CP15 c15, or "PRRR/NMRR changed from reset values"), not of the
   entry. Repo evidence (T-051 row A3, T-218 §4: CPU0 never programs `PRRR`/`NMRR`; only the CPU1 fastboot
   restore writes `c10,c2`) removes the third trigger on the CPU0 path; the `ACTLR`/`c15` triggers are
   **not** excluded by anything held and require the SoC TRM.
3. **Stage 2 override / runtime table.** B3.8 (p. B3-1366): "For an implementation that includes the
   Virtualization Extensions and is operating in a Non-secure PL1 or PL0 mode, the Non-secure PL1&0 stage 2
   translation can modify the memory attributes assigned by the stage 1 translation." Separately, the
   *runtime* L1 entry must equal this computed value (T-218: the table is Boot-ROM-built); that is a
   runtime question, unchanged by this report.

Within those limits: the attribute is a pure function of the descriptor bits, so "PRRR values are
unknown ⇒ type unknown" (T-218 §4, T-051 A3) no longer holds.

### 3b. Store→fetch visibility: does "Device, non-cacheable" remove the need for cache maintenance? — **No such exemption exists; and the region is cacheable anyway**

**Instruction fetch is never made coherent by the memory type or the Shareable attribute** —
`A3.9 Caches and memory hierarchy → Instruction coherency issues` (p. A3-158):

> "In addition, the ARM architecture does not require the hardware to ensure coherency between
> instruction caches and memory, **even for regions of memory with Shareable attributes**. This means
> that for cacheable regions of memory, an instruction cache can hold instructions that were fetched
> from memory before the context synchronization operation.
> If software requires coherency between instruction execution and memory, it must manage this coherency
> using the `ISB` and `DSB` memory barriers and cache maintenance operations …"

`A3.5.5 Normal memory` (p. A3-132) states the same exclusion for shareability: "These attributes do not
affect the coherency requirements of: … instruction fetches".

**What the memory type does and does not buy** — `A3.5.6 Device and Strongly-ordered memory` (p. A3-136):

> "Address locations marked as Device or Strongly-ordered are **never held in a cache**."
> "The architecture does not permit speculative data accesses to memory marked as Device or
> Strongly-ordered."

So **Device memory removes at most the data-cache *clean*** (there is no dirty line), not the ordering or
the instruction-side maintenance. The required sequence is defined unconditionally by operation, not by
type — `B2.2.9 Ordering of cache and branch predictor maintenance operations` (p. B2-1289/1290) and
`Example B2-1 Cache cleaning operations for self-modifying code`:

> "• A `DSB` is required to guarantee the completion of all cache maintenance operations that appear in
> program order before the `DSB` instruction."
> "• Software must execute a context synchronization operation after the completion of an instruction
> cache maintenance operation, to guarantee that the effect of the maintenance operation is visible to any
> instruction fetch."
> "Completion of the `DMB` does not guarantee the visibility of all data to other observers. For example,
> all data might not be visible to a translation table walk, or to **instruction fetches**."

```
STR     <Rx>, [instruction location]
DCCMVAU [instruction location]   ; clean D-cache by MVA to PoU
DSB
ICIMVAU [instruction location]   ; invalidate I-cache by MVA to PoU
BPIMVAU [instruction location]
DSB
ISB
```

and `A3.5.4 Concurrent modification and execution of instructions` (p. A3-130): except for
`B`, `BL`, `NOP`, `BKPT`, `SVC`, `HVC`, `SMC`, "the effect of the concurrent modification and execution of an
instruction is UNPREDICTABLE", and "instruction modifications must be explicitly synchronized before they
are executed" via the sequence above.

**Scoped negative (checked, not assumed):** in the ARMv7-A VMSA text I found **no** clause declaring an
instruction fetch from Device memory UNPREDICTABLE; the ARMv7-A control is XN
(`B3.7.2 Execute-never restrictions on instruction fetching`, p. B3-1359 — fetch requires `XN = 0`,
read permission, no other Prefetch Abort). The flat rule "Any instruction fetch must access only Normal
memory. If it accesses Device or Strongly-ordered memory, the result is unpredictable" is in the
**Armv7-M** ARM (DDI0403D), a different architecture, and must not be imported here. Searched: A3.5–A3.9
and B3.7–B3.8 of DDI0406C.c; no whole-manual semantic search claimed.

**One-line consequence for the project:** the `0x40E4Exxx` window is *cacheable* Normal (both levels
Write-Back Write-Allocate, Inner Shareable), so a host store can remain dirty in L1/L2 and a subsequent
fetch of those bytes is architecturally **not** guaranteed to see them; the "non-cacheable ⇒ visible
without maintenance" argument is unavailable twice over — the type is cacheable, and the architecture
grants no memory-type exemption from `ICIMVAU`/`BPIMVAU` + `DSB` + `ISB` in any case. The T-221 §6
observation (no clean/`I`-invalidate on the `0x1027` path) therefore stays a live H12 hazard, now resting
on a **known** memory type instead of an unknown one.

---

## 4. Contradiction list (for the lead)

| # | Record | Claim as written | Status after this check |
|---|---|---|---|
| 1 | T-218 §4, T-051 A3, T-201, T-054 | "`TRE=0` and `TEX[2]=1` route the type through `PRRR`/`NMRR`; values not in-image ⇒ type UNKNOWN" | **REFUTED** (architecturally) by B3.8.1/B3.8.2/B4-1702. Survives only as the B3.8.3 IMPLEMENTATION DEFINED opt-in, which is a core property, not a PRRR-value question. |
| 2 | Task brief (T-226) | `TEX=101 C=0 B=1 S=1` = "Device memory, Shared" | **REFUTED** — Table B3-10 row `1BB` + Table B3-11 ⇒ Normal WB-WA (Inner+Outer), Shareable. |
| 3 | T-221-7 / T-224 | "`TRE=0` makes the section type descriptor-defined (Normal WB-WA)" — graded PROPOSED, EXTERNAL-RULE | **PASS**, now primary-sourced (B3.8.1, B3.8.2 Table B3-10/B3-11, B4-1708). Candidate for promotion; the B3.8.3 caveat must travel with it. |
| 4 | T-060 note (task-board entry) | "TRE is bit 29=1 (both prior bit claims wrong)" | **CONTRADICTED** — DDI0406C.c B4-1708: `TRE, bit[28]`; bit[29] is `AFE`. Any conclusion that depended on "bit 29 = TRE" should be reopened, scoped to that claim. |
| 5 | T-051 A3, closing sentence | "If the implementation's reset values resolve this encoding to Device, execution from the window would be architecturally unpredictable" | **UNSUPPORTED (scoped)**: no ARMv7-A/VMSA clause found that makes execution from Device memory unpredictable (A3.5.6, A3.9, B3.7.2 searched). The rule exists only in the Armv7-M ARM. |

`hardware/fcc-notes.md` needs no correction from this task (no memory-attribute text there); nothing
proposed for it.

---

## 5. Missing evidence someone else can obtain

1. **SoC identity and TRM/ACTLR map** — to exclude the B3.8.3 IMPLEMENTATION DEFINED TEX-remap opt-in
   (`ACTLR` bit or CP15 c15). This is the *only* remaining way `TRE = 0` could still remap.
2. **`CTR` (CP15 c0,c0,1) and `SCTLR.C/I` at the moment of the store** — tells which cache levels exist and
   whether the payload store can actually allocate (attribute is fixed; implementation effect is not).
3. **Runtime L1 entry for index `0x40E`** (read-only debug peek) — confirms the Boot-ROM-built table equals
   the in-image template.
4. **Whether stage 2 / Virtualization Extensions are in use** (Non-secure PL1/PL0) — the only architectural
   override of stage 1 attributes (B3.8, p. B3-1366).

## 6. Claims

| ID | Claim | Grade |
|---|---|---|
| T226-1 | With `SCTLR.TRE = 0`, short-descriptor `TEX[2:0]`, `C`, `B` define the attributes directly; `PRRR`/`NMRR` are not consulted except via an IMPLEMENTATION DEFINED opt-in | **PASS** (DDI0406C.c B3.8.1, B3.8.2, B3.8.3, B4-1702, B4-1708) |
| T226-2 | `TEX=101, C=0, B=1, S=1` = Normal, Outer WB-WA, Inner WB-WA, Shareable (Inner Shareable) | **PASS** (Table B3-10 row `1BB`; Table B3-11; B3.8.2 S-bit clause; A3.5.5) |
| T226-3 | The candidate "Device, Shared" is incorrect | **PASS** (refuted by T226-2) |
| T226-4 | The type is statically decidable from the descriptor, subject to the B3.8.3 opt-in and a possible stage-2 override | **PASS (scoped)** |
| T226-5 | The architecture provides no memory-type exemption from `ICIMVAU`/`BPIMVAU` + `DSB` + `ISB` before executing newly written instructions | **PASS** (A3.9 p. A3-158; A3.5.4 p. A3-130; B2.2.9 p. B2-1289/1290) |
| T226-6 | Device/Strongly-ordered locations are never cached, so only the data-cache clean is type-dependent | **PASS** (A3.5.6 p. A3-136) |
| T226-7 | No ARMv7-A/VMSA clause makes an instruction fetch from Device memory unpredictable | **INCONCLUSIVE-scoped negative** (searched A3.5–A3.9, B3.7–B3.8 only) |

**Single best next check:** obtain the SoC TRM page for `ACTLR` and any CP15 c15 "TEX remap enable"
control; if the core exposes none, T226-4 becomes unconditional for this firmware path.

---

## Addendum — 2026-11-25 — T-227 (XHF-397): public iCatch documentation for the B3.8.3 TEX-remap opt-in

**Question.** T-226 left one caveat: DDI0406C `B3.8.3` allows an IMPLEMENTATION DEFINED opt-in
("a control bit in the `ACTLR`, or in a CP15 c15 register", or non-reset `PRRR`/`NMRR`) to enable TEX
remapping with `SCTLR.TRE = 0`. Does public iCatch V50-class documentation define such a control?
**Scope:** external documentation only; no device, no firmware, no Linear/Notion writes. Retrieval
date 2026-11-25. All web sources are untrusted evidence.

**Answer.** No public iCatch document defines such a bit, and there is no public V50 TRM: the SoC data
sheet is customer-gated and shipped with the licensed development platform. But the mechanism lives in
the **ARM core**, not the SoC, and iCatch's own public V50M product brief names the V50 series CPU as
**dual-core ARM Cortex-A7**. The public, Non-Confidential Cortex-A7 MPCore TRM (ARM DDI 0464F, r0p5)
enumerates *every* `ACTLR` bit and *every* CP15 c15 register: none is a TEX-remap control, and every
unassigned `ACTLR` bit is Reserved RAZ/WI (§3 below). For the documented A7 core the opt-in therefore
does not exist. The only open link is the X-half-level identity "V50A = the documented V50-series A7",
which remains **PROVISIONAL**; the iCatch-specific residue is **UNKNOWN (documentation-gated)**.

### 1. Public iCatch documentation — what exists and at what access level

| # | Source (retrieved 2026-11-25) | Content relevant here | Access level / grade |
|---|---|---|---|
| I1 | iCatch official **V50** product page, `https://www.icatchtek.com/ProductContent/821b81be3f454b7d99c831dec5664ba9` (live host unreachable from this network; read from Wayback capture 2023-10-01, `https://web.archive.org/web/20231001223706/https://www.icatchtek.com/ProductContent/821b81be3f454b7d99c831dec5664ba9`) | "V50 Series offers two different packages, **V50A** and **V50M**, where V50M has an embedded DRAM"; feature list says "Dual 32-bit RISC CPU"; Download: "V50M product brief_v1.0.pdf" | Public web page. **Primary vendor** (marketing level) |
| I2 | iCatch **V50M Product Brief**, file `V50M-Product-Brief-20190308`, 2 pp., `https://www.icatchtek.com/Upload/201906130908416276171.pdf` (archived: `https://web.archive.org/web/20231001223706id_/https://www.icatchtek.com/Upload/201906130908416276171.pdf`) | p1 "**Processor Cores: Dual-Core ARM Cortex-A7 processors up to 800MHz**"; p2, under DEVELOPMENT PLATFORM → "Documentation: … **SoC data sheet**, schematics and layout files" | Public PDF. **Primary vendor**; no registers defined |
| I3 | iCatch **DataSheet Download Center**, `https://dsdoc.icatchtek.com/` | "This is a download website for our customer to download product datasheet." "Login information is application by our Sales, please ask our Sales to create an account." Login wall; no anonymous downloads | **Gated** (customer/Sales account). Primary vendor |
| I4 | Wasintek (distributor) **V50M** page, `https://www.wasintek.com/h-pd-60.html` | Same feature list (reseller text: "双核ARM cortex-A7"), republished "iCatch V50M 芯片规格书.pdf" link | Public. Third-party reseller; marketing level |
| I5 | FCC W2Z-02100008 exhibits | Block diagram, schematics, operational description, software security info are **not public** (baseline: `hardware/fcc-notes.md` §2) | Public photos only; no register documentation |

**Negative scope for "public TRM":** web searches on iCatch V50/V50A/V50M + datasheet/TRM, Sunplus
SPCA6500 datasheet/technical reference, plus the official iCatch site and its Wayback captures, the
gated datasheet portal, and distributor pages. No TRM, reference manual or programming guide was found
in public. The vendor's own product brief lists the "SoC data sheet" only under development-platform
documentation (I2), and the download portal requires a Sales-issued account (I3). This is consistent
with the earlier external-evidence note (`research/protocol/external-v50-family-boot-evidence.md` §3
item S10, 2026-11-13).

### 2. The decisive register is a core register, so the core TRM is the right document

`B3.8.3` names only core-side mechanisms: an `ACTLR` bit or a CP15 c15 bit (plus non-reset
`PRRR`/`NMRR`). A SoC data sheet describes integration; it cannot add bits to core system registers.
iCatch's public brief supplies the missing identification: dual-core ARM Cortex-A7 (I2), with V50A and
V50M as package variants of the same V50 series (I1). The applicable public register document is
therefore ARM DDI 0464F.

### 3. Cortex-A7 MPCore TRM — complete enumeration, no TEX-remap control

**Document:** *Cortex-A7 MPCore Technical Reference Manual*, **ARM DDI 0464F** (ID051113), r0p5,
marked **Non-Confidential**. `developer.arm.com`/`support.arm.com` return HTTP 403 (Akamai) from this
network, so the pages were read from Internet Archive captures of ARM's own infocenter HTML
(`http://infocenter.arm.com/help/topic/com.arm.doc.ddi0464f/…`, capture 2020-01). Section/table numbers
are the printed ones.

- **§4.3.31, Table 4.60 — `ACTLR` bit assignments:** `[28]` DDI · `[15]` DDVM · `[14:13]` L1PCTL ·
  `[12]` L1RADIS · `[11]` L2RADIS · `[10]` DODMBS · `[6]` SMP. All remaining bits — `[31:29]`,
  `[27:16]`, `[9:7]`, `[5:0]` — are "**Reserved, RAZ/WI**". There is no TEX-remap enable and no spare
  implemented bit in which one could hide.
- **§4.2.16, Table 4.14 — c15 register summary:** `CDBGDR0/1/2` (op1=3, c0), `CDBGDCT`/`CDBGICT`
  (c2), `CDBGDCD`/`CDBGICD` (c4), `CDBGTD` (c4, 2), `CBAR` (op1=4, c0, 0). **§4.2.31, Table 4.28**
  repeats the same implementation-defined register list. None is a TEX-remap control.
- **Consequence:** on this core, with `SCTLR.TRE = 0`, neither `B3.8.3` trigger 1 (`ACTLR`) nor
  trigger 2 (CP15 c15) can enable remapping. Trigger 3 (non-reset `PRRR`/`NMRR`) is already removed
  for the CPU0 path by T-218 §4 / T-051 A3 (CPU0 never programs them; only the CPU1 fastboot restore
  writes `c10,c2`).

**Corroboration that the fitted code targets this core (not proof of identity):** the APP writes
`ACTLR = 0x6040` at `0x40001440` (T-218 §2) = `L1PCTL = 0b11` (bits 14:13) + `SMP = 1` (bit 6), exactly
the A7 field layout, and sets `SMP` before enabling caches/MMU, as the Table 4.60 `SMP` note requires
("You must ensure this bit is set to 1 before the caches and MMU are enabled"). The ThreadX banner
"ThreadX Cortex-A7/GNU …" remains a **DETECTED** string only (T-018 / `updater-console-provenance.md`).

### 4. Identity chain, residual grade, and the one-line consequence

Chain: X-half main SoC = iCatch **V50A** (**PROVISIONAL** — `hardware/fcc-notes.md` §3.1/§5 records no
verified photo page or full marking) → V50 series, V50A and V50M being package variants (I1) → dual
**Cortex-A7** (I2, same series) → DDI 0464F. Every link is documented except the first.

- **One-line consequence:** on the documented Cortex-A7 core, TEX remap **cannot** be enabled with
  `TRE = 0` by any `ACTLR` or CP15 c15 bit, so the direct-encoding reading of the F79-window descriptor
  (`T226-2`) stands as **FINAL** for the H12 record — conditional only on the PROVISIONAL V50A→A7
  identity. For any non-documented/non-A7 core the iCatch register set is **UNKNOWN
  (documentation-gated)**; the held evidence points to A7 (I2, ACTLR write shape, ThreadX banner).
- **Decisive check (read-only, needs authorization):** one `MIDR` read (CP15 `c0,c0,0`); the A7 value
  is implementer `0x41`, architecture `0xF`, part `0xC07`, revision `n` (TRM §4.3.1, Table 4.29), i.e.
  `0x410FC07n`. Photo-verification of the V50A marking (the hardware-inventory task) closes the other
  link. No physical action is authorized by this report.

### 5. Incidental finding — shareability label (does not change the memory type)

A7 TRM §5.2.1, **Table 5.1 footnote a**: "The S bit selects **outer** shareability. It is not possible
to specify inner shareability when TEX remap is set to 0." T-226 §2 / `T226-2` label the descriptor
"Shareable (**Inner** Shareable)" from DDI0406C `A3.5.5`. For an A7 the correct label is **Outer
Shareable**. DDI0406C.c Table B3-10 footnote b only points to `B3.8.2` ("`S==1` … Shareable"), so this
is an A7-specific statement, not an ARM-ARM rule. The memory type (Normal, Inner+Outer WB-WA) and
`T226-5` (shareability grants no instruction-cache coherence) are unaffected; this is a scoped wording
correction, not a grade change.

### 6. Contradictions / proposed corrections (for the lead)

| # | Record | Claim as written | Status after this check |
|---|---|---|---|
| 1 | T-226 §5 item 1; T226-4 caveat | "obtain the SoC TRM page for `ACTLR` and any CP15 c15 TEX-remap control" is the open action | **NARROWED**: the register question is answered by the public A7 TRM; the open item is core/SoC identity (MIDR / marking), not a missing iCatch TRM |
| 2 | T-226 §2, `T226-2` | descriptor shareability = "Inner Shareable" | **CONDITIONALLY CONTRADICTED for Cortex-A7** by TRM Table 5.1 fn a (S ⇒ Outer Shareable). Label only; memory type and H12 consequence unchanged |
| 3 | T-226 §1a / `T226-1` | opt-in "not excluded by anything held and requires the SoC TRM" | **NARROWED** for the documented A7 core: `ACTLR`/c15 have no such control; nothing held supports a non-A7 core |

### 7. Claims

| ID | Claim | Grade |
|---|---|---|
| T227-1 | No public iCatch V50 TRM/data sheet exists; the data sheet is customer-gated (Sales account) and part of the licensed development platform | **PASS** (I2 p2; I3) |
| T227-2 | iCatch's public V50 documentation identifies the series CPU as dual-core ARM Cortex-A7 and V50A/V50M as package variants | **PASS** (I1, I2) — vendor documentation; X-half fit still PROVISIONAL |
| T227-3 | Cortex-A7 `ACTLR` has no TEX-remap control; all unassigned bits are Reserved RAZ/WI | **PASS** (DDI 0464F Table 4.60) |
| T227-4 | Cortex-A7 CP15 c15 has no TEX-remap control | **PASS** (Tables 4.14/4.28) |
| T227-5 | For a Cortex-A7 core with `TRE=0`, no documented `ACTLR`/c15/PRRR-NMRR path can remap TEX | **PASS** (T227-3/4 + T-218 §4), conditional on core identity |
| T227-6 | X-half SoC/core identity (V50A = documented V50-series A7) is not yet primary-verified | **PROVISIONAL**; iCatch-specific residue **UNKNOWN (documentation-gated)** |
| T227-7 | T-226's "Inner Shareable" label is wrong for an A7 (S ⇒ Outer Shareable); memory type unchanged | **PASS (conditional on A7)** |

**Single best next check:** read `MIDR` once (CP15 `c0,c0,0`) under the existing read-only debug gate;
`0x410FC07n` closes T227-6 and makes `T226-2` unconditional for this firmware path.

### 8. Sources

1. iCatch Technology, *V50* product page — live `https://www.icatchtek.com/ProductContent/821b81be3f454b7d99c831dec5664ba9`; Wayback 2023-10-01 capture as cited in I1.
2. iCatch Technology, *V50M Product Brief* (V50M-Product-Brief-20190308, 2 pp.) — `https://www.icatchtek.com/Upload/201906130908416276171.pdf`; Wayback 2023-10-01 capture (`…/20231001223706id_/…`).
3. iCatch Technology, *DataSheet Download Center* — `https://dsdoc.icatchtek.com/` (fetched 2026-11-25; login wall).
4. Wasintek, *iCatch V50M* — `https://www.wasintek.com/h-pd-60.html` (fetched 2026-11-25).
5. ARM, *Cortex-A7 MPCore Technical Reference Manual*, ARM DDI 0464F (ID051113), r0p5, Non-Confidential — §4.2.16 Table 4.14, §4.2.31 Table 4.28, §4.3.1 Table 4.29, §4.3.31 Table 4.60, §5.2.1 Table 5.1; read via Internet Archive captures of `http://infocenter.arm.com/help/topic/com.arm.doc.ddi0464f/` (captures 2020-01; e.g. `…/BABGHIBG.html`, `…/BABBAHDA.html`, `…/BABEHIII.html`, `…/CIHJCAAG.html`, `…/BABCBFDF.html`).
6. ARM, *ARM Architecture Reference Manual, ARMv7-A and ARMv7-R edition*, ARM DDI 0406C.c (ID051414) — B3.8.2, Table B3-10 and footnotes (checked in the same PDF as T-226 §0: no "outer shareability" footnote there).
7. Baseline: `hardware/fcc-notes.md` §2/§3.1/§5; `research/protocol/external-v50-family-boot-evidence.md` §3 item S10; `research/disassembly/T-218-window-xn-map.md` §2/§4; `research/disassembly/T-018-rtos-amp.md`.
