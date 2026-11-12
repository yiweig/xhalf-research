# T-021 — Register-semantics correction: `c0,c0,5` is MPIDR, not MIDR

**Task:** T-021 on `research/task-board.md` (owner-authorized: read-only static analysis of the two
already-extracted 2.00 executables). **Date:** 2026-11-11. **Author:** chipset-researcher.
**Scope:** targeted register-semantics audit at `0x40000EC0`, `0x40000F3C`, `0x40001494` — **not** a
T-018 rerun. No hardware, iCatch, boot-chain, or version-diff research was done or reopened.

**Binary (B):** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B,
SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — **re-verified by me**
(`shasum -a 256` and inside the script, which exits 2 on mismatch).
**Address convention:** `VA = 0x40000000 + file_offset` (PROVISIONAL, strong; physical load address
UNKNOWN, H9a). Original-container offset = `0x8FE3D20 + file_offset`.

**Constraints observed:** image opened `rb` only; nothing executed or emulated; no extraction, no
new materialization of PDFs, no device work; `firmware/`, `findings/`, `hardware/`, old reports and
`research/validation/` untouched. Outputs: this report + `research/icatch/t021_verify.py`.

**Reproduction (deterministic, read-only):**

```
python3 research/icatch/t021_verify.py                    # exit 0
python3 research/icatch/t021_verify.py --all-mpidr-windows  # adds the other five MPIDR windows
# script SHA-256 5ecb9c1489ac6e297c32faba7a44e755edd1a67c2223fb257fcc69740e1563dc
```

---

## 1. Claim table

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T021-1** | Input matches recorded size/SHA-256 | **PASS** | CONFIRMED |
| **T021-2** | The three words are `EE101FB0`, `EE100FB0`, `EE103FB0` at f=`0xEC0`/`0xF3C`/`0x1494` (original `0x8FE4BE0`/`0x8FE4C5C`/`0x8FE51B4`) | **PASS** | CONFIRMED |
| **T021-3** | All three decode as `MRC p15,0,Rt,c0,c0,5` = **MPIDR**, not MIDR (`c0,c0,0`) | **PASS** | CONFIRMED (bytes + ARM primary docs) |
| **T021-4** | No MIDR (`opc2=0`) read exists anywhere in this image; exactly 8 MPIDR reads | **PASS** | CONFIRMED for the A32/MRC pattern at 4-byte and 2-mod-4 alignment |
| **T021-5** | MPIDR bits[1:0] = CPU ID / lowest affinity level (part of Aff0), **not** a revision | **PASS** | CONFIRMED (ARM docs) |
| **T021-6** | Gate senses: `!= 0` → hook path; `== 0` → `b 0x40000F7C`; the hook word `[0x40000060]` already holds `0x4000148C` in the file, so a nonzero-affinity core branches to `amp_boot_main`; `amp_boot_main` itself **refuses** when the field is 0 | **PASS** | CONFIRMED (bytes) |
| **T021-7** | `MPIDR & 3` is a **partial mask of Aff0**, so "nonzero" admits 1, 2 and 3 | **PASS** | CONFIRMED (doc field semantics) |
| **T021-8** | The first read sizes the initial SP per affinity: `sp = 0x3F010000 − ((MPIDR&3)<<11)` | **PASS** (bytes) / per-core reading PROVISIONAL | CONFIRMED bytes |
| **T021-9** | "[CPU1]" strings and role labels do **not** prove the core is core 1; core count and actual MPIDR value are not established by this image | **PASS** (as a limit) | UNKNOWN for the hardware |
| **T021-10** | Which path the camera executes at runtime | not re-tested | **UNKNOWN** (unchanged, T018-16) |

No silicon identity, implementer code, part number, core revision, or core count is inferred
anywhere below. MIDR is never read in this image, so **no CPU-model claim can be made from code**
(the ThreadX `Cortex-A7` banner remains a string).

---

## 2. Direct byte evidence

Read from B with the documented field decoder (`cond 1110 | 1110 | opc1 | L | CRn | Rt |
coproc 1111 | opc2 | 1 | CRm`); Capstone 5.0.7 (`CS_ARCH_ARM`, `CS_MODE_ARM|LITTLE_ENDIAN`)
agrees on all three mnemonics.

| VA | file off | original off | word | decode | register (opc2) |
|---:|---:|---:|---|---|---|
| `0x40000EC0` | `0xEC0` | `0x8FE4BE0` | `0xEE101FB0` | `mrc p15,0,r1,c0,c0,5` | **MPIDR** (5) |
| `0x40000F3C` | `0xF3C` | `0x8FE4C5C` | `0xEE100FB0` | `mrc p15,0,r0,c0,c0,5` | **MPIDR** (5) |
| `0x40001494` | `0x1494` | `0x8FE51B4` | `0xEE103FB0` | `mrc p15,0,r3,c0,c0,5` | **MPIDR** (5) |

Whole-image census (same pattern, both alignments): **8 MPIDR reads, 0 MIDR reads**
`0x40000EC0, 0x40000F3C, 0x40001494, 0x40001518, 0x40002BB4, 0x40003270, 0x4000328C, 0x40004F60`.
Limit: this is a pattern census over file bytes; it cannot see code patched/relocated at runtime,
and it says nothing about data tables.

Adjacent instructions (Capstone, file bytes):

```
; 1) reset handler, first read: per-affinity initial stack
0x40000EC0  b01f10ee  mrc   p15,#0,r1,c0,c0,#5
0x40000EC4  00d000e3  movw  sp,#0
0x40000EC8  01df43e3  movt  sp,#0x3f01          ; sp = 0x3F010000
0x40000ECC  031011e2  ands  r1,r1,#3
0x40000ED0  81d54de0  sub   sp,sp,r1,lsl #11    ; sp -= (MPIDR&3)*0x800
0x40000ED4  073c4de2  sub   r3,sp,#0x700
0x40000ED8  022b4de2  sub   r2,sp,#0x800
0x40000EDC  103043e2  sub   r3,r3,#0x10
0x40000EE0  03f321e1  msr   sp_irq,r3           ; banked SPs derived from the same sp

; 2) reset handler, second read: role gate
0x40000F3C  b00f10ee  mrc   p15,#0,r0,c0,c0,#5
0x40000F40  030010e2  ands  r0,r0,#3
0x40000F44  0000001a  bne   0x40000F4C          ; (MPIDR&3) != 0 -> hook path
0x40000F48  0b0000ea  b     0x40000F7C          ; (MPIDR&3) == 0 -> 0x100002F0 poll block
0x40000F4C  24009fe5  ldr   r0,[pc,#0x24]       ; pool 0x40000F78 = 0x40000060 (hook-word address)
0x40000F50  000090e5  ldr   r0,[r0]             ; r0 = [0x40000060]  (file value 0x4000148C)
0x40000F54  000050e3  cmp   r0,#0
0x40000F58  10ff2f11  bxne  r0                  ; nonzero hook -> 0x4000148C (= amp_boot_main)
0x40000F5C  0102a0e3  mov   r0,#0x10000000      ; fall-through: poll [0x100002F0], wfe, bx r1

; 3) amp_boot_main prologue: refuses affinity 0
0x40001494  b03f10ee  mrc   p15,#0,r3,c0,c0,#5
0x40001498  030013e3  tst   r3,#3
0x4000149C  0200001a  bne   0x400014AC          ; run AMP body only when != 0
0x400014A0  ...       "Enter error func" -> return
```

Two further sites show the vendor's own convention of `&3` as a core index:
`0x40002BB4 mrc…; and r0,r0,#3; bx lr` (3-instruction leaf returning `MPIDR&3`), and
`0x40003270` / `0x4000328C`: `and r3,r3,#3; cmp r3,#1` with `ldreq`/`bne` — an **equality to 1**
test, not a `!=0` test.

---

## 3. Primary-documentation provenance (ARM only)

| # | Document | Version / selector | Establishes |
|---|---|---|---|
| P1 | *Cortex-A7 MPCore Technical Reference Manual*, `developer.arm.com/documentation/ddi0464/f/System-Control/Register-descriptions/Main-ID-Register` | r0p5, "Main ID Register", Table 4.29 | MIDR access string `MRC p15,0,<Rt>,c0,c0,0`; MIDR[3:0] = **Revision**, [15:4] = part number |
| P2 | *Cortex-A7 MPCore TRM*, `…/ddi0464/f/System-Control/Register-descriptions/Multiprocessor-Affinity-Register` | r0p5, "Multiprocessor Affinity Register", Table 4.32 | MPIDR access string `MRC p15,0,<Rt>,c0,c0,5`; fields: [31] MP-ext format, [30] U, [24] MT, [11:8] Cluster ID, [7:2] RAZ, **[1:0] CPU ID** = 0/1/2/3 for 1–4 processors |
| P3 | *Cortex-A15 MPCore TRM*, `…/ddi0438/i/system-control/register-summary/c0-registers` | r4p0, Table 4.2 "c0 register summary" | One table resolving the whole namespace: opc1=0, CRm=c0, **opc2 0 = MIDR**, 1 = CTR, 5 = **MPIDR**, 6 = REVIDR, 4/7 = MIDR aliases |
| P4 | *Cortex-A73 TRM*, `…/100048/0100/system-control/aarch32-register-descriptions/main-id-register` | r1p0, Table 4-166 "MIDR access encoding" | Encoding-level cross-check: MIDR = coproc 1111, opc1 000, CRn 0000, CRm 0000, **opc2 000** — i.e. `c0,c0,0`, never `c0,c0,5` |
| P5 | *ARM Architecture Reference Manual, ARMv7-A and ARMv7-R edition* (ARM DDI 0406C.d, ID040418), §**B4.1.106** (p. B4-1644), Table B4-12; CP15 c0 summary Table B4-1 | issue C.d | Architectural definition of MPIDR: Aff0 = MPIDR[7:0], Aff1 = [15:8], Aff2 = [23:16]; Aff3 not present in ARMv7 |

**Retrieval limitation (stated, not worked around):** `developer.arm.com` HTML pages are
JavaScript-rendered; direct retrieval returned only the shell title "Documentation – Arm Developer"
with no register text, for both `ddi0464` and `ddi0406`. The content in P1–P4 was obtained through
the search integration's retrieval of those exact ARM URLs (verbatim page/table text); the PDF
editions were **not** downloaded or materialized. P5's section number and page were corroborated by
two independent public citations of DDI 0406C.d §B4.1.106 (OpenOCD change `83515b60c9`, which cites
"section B4.1.106"; a Xen mailing-list quotation of "DDI 0406C.d ID040418, B4-1644, B4.1.106"), not
by fetching the ARM ARM itself. **Consequence: the encoding-level conclusion rests on P1–P4
(identical, mutually consistent ARM core TRMs); P5 is provenance for the architectural field names
only.** A human with the ARM ARM should be asked to confirm §B4.1.106/Table B4-12 before promotion.

Why the earlier reading looked plausible: if the instruction had read MIDR, then `MIDR[1:0]` would
indeed be the low two bits of the 4-bit Revision field (P1) — a per-SoC constant, identical on every
core. The instruction actually reads MPIDR (P2/P3), whose [1:0] is a **per-core identity** field.

---

## 4. What bits[1:0] mean, precisely

* **Architecturally** they are the low two bits of **Aff0** (MPIDR[7:0]) — the processor number in
  the lowest affinity level (P5). They are not "revision", not "variant", and not the SoC identity.
* **On the core family named only by the ThreadX banner** (Cortex-A7, string-based corroboration
  only) the field is narrowed to [1:0] = CPU ID 0..3 with [7:2] RAZ (P2). That is a *core-specific*
  statement and must not be transported to an unknown SoC as fact.
* **`ands r0,r0,#3` is a partial mask**, not a comparison. `!= 0` is true for affinity 1, 2 and 3 —
  i.e. for every secondary core of a 2-, 3- or 4-core cluster, and (on a wider Aff0) for any value
  whose low two bits are nonzero. Only the two `cmp r3,#1` sites select a single core, and only if
  the implementation really uses 0..3.
* The mask also aliases: on an implementation using Aff0[7:2], cores 4..255 collapse onto 0..3. There
  is no evidence in this image either way.
* Bits [31]/[30]/[24] (MP-ext format / uniprocessor / MT) are never inspected, so a uniprocessor
  implementation — where MPIDR[1:0] would be 0 — is not excluded by code; only by the vendor's
  `[CPU1]` intent and the second-core release code.

---

## 5. Reassessment of the two-path (ThreadX vs AMP/Linux) reading

| Aspect | T-018/T-019 as written | After correction |
|---|---|---|
| Register at the gate | "MIDR", "revision bits" | **MPIDR** (P2/P3); bits[1:0] = affinity/CPU ID |
| Nature of the discriminator | per-silicon revision | **per-core** identity |
| Logical coherence | Revision is identical on all cores of one SoC, so a revision gate **cannot** select different roles for CPU0 and CPU1; T-018's own "two mutually exclusive paths" reading was therefore self-undermining | A per-core gate is exactly the mechanism needed to give each core a different role — the AMP reading is *strengthened* |
| Corroboration | — | The same stub already computes `sp` from `MPIDR&3` **before** the gate, i.e. per-core stacks from one shared entry (PROVISIONAL interpretation) |
| "[CPU1]" labels | treated as core-1 evidence | vendor labels only; the mask admits 1, 2, 3, and the code never checks `== 1` at the gate |
| Runtime selection | INCONCLUSIVE | **still INCONCLUSIVE/UNKNOWN** — no execution; the AMP branch is gated by affinity **and** by `[0x40000060]`, whose shipped file value is already `0x4000148C`, so the second gate is satisfied unless a loader or an earlier boot stage overwrites it |
| Core count / CPU model | — | **UNKNOWN**; no MIDR read exists in this image, so no implementer/part/revision claim is derivable |

Interpretation fence: "the zero-affinity core runs the ThreadX app path; a nonzero-affinity core
branches to `amp_boot_main`, whose shipped hook word already points there" is a **static reading of
branch conditions**. It is neither a statement about the number of cores fitted, nor about which core
actually executes the stub on the camera, nor a hardware observation.

---

## 6. Superseded statements (proposed corrections — not applied by me)

| # | Location | Statement | Status |
|---|---|---|---|
| S1 | `research/disassembly/T-018-rtos-amp.md` T018-16 | "no MPIDR read in the analysed reset path" | **FAIL — contradicted**: two MPIDR reads in the reset path (`0x40000EC0`, `0x40000F3C`) |
| S2 | same, §12 item 2 | "gates on `MIDR[1:0]` (revision bits), not on `MPIDR`" | **FAIL — doubly wrong** (wrong register; the gate *is* MPIDR) |
| S3 | same, T018-6 / §3.1 / §5.1 edge 4 / §7 diagram ("MIDR, stacks", "MIDR[1:0] gate") | register named MIDR | **FAIL — label**; instruction content and branch targets unaffected |
| S4 | `research/validation/T-019.md` §3.10 (`0x40000EC0 … ; MIDR`, `0x40000F3C … ; MIDR again`) and W4-3/W6 ("MIDR gate") | comments/labels | **FAIL — label only**; the validator's bytes, masks and branch targets are correct |
| S5 | `findings/confirmed.md` item 18 | "`0x4000148C` … runs only when `MIDR[1:0] != 0`" | **FAIL — wording**; promote as "when `MPIDR[1:0] != 0` (`mrc p15,0,r3,c0,c0,5`) **and** `[0x40000060] != 0`" |
| S6 | `research/disassembly/architecture-assessment.md` §, `function-index.md` rows `0x40000EC0`/`0x4000148C`, `rea-first-pass.md` lines for `0x40000EC0`/`0x40000F3C` | "reads CP15 MIDR … branch on its bits" | **FAIL — label**; role descriptions otherwise stand |
| S7 | `findings/hypotheses.md` H9c | does not name MIDR | **no change needed** |
| S8 | T-018/T-019 conclusion content (ThreadX identity, scheduler, ATAGs, entry `0x50008000`, address identities) | — | **unaffected**; nothing there depends on the register name, and the corrected reading does not weaken them |

Suggested one-line replacement wherever the gate is described:

> "`0x40000F3C mrc p15,0,r0,c0,c0,5` reads **MPIDR**; `ands r0,r0,#3 / bne` sends any core whose
> low affinity bits are nonzero to the `[0x40000060]` hook (→ `0x4000148C` when nonzero) and the
> zero-affinity core to `0x40000F7C`; `amp_boot_main` re-checks the same field and refuses
> affinity 0. Bits[1:0] are a per-core affinity index, not a silicon revision."

---

## 7. Missing evidence and exact recommended checks

1. **ARM ARM §B4.1.106 / Table B4-12 confirmation** (human or licensed access): verify the
   architectural Aff0 = [7:0] wording and that MPIDR is UNDEFINED without the multiprocessing
   extension. Closes P5's provenance gap.
2. **Second-decoder confirmation** (validator): decode words at f=`0xEC0`, `0xF3C`, `0x1494` with a
   decoder independent of both mine and Capstone (e.g. `llvm-objdump` on a minimal ELF wrapper, the
   T-019 D3 method). Expected mnemonics: `mrc p15, #0, rN, c0, c0, #5` three times.
3. **Second executable (updater, separate approval/scope):** the T-017 note describes
   `mrc p15,#0,r1,c0,c0,5` near updater `0x40000340` with a `tst r1,#1`; the same correction likely
   applies there. One-word check, not done here (T-021 inputs limited to the main app).
4. **Core count / MP extension support:** requires the SoC datasheet or a MIDR/multiprocessor
   statement in a boot component — **not derivable from this image**.
5. **Hook word `0x40000060`** (pre-existing T-018 open item): it is the second gate on the AMP path.
   Its *file* value is `0x4000148C` (verified here: word at f=`0x60`), so the gate is open in the
   shipped image; whether a loader or an earlier stage rewrites it is UNKNOWN and is the only
   remaining input to the "does a secondary core reach `amp_boot_main`" question.
6. Not recommended (diminishing value): re-deriving stack layout beyond T021-8; the three
   `0x3F010000 − n*0x800` stacks are already unambiguous.

---

## 8. Result summary

* **T021-3/T021-5 PASS (CONFIRMED):** `mrc p15,0,Rt,c0,c0,5` is **MPIDR**; `c0,c0,0` is MIDR.
  Bytes are `0xEE101FB0` / `0xEE100FB0` / `0xEE103FB0`, as expected.
* **T021-4 PASS:** the image contains **no MIDR read at all** and eight MPIDR reads.
* **T021-6/T021-7 PASS:** the gate is a **partial affinity mask** (`&3 != 0`), so "[CPU1]" labels do
  not establish core 1. The second gate, `[0x40000060]`, already holds `0x4000148C` in the shipped
  file, so a nonzero-affinity core branches to `amp_boot_main` unless a loader overwrites that word.
* **T021-9/T021-10 UNKNOWN:** core count, MPIDR values and runtime path are not observable
  statically; no silicon, core-version, implementer or part-number claim is made or supported.
* **T-017/018/019/confirmed.md register wording FAILs** are listed in §6 with a replacement sentence;
  their structural conclusions are unaffected and, in the AMP case, modestly strengthened.
* Report is ready for independent validation; nothing here is promoted.
