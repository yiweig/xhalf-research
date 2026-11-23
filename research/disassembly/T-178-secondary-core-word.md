# T-178 — the `0x100002F0` word and the secondary-core entry path

**Task:** `T-178` (`disassembly-analyst`, Linear `XHF-325`) · **Date:** 2026-11-22 ·
**Charter:** owner blanket offline-analysis permission (2026-11-22, recorded on Linear
`XHF-13`). Offline, read-only static analysis only. No device, hardware, network,
emulation or firmware execution. `firmware/` was not modified; nothing was extracted;
the **UPD slice was not opened**; the legacy `fujifilm-firmware-playground` repository
was not read; no Linear or Notion writes. This report is **investigative and not
promoted** — the lead decides grades after independent validation.

**Question (T-177's named follow-up).** T-177 (@ `a432389`) recorded that
`0x401EFD74` (`hal_glob/hal_glob_wdg.c`) writes a 4-byte block
`0x100002F0..0x2F3`, while the APP's **secondary cores read the word at
`0x100002F0` and `bx` it** (`0x40000F5C..0x40000F74`, MPIDR-gated), and left the
interaction `UNKNOWN`. Resolve (a) the complete writer census of
`[0x100002F0,0x100002F4)`, (b) the read path's core/timing/content classification,
(c) the identity of clock/gate block `0x11`, and (d) the verdict fork.

---

## 0. Bottom line and fork grade

**`PASS-one-register`.** The four bytes are **one register** — the same address, in
the same SoC block, in the same image, with no aliasing. But the two users do not
share a producer, and the read path is **statically unreachable in the shipped image**:

1. **Writer census: exactly six byte stores, all in `0x401EFD74`, and nothing else.**
   No word store, no `STRD`, no `STM`, no register-offset form, and no literal-pool
   word or `MOVW/MOVT` pair materialising `0x100002F0` — in either the backward
   (base-resolution) or the forward (base-materialisation) direction (**T178-C6**, §3).
2. **The only *reachable* invocation writes one byte.** `0x401EFD74` has exactly one
   direct caller (`0x400BC31C`, the cfg-`0x11` default arm) and exactly one caller
   passes cfg `0x11` (`0x406768BC`), and that `kdeb` arm **hardcodes `a1 = 1`**
   (`0x406768AC mov r1,#1`), which takes the default arm with all-zero arguments →
   `0x100002F2 = 0` only. The `hop ∈ {1,2,3}` arms that write `0x2F0`, `0x2F1` and
   `0x2F3` are **not reachable from any static call site in the image**
   (**T178-C8**).
3. **The read path is dead code.** The gate is preceded by an override slot:
   `ldr r0,=0x40000060; ldr r0,[r0]; cmp r0,#0; bxne r0`. The image word at
   `0x40000060` is **`0x4000148C`** — the validated **`amp_boot_main`** (the CPU1/AMP
   boot main, string `[CPU1]amp_boot_main`). `bxne` is therefore always taken and the
   `0x100002F0` poll at `0x40000F5C` is **never entered** (**T178-C4**). T-177's
   snippet began at `0x40000F3C` and omitted this branch, which is what makes the
   difference.
4. **Not influenceable.** No APP-reachable and no host-influenced path writes the
   word, and the reader is unreachable; even the full (unreachable) byte path cannot
   compose an image address, because the high byte `0x2F3` is only ever written with a
   4-bit value (**T178-C9**).
5. **The neighbour is a different register.** `0x100002F4` (not `0x2F0`) is a
   write-only 32-bit register: six writers, all storing either `0x40000000` (release)
   or `0`, one of them followed by `dsb; sev`; the APP never reads it. It is the
   CPU1 release/park word used by the AMP start module (**T178-C10**).
6. **Clock `0x11` is register-level resolved, peripheral-level UNKNOWN.**
   `0x11 = 17` ⇒ **phase 0, bit 17 of the SoC clock-gate register `0x10000064`**
   (set) / `0x10000044` (clear), through a refcounted `hal_phase_clk_set` API whose
   ids are IP gate bits (calibrated by id 6 = the DMA clock). No name, no getter and
   no other user of bit 17 exists in the image (**T178-C11**, **T178-C12**).

| Fork | Grade |
|---|---|
| `PASS-one-register` | **PASS** — one register, all six writers and the one reader named and path-classified; entry **not** influenceable |
| `PASS-unrelated-overlays` | **rejected** — the regions are identical and both sites are in this image; only the *semantics* differ, which is not an overlay |
| `INCONCLUSIVE` | only for the identity of clock bit 17 and for who was *meant* to write the word |

**Composition relevance: low, and now closed as context.** The multi-core dimension
does not gain an influenceable execution transfer from this register: the APP's own
secondary entry is the fixed `[0x40000060]` slot (`amp_boot_main`), and the
watchdog's bytes never reach a consumer. This is a boundary-mapping result, not a
route claim.

---

## 1. Provenance, reproduction, address model

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (context only; **not opened**) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = container `[0x8FE3D20,0x9E1C120)` |
| APP size / SHA-256 | **14,910,464 B** (`0xE38400`) / `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed**, matches the charter) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed**); 38.5 % byte coverage, direct `BL`/`BLX(imm)` edges only |
| Tools | Python **3.14.6**; `scripts/analysis/xhalf.py` (hash gate, branch/literal primitives, `FunctionIndex`); Capstone **5.0.7** ARM/LE used for listing only. Every asserted word and every census is re-derived from raw masks and from `xhalf.branch_target`. REA/Ghidra not used (Ghidra provider unconfigured; not needed). |
| Reproduction | `python3 scripts/disassembly/t178_secondary_core_word.py` → **62 PASS, 0 FAIL**, exit 0, 25 s; `python3 scripts/disassembly/t178_clock_block.py` → **26 PASS, 0 FAIL**, exit 0, 3 s. Both deterministic (two consecutive runs byte-identical) and fail-closed (exit 2) on slice size/hash mismatch before decoding a word. |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL-strong**; physical
load address UNKNOWN — but note §4, the image *contains* the vector table, so
`0x40000000` is at least the link/RAM base). Every range below is **end-exclusive**.
Absolute container offset = `0x8FE3D20 + slice_offset`. Physical addresses are not
invented anywhere in this report.

**Key ranges (end-exclusive).**

| Object | VA | slice offset | container |
|---|---|---|---|
| vector word 0 (`b 0x40000EC0`) | `[0x40000000,0x40000004)` | `[0x0,0x4)` | `[0x8FE3D20,0x8FE3D24)` |
| CPU1 entry slot in the vector page | `[0x40000060,0x40000064)` | `[0x60,0x64)` | `[0x8FE3D80,0x8FE3D84)` |
| `reset_handler` body (observed) | `[0x40000EC0,0x40001038)` | `[0xEC0,0x1038)` | `[0x8FE4BE0,0x8FE4D58)` |
| secondary gate (T-177's snippet) | `[0x40000F3C,0x40000F78)` | `[0xF3C,0xF78)` | `[0x8FE4C5C,0x8FE4C98)` |
| `amp_boot_main` (validated extent) | `[0x4000148C,0x40001734)` | `[0x148C,0x1734)` | `[0x8FE51AC,0x8FE5454)` |
| `0x2F4` release helper (no callers) | `[0x40001824,0x40001840)` | `[0x1824,0x1840)` | `[0x8FE5544,0x8FE5560)` |
| `cpu_id()` (`MPIDR & 3`) | `[0x40002BB4,0x40002BC0)` | `[0x2BB4,0x2BC0)` | `[0x8FE68D4,0x8FE68E0)` |
| `0x2F4` teardown writer | `[0x40003128,0x400031F0)` | `[0x3128,0x31F0)` | `[0x8FE6E48,0x8FE6F10)` |
| `bootm_linux`-module span (observed) | `[0x40003200,0x40003430)` | `[0x3200,0x3430)` | `[0x8FE6F20,0x8FE7150)` |
| CPU1 start (three `0x2F4` writes) | `[0x40007D80,0x40007E4C)` | `[0x7D80,0x7E4C)` | `[0x8FEBAA0,0x8FEBB6C)` |
| CPU1 start (`0x2F4` write) | `[0x400083B4,0x40008418)` | `[0x83B4,0x8418)` | `[0x8FEC0D4,0x8FEC138)` |
| wdg byte writer `0x401EFD74` | `[0x401EFD74,0x401EFE00)` | `[0x1EFD74,0x1EFE00)` | `[0x91D3A94,0x91D3B20)` |
| cfg-`0x11` handler | `[0x400BC20C,0x400BC320)` | `[0xBC20C,0xBC320)` | `[0x909FF2C,0x90A0040)` |
| `kdeb` `argc == 2` arm | `[0x40676888,0x406768C4)` | `[0x676888,0x6768C4)` | `[0x965A5A8,0x965A5E4)` |
| halt consumer `0x401EEDF4` | `[0x401EEDF4,0x401EEE64)` | `[0x1EEDF4,0x1EEE64)` | `[0x91D2B14,0x91D2B84)` |
| clock enable `0x4000B644` | `[0x4000B644,0x4000B6CC)` | `[0xB644,0xB6CC)` | `[0x8FEF364,0x8FEF3EC)` |
| clock disable `0x4000B6D4` | `[0x4000B6D4,0x4000B75C)` | `[0xB6D4,0xB75C)` | `[0x8FEF3F4,0x8FEF47C)` |
| phase API `0x4000B48C` | `[0x4000B48C,0x4000B598)` | `[0xB48C,0xB598)` | `[0x8FEF1AC,0x8FEF2B8)` |
| phase-0 getter `0x40082E50` | `[0x40082E50,0x40082E60)` | `[0x82E50,0x82E60)` | `[0x9066B70,0x9066B80)` |
| DMA init (id-6 gate) | `[0x4000EF40,0x4000EF94)` | `[0xEF40,0xEF94)` | `[0x8FF2C60,0x8FF2CB4)` |
| direct bit-6 write | `[0x401ED0A0,0x401ED0B8)` | `[0x1ED0A0,0x1ED0B8)` | `[0x91D0DC0,0x91D0DD8)` |

---

## 2. Method (and why it is a census, not a site list)

The question is a 4-byte window, so the only defensible census is instruction-level
and exhaustive. Both scripts scan **every aligned 32-bit word of the slice** and do
not use the function index for any census (the index covers 38.5 % and records
`BL`-only edges).

**Part A — candidate generation (raw masks, independent of Capstone).**

| Rule | Search | Rationale |
|---|---|---|
| A1 | single data transfer with `imm12 <= 0x2F3` | a hit at `0x100002F0..0x2F3` needs `base + imm` in the window, so `imm <= 0x2F3` covers every base `>= 0x10000000` |
| A2 | every register-offset (`I=1`) single data transfer; media-space encodings (`I=1` with bit 4 set) excluded | the second addressing mode; the exclusion matters — `0xE7E00E50` (`UBFX`) otherwise decodes as an SDT |
| A3 | data-processing immediate with rotated immediate in `[0x10000000,0x10000300)` | base materialisation, including the `0x10000004`/`0x10000008` bases the clock code uses |
| A4 | `MOVW`/`MOVT` with the **correct** `imm4:imm12` field in `[0x2E0,0x2FF]` or `[0x100002E0,0x100002FF]` | a scan on `word & 0xFFFF` is wrong here and produced 29 false hits on the first draft |
| A5 | every `LDM`/`STM` | a multi-register store can cover the window from a lower base |
| A6 | `LDR`-literal pool words whose *value* is in the window | the literal form of the base address |

**Part B — base resolution.** Bounded backtracking constant propagation of the base
register (and of the offset register for A2): `MOV/MOVW+MOVT`, `LDR`-literal, `MOV`
copies, `ADD/SUB #imm`; stops at a real function boundary (`bx lr`, `pop {…,pc}`,
`ldm sp!,{…,pc}`) or at an opaque definition. It deliberately crosses conditional
branches (a definition often sits in a shared predecessor block) and therefore needs
independent confirmation, which is Part C.

**Part C — independent confirmation, two directions.**
* backward: a CFG-walk resolver over real predecessors (fall-through when the previous
  word can fall through, plus every static `B`/conditional-`B` source targeting the
  position) must agree on every confirmed base;
* forward: from **every** base materialisation of `[0x10000000,0x10000300)` (2712
  sites), walk forward tracking that register (through `add`/`mov`) and enumerate every
  access through it, then compare the two result sets.

Both directions return **exactly the same seven accesses** (six stores, one load).

**Part D — targeted assertions**: 62 checks — every cited instruction word compared to
its expected encoding, every cited branch target recomputed via
`xhalf.branch_target`, the two census directions compared to each other, and three
negative controls.

---

## 3. (a) Writer census of `[0x100002F0,0x100002F4)`

**Result: six byte stores, all in `0x401EFD74`; one word load at `0x40000F60`. Nothing
else in 14.9 MB.**

| # | site | word | kind | address | base | path classification |
|---:|---|---|---|---|---|---|
| 1 | `0x401EFD84` | `05C302F2` | `STRBeq r0,[r3,#0x2f2]` | `[0x100002F2,0x100002F3)` | `r3 = 0x10000000` (`moveq @0x401EFD7C`) | **hop == 0 clear**; this is the only arm any reachable call takes |
| 2 | `0x401EFDB0` | `E5CC02F2` | `STRB r0,[ip,#0x2f2]` | `[0x100002F2,0x100002F3)` | `ip = 0x10000000` (`@0x401EFD9C`) | hop == 2 (writes `2`) / hop == 1 (writes `1`) |
| 3 | `0x401EFDBC` | `E5CC02F2` | `STRB r0,[ip,#0x2f2]` | `[0x100002F2,0x100002F3)` | `ip = 0x10000000` | hop == 3 (writes `3`) |
| 4 | `0x401EFDC0` | `E5CC42F3` | `STRB r4,[ip,#0x2f3]` | `[0x100002F3,0x100002F4)` | `ip = 0x10000000` | hop == 3 only; `r4 = a5 & 0xF` (`@0x401EFDB8`) |
| 5 | `0x401EFDD8` | `E5C012F0` | `STRB r1,[r0,#0x2f0]` | `[0x100002F0,0x100002F1)` | `r0 = 0x10000000` (`@0x401EFDCC`) | `r1 = (u8) a2` (`uxtb @0x401EFDD0`) |
| 6 | `0x401EFDDC` | `E5C022F1` | `STRB r2,[r0,#0x2f1]` | `[0x100002F1,0x100002F2)` | `r0 = 0x10000000` | `r2 = ((a3<<4) \| (a4&0xF)) & 0xFF` (`orr @0x401EFDC8`, `uxtb @0x401EFDD4`) |
| R | `0x40000F60` | `E59012F0` | `LDR r1,[r0,#0x2f0]` | `[0x100002F0,0x100002F4)` | `r0 = 0x10000000` (`@0x40000F5C`) | the secondary-core poll (§4) |

**Negative forms, each exhaustive over the slice:**

* **no word store** to `0x2F0` in any of the six sites (all are `STRB`); there is no
  seventh site;
* **no `STRD`** and **no `STM`** whose range intersects the window (both scripts);
* **no register-offset store** with a resolved base in `[0x10000000,0x10000300)`
  reaching the window (45 accesses in the slice use such a base with a *runtime*
  offset — §7 blind spot 1);
* **no `MOVW/MOVT`** materialises `0x100002E0..0x100002FF` (A4 = 0 in that range);
* **no `LDR`-literal pool word** equals `0x100002F0..0x100002F4` (`xhalf.literal_refs`,
  all five values, both `U` directions; A6 = 0);
* **no data-processing immediate** materialises a base in
  `[0x10000200,0x10000300)`. A3 has 2712 hits and every one is `0x10000000 + n` with
  `n ∈ [0,0x0F]` (the SoC-block base with a 0–15 byte offset folded into the immediate:
  `0x10000000` ×1369, `0x10000004` ×275, `0x10000002` ×145, … `0x1000000f` ×49). None
  is near the window, and the largest folded offset (0x0F) still leaves `>= 0x2E1` of
  access offset, which A1 with its `imm <= 0x2F3` bound already covers. This is the
  load-bearing step that rules out the "base `0x100002xx` + small offset" form.

The window is **not in the image at all** — it is SoC register space at `0x1000xxxx`
— so the image establishes no initial value for it and none is assumed here.

---

## 4. (b) The read path — which core, when, and what the word is

### 4.1 Link-graded chain

| # | Link | Grade | Evidence |
|---|---|---|---|
| L0 | vector word 0 = `b 0x40000EC0`; `VBAR` is set to `0x40000000` (`mcr p15,0,r3,c12,c0,0`, `r3=0x40000000`, `@0x40000F34`) | **DIRECT** | `0x40000000 = EA0003AE`; `@0x40000F2C..0x40000F38` |
| L1 | `reset_handler` reads MPIDR twice and derives a per-core stack (`sub sp,sp,r1,lsl #11`) | **DIRECT** | `0x40000EC0 = EE101FB0` (`mrc p15,0,r1,c0,c0,5`); `@0x40000ECC..0x40000ED0` |
| L2 | the gate re-reads MPIDR, masks the low two bits, and splits: `0` → `0x40000F7C` (boot core), **non-zero → `0x40000F4C`** | **DIRECT** | `0x40000F3C = EE100FB0`; `ands r0,r0,#3 @0x40000F40`; `bne @0x40000F44`; `b 0x40000F7C @0x40000F48` |
| L3 | the non-zero arm loads the **override slot** `[0x40000060]`, compares with `0`, and `bxne` it | **DIRECT + DATA FLOW** | `ldr r0,[pc,#0x24] @0x40000F4C` → pool `0x40000F78 = 0x40000060`; `ldr r0,[r0] @0x40000F50`; `bxne r0 @0x40000F58` |
| L4 | the image word at `0x40000060` is **`0x4000148C` = `amp_boot_main`** (validated; `[CPU1]amp_boot_main`) → `bxne` is always taken | **DIRECT** | `word @0x40000060 = 0x4000148C`; index record `amp_boot_main [0x4000148C,0x40001734)`, validated, name source `[CPU1]amp_boot_main` |
| L5 | **the `0x100002F0` poll is therefore not entered**: it is the `r0 == 0` fall-through of `bxne` | **INDIRECT-RESOLVED** | `0x40000F58` is `bxne`; `0x40000F5C` is the fall-through |
| L6 | if entered: poll `[0x10000000+0x2F0]`, `wfe` while zero, `sub lr,pc,#0x1c` ⇒ `lr = 0x40000F5C`, `bx r1` | **DIRECT** | `@0x40000F5C..0x40000F74`; `0x40000F70+8-0x1C = 0x40000F5C` |
| L7 | `amp_boot_main` itself re-tests `MPIDR & 3`, **rejects core 0** (`"Enter error func"`) and prints `[CPU1]amp_boot_main` | **DIRECT** | `@0x40001494..0x400014B4`; strings `0x40ADA52B`, `0x40ADA53D` |
| L8 | `amp_boot_main` polls a **different** shared-memory command word for `0x200` / `0x208` / `0x20B`, `wfe`-waiting, then boots Linux (`console=ttyS0,115200`, `no_console_suspend=1`) | **DIRECT** | `@0x400014C0..0x40001558`, `@0x400015B8..0x400015E8`, `@0x400016E4..0x40001730`; strings `0x40ADA552`, `0x40ADA566`, `0x40ADA5BE`, `0x40ADA5D3` |
| L9 | the `0x2F0` word is used **as code**: `bx r1` with `lr` pointing back at the poll, i.e. a *callable entry* that is re-polled when it returns | **DIRECT** | `@0x40000F70/74` |
| L10 | who is *meant* to write an image-range word into it | **UNKNOWN** | no APP writer of the word at all (§3) |

### 4.2 Which core

`MPIDR.Aff0[1:0]`: `0` = the boot core, non-zero = any other core. This is not a
one-off: **all eight MPIDR reads in the slice** use the same `& 3` idiom —
`0x40000EC0`, `0x40000F3C` (the gate), `0x40001494`/`0x40001518` (`amp_boot_main`),
`0x40002BB4` (a dedicated `cpu_id()` leaf: `(MPIDR & 3); bx lr`),
`0x40003270`/`0x4000328C` (MPIDR guards inside the function carrying the
`bootm_linux` / `amp boot linux Fail %s %d` strings), `0x40004F60` (core id in a log
line). The gate therefore runs on **CPU1 and any further non-boot core**, never on the
boot core.

### 4.3 When it runs

At **core reset / early boot**, not at park-release and not as an IPI response:

* the code is the image's reset vector target, gated only by MPIDR;
* `VBAR` is set to `0x40000000` in the same routine, so every core that starts at the
  image's vector table runs it;
* the APP's only secondary-core release primitive writes **`0x40000000`** into
  `0x100002F4` (§5) — i.e. it points the other core at this same vector table;
* the park (`0x401EEE4C`) and the peer-core doorbell (`0x10401F00`, T-174) are
  disjoint from this path.

The *hardware* act of starting CPU1 at `0x40000000` is not observable statically; the
`0x100002F4` semantics are therefore **PROVISIONAL** (§5). What is DIRECT is that the
secondary arm of this reset routine is the CPU1 boot path — `amp_boot_main` prints
`[CPU1]…` and refuses core 0.

### 4.4 What the word is expected to contain

A **code address** — specifically a callable entry — and nothing else:

* it is `bx`'d, not compared, not masked, not stored anywhere;
* `lr` is set to `0x40000F5C`, so if the target returns, the poll loop restarts: the
  contract is "call this function repeatedly, forever";
* `wfe` is used while the word is zero, so the intended producer signals it with an
  `sev`. That pairing does exist in the image, but for the *other* register: the slice
  has seven `sev` sites, five of them inside the CPU1 start/release module
  `[0x40007D80,0x40008560)` and one in the `0x2F4` helper (`0x40001838`), each near a
  `0x2F4` write or a `wfe` wait.

Within the APP nothing can supply such a value (§3, §6). So the mechanism is a
**firmware/ROM-provided secondary entry slot** that this build does not use, rather
than a mailbox whose contents the APP defines. That distinction is what closes the
lead.

**Why the slot's value can be read statically.** `[0x40000060]` is **read in 13 places
and stored in none**: a whole-slice store census (constant-base resolution over every
aligned word) finds zero stores targeting `[0x40000060,0x40000064)`, and all 13
literal references are loads. Three are in the boot path — the gate at `0x40000F4C`,
the cache/MMU sizing at `0x40001060`, and `ampPMCore` at `0x40003000` — and a library
cluster `[0x4008D730,0x4008DDEC)` reads it as a **boolean** (`0` → `4`/`0xF`, non-zero
→ `3`/`7`), i.e. it is treated as an *"is a secondary entry installed?"* indicator.
Because the same routine programs `VBAR = 0x40000000`, the image is executing at its
link address when the slot is read, so the pool word addresses the image's own byte
`0x60` and not a relocated copy. The remaining falsifier is a runtime writer outside
the image (§7.3 blind spot 2/4).

### 4.5 T-177's snippet, corrected

T-177 quoted the gate from `0x40000F3C`:

```
0x40000F3C  mrc  p15,0,r0,c0,c0,5     ; MPIDR
0x40000F40  ands r0,r0,#3
0x40000F44  bne  0x40000F4C
0x40000F5C  mov  r0,#0x10000000
0x40000F60  ldr  r1,[r0,#0x2f0]
```

The omitted `0x40000F4C..0x40000F58` is the decisive part:

```
0x40000F4C  ldr  r0,[pc,#0x24]        ; = 0x40000060
0x40000F50  ldr  r0,[r0]              ; = 0x4000148C
0x40000F54  cmp  r0,#0
0x40000F58  bxne r0                   ; always taken in this image
```

This is a **correction to the sealed T-177 §8 lead, not to its claims**: T177-C12
("the secondary cores read the word at `0x100002F0` and `bx` it") remains true as a
description of the code; what changes is that the read is unreachable, which T-177
did not claim either way.

---

## 5. The neighbour: `0x100002F4` is a different register (context, needed for §4)

`[0x100002F4,0x100002F8)` is **written six times and read zero times**:

| # | site | value written | context |
|---:|---|---|---|
| 1 | `0x40001830` | `0x40000000` | the only site that also does `dsb` (`@0x40001834`) then `sev` (`@0x40001838`); the enclosing leaf `0x40001824` has **no callers** |
| 2 | `0x40003190` | `0` | teardown path of `0x40003128` (thread-destroy + `0x4000C464`), i.e. "park the other core" |
| 3 | `0x40007DC4` | `0x40000000` | `FUN_40007D80`, reached from `0x400073C4` |
| 4 | `0x400080C4` | `0x40000000` | `bootm_linux`-module start path |
| 5 | `0x400083F8` | `0x40000000` | state-dispatch entry 0 of the table at `0x400083D0` (`ldrls pc,[pc,r2,lsl#2]`), inside `0x400083B4` (called from `0x402F398C`) |
| 6 | `0x400084A4` | `0x40000000` | same module, post-wait arm |

`0x40000000` is exactly the vector base the reset handler programs into `VBAR`, and
the value at `0x40000000` is `b 0x40000EC0`. So "write `0x40000000` to `0x2F4`" reads
naturally as **release the second core onto this image's reset vector** (which then
lands in `amp_boot_main` via L3/L4), and `0` as park/stop. The module carrying four of
the six writes also carries `amp boot linux Fail %s %d`, `bootm_linux`, and
`[CPU1]AMP BOOT …`.

**Grade:** mechanics **DIRECT**; "`0x100002F4` is the CPU1 release/park word" is
**PROVISIONAL** — the APP never reads it, so the *consumer is the SoC/ROM*, not the
image, and that half is not in this slice.

Note the asymmetry that answers the original question: the pair is **not** symmetric.
`0x2F4` is a word register with a real producer (the CPU1 start path) and no in-image
consumer; `0x2F0` is a word register with a real in-image consumer and **no producer**.

---

## 6. (c) Clock / gate block `0x11`

### 6.1 What the id means (register level) — **PASS**

`0x4000B644(id)` is a refcounted per-IP clock gate in
`hal_pwr/hal_phase_clk_set.c` (both entry points log that module name, pool
`0x40ADC109`):

```
enable:   if refcount[id] == 0xFF -> assert              ; sentinel
          refcount[id]++ ; if it was 0:
          mask = 1 << (id & 0x1F)
          reg  = 0x10000004 + ((id >> 5) + 0x18) * 4
          *reg = mask                                     ; set
disable:  if refcount[id] == 0 -> assert
          refcount[id]-- ; if it becomes 0:
          reg  = 0x10000004 + ((id >> 5) + 0x10) * 4
          *reg = mask                                     ; clear
```

For `id = 0x11 = 17` (i.e. `id < 32`):

* **enable writes `0x00020000` (bit 17) to `0x10000064`**;
* **disable writes the same bit to `0x10000044`**.

Three independent confirmations that this is not a mis-decoded stride:

1. the sibling **phase API** in the same file, `0x4000B48C(phase, mask, x)`, writes
   `0x10000004 + ((phase+0x18)<<2)` (set) and `0x10000004 + ((phase+0x10)<<2)`
   (clear) — identical arithmetic, so `id < 32` **is** `phase 0, bit id`;
2. the **getter family** `0x40082E50/0x40082E60/0x40082E70` reads `0x10000064` /
   `0x10000068` / `0x1000006C` and `AND`s a mask — phase 0/1/2 status;
3. **id == bit is independently corroborated for id 6**: `0x401ED0B4` does a direct
   read-modify-write of `0x10000064` with `orr #0x40` (bit 6), i.e. exactly what
   `enable(6)` would do.

### 6.2 id 6 = DMA (calibration) — **PASS**

All three `0x4000B644` call sites and all four `0x4000B6D4` call sites, with the id
recovered from the nearest preceding writer of `r0`:

| site | call | id | context |
|---|---|---|---|
| `0x4000EA6C` | enable | `6` | peripheral power-on helper `FUN_4000e870` (five callers; flags at `[obj+0xC]`), immediately before `bl 0x4000E734` |
| `0x4000EF70` | enable | `6` | `[0x4000EF40,0x4000EF94)`: fetches the `sigDmaRdy` / `sigDmaFree` semaphores, passes vector `0x82` and handler `0x4000ED44` to `0x40003D7C`, **enables clock 6**, then **disables it again** on the way out (`0x4000EF90`) |
| `0x401EEE30` | enable | **`0x11`** | the halt consumer's mode-2 arm (T-177) |
| `0x400034A4` | disable | **`0x11`** | **first call in the function the index validates as `sysAppInit`** |
| `0x4000EC60` | disable | `6` | DMA teardown |
| `0x4000EF90` | disable | `6` | DMA init tail |
| `0x401EF350` | disable | **`0x11`** | `0x401EF310` (the wdg re-arm path) |

So the API's ids are **IP gate bits**, and id 6 is the DMA controller's clock. That is
the calibration that makes "id 17 = bit 17 of the phase-0 gate register" a peripheral
statement rather than a numeric coincidence.

### 6.3 What bit 17 *is* — **INCONCLUSIVE**

Bit 17 has exactly **one enable site in the image** and it is the watchdog halt/park
(`0x401EEE30`, mode 2). It is **disabled as the first call in `sysAppInit`** (`0x400034A4`) and
again on the wdg re-arm (`0x401EF350`). Beyond that:

* **no getter queries bit 17** (28 getter call sites recovered, masks `0x2, 0x8,
  0x80, 0x100, 0x200, 0x400000, 0x800000, 0xd00000, 0x80000000` — never `0x20000`);
* **no other caller passes 17** to either entry point;
* **no name** for it exists in the image: the `Clock tree (unit: KHz)` printer
  (`0x402FC218`) and the `clk` string family list PLL/divider *frequencies*, not gate
  bits, and the `uart_gated_clk` shell command (string ref at `0x40343160`, body
  `0x40343150`) uses a separate UART register path, not this API;
* the refcount array `0x40E48E2D` lies **outside the extracted slice** (`> 0x40E38400`),
  so its initial contents are runtime state (BSS), not image data — so the
  `sysAppInit` disable meets a refcount of `0` unless something enabled the gate
  first, and the `== 0` branch goes to `log` + `assert_routine` → `bkpt #0`
  (`0x40007148` ignores its argument). No *in-image* enable site can run before
  `sysAppInit` (the only one is the wdg park), so either a pre-APP stage enabled bit 17
  or the breakpoint is non-fatal in this build. Both readings are consistent with "a
  boot-stage-only peripheral"; which one holds is a runtime fact (falsifiable by
  reading `0x10000064` and `refcount[17]` early in boot).

**Best available statement:** clock `0x11` is *the phase-0 clock gate controlled by bit
17 of `0x10000064`*, enabled only by the debug-halt park and disabled at application
init. Its peripheral identity needs a SoC register map or a runtime read; guessing a
peripheral from the halt association would be exactly the kind of inference the charter
forbids, so it stays **UNKNOWN**. (T-177's L9 moves from "UNKNOWN — identity of block
`0x11`" to "**known register, unknown peripheral**".)

---

## 7. (d) Verdict, scoped negatives, blind spots

### 7.1 Fork

**`PASS-one-register`.**

* *One register, not two overlays:* the same address, same block, same image, no
  MMU/alias step anywhere in the path; the reader and the writer sit ≈2 MB apart in
  one binary (`0x40000F60` vs `0x401EFD74`, `0x1EEE14` bytes).
* *All writers and readers named:* six `STRB` (one function, one call site class) and
  one `LDR`.
* *Semantics differ by user, which is the actual finding:* the hardware-watchdog HAL
  treats the bytes as a `{arg2, arg3<<4|arg4, hop, arg5&0xF}` descriptor; the reset
  path treats the word as a callable entry. The two uses are compatible only because
  nothing on a reachable path writes the word.
* *Is the secondary-core entry influenceable?* **No** — not by the APP, not by the
  `kdeb` debug command (fixed `a1 = 1` → only `[0x2F2] = 0`), not by the USB/ingress
  paths (no reference of any kind to the writer or the dispatcher; §7.2), and the
  reader is unreachable regardless.
* `PASS-unrelated-overlays` is **rejected**: it would require different regions or a
  different address map, and neither exists.

### 7.2 Scoped negatives

1. *No store of any width to `[0x100002F0,0x100002F4)` exists outside `0x401EFD74`.*
   Scope: every aligned word of the 14,910,464-byte slice; A1–A6; backward CFG-walk
   and forward base-materialisation censuses, which agree on the same seven accesses.
   Blind spots: §7.3.
2. *`0x401EFD74` has exactly one direct caller (`0x400BC31C`) and no address is ever
   taken for it.* Scope: whole-slice `B`/`BL`/`BLX(imm)` scan plus
   `xhalf.literal_refs(0x401EFD74)` (0 hits) plus a `MOVW`/`MOVT` pair scan for
   `0x401EFD74` (0 hits). Blind spot: a computed 32-bit address built by arithmetic.
3. *The only static caller passing cfg id `0x11` is `0x406768BC`, with `a1` hardcoded
   to `1`.* Scope: T-177's 178-site branch census (independently re-confirmed by
   T-180) plus the `kdeb` arm disassembly. Blind spot: computed selectors (T-177
   listed 23; T-180 could not reproduce that count — the one-passer conclusion is
   what both agree on).
4. *`0x100002F4` is never read in the image.* Scope: same two-direction census; the
   intersection list for `[0x2F4,0x2F8)` contains six stores and no loads.
5. *No getter queries clock bit 17.* Scope: all 28 `B`/`BL` sites to the three phase
   getters with the mask recovered from the nearest preceding immediate.

### 7.3 Blind spots (explicit)

1. **45 accesses in the slice use a `0x10000000`-family base with a runtime offset**
   (the forward census records them). A runtime offset of exactly `0x2F0` cannot be
   excluded statically. The listed sites sit in mid/late-image code (buffer-copy loops
   such as `0x4003ED74`; the rest in `0x4099…0x40C1…`), none in the reset, AMP or
   watchdog modules — but that is an observation, not a proof.
2. **A base loaded from memory at runtime** (`ldr rX,[rY]`) is opaque to both
   censuses. No such value reaches the window on any path I found; it is not excluded
   in principle.
3. **Computed branch targets / computed addresses** to the writer or the cfg
   dispatcher (blind spot 2 in §7.2).
4. **Other images.** The UPD/first stage and the CPU1 Linux image are not in this
   slice. If a *pre-APP* stage writes the word, this report would not see it — and
   that is the one remaining route by which the slot could ever hold a valid entry.
5. **Runtime facts**: whether CPU1 is actually released on a given boot, and the
   power-on value of `0x100002F0`, are not static facts.

---

## 8. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T178-C1** | Provenance: slice size/hash, index hash, boundary-exclusive ranges; both scripts deterministic and fail-closed | **PASS** |
| **T178-C2** | The image contains the vector table at `0x40000000` (`b 0x40000EC0`) and programs `VBAR = 0x40000000`; `0x40000EC0` is reached only from vector word 0 | **PASS** |
| **T178-C3** | The gate tests `MPIDR.Aff0[1:0]` (`ands #3`); 0 = boot core, non-zero = other; the image uses this idiom in all eight MPIDR reads, including a dedicated `cpu_id()` leaf `0x40002BB4` | **PASS** |
| **T178-C4** | The non-zero arm first tests the override slot `[0x40000060]` (= `0x4000148C`, `amp_boot_main`) and `bxne`s it; the `0x100002F0` poll is the untaken `r0 == 0` fall-through and is **statically unreachable** | **PASS** (scoped to the shipped image) |
| **T178-C5** | If entered, the poll loads the **word** at `0x100002F0`, `wfe`s while zero, sets `lr = 0x40000F5C` and `bx r1` — i.e. the word is a **callable code address**, re-polled on return | **PASS** (DIRECT) |
| **T178-C6** | Writer census: exactly **six** byte stores, all inside `0x401EFD74`, each with its EA and path class; no word/`STRD`/`STM`/register-offset/`MOVW`/literal form exists; forward and backward censuses agree | **PASS** |
| **T178-C7** | Reader census: exactly **one** word `LDR` at `0x40000F60`; no byte reader | **PASS** |
| **T178-C8** | Reachability of the writer: one direct caller (`0x400BC31C`), one cfg-`0x11` caller (`0x406768BC`) with `a1` hardcoded to `1`, so only the hop-0 arm (`[0x100002F2] = 0`) is reachable; `hop ∈ {1,2,3}` is unreachable; no address is taken | **PASS** (scoped) |
| **T178-C9** | Influenceability: no APP-reachable and no host-influenced path writes the word; even the unreachable arms cannot compose an image address because `0x2F3` is only ever written with a 4-bit value; the secondary-core entry is **not influenceable** | **PASS** |
| **T178-C10** | `0x100002F4` is a different register: six writers (`0x40000000` ×5, `0` ×1), never read, one site does `dsb; sev`; consistent with a CPU1 release/park word (purpose PROVISIONAL) | **PASS** (mechanics); purpose **PROVISIONAL** |
| **T178-C11** | Clock `0x11` = **phase 0, bit 17** of `0x10000064` (set) / `0x10000044` (clear) through the refcounted `hal_phase_clk_set` API; corroborated by the phase API, the getter family, and the direct bit-6 write for id 6 = DMA | **PASS** (register level) |
| **T178-C12** | Peripheral identity of clock bit 17 | **INCONCLUSIVE** — no name, no getter, no second user, refcount array outside the slice |
| **T178-C13** | Verdict fork: `PASS-one-register`; `PASS-unrelated-overlays` rejected | **PASS** |
| **T178-C14** | Composition: the multi-core dimension gains no influenceable execution transfer from `0x100002F0`; close as context | **PASS** (scoped negative) |

---

## 9. Reproduction

```sh
python3 scripts/disassembly/t178_secondary_core_word.py   # 62 PASS, 0 FAIL
python3 scripts/disassembly/t178_clock_block.py           # 26 PASS, 0 FAIL
```

Both scripts import `scripts/analysis/xhalf.py`, verify the slice size + SHA-256
before reading a byte (exit 2 on mismatch), assert every cited word at its exact VA,
recompute every branch target with `xhalf.branch_target`, and run their censuses over
the whole slice. Negative controls are built in: `0x40007A5C` (`ldr r0,[pc,#0x2F0]`) is
a PC-relative pool load and must not appear as a window access; the two `kdeb`-adjacent
`0x2E0..0x2FF` stores on the stack (`0x4001B6D8`, `0x4001B70C`) must not appear either.

---

## 10. Single best next experiment

**Census the same 4-byte window in the first-stage/UPD image** (a different slice —
outside this task's scope, which excluded the UPD). One window, the same two-direction
census, no hardware. It answers the only question this report cannot: whether the
`0x100002F0` word is a *pre-APP entry slot* that some earlier stage fills, or dead in
both images.

* If the UPD writes an image-range word there, the mechanism becomes "first stage
  supplies the secondary entry"; the read path stays unreachable **only** while
  `[0x40000060]` is non-zero, which is a link-time fact worth recording.
* If the UPD also never writes it, the register is dead in both images and the whole
  T-177 lead **closes** as context with no further work.

Cheaper alternative with lower value: identify clock bit 17 by reading `0x10000064`
in a register dump — that is a runtime/hardware action and is **not** recommended
under the current offline-only permission.

---

## 11. Handoff

* **Result and grade:** **`PASS-one-register`.** Window `[0x100002F0,0x100002F4)` has
  exactly six writers (all `STRB` in `0x401EFD74`) and exactly one reader (word `LDR`
  at `0x40000F60`). The writer's only reachable invocation clears one byte
  (`[0x2F2] = 0`). The reader is **statically unreachable** because the preceding
  override slot `[0x40000060]` holds `0x4000148C` (`amp_boot_main`). The secondary
  entry is **not influenceable**. `0x100002F4` is a separate write-only CPU1
  release/park word. Clock `0x11` = phase-0 gate **bit 17** of `0x10000064`.
* **New evidence:** the override slot and its value; `amp_boot_main` as the CPU1 entry
  (with `[CPU1]` strings and a core-0 rejection); the complete six-writer / one-reader
  census with path classes in both directions; the `kdeb` hardcoded `a1 = 1`; the six
  `0x2F4` writers and their release/park values; the clock id→bit→register mapping
  with the DMA calibration and the 28 getter call sites.
* **Remaining uncertainty:** who was *meant* to write the word (another image?);
  the peripheral identity of clock bit 17; whether a runtime value can reach the
  window through the 45 runtime-offset accesses; the hardware meaning of `0x100002F4`.
* **Reproducible artifacts:** `scripts/disassembly/t178_secondary_core_word.py`,
  `scripts/disassembly/t178_clock_block.py`, this report. Commit URL in the handoff
  message.
* **Failures / corrections (mine, fixed before handoff):** (i) my first `MOVW` scan
  used `word & 0xFFFF` instead of `imm4:imm12` and produced 29 false hits — recorded so
  a validator does not re-derive them; (ii) a backward resolver that stops at an
  unconditional `b` misses the `0x401EFDBC/DC0` stores, because their definition sits
  in a shared predecessor block — the CFG-walk resolver is the corrected form;
  (iii) `I=1` SDT decodes overlap the media-instruction space (`UBFX` at `0x4006C500`)
  unless bit 4 is checked.
* **Nothing is promoted**; promotion remains with the lead after independent
  validation.
