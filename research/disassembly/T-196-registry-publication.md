# T-196 — is the registry pointer ever published? (N7 closure for the opcode-5 path)

**Task:** T-196 (Linear `XHF-351`), investigative slot 1 of 2. **Investigator:** disassembly-analyst.
**Date:** 2026-11-22. **Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`);
offline, read-only static analysis. No device, hardware, network, emulator, firmware execution or
writes under `firmware/`. **The UPD slice was not opened.** T-195's files
(`research/disassembly/T-195-*`, `scripts/disassembly/t195_*`) were not read or written.
Nothing here is promoted; the research lead owns canonical grades.

**Question (one, falsifiable).** T-194 (sealed @ `699ed20`) closed the in-image `"rtc"` creator
question but left one residual (N7): *a cross-image writer of the named-resource registry is not
positively excluded* — nobody had censused whether the registry pointer, or a pointer into the
registry, is ever **published** to a fixed/shared structure that another image or core could reach.
Is any store whose value derives from `[0x40E4E574]` (the registry pointer) or from `initResInfo`'s
return written to a fixed-address structure reachable across images — T-174's peer doorbell lane
`0x10401F00`, its IPC mailboxes `0x3F001000`/`0x3F001010`, the `0x3F000000` shared window, or any
other fixed global?

---

## 0. Outcome

| Fork | Verdict |
|---|---|
| **(a) value census** | **PASS.** Exactly **one** store in the 14.9 MB APP slice has the registry pointer as its *value*: `0x4005204C` `str r0,[r5,#4]` → `[0x40E4E574]`, `r0` = the `malloc(0x10F0)` result, `r5` = `0x40E4E570`. Zero stores of a pointer **into** the registry (name array `[reg+8]`, semaphore array `[reg+0xC]`) to any destination. `initResInfo` **returns 0**, not the pointer (pinned `0x400521C4 E3A00000`), and no modelled exit of any of the five functions that materialise the pointer returns it. |
| **(b) fixed-address check** | **PASS.** The only fixed destination is the pointer's own home slot. Zero registry-derived values reach `0x10401F00`, the `0x3F000000–0x3F004FFF` shared window, or any other fixed address (two independent methods agree). The shared window's complete lexical writer census (16 store sites) receives zeros, the `"-CPI"` magic, message metadata, and one unrelated image code address (`0x4000148C` at `0x4030119C`, not registry-derived). |
| **(c) verdict** | **PASS-no-publication.** No in-image step publishes the registry pointer or any pointer into it. The peer-facing protocol never receives the pointer: the peer triggers a **local** SGI handler (`0xE`/`0xF`, registered at `0x40052B9C`) which itself loads `[0x40E4E574]` and copies at most 0x70 bytes of mailbox data into a bounded registry block. **The opcode-5 path closes outright as an in-image/interface matter.** The composed `rtcreg` route (Finding F72) stands as the sole D-setter. One residual is named (§7): the slot address is static, so a hypothetical writer with direct shared-RAM access could read it without any publication step — a memory-map/other-image question that this charter excludes (UPD not opened); no in-image evidence supports such access (the in-image cross-core channel is `0x3F000000`, not APP BSS). |

**Why this matters.** T-194 established that the `"rtc"` channel is never created, so opcode 5's
dispatch is statically unreachable *given the registry built at init*. N7 was the last way out:
if some code had handed the registry pointer to the peer, a cross-image creator would be back on
the table. It does not. The D-setter arc's ingress question is now closed at the strongest
in-image grade: not "sender unknown" but "no publication step exists".

---

## 1. Inputs, tools, method

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Provenance | `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`; 14,910,464 B (`0xE38400`) |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-hashed on every run; mismatch aborts) |
| Function index | `research/tooling/firmware-2.00-app-index.json` SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (re-hashed on every run); 38.5 % coverage, direct `BL`/`BLX(imm)` edges only |
| Tools | Python **3.14.6**; `scripts/analysis/xhalf.py`; this task's `scripts/disassembly/t196_registry_publication.py` (**53 checks, 0 FAIL, exit 0**); Capstone **5.0.7** used only as an independent confirmation decoder. No Ghidra/REA (Ghidra provider unconfigured). |
| Command | `python3 scripts/disassembly/t196_registry_publication.py [--tables|--json]` |

Address convention: `va = 0x40000000 + slice offset` (`xhalf.VA_BASE`, PROVISIONAL; physical load
address UNKNOWN). Slice offset `= va − 0x40000000`; container offset `= 0x8FE3D20 + slice offset`.
Every range is **end-exclusive**. Two consecutive runs are byte-identical; the script writes nothing.

### 1.1 Analysis extents

| Region | VA range | Slice | Container | Basis |
|---|---|---|---|---|
| `initResInfo` (builder) | `[0x4005202C,0x400521CC)` | `[0x05202C,0x0521CC)` | `[0x09035D4C,0x09035EEC)` | index |
| `ampIpcResSend` | `[0x40022D0C,0x40022E44)` | `[0x022D0C,0x022E44)` | `[0x09006A2C,0x09006B64)` | index |
| `ampIpcResRecv` | `[0x40022E60,0x40023054)` | `[0x022E60,0x023054)` | `[0x09006B80,0x09006D74)` | index |
| `procInquiry` | `[0x4002306C,0x40023114)` | `[0x02306C,0x023114)` | `[0x09006D8C,0x09006E34)` | index |
| inbound resource handler | `[0x40052884,0x40052A48)` | `[0x052884,0x052A48)` | `[0x090365A4,0x09036768)` | evidence partition (§1.2) |
| IPC sender B | `[0x40052AEC,0x40052B90)` | `[0x052AEC,0x052B90)` | `[0x0903680C,0x090368B0)` | index |
| IPC init / handler registration | `[0x40052B9C,0x40052C04)` | `[0x052B9C,0x052C04)` | `[0x090368BC,0x09036924)` | index |
| unindexed gap A (event queue) | `[0x4005274C,0x4005279C)` | `[0x05274C,0x05279C)` | `[0x0903646C,0x090364BC)` | partition |
| unindexed gap B (event handler) | `[0x4005279C,0x40052884)` | `[0x05279C,0x052884)` | `[0x090364BC,0x090365A4)` | partition |

The inbound handler's extent also contains an **unreached** neighbour at `0x40052970`
(`[0x40052970,0x40052A0C)`, a block-trace helper whose literals sit at `0x40052958..0x40052970`).
It is not reached from the handler's CFG, does not load `0x40E4E574`, and is not part of the census.

### 1.2 Method (what is and is not proven)

Two independent implementations answer the same question; **M1** is primary and interprocedural,
**M2** is a lexical whole-image superset.

**M1 — materialisation census + CFG taint (interprocedural).**
* Seeds: (i) the four `LDR`-literal users' functions (the pointer is *only* obtainable from the slot);
  (ii) a synthetic entry at `0x40052040` with `r0 = registry` (the `malloc(0x10F0)` result that
  `0x4005204C` stores); (iii) every function that materialises `0x40E4E570`, so an address built as
  `SLOT570+4` cannot hide a use.
* Value lattice per register and stack slot: `C(c)` constant, `S(c)` slot-address constant
  (**may-sticky**: surviving joins, because losing a slot constant at a merge would silently lose the
  ability to recognise a load of the pointer), `R(off)` registry pointer (+ known offset), `H(off)` a
  heap pointer into the registry (`[reg+8]`/`[reg+0xC]`), and ⊤.
* **May-analysis**: taint is OR-joined at merges and for conditionally executed writes; only ABI
  clobbers (`BL`/`BLX`: `r0–r3,r12,lr`) and explicit writes clear it. Over-approximation, never
  under-approximation, for the property "a registry-derived value is stored here".
* Basic blocks end **at** their terminator (not at the next leader); targets of in-extent branches
  are leaders. Successors follow `B`/`BL`/conditional `B`/`BLX`/`BX`/`POP {..pc}`/`LDR pc`.
* Interprocedural escapes are followed: every tainted `r0–r3` at a call is recorded, the callee is
  resolved through entry `B`-thunk chains (T-194's methodology point — e.g. `0x400364AC` is a
  four-byte `b 0x4006922C`), and analysed at depth ≤ 3 with the argument taint. Two library leaves
  are pinned instead: `strcmp` (0x40021768, zero stores) and `memcpy` (0x40008B8C, pure copy).
* Instruction classes modelled: `MOV/MVN/MOVW/MOVT`, `ADD/SUB/AND/ORR/EOR/…` (imm and reg), shifts,
  `MUL/MLA`, ARMv7 `SDIV/UDIV`, `LDR/STR/STRB/LDRB`, the extra halfword/doubleword space (with its
  **inverted I polarity** and immediate `imm8 = imm4H:imm4L`), `LDM/STM` (push/pop, writeback),
  `LDREX/STREX`, `SWP`, `B/BL/BLX` and `BX`. **Zero words in the analysed extents are unmodelled**
  (`words not modelled: 0`).
* `initResInfo`'s return is pinned to 0 and every modelled exit's `r0` is checked.

**M2 — lexical whole-image store scan.** All 3.7 M aligned words are tested with store-class masks
(single data transfer `L=0`; extra load/store `L=0`; `STM` `L=0`; `STREX`), giving **821,941**
candidate store words. For each candidate the stored-value register is resolved backwards
(≤ 16 instructions, ≤ 4 levels, stop at a write to that register or a branch) to a constant base and
an `LDR` through it (or `malloc`); Capstone confirms the survivor. A second, independent pass
resolves the *base* register the same way and censuses every store whose destination is in the
shared IPC window `[0x3F000000,0x3F005000)`.

**Controls (all pass).**
* `T196-C1h` positive: with only `record_all`, `ampIpcInit`'s stores resolve to `0x40E4AFC4+4`,
  `+8`, `+0` (`0x400227F4`, `0x40022828`, `0x40022850`).
* `T196-C1i` positive: IPC sender A's four header stores resolve to `0x3F000008/A/B/C`.
* `T196-C4a`/`C7a` positive: both methods find the builder's store at `0x4005204C`.
* `T196-C1j` negative: `0x40E4E578` is never materialised as a constant (no raw word, no literal).
* `T196-C1e/f/g` decoder controls: Capstone agreement on four control words; `BL` targets recomputed
  mechanically (`0x40022E00 → 0x40052AEC`, `0x400227C8 → 0x4005202C`).
* `T196-C4g`/`C5e`: Capstone confirms every site in the value-store and through-store tables really
  is a store (this caught an early `UDIV`/`LDR` space overlap in the author's decoder).
* `T196-C2j`: 14 SLOT570-materialising functions were walked for slot arithmetic, not just the four.

**What this does not prove.** Static availability only: no runtime mapping, no peer image, no DMA,
no self-modifying code, no other instruction mode (§8).

---

## 2. What the pointer is, and the only ways it enters a register

The named-resource registry pointer lives at the fixed APP-BSS address `0x40E4E574` (T-194). Three
distinct globals are adjacent and must not be conflated (this task re-verified all three):

| Address | Owner | Written by | Value |
|---|---|---|---|
| `0x40E4E570` | request-info struct pointer | `0x40051EBC` (`str r0,[r4]` in `0x40051EA4`) | `malloc(0x3A0)` |
| **`0x40E4E574`** | **named-resource registry pointer** | **`0x4005204C`** (`initResInfo`) | **`malloc(0x10F0)`** |
| `0x40E4E578` | request-info queue node | `0x400522D0` (`str r0,[r4,#8]` in `0x400522B8`) | `malloc(0x1C)` |

**T196-C2 (PASS, DIRECT + exhaustive over aligned words).** `0x40E4E574` is materialised by exactly
**4 literal-pool words** (`0x40022E50`, `0x40023060`, `0x40023114`, `0x40052958`) and **8
`LDR`-literal sites** in **4 functions** (`ampIpcResSend`, `ampIpcResRecv`, `procInquiry`, the
unindexed inbound handler). It is **not** built by any `MOVW/MOVT` pair (adjacent or within an
8-instruction window), **not** built by `ADR`, and has **no pre-biased alias** (`0x40E4E578` is never
materialised). For completeness the adjacent `0x40E4E570` has 14 pool words / 20 literal sites / 14
functions, all walked (`C2j`); none of them derives `0x40E4E574` and neither reads nor writes the
registry pointer except `initResInfo`.

`initResInfo` is the only writer of the pointer; its return value is **0** on every path
(`0x400521C4 E3A00000` for success; `MVN r0,#3`/`#0` on failure). **T196-C3 (PASS):** no modelled
exit of `initResInfo` (4 exits) or of the four loaders returns a registry-derived value in `r0`.

---

## 3. (a) The value census — every store whose value derives from the pointer

**T196-C4 (PASS, DIRECT + independent lexical agreement).** The complete set is **one** store.

| # | Site | Word | Value | Destination | Class | Evidence |
|---:|---|---|---|---|---|---|
| 1 | `0x4005204C` | `E5850004` `str r0,[r5,#4]` | `r0` = `malloc(0x10F0)` return (BL `0x4005203C` → `0x40020D28`; size `movw r0,#0x10F0` `0x40052034`) | `0x40E4E574` (`r5` = `0x40E4E570`, pool `0x400521CC`) | **SLOT574 (fixed APP BSS)** | the sole publication-*class* store: the pointer's home |

* `T196-C4b/C4c/C4d/C4e/C4f`: no store of a registry-derived **value** to the shared IPC window, the
  doorbell lane, the image, a peripheral, or any other fixed address. The sticky-slot may-analysis
  would have surfaced any such store as a non-private class; none exists.
* `T196-C4h`: no `memcpy` exposes the two pointer words `[reg+8, reg+0x10)` (the name-array and
  semaphore-array pointers). All registry-content copies start at offset ≥ `0x10` (§4).

No store of a pointer **into** the registry (`[reg+8]`, `[reg+0xC]`, block pointers) exists anywhere:
the sum of all store sites whose *value* is tainted is `{0x4005204C}` under both methods
(`T196-C7a/C7d`).

---

## 4. Copies out of the registry — content only, no pointer slots

**T196-C4h/C5 (PASS).** Five modelled `memcpy` calls involve a registry-derived argument; three
distinct sites:

| Site | Direction | Source range | Length | Destination | Pointer slots? |
|---|---|---|---|---|---|
| `0x40022F74` | out (recv reserved block `0xFFFF`) | `reg+0xF20` | `0x70` | caller payload buffer | no: `[0xF20,0xF90)` |
| `0x4002301C` | out (recv block `0xFFFE`) | `reg+0x1010` | `0x70` | caller payload buffer | no: `[0x1010,0x1080)` |
| `0x40052924` | **into** the registry | `0x3F002010` (shared mailbox) | `0x70` | `reg+0x10+…` | n/a (write, not read) |

Both copy-outs start inside a **message block** (`reg+0x10 … reg+0x10F0`), whose fields are `optId`
(+0), two flag bytes (+2/+3), a peer-supplied token (+4), status (+8) and a 0x70-byte payload
(+0x10). The registry's own pointers live in the struct **header** at `+4` (count), `+8` (name array)
and `+0xC` (semaphore array), which no copy range overlaps. The `"rtc"` name test in that header is
therefore never exported by a copy, and none of the block fields ever holds the registry pointer
(they are written from the shared mailbox or with constants: `0x40052920` ← `[0x3F002000+0xC]`;
`0x40022E2C` ← `0xFFFFFFFF`/`0x80000005`).

---

## 5. Stores *through* the pointer (for completeness) — all inside the registry

**T196-C5a/C5e (PASS).** 17 distinct sites store through a slot/registry-derived base, every one into
the registry interior or into the adjacent request-info globals; none into a shared or foreign fixed
structure:

| Site | Store | Destination relative to the registry | Note |
|---|---|---|---|
| `0x40052070` | `str r0,[r4]` | `[reg+0x0]` | mutex handle into the struct header (a handle, not a pointer into the registry) |
| `0x400520B4` / `0x4005212C` / `0x400521B8` | `str` | `[reg+0x8]`, `[reg+0xC]`, `[reg+0x4]` | builder writes (T-194 C7) |
| `0x40022E2C` | `stmib r4,{r2,r3}` | `[reg+0x10+block +4/+8]` | sender status fields |
| `0x40022F84` / `0x40022F8C` | `strne` | `[reg+0xF14]`, `[reg+0xF18]` | reserved-block status (recv) |
| `0x40022FF4` | `stm` | `[reg+0x1004/0x1008]` | reserved-block status (recv) |
| `0x400528FC/908/914/920/938` | `strh/strb/str` | `[reg+0x10+block +0/+2/+3/+4/+8]` | inbound mailbox → block fields |
| `0x40052B70` | `str r3,[r4,#8]` | `[reg+0x10+block +8]` | sender status |
| `0x40051EBC` | `str r0,[r4]` | `0x40E4E570` | request-info global, value = `malloc(0x3A0)` |
| `0x400522D0` | `str r0,[r4,#8]` | `0x40E4E578` | request-info queue global, value = `malloc(0x1C)` |
| **`0x4005204C`** | `str r0,[r5,#4]` | **`0x40E4E574`** | **the one pointer-value store** |

The two `SLOT-ADJ`/`FIXED-OTHER` rows appear only because their *base* is the sticky `0x40E4E570`
constant; their values are fresh allocations, not the registry pointer.

**Inbound-peer bound (T196-C5b/C5c/C5d, PASS).** The only message-driven writer into the registry is
the local handler at `0x40052884`. Its index is `cmp r3,#0xF; bls` (`0x400528D4`), its stride is
`0xF0` (`0x400528D8` `movls r2,#0xF0`, `0x400528DC` `mlals r4,r2,r3,r4`), it adds `0x10`
(`0x400528E0`), and it copies `0x70` bytes at `r4+0x10` (`0x4005291C` `mov r2,#0x70`,
`0x40052924` memcpy). Maximum write offset = `0xF0·0xF + 0x10 + 0x10 + 0x70 = 0xEA0 < 0x10F0`.
The two special indices map to `reg+0xF10` (`0x400528BC`, `addeq r4,#0xF10`) and `reg+0x1000`
(`0x400528CC`, `addeq r4,#0x1000`), whose copy windows end at `0xF90`/`0x1080`. **Every write is
≥ `reg+0x10`; the header words `+4` (count) and `+8` (name array) are unreachable through the
message path.** A peer cannot add a name even by driving the mailbox.

---

## 6. (b) The fixed-address check — what the shared window actually receives

**T196-C6 (PASS).** Independent lexical census of every store whose constant-resolved base lands in
`[0x3F000000,0x3F005000)` — 16 sites:

| Site | Destination | Value | Interpretation |
|---|---|---|---|
| `0x400010E4` | `0x3F004000` | `0x3F006001` | boot/config status word (T-174 noted `0x3F004000` as a config word) |
| `0x40001124` | `0x3F004FC0` | `0x3F006401` | same |
| `0x40001300/1340/1358/184C` | `0x3F004004/4414/4FC4/4000` | 0 | zeroing |
| `0x40001878` | `0x3F004000` | `0x1D406` | boot-config value (matches T-174 C7's observation at `0x40001868` region) |
| `0x4000B798/B7D0` | `0x3F004000/+4` | non-constant | T-174 USB bridge OR-ing status bits |
| `0x40052868` | `0x3F003000` | 0 | inbound mailbox unlock |
| `0x40052A60` / `0x40052B10` | `0x3F000000` / `0x3F001000` | 1 | outbound spinlocks (`STREX`) |
| `0x40052BD0` | `0x3F000000` | 0 | IPC init zeroing |
| `0x4030119C/11A0/11A4` | `0x3F004002/4000/4001` | `0x4000148C`, 1, 0 | **unrelated module** publishes an image code address; not registry-derived (see §8 note) |

* `T196-C6e`: no shared-window store carries a `malloc` return or a value loaded through a pointer.
* `T196-C6f`: **no function that materialises `0x40E4E574` writes the shared window at all** (0 hits
  from the four loader extents).
* `T196-C6a`: no registry-derived value escapes to the doorbell primitive `0x40003EBC` (which in any
  case writes a `(target<<16)|event` command word, not a pointer).
* `T196-C6b`: no tainted value escapes through an unresolved indirect call (there are no `BLX`-register
  sites in the analysed extents).
* `T196-C6c`: every in-image callee that receives a tainted argument is either fully analysed
  (producing no value-store) or one of the two pinned leaves; **the mutex/semaphore/strlen/memset/log
  callees were followed through their entry thunks** (`0x400364AC → 0x4006922C`, `0x40020EC8 →
  0x40020D28`). The only live escapes that actually *use* the pointer as an address are:
  `0x40022E00 → 0x40052AEC` (registry block header, r0), `0x40022F74`/`0x4002301C → memcpy`
  (source `reg+0xF20`/`reg+0x1010`, §4), and `0x40052924 → memcpy` (destination inside a block).

**How the peer actually reaches the handler.** `0x40052B9C` zeroes `0x3F000000`/`0x3F001000` and
`0x3F002000`/`0x3F003000`, writes the `"-CPI"` magic (`0x4950432D`) to `[0x3F002004]`/`[0x3F003004]`,
and **registers its own SGI handlers locally**: `0x40052BDC` `mov r0,#0xF` / `0x40052BE0` `ldr r1,
=0x4005279C` / `0x40052BE4` `bl 0x40003D7C`; then `#0xE` → `0x40052884` (`0x40052BE8..0x40052BF0`).
The two handler addresses are loaded **once each** (`T196-C6i`) and are never stored into shared
memory (`T196-C6j`). The peer raises an SGI; the **local** handler resolves `[0x40E4E574]` itself and
copies bounded mailbox data. No pointer crosses the boundary — only the event number does.

---

## 7. Verdict

### T196-C8 — PASS-no-publication

**The census is complete for this image and both methods agree.** The registry pointer is created
once, stored once, into its own statically allocated slot, and is never copied, exported, passed as a
live argument to any shared-window writer, or included in any out-bound message. The peer-facing
mechanism is a local SGI handler that re-derives the pointer.

**Consequence for the opcode-5 path.** T-194's closure stands at the strongest in-image grade:
`"rtc"` is never registered, the name lookup cannot succeed, and **no publication step exists by
which a cross-image writer could be *given* the registry**. The composed `rtcreg` route (Finding F72)
is the sole D-setter, unconditionally as an in-image claim.

### Residuals (named; not publication)

* **R1 — static address predictability.** `0x40E4E574` is a fixed APP-BSS address (above the image
  end `0x40E38400`). A writer that already has *direct shared-RAM access* and knows that address could
  read the pointer with no publication step. Whether any peer image/core maps APP RAM is a
  **memory-map / other-image** question: no memory map is established here, the UPD slice is out of
  charter, and the only cross-core channel observed in-image is `0x3F000000`. This task neither
  affirms nor denies R1; it shows that R1 is *not* a publication question.
* **R2 — DMA / bus masters.** A peripheral capable of reading APP RAM would bypass every instruction
  census. Static analysis cannot exclude it; no such engine is identified here.
* **R3 — runtime modification.** The slot is RAM: a debugger, a patched image, or self-modifying code
  could write it. Out of static scope.

**What PASS-no-publication does not claim:** that the registry is unreachable by a hypothetical
all-powerful bus master (R1/R2); that the peer image cannot be modified; or anything about the
runtime values in the slot.

---

## 8. Scoped negatives and blind spots

| # | Negative | Scope (what was searched) | Blind spots |
|---|---|---|---|
| N1 | Exactly one store of the registry pointer, to its own slot | all aligned words (materialisation: raw, `LDR`-literal both `U`, `MOVW/MOVT` both orders ≤ 8 words, `ADR`); CFG taint over 27 function entries / 26 extents seeded from every materialisation; interprocedural to depth 3 with thunk resolution; whole-image lexical store scan (821,941 candidates) | a store reached only after a computed `BX`/`BLX` dispatch inside an **unanalysed** callee; code outside the APP slice; Thumb/other modes |
| N2 | No registry-derived value reaches `0x3F000000–0x3F004FFF` | same two methods + the independent shared-window base census (16 writers) | a store whose base is computed by a long, non-lexical chain (the lexical method stops at joins); stores made by *other images* |
| N3 | No registry-derived value reaches `0x10401F00` | CFG taint + escape check to `0x40003EBC` | the doorbell takes `(target<<16)|event`; a pointer cannot be encoded there without truncation, but that is a value-format argument, not a census |
| N4 | `initResInfo`'s return is not the pointer | pinned `E3A00000`; 4 modelled exits checked | an unmodelled exit inside an unanalysed branch (none in the extent) |
| N5 | No store to `0x40E4E578` by `initResInfo` | whole-image store scan targeted at the slot; the only store there is `0x400522D0` (a different global, clean value) | — |
| N6 | The mailbox ingress cannot reach `[reg+4]`/`[reg+8]` | pinned instruction-level bound (`cmp #0xF`, stride `0xF0`, `+0x10`, `0x70`); all writes ≥ `reg+0x10` | a second, unknown message ingress in another image |
| N7 | No copy exposes `[reg+8, reg+0x10)` | every modelled `memcpy` involving a registry pointer, with source offset + length | copies made by a callee through a computed pointer not modelled by the engine |
| N8 | The peer is reached via local SGI handlers, not a published pointer | `0x40052B9C` registration words; both handler addresses loaded once and never stored to shared memory | the peer's own image (out of charter) |
| N9 | Unmodelled words in analysed extents | reported count | **0**. This is not proof that every instruction is semantically modelled — only that no word fell through the decoder |
| N10 | Dataflow detail after merges | may-analysis keeps taint but can drop offsets; a dropped offset shows as `TAINTED-UNKNOWN`, which is **not** private and would fail `C4f` rather than pass silently | — |

**One out-of-scope observation for the lead.** The unindexed module at `0x40301184` writes the image
code address `0x4000148C` to `0x3F004002` (`0x4030119C`, `E5841002`, pool `0x4030129C`). It is the
only image-address value in the shared-window census and has nothing to do with the registry. It may
deserve its own task if the lead cares about what the peer can call back into; it does not affect
T-196.

---

## 9. Alternatives considered

1. **"The pointer is handed to the peer inside the message payload."** Refuted: the outbound sender
   (`0x40052AEC`) copies its payload from the caller's `r1` (never from the registry block) and its
   header fields from `[r4]`/`[r4+2]`/`[r4+3]`/`[r4+4]` — metadata, not pointers. The one out-bound
   copy that *does* read the registry (`0x40022F74`) starts at `reg+0xF20` (payload only).
2. **"`initResInfo` returns the pointer, so a wrapper publishes it."** Refuted: the epilogue is
   `mov r0,#0`; `ampIpcInit` treats a non-zero return as an error.
3. **"The registry pointer is stored into the shared struct at init."** Refuted: the shared window's
   writers are enumerated; none is in a function that loads `0x40E4E574`.
4. **"The peer's inbound mailbox writes the name array or count, so a name can be injected."**
   Refuted by the arithmetic bound: every write offset is ≥ `reg+0x10`, and the header is
   `[reg+0, reg+0x10)`. This is a second, independent closure of the opcode-5 ingress even under R1.
5. **"A slot-address constant lost at a join hides a load of the pointer."** This was a real defect in
   a first version of the analysis; slot constants are now *may-sticky* across joins, and the change
   surfaced the reserved-block stores (`0x40022F84/8C`) — i.e. the fix increased coverage rather than
   reducing it.

---

## 10. Single best next experiment

**The static publication question is closed; do not re-open it.** The next decision-enabling step is
the *validation* step this report is written for: an independent validator re-derives (i) the eight
`SLOT574` literal sites and the single store at `0x4005204C`, (ii) the absence of any store of that
value to `[0x3F000000,0x3F005000)`/`0x10401F00`, and (iii) the inbound-handler bound
(`0x400528D4..0x40052924`) from raw words with a different decoder.

If the lead wants a *new* fact rather than confirmation, the cheapest is a **5-minute refined
negative** on R1: extract the APP's MMU/translation-table setup (if any is statically present) or the
boot-time memory-map words and state whether `0x40E4E574` lies in a region the second core can
address. That is a different, bounded question (memory map), needs no UPD slice, and would either
retire R1 or promote it to "peer-reachable by address". It does **not** gate the in-image verdict.

---

## 11. Claim index

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T196-C1** | Provenance: slice + index SHA-256 verified per run; decoder self-tests, branch arithmetic, Capstone agreement, positive/negative controls (`C1a–k`) | **PASS** | DIRECT + controlled |
| **T196-C2** | `0x40E4E574` materialisation is exactly 4 pool words / 8 `LDR`-literal sites / 4 functions; no `MOVW/MOVT`, no `ADR`, no alias; 14 SLOT570 functions walked (`C2a–j`) | **PASS** | DIRECT (exhaustive over aligned words) |
| **T196-C3** | `initResInfo` returns 0; no modelled exit returns the pointer | **PASS** | DIRECT |
| **T196-C4** | Exactly one store of a registry-derived **value**: `0x4005204C → 0x40E4E574`; nothing to shared/doorbell/other fixed addresses; no copy exposes `[reg+8,reg+0x10)` (`C4a–h`) | **PASS** | DIRECT (two independent methods) |
| **T196-C5** | 17 through-pointer stores, all inside the registry or the adjacent request-info globals; inbound mailbox writes are bounded to `[reg+0x10, reg+0x1080)` and cannot touch `+4`/`+8` (`C5a–e`) | **PASS** | DIRECT |
| **T196-C6** | Every tainted-argument callee is covered (thunks resolved); no escape to the doorbell or an indirect target; the shared window's 16 writers carry no registry-derived value; the two inbound handlers are local SGI registrations | **PASS** | DIRECT |
| **T196-C7** | Independent lexical scan (821,941 candidates) finds exactly the same one value-store and the same unique slot-target store (`C7a–d`) | **PASS** | independent method |
| **T196-C8** | **Verdict PASS-no-publication**: the opcode-5 path closes outright as an in-image/interface matter; F72's composed `rtcreg` route is the sole D-setter | **PASS** | DIRECT + independent agreement |
| **T196-C9** | Residuals R1 (static slot address + memory-map reachability), R2 (DMA), R3 (runtime patching) | **INCONCLUSIVE by design** | out of charter |

---

## 12. Handoff

* **Result and grade.** **(a) PASS** — one value-store, to the slot; **(b) PASS** — no registry-derived
  value in any fixed/shared structure; **(c) PASS-no-publication.** 53 checks, 0 FAIL, deterministic.
* **New evidence.** The complete materialisation census of `0x40E4E574` (4/8/4) and of `0x40E4E570`
  (14/20/14); `initResInfo`'s return is 0; the one-store value census and its independent lexical
  confirmation; the three distinct adjacent globals `0x40E4E570/+4/+8`; the bounded inbound-mailbox
  write window (`+0x10 … +0x1080`, header `+4`/`+8` unreachable); the local-SGI-handler mechanism with
  the `"-CPI"` magic at `[0x3F002004]`/`[0x3F003004]`; the complete 16-site shared-window writer
  census; the payload-only registry copy-outs at `0x40022F74`/`0x4002301C`.
* **Remaining uncertainty.** R1/R2/R3 above. Nothing in-image.
* **Reproducible artifacts.** `scripts/disassembly/t196_registry_publication.py` (53 checks, 0 FAIL),
  this report. Commit URL(s) in the handoff message.
* **Failures/negatives.** No publication; no `MOVW/MOVT`/`ADR` construction; no writer of the slot
  besides the builder; no shared-window writer among the registry's users; no pointer in any copy-out;
  no live pointer argument to a shared-window writer; no indirect-call escape.
* **Single best next experiment.** §10 — statistical confirmation by an independent validator; the
  optional R1 memory-map refinement is a separate, bounded question.

**Validator focus.** (1) Re-derive the 8 `SLOT574` literal sites and the single store `0x4005204C`
(`E5850004`, `r5` from pool `0x400521CC`, `r0` from `BL 0x4005203C`). (2) Confirm `0x400521C4` is
`E3A00000`. (3) Re-check the inbound-handler arithmetic at `0x400528D4/8DC/E0`, `0x4005291C/24/38`
and the two special offsets `0x400528BC/CC`. (4) Re-check that `0x40052AEC`'s `memcpy` source is the
caller's `r1` and that `0x40052B48/AA0/AA8/AB0/ABC` are the shared header writes. (5) Re-run the
shared-window census independently and confirm no registry-derived value; confirm `0x4030119C`'s
`0x4000148C` is unrelated. (6) State separately what would overturn the verdict: any store of the
pointer or an interior pointer into a shared/fixed structure, or evidence that a peer core can address
APP BSS at `0x40E4E574` (R1).
