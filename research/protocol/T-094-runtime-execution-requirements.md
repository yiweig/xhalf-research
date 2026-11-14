# T-094 — Runtime execution requirements of the USB handoff (X half 2.00 APP)

**Task:** T-094, Investigation B (fresh investigator). Builds on the validated #33/#36/#41/#44/#45
lineage, `research/validation/T-071.md`, `research/disassembly/T-070-op3-consumer.md`,
`research/disassembly/T-092-usb-reachability.md` and `research/validation/T-082.md`; the receive
chain itself was **not** re-derived. Endpoint binding and transport attribution are out of scope
and are taken as INCONCLUSIVE from T-092 §5 / T-071 §8b.
**Mode:** offline, read-only static analysis. Nothing executed or emulated; no device/USB
interaction; no payload or loader construction; no extraction; no network; `firmware/original/`
read-only (hash re-verified before and after); no Notion calls or writes; legacy playground not
used.
**Scope:** APP slice (`80350bd2…`, verified) for everything; UPD slice (`4bdcdb06…`) only for the
`+0x3C` mirror and the stub contrast.
**Outputs (only):** this file; `scripts/disassembly/t094_runtime.py` (222 checks, exit 0).

## 0. Result in one paragraph

The bytes at the loader destination do **not** arrive inert: the stub performs real, in-image
preparation of the destination range before the transfer — `0x4002A890(pbaseBuf, size)` resolves
the DMA-visible address **and issues a data-cache invalidate by MVA over
`[align64(pbaseBuf), align64(pbaseBuf+size))`** (`c7,c6,1` per line for `size <= 0x60000`), then the
DMA copies `pispBuf -> pbaseBuf` in <=1 MB chunks, then the stub calls a **low-VA routine at
`0x00000B34` with the same `(pbaseBuf, size)` arguments** and only afterwards clears the IRQ mask
and `blx`es `pbaseBuf`. That low-VA call sits exactly where a post-DMA **I-cache/branch-predictor
invalidate of the destination would have to be**, but its implementation is in neither supplied
slice and the in-slice legacy descriptor for the low 64 KB (`0x5615`, VA 0 -> PA 0) would place
`0xB34` inside the image's own *data* — so the post-DMA instruction-cache coherency step is
**UNKNOWN**, and a destination whose instruction lines are already resident (most obviously
`0x40000000`, which is also the default when the host sends a zero boot address) can execute stale
code. The destination's **D**-cache story is confirmed; its **I**-cache story is not. Two further
consequences: the zero-default `+0x3C -> 0x40000000` is not a fallback that protects anything —
the DMA runs **before** the stub's special-case `cmp #0x40000000 / blx 0x40000200`, so the image's
vector table and first `size` bytes are overwritten first; and nothing in the handoff path
validates alignment, range or attributes of `pbaseBuf` beyond an **assert-shaped** check that logs,
`bkpt`s and then performs the same translation. No storage/hash/magic check exists on the payload
in either image.

**Verdicts (task convention):**

| Claim | Verdict |
|---|---|
| Every in-image instruction that prepares the destination range before `blx` is identified at instruction level | **PASS** |
| The destination range receives data-cache maintenance before the DMA | **PASS** (**invalidate**-by-MVA, `c7,c6,1`; size-dependent sweep for `size > 0x60000`) |
| The destination range receives instruction-cache maintenance in the supplied bytes | **FAIL** (contradicted: no CP15 access anywhere in the stub body; the post-DMA `0xB34` call is unresolved) |
| `pbaseBuf` is validated (alignment/range/attribute) before use | **FAIL** — only assert-shaped diagnostics; no diverting guard |
| Entry convention at the payload is a normal ABI call (args/return) | **FAIL** — no argument registers, no return path (`b .` after `blx`) |
| A RAM-only run is safely recoverable after reset | **NOT ESTABLISHED** — the reset/exception path is inside the same DRAM image (see §7) |

## 1. Inputs, mapping, tool

| Item | Value | Verified |
|---|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`) | opened `rb`, size checked |
| APP SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed at load, aborts on mismatch |
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B | opened `rb`, size checked |
| UPD SHA-256 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | recomputed at load |
| Original | `firmware/original/2.00/FPUPDATE.DAT` `3c1c6629…55d68` | `shasum -a 256`, unchanged before/after |
| Mapping | `f = VA − 0x40000000`; `orig(APP) = f + 0x8FE3D20`; `orig(UPD) = f + 0x000200` | **PROVISIONAL** T-042 link mapping; no physical claim |
| Tool | Python 3 + Capstone 5.0.7 (enumeration / second opinion only) + own decoders in `t094_runtime.py` | 222 checks, 0 failures, exit 0 |

Every cited word is asserted as a raw 32-bit LE word, with hand decoders for branch targets
(including `BLX` `H<<1`), LDR-literal slots, rotated immediates and CP15 fields. All ranges
end-exclusive `[start,end)`.

**Range ledger** (`f` slice-relative; `orig(APP)` source-file):

| Window | VA | f | Role |
|---|---|---|---|
| R1 | `[0x401ED070,0x401ED15C)` + pool to `0x401ED174` | `0x1ED070..` | static boot stub (executed copy) |
| R2 | `[0x401EB1EC,0x401EB39C)` + pool to `0x401EB41C` | `0x1EB1EC..` | loader wrapper (stub installer) |
| R3 | `[0x401E1F40,0x401E1FE0)` | `0x1E1F40..` | loader "state 6" handoff block |
| R4 | `[0x4002A890,0x4002A95C)` | `0x2A890..` | destination translation + cache maintenance |
| R5 | `[0x4002A7BC,0x4002A888)` | `0x2A7BC..` | source translation + cache maintenance |
| R6 | `[0x400028C4,0x40002B0C)` | `0x28C4..` | cache-maintenance dispatch and range bodies |
| R7 | `[0x40000000,0x40000230)` | `0x0..` | vector table + reset/boot continuation entry |
| R8 | `[0x40000230,0x40000338)` | `0x230..` | exception-handler entry blocks |
| R9 | `[0x40000338,0x40000820)` | `0x338..` | boot/initialisation continuation reached by the special case (only partially decoded; role not established) |

## 2. Q1 — `pbaseBuf` identity, writers, defaults, validation

`pbaseBuf` is **handoff word +8**, i.e. `*(0x3F00D000+8)`, fed from loader struct
`0x40FD0D50+0x3C`.

| Producer | Instruction | Value class |
|---|---|---|
| `0x4F7` handler | `0x401E1D60 add r0,r4,#8` / `0x401E1D68 blx reader` / `0x401E1D74 str r0,[r4,#0x3C]` | **host `payload[8]`** (arbitrary u32; no mask, no range test) |
| state 6 zero-default | `0x401E1F58 ldr r3,[r4,#0x3C]`; `0x401E1F60 cmp r3,#0`; `0x401E1F64 ldreq r3,=struct`; `0x401E1F68 moveq r2,#0x40000000`; `0x401E1F6C streq r2,[r3,#0x3C]` | **0 -> `0x40000000`** (and the substitution is *written back*, so it persists) |
| `0x4F1` / `0x4F4` / `0x4F5` | — | **not written**: those commands set only `+0x28`/`+0x2C`. On a fresh boot `+0x3C` is BSS zero, so `0x4F1` also resolves to `0x40000000` |

Census: in `[0x401E1200,0x401E2100)` the **only** store to `+0x3C` is `0x401E1D74`
(`0xE584003C`); the only other touch is the conditional default at `0x401E1F6C`
(`0x0583203C`). The whole-slice literal census finds `0x3F00D000` exactly twice
(`0x401EB414` writer pool, `0x401ED15C` stub pool); `0x401EB1EC` (the wrapper) exactly once
(`0x401E20E4`), so the loader wrapper has no caller other than state 6.

**Validation applied to `pbaseBuf`:** none that diverts. The only checks are inside
`0x4002A890` and are **assert-shaped**: `cmn r0,#0xC0000001 / bhi` (address >= `0x40000000`
else log+`bkpt`), `cmp addr,(strap+0x400)<<20 / bhs` (upper limit), `tst r4,#0x3F / bne` (64-byte
alignment), the same pair on `addr+len−1`; every failure path calls `0x40007148` (log ->
`bkpt #0`) and then falls through to **the same single epilogue** `0x4002A954
bic r0,r4,#0x40000000` / `0x4002A958 pop {…,pc}`. So a misaligned, below-`0x40000000` or
over-limit destination is diagnosed and *still used*.

**UPD mirror (contrast):** `0x4000F270` starts `cmp r1,#0` / `moveq r1,#0x40000000`
(`0x4000F278`) / `str r1,[sp,#0x1C]` (`0x4000F288`); the address is stored to the boot struct at
`0x4000FB7C str r3,[r6,#0x18]` from `0x4000FB6C ldr r3,[sp,#0x1C]`. Same address class (caller
argument, zero->`0x40000000`), same absence of validation. `+0x18` has exactly one boot-struct
writer in that window (a separate `str r3,[sp,#0x18]` at `0x4000F444` uses `sp`, not the struct).

## 3. Q2 — VA/PA mapping implied by `bic #0x40000000`, and aliasing

Both translation helpers **and** the DMA destination field use
`bic r0,r4,#0x40000000` (`0xE3C40101`) — only bit 30 is cleared. Combined with the in-slice
descriptors (VA `0x3F000000` -> PA `0x3F000000`; VA 0 -> PA 0 via `movw r1,#0x5615`), the implied
relation is

```
DMA address = VA & ~0x40000000      i.e. the 0x40000000 window aliases PA 0..
```

Consequences:

* `pbaseBuf` must be inside that alias window for the copy to land where the later `blx` will
  fetch. For `pbaseBuf < 0x40000000` the mask is a **no-op** and PA = VA (after the assert path);
  for `pbaseBuf >= 0x40000000` PA = `pbaseBuf − 0x40000000`.
* **`pbaseBuf = 0x40000000` => PA 0.** Under the same convention the image itself is at PA 0 (its
  own bytes are what the low alias shows for the first 64 KB). So the dst DMA writes to the
  image's first `size` bytes. The stub's special case does **not** prevent this: the copy loop
  runs at `0x401ED0DC–0x401ED118`, the special case is `0x401ED144–0x401ED150`. Order matters and
  the order is overwrite-then-check.
* **Address-class consequence:** any 32-bit value is accepted. The only two classes with special
  behaviour are `0` (substituted) and exactly `0x40000000` (extra `blx 0x40000200` before the
  final `blx`). Values in `[0x40000001, limit)` are used verbatim.
* **Cache-synonym note:** the double mapping is limited to the low 64 KB (one 64 KB large page), and
  64 KB page offset > cache index width, so VA-based maintenance on the 0x40xxxxxx alias covers
  the same lines. That is only true **if** the runtime low-page descriptor matches the in-slice one
  (it is written only on the `0x10000100==0` path).

## 4. Q3 — Destination preparation: what is and is NOT done (centre of gravity)

### 4.1 The stub's exact sequence (`[0x401ED070,0x401ED158)`)

```
401ED070 ldr r3,=0x3F00D000
401ED074 push {r4,r5,r6,lr}
401ED078 ldr r5,[r3,#4]            ; size
401ED07C ldr r4,[r3,#8]            ; pbaseBuf
401ED080 ldr r0,[r3]               ; pispBuf
401ED084 mov r1,r5
401ED088 ldr r3,=0x4002A7BC
401ED08C blx r3                    ; (1) SRC: validate+translate + D-CLEAN by MVA
401ED090 mov r1,r5
401ED094 ldr r3,=0x4002A890
401ED098 mov r6,r0                 ; phys(src)
401ED09C mov r0,r4
401ED0A0 blx r3                    ; (2) DST: validate+translate + D-INVALIDATE by MVA
401ED0A4 mov r3,#0x10000000 ; 401ED0A8 ldr r2,[r3,#0x64] ; orr #0x40 ; str   ; clock
401ED0B8 ldr r2,=0x10003000
401ED0C0 ldrb r3,[r2,#8] ; and #0xfe ; strb          ; clear DMA status bit0
401ED0CC mov r3,#0 ; str r3,[r2,#0x44]               ; clear channel field
401ED0D4 mov r3,#0x100000                            ; chunk cap = 1 MiB
401ED0DC loop: cmp r3,r1 ; movhs r3,r1 ; sub lr,r3,#1
401ED0E8   str r6,[r2,#0x48]   ; src PA
401ED0EC   str r0,[r2,#0x4c]   ; dst PA
401ED0F0   str lr,[r2,#0x50]   ; len-1
401ED0F4   strb ip,[r2] ; strb ip,[r2,#0x40]         ; start
401ED0FC   poll ldrb lr,[r2] ; tst #1 ; beq
401ED108   r6+=chunk ; r0+=chunk ; r1-=chunk ; bne loop
401ED11C ldr r3,=0x10003000 ; mov r2,#1 ; strb r2,[r3]   ; 0x10003000 := 1
401ED128 mov r0,r4 ; mov r1,r5                           ; ARGS TO 0xB34
401ED130 ldr r3,=0x00000B34 ; 401ED134 blx r3            ; (3) post-DMA low-VA call
401ED138 mrs r3,apsr ; and r3,#0x7F ; msr cpsr_c,r3      ; clear I (IRQ on)
401ED144 cmp r4,#0x40000000 ; bne 401ED154
401ED14C ldr r3,=0x40000200 ; 401ED150 blx r3            ; (4) special case
401ED154 blx r4                                          ; (5) entry
401ED158 b .                                             ; self-trap
```

### 4.2 Confirmed preparation

* **(1) source range**: `0x4002A7BC` -> `mov r2,#2` (`0x400029C8`) -> per-line
  `c7,c10,1` (**D-clean by MVA to PoC**) for `size <= 0x60000` (`0x4000282C`), then a whole-cache
  D-clean sweep (`0x400026CC`, `c7,c10,2`). Correct direction for a DMA *source*.
* **(2) destination range**: `0x4002A890` -> `mov r2,#0` (`0x400029C0`) -> per-line `c7,c6,1`
  (**D-invalidate by MVA to PoC**, `0x4000278C`) over `[align64(dst), align64(dst+size))`, DSB at
  the end. Correct direction for a DMA *destination* (discard dirty lines rather than write them
  back over the incoming data). **This is the step T-051's summary listed as not established; it
  exists, and it covers the payload range, not the stub buffer.**
* **DMA channel programming** (base `0x10003000`): clock gate `0x10000064 |= 0x40`; status clear
  `+0x08 &= ~1`; `+0x44 = 0`; src/dst/len−1 in `+0x48/+0x4C/+0x50`; start bytes `+0x00` and
  `+0x40`; poll `+0x00 & 1`; <=1 MiB per chunk; `r1` decremented, loop until zero (no total cap,
  no wraparound check).
* **Wrapper-side stub preparation** (`[0x401EB1EC,0x401EB39C)`, for the *stub* buffer, not the
  payload): D-invalidate `[base,base+0x800)` via `0x4002A890`; DMA copy of static `0x401ED070`
  into `[base,base+0x800)`; then `0x400029D8` = op 3 = D-clean-to-PoU (`c7,c11,1`) **plus
  I-cache + branch-predictor invalidate by MVA** (`c7,c5,1` / `c7,c5,7`, 0x20 stride; on the
  `len > 0x10000` path it branches to `0x40002730`, `c7,c1,0`, invalidate-all/broadcast form); a USB-controller byte tweak at `0x10005104`
  (`0x40055E88(1)`); `cpsid i` (`0xF10C0080`); five handoff stores with **no barrier** before
  `blx r6`; `tst r5,#1 / addne r5,r5,#1` rounds the size up to even in the handoff.

### 4.3 NOT done (in the supplied bytes)

* **No instruction-cache maintenance of the destination range.** The stub body contains **zero**
  CP15 instructions (checked: no `mcr/mrc p15` in `[0x401ED070,0x401ED15C)`). The only candidate is
  the out-of-image call **(3) `blx 0x00000B34` with `(pbaseBuf, size)`**, positioned exactly where
  a post-DMA I-cache/BPI invalidate belongs and immediately *before* IRQs are re-enabled — a
  pattern that is consistent with, but does not prove, a cache-maintenance service.
* **`0xB34` cannot be resolved from these slices.** Both images call it (APP `ldr r3,[pc,#0x34]`
  -> pool `0x00000B34`; UPD `movw r3,#0xB34` at `0x4001249C` — the encoding differs, the target does
  not), so it is a shared dependency of the mechanism, not an APP quirk. Under the in-slice legacy
  low-page descriptor (`0x5615`, VA 0 -> PA 0) the target resolves to image byte offset `0xB34`,
  which is a **data** word (`0x00005791`), not a prologue and not a cache op. Therefore either the
  runtime low-window mapping is *not* the in-slice one (a resident earlier-stage/ROM service), or
  the call means something else. Both readings leave the post-DMA I-cache step **UNKNOWN**.
* **No I-cache invalidate is implied by the D-invalidate.** On ARMv7 the data and instruction
  caches are not coherent; bytes written by DMA are not visible to instruction fetch unless the
  I-cache is invalidated (by MVA for the destination or invalidate-all).
* **Consequence if the step is missing:** if `[pbaseBuf, pbaseBuf+size)` already has instruction
  lines resident, the core executes the *old* instructions. The most likely such range is
  `0x40000000` — the running image — which is also the zero-default destination and receives an
  extra `blx 0x40000200` *after* the overwrite. A payload at an address never executed since boot
  has no stale lines and would be fetched correctly; this is a property of the chosen address and
  runtime history, not of the code.
* **Size-dependent caveat:** for `size > 0x60000` the dispatch takes the *sweep* table
  (`0x400028EC` -> `0x40002A44`), whose loops combine a CCSIDR-derived index with the range test
  (`mrc p15,3,c15,c0,1`, `bfi`). Its exact per-line coverage of an arbitrary range is **not
  established** from the instruction stream, so even the D-cache invalidate is not proven to cover
  every line of a >384 KiB payload.
* **Data-loss side effect of the D-invalidate:** any *dirty* lines in the destination range are
  discarded at step (2), before the DMA writes. If `pbaseBuf` aliases live data (loader struct,
  ThreadX object, stack), that data is lost even if the subsequent DMA fails.

## 5. Q4 — Processor state and entry convention at `blx r4`

| Item | Fact | Evidence |
|---|---|---|
| Mode | **unchanged** by the stub: `and r3,r3,#0x7F` keeps `M[4:0]`, `T`, `F`; only `I` is cleared | `0xE203307F` |
| IRQ | **masked** by the wrapper (`cpsid i` @`0x401EB358`), **re-enabled by the stub** before the low-VA call's successor and before `blx` | `0xE121F003` |
| FIQ / T | preserved | mask bits 6 / 5 |
| Stack | not established by the stub: no `sp` write; the payload inherits the caller's stack, 10 words (wrapper push) + 4 words (stub push) + whatever `0xB34` used below the caller's frame | `push` census |
| Arguments | **none guaranteed.** `r0=pbaseBuf`, `r1=size` are set at `0x401ED128/0x401ED12C` as arguments **to `0xB34`**; after that AAPCS call they are clobbered/undefined. Only `r4 = pbaseBuf` (the branch register) is guaranteed. `r2 = 1`, `r3 = 0xB34` are incidental and equally undefined after the call | instruction order |
| Return | `blx r4` sets `lr = 0x401ED158`, whose next instruction is `b .` — an **infinite self-trap**. No return path to the wrapper, no `pop`, no handoff continuation. The stub's pushed `{r4,r5,r6,lr}` is never popped on this path | `0xEAFFFFFE` |
| Entry state (ARM/Thumb) | selected by **bit 0 of `pbaseBuf`** (`blx` register semantics). Nothing clears it, and the DMA address clears **only bit 30**, so `pbaseBuf` with bit0=1 both lands the bytes at the odd byte address and starts execution one byte earlier (Thumb); `bits[1:0]==0b10` is architecturally UNPREDICTABLE | `0xE3C40101`, `0xE12FFF34` |
| Exceptions | `VBAR = 0x40000000` (`movw r3,#0; movt r3,#0x4000; mcr c12,c0,0`) so every exception vectors into the image base — which for large `size` has just been overwritten. The shipped IRQ slot (`0x40000014`) branches to `0x400002E4` (`mov r1,#5; bkpt #0`); runtime patching of the vector table is not excluded | R7/R8 words |
| Destination translation | the DMA address keeps bits 0–5; only the (assert-shaped) 64-byte alignment test exists. So an unaligned destination reaches the DMA controller untested | `0xE3C40101`, `tst r4,#0x3F` |

## 6. Q5 — Image-format / entry expectations

* The payload is **raw bytes at `pbaseBuf`, entered at offset 0**. No header, magic, length field,
  version word, checksum, signature or relocation table is read by the stub: it consumes exactly
  the three handoff words and never inspects the copied bytes (no `ldrb`/compare over
  `[pispBuf, pispBuf+size)` anywhere in the stub).
* **Contrast with the UPD raw-boot compare:** the 8-byte `"DRAMPAR3"` comparison at
  `0x4008F1AD`/`0x400012A8` is applied by the updater's startup **restore task** to the *staging
  block* at `0x3F000200` (handoff `+0xC/+0x10`), not to the executed payload, and is gated on
  `0x10001300 == 0`. It is not a payload-format check and has no APP counterpart on the stub path.
* The only format-ish test on the APP path is `bRequest 0xFD` + `wIndex in 0x4F1..0x4F7` (T-092 §2)
  and, on `0x4F3` only, the `0x4000DBEC` gate. Neither applies to the `0x4F1/0x4F7` boot payload.
* Symmetry worth stating: the APP `0x4F7` path and the updater's console `boot <file>` command use
  **the same stub and the same semantics** — copy `size` bytes to a caller-supplied address,
  defaulting to `0x40000000`, then jump. The APP path's only extra is that the source bytes arrive
  by USB bulk rather than `vfsRead`.

## 7. Q6/Q7 — Overwrite hazards and post-crash expectations (risk classes)

Statically enumerated from the established map; these are **risk classes**, not a payload design.

| # | Destination class | What the `size`-byte DMA would overwrite | Why it is load-bearing |
|---|---|---|---|
| H1 | `0x40000000` (default, or host-chosen) | vector table at `+0`, reset/early-boot code, exception handlers, all code/rodata of the running image | VBAR = image base; the shipped IRQ vector is in the overwritten window for any `size >= 0x20`; the special-case call itself (`0x40000200`) lies in the window for `size >= 0x204` |
| H2 | the stub's own 0x10000 buffer (`[buf,buf+0x800)`) | the **executing** stub's instructions, mid-loop | the DMA runs while the stub executes from that buffer; overwriting it changes the code that performs the rest of the copy and the final `blx` |
| H3 | `0x3F000000..0x3F004000` | boot staging block (0x200 header + 0x3E00 payload) | shared with the `0x4F3` path and the `+0x800` device read staging |
| H4 | `0x3F004000..0x3F008000` | first-level page table (`TTBR0 = 0x3F00404A`) and its two second-level tables | corrupting translation affects the very fetch of the destination |
| H5 | `0x3F00D000` | the five-word handoff itself | operands are already in registers, but the UPD-style consumers and any re-entry read it |
| H6 | `0x3F00F000..0x3F010000` | banked exception stacks, stack top `0x3F010000` | IRQs are enabled at entry; an exception with corrupted stacks is unrecoverable |
| H7 | the allocator's region and `0x40FD0D50` loader struct | allocator metadata, the stub buffer pointer, the loader's own fields | the allocator's configuration is at `0x40E4AEB8` (beyond the slice), so the stub buffer's address is UNKNOWN — overlap cannot be excluded statically |
| H8 | `0x10003xxx`, `0x10005xxx`, `0x10000xxx` (MMIO) | DMA/NAND controller (`+0x48/+0x4C/+0x50` are its own registers), USB controller, clock/strap block | the DMA address is a **physical** address and the assert-shaped check accepts it; whether the DMA engine can write MMIO at all is UNKNOWN |
| H9 | `pispBuf` itself or any range overlapping the source | the not-yet-copied payload | the stub performs no overlap test; the DMA copy order within a chunk is undefined for overlapping regions |
| H10 | any address with `size` > real space | an unbounded **ascending** write with 32-bit wraparound, 1 MiB chunks, no total cap | `size` is a host u32; `+0x2C` is never bounded |

**Post-crash/reset expectations (evidence-scoped).**

* What is *evidenced*: the image contains its own reset/early-boot entry (`0x40000EC0`: `sp =
  0x3F010000`, `MPIDR` split, page-table/TLB maintenance, MMU enable, `VBAR = 0x40000000`) and its
  own vector table at `0x40000000`. Under the provisional `PA = VA − 0x40000000` convention the
  image is DRAM-resident. A CPU-only reset that re-enters the low alias (`VA 0 -> PA 0`) or the
  VBAR therefore re-executes **DRAM bytes that a RAM-only run may have overwritten** — it does not
  by itself re-load anything from flash.
* What is *not* evidenced: that a power-on/watchdog reset re-loads the stock APP from persistent
  storage. That is a property of the earlier stage, which is in neither slice. "Reset re-runs the
  stock images" must stay an assumption.
* Persistent-effect channels on the audited path: **none demonstrated.** The `0x4F1/0x4F7` chain
  contains no storage primitive (T-070 §9 / T-071 §7, bounded). The two residual channels are
  (a) a DMA destination that is an MMIO aperture (H8) — no evidence the DMA engine can reach one,
  and no evidence which registers would be hit; and (b) the special-case routine's writes
  `0x10005104 := 0x30`, `0x10000020/21 := 0x1F`, `0x10001300 := 0x12345678` (APP `0x40000200`);
  `0x10005104` is also the USB-controller byte the wrapper tweaks via `0x40055E88(1)`, so the
  special case and the wrapper touch the same register. These are SoC registers; their survival
  across reset and their effect are UNKNOWN. `0x10001300` is the *gate* the updater's
  DRAM-parameter restore tests for zero, so a non-zero value there suppresses that restore **if**
  the same SoC state persists.
* Therefore: a RAM-only payload can leave the device in a state where the next reset re-enters
  corrupted DRAM (no cold recovery), even though every *storage* operation on the path is
  read-only. The two are independent properties.

## 8. Four-class prerequisite map

**(i) CONFIRMED runtime preparation instructions** (in-image, instruction-level; the code does this)

1. Personality 4 (idx 0) selected, state byte 2, `bRequest 0x70` allocates the 0x10000 buffer that
   becomes the stub buffer `[struct+0x20]` (T-092/T-082/T-045 lineage, not re-derived).
2. `0xFD`/`0x4F7` stores `+0x28=payload[0]`, `+0x2C=payload[4]`, `+0x3C=payload[8]` and sets
   state 6; `0x4F1` stores `+0x28=payload[0]`, `+0x2C=payload[12]<<8` and shares the tail.
3. State 6: `+0x3C==0 -> 0x40000000` (written back); device read into `base+0x800` (op `0xA`,
   `len = −1`, log-only on failure); `memcpy(0x3F000000, base+0x800, 0x4000)`.
4. Wrapper: D-invalidate `[base,base+0x800)`; DMA copy of static `0x401ED070`; D-clean-to-PoU +
   **I-cache/BPI invalidate** of `[base,base+0x800)`; USB byte `0x10005104`; `cpsid i`; five
   handoff stores (size rounded up to even); `blx base`.
5. Stub: read `{src,size,dst}`; **D-clean of the source range**; **D-invalidate of the destination
   range**; DMA chunked at <=1 MiB with polled completion; `0x10003000 := 1`; low-VA call
   `0xB34(dst,size)`; clear IRQ mask (preserving M/T/F); special case `dst==0x40000000 ->
   blx 0x40000200`; `blx dst`; `b .`.

**(ii) Statically implied but not independently demonstrated**

1. That `0xB34(dst,size)` is the missing destination **I-cache/BPI** invalidation (argument
   identity + position + pre-unmask ordering, nothing more).
2. That the destination D-invalidate covers *every* line when `size > 0x60000` (sweep-table
   semantics).
3. That the assert-shaped checks never alter control flow (they log + `bkpt` and continue; `bkpt`
   routing is UNKNOWN).
4. That the special-case `0x40000200` path ever returns to `0x401ED154` (no epilogue in its first
   block; it falls into `0x40000338`, a routine that preserves `lr`; reachability/return not
   analysed).
5. That the payload starts in ARM state (bit0 of the destination; all in-slice code is A32).
6. That the handoff stores are visible to the stub without a barrier (same core — plausible,
   cross-core not shown).
7. That `pbaseBuf = 0x40000000` is *intended* as "reboot" rather than "write the image".

**(iii) Dependent on unavailable runtime state**

1. `pbaseBuf` and `size` themselves (host u32s; `+0x3C` may also be a stale value on `0x4F1`).
2. The runtime first-level table: mapping, `XN`, `AP`, `TEX/C/B/S` for the destination VA; the
   in-slice builder writes only entries 0 and `0x3F0`, so every other entry is earlier-stage.
3. `PRRR`/`NMRR` reset values => effective cacheability of both the destination and `0x3F000000`
   (T-051/T-054, unchanged: INCONCLUSIVE).
4. The low-VA window's mapping and content => identity of `0xB34`.
5. DRAM-size strap `u8[0x10015872]&0x1F` (the only upper bound), DMA acceptance of the translated
   address, `bkpt` routing, runtime vector-table patching.
6. Heap base `[0x40E4AEB8+8/+0xC]` => whether the destination aliases the stub buffer/struct (H2/H7).
7. Upstream: bulk-endpoint binding (T-092 §5) and receive-vs-state-6 ordering (T-070 §6 /
   T-071 §8c). Without both, no bytes arrive at `pispBuf` at all.

**(iv) Risks to normal operation after a crash/reset**

1. Vector table + image overwrite (H1): VBAR and the shipped IRQ slot are inside the window; IRQs
   are enabled at entry.
2. Page table (H4), exception stacks (H6), handoff (H5), staging (H3) overwrite.
3. Stub self-overwrite mid-copy (H2) — arbitrary code execution inside the loader.
4. DMA into MMIO (H8) — the only plausible non-volatile channel, unevidenced.
5. Special-case MMIO writes including `0x10001300 := 0x12345678`, which suppresses the updater's
   DRAM-parameter restore if that state persists.
6. Unbounded `size` write with wraparound (H10).
7. D-invalidate discarding dirty data of an aliased destination before the DMA even runs (§4.3).
8. Reset re-entering overwritten DRAM (no demonstrated cold recovery); "reset reloads stock
   firmware" remains an assumption about the earlier stage.

## 9. Corrections to prior reports (mine only; no prior file edited)

1. **T-051 §1/C and §10** say the *payload* range gets no cache maintenance and list
   `0x4002A890` only as "destination translation + D-cache helper". In fact the stub calls it with
   `(pbaseBuf, size)` **before** the DMA and it performs a per-line **D-invalidate by MVA** over
   that range (`c7,c6,1`; `c7,c6,2` sweep above 0x60000). The correct statement is: D-cache
   maintenance of the destination is present; **I-cache** maintenance of the destination is not
   present in the supplied bytes.
2. **T-051 §1/A5** ("the APP stub's extra low-VA call to `0x00000B34` (absent in UPD)") is wrong:
   the UPD stub calls the same target, encoded `movw r3,#0xB34` at `0x4001249C`. T-045 §5.4 had
   already recorded the `movw`; the stub bodies otherwise differ only in the `str`/`strh` at
   `+0x44`.
3. **T-045 §4 (T045-13)** describes the stub's checks as preconditions; they are diagnostics, and
   the destination-range maintenance they precede is a *cache* operation, not a validation. No
   change to its provenance conclusions.

## 10. Artifacts and reproduction

| Path | Purpose |
|---|---|
| `research/protocol/T-094-runtime-execution-requirements.md` | this report |
| `scripts/disassembly/t094_runtime.py` | deterministic read-only harness, **222 checks, 0 failures, exit 0** |

```
shasum -a 256 firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
                firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
python3 scripts/disassembly/t094_runtime.py
```

The harness asserts: both hashes and sizes; every cited stub/wrapper/helper/state-6/UPD word; the
pool values; the two cache dispatch tables and the op->body mapping; CP15 field decode of the
`c7,c6,1` / `c7,c10,1` words; the absence of any CP15 access in the stub and in the wrapper body;
the handoff store order and the missing barrier; the `+0x3C` writer/default census; the
`0x3F00D000`/`0x40000200`/`0x401EB1EC` literal censuses; the vector table targets; VBAR setup;
the UPD mirror. **Controls that can fail and did fail during development** (all fixed in the
script before any claim above was written): my CP15 decoder initially rejected every MCR/MRC
because I inverted the bit-4 test; two sweep-body addresses were attributed to the wrong loop; a
`movw` expectation used the wrong immediate nibble; a store census matched `[sp,#0x18]` as if it
were the boot struct; a "no epilogue" scan was initially run over a window 0xCC0 bytes wide
(where epilogues exist) and was narrowed to the block actually claimed; a `cmp` scan tested
bits 27:24 instead of the data-processing opcode field. Each is the kind of error this task is
meant to catch.

## 11. Handoff

**What architecture evidence is strong.** The stub, its installer, and the destination-preparation
helper are fully decoded: the copy direction, the two cache operations (source D-clean, destination
D-invalidate, by MVA, with the size-threshold split), the DMA channel programming, the IRQ unmask
with mode/T/F preserved, the special case, the payload entry and the `b .` self-trap. The address
convention (`VA & ~0x40000000` for DMA) and the zero-default of the destination are confirmed, as
is the total absence of payload validation and of any payload format check in both images.

**What remains unresolved.** (a) the identity/behaviour of the low-VA call `0xB34`, hence whether
the destination is made instruction-coherent; (b) the runtime page-table attributes for the
destination VA (mapped? `XN`? cacheable?); (c) whether the special-case `0x40000200` path returns;
(d) everything upstream of `pispBuf` (endpoint binding, ordering — out of scope here).

**What functions are supported.** `0x401ED070` (static boot stub: copy-and-jump with D-cache
prepare), `0x401EB1EC` (installer + "Boot 2" handoff writer), `0x4002A890` / `0x4002A7BC`
(destination/source translate + cache maintenance), `0x400028C4` with `0x400028EC`/`0x40002914`
(cache-op dispatch), `0x40002924` (I-cache + BPI by range), `0x401E1F40` (loader state 6),
`0x40000200` (special-case boot continuation entry, single xref).

**Single most decision-relevant runtime unknown.** *What executes at low VA `0x00000B34`* — i.e.
whether the loader makes the destination instruction-coherent. It is the only step between "bytes
are in RAM" and "the core executes those bytes", it is invoked identically by both images, and it
is the one link the supplied bytes do not contain. A secondary unknown, one step behind, is the
runtime first-level descriptor for the destination VA (mapped/executable/cacheable).

**Smallest next experiment (offline, no new scope).** Resolve `0xB34` from container evidence
rather than from these two slices: enumerate the *already validated* container map for a component
whose load address or byte content belongs below `0x10000` (a first-stage/miniloader or a resident
service image), and if one exists, map `0xB34` inside it and check for a
`c7,c5,1`/`c7,c5,7` (or an invalidate-all `c7,c5,0`/`c7,c1,0`) sequence taking
`(r0=start, r1=len)`. If the container contains no
such component, the result is itself decisive: the low-window service is outside the update
container, and any RAM-execution experiment must treat destination instruction-cache coherency as
an unverified precondition (not a demonstrated one) and choose a destination address that has
never been executed since boot. No hardware work is justified or implied by this report.
