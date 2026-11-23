# T-184 — the B15/B24 nature census: accesses, consumer, and the class of the residual bits

**Task:** T-184 (Linear `XHF-335`). **Investigator:** disassembly-analyst. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`); offline, read-only
static analysis. No device, emulation, network, firmware execution or writes under `firmware/`.
**The UPD slice was not opened** (T-182 owns it); no `T-182-*` / `t182_*` file was read or written.
Nothing here is promoted; the lead owns canonical grades.

**Question (one, falsifiable).** T-181 (`8590501`) reduced the persistence-bridged route's
arm-selection residual to exactly

> **(B24 = 1 ∧ D = 1) or (B24 = 0 ∧ B15 = 1)**

with `D` a persistent RTC-backed record bit and `B15`/`B24` MMIO (B15 = `bit0(byte[0x10001304]) |
bit5(byte[0x10000021])`, B24 = `bit6(u32[0x10401D18])`). Is each of B15/B24 a **board strap**, a
**boot status computed each boot**, or a **latched event**, and what does that make of the residual?

---

## 0. Outcome

**PASS-straps for B24, and PASS-latched-events for B15's second source — net: the residual is
*conditionable*, not closed, and on a normally configured unit it collapses to the persistent,
software-writable `D` bit.**

| Fork | Grade | Basis |
|---|---|---|
| **PASS-straps** (B24) | **This is the result for B24** | Read-only in-image; read by the **CPU0 reset gate** as a boot precondition (`bit6==1`, or `byte[0x100003A2]!=0`, else the core writes 4 to `0x100003A0` and spins); read again by the mask builder; **zero writers**; sits in the GICv2 distributor's reserved `0xD00–0xDFC` hole. A per-device boot-configuration fact. |
| **PASS-boot-status** | Not the result for either bit | B24/`0x10001304` are never written by any in-image path, so no in-image code *computes* them each boot. A prior stage (boot ROM/loader) could — not excluded, but it would not change the route: the gate still requires `bit6==1`. |
| **PASS-latched-events** | **This is the result for B15's second source only** | `bit5(byte[0x10000021])` is a bit of the **POCU IRQ status byte** (`hal_pwr/hal_pocu_irq.c`), whose low 5 bits are dispatched interrupt flags; it is hardware-set, software-cleared (write-1-to-clear), and **no in-image writer can set it**. |
| **INCONCLUSIVE** | Only for sub-classifications | (i) whether B24 is a pin strap or a value written by a pre-image stage; (ii) whether `0x10001304` bit 0 is a board strap or an OTP-loaded trim. Both are immaterial to the route (see §7). |

Three results carry the verdict:

1. **(a) The censuses are small and exhaustive-by-method.** Every resolved access to
   `[0x10001300,0x10001310)` is **5** instructions (1 write, 4 reads); to
   `[0x10000020,0x10000022)` **28** (23 writes: 14 × `0xFF` clear-all, 2 × `0x1F`, 4 × `1<<bit≤4`,
   2 × `enable & status`, 1 × read-echo; 5 reads); to
   `[0x10401D00,0x10401D40)` **2** reads and **0** writes. The 38 context accesses to the POCU
   enable bytes `0x10000024/25` are listed too, because they give the status bytes their meaning.
2. **(b) The consumer is not DDR init, and it consumes nothing.** `0x4000219C` is the **GICv2
   distributor initialisation** (88 stores to `CTLR`/`IPRIORITYR`/`ITARGETSR`), it runs **after**
   the formula on the common path, and it performs **no** read of the status bytes, the mask
   global or B24. The real pre-formula consumer of B24 is a **new finding**: the CPU0 reset gate
   at `0x40000F7C`, which branches on `bit6` before the boot function is entered.
3. **(c)/(d) The route consequence.** On any unit that reaches the gate with
   `byte[0x100003A2] == 0`, the gate itself guarantees **B24 = 1**; the residual then reduces to
   **`D = 1` alone**, a persistent record bit with a resolved in-image writer
   (`0x404073D4`, T-181 §3.4/T-157). In the `0x3A2 ≠ 0` escape, the residual is the full
   two-armed form, and its `B24 = 0` arm is `B15 = 1` — the latched/static mix of §7.1.

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Provenance | `[0x8FE3D20, 0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`; 14,910,464 B (`0xE38400`) |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-hashed on every run (`xhalf.load_slice`, fail-closed) |
| Function index | `research/tooling/firmware-2.00-app-index.json` (38.5 % coverage) — used only for orientation; **no claim depends on it**. It has no extent covering the consumer `0x4000219C` or the B24 getter `0x400471C4`; two other regions (the dispatcher, the GIC helpers) are inside `[disassembler]` boundaries, which this task did not use |
| Tools | Python **3.14.6**; `scripts/analysis/xhalf.py` (slice pin, address translation); this task's own independent A32 decoders (masks documented in §2); Capstone **5.0.7** used only to read instruction text while drafting, with every asserted word re-derived from raw masks by the script |
| Command | `python3 scripts/disassembly/t184_b15b24_nature.py` → **44 checks, 0 FAIL, exit 0**; `--tables` prints the censuses; `--json` for machine-readable output. Two consecutive runs are byte-identical; census digest `0c6c17f2…` |
| Census | one linear pass over 3,727,616 aligned words with same-block constant propagation; **317** resolved hits into the watched addresses, windows and the two context pages; scope and blind spots in §9 |

Address convention: `va = 0x40000000 + slice offset` (`xhalf.VA_BASE`). This is no longer only a
working hypothesis for the **link** address: the image's own reset code sets
`VBAR = 0x40000000` (`0x40000F2C–F34`) and its vector table sits at slice offset 0
(T184-C6c/d). The **physical** load address remains UNKNOWN. All ranges are end-exclusive.

**Sealed/validated context cited:** T-181 @ `8590501` (the residual, the two-source B15 latch, the
P-gated normalisation, the set-only cell); T-157 @ `5b6a9e8` and T-164 @ `8c6f4d4` (the formula,
the original mask-bit reading, the RTC mailbox identity); T-160 @ `1d934af` (P = USB attach);
T-173/T-175 (gate 1/2); T-179 @ `63c41f4` (mount-arm split). The formula itself is **not**
re-derived here; the mask composition that T-181 corrected is re-derived at the instruction level
(§5) because the B15/B24 identification depends on it.

### Claim index

| ID | Claim | Status |
|---|---|---|
| T184-C0a–c | Provenance, 329 pinned words, decoder controls (incl. negative controls and the ARM immediate rotation) | PASS |
| T184-C1a–d | Per-window census pins (W1, W2, W3, enable-byte context) | PASS |
| T184-C3a–f | Writer-value classification; no in-image writer can set `0x10000021` bit 5; W1C evidence | PASS |
| T184-C5a–c | B15/B24 composition (`mask[15]`, `mask[24]`) over 810 cases; b20 cannot reach bit 15 | PASS |
| T184-C6a–g | Reset path: vector → MPIDR/VBAR → CPU0 gate → boot function; the gate's operands | PASS |
| T184-C7a–b | Ordering: formula (`0x400039AC`) precedes the consumer (`0x40003B38`) on the joined path | PASS |
| T184-C8a–e | Consumer decode: 88 GICD stores, one `0x10011050` store, no loads, no latch/mask/B24 access | PASS |
| T184-C9a–c | GICv2 identification: `+0x100/+0x180/+0x280` enable/pending arithmetic and `+0xF00` SGIR | PASS |
| T184-C10a–e | B15 source 1 (`0x10001304`) and source 2 (`0x10000021` bit 5) classification evidence | PASS |
| T184-C11a–d | B24: two readers, no writer, GICv2 reserved offset, boot-precondition role | PASS |
| T184-C12a–b | Stub reachability (indirect) and the no-store negative | PASS |

---

## 2. Method and what it tests

**Decoders.** Independent raw-mask decoders for: B/BL/BLX(imm) (`bits 27:25==101`, BLX via the
`1111` space with `imm26 = imm24:2|H`); LDR-literal (`01`, `I=0`, `P=1`, `B=0`, `W=0`, `L=1`,
`Rn=1111`); single data transfer with **immediate** offset (`bit25=0`, excluding the `P=0,W=0`
`LDRD/STRD` space — the historical trap is treating **bit 4** as a register-offset flag, which
mis-decodes `E5930D18`); single transfer with **register** offset (`bit25=1`, shift 0 resolved);
halfword/signed transfers (`bits 27:25==000`, `bit7=1`, `bit4=1`); data-processing immediate with
the **ARM modified-immediate rotation** (`imm8 ROR 2*rot`) — without it `mov r3,#0x10000000`
decodes as `0x201` and every `0x10000000`-based window hit disappears; ADD/SUB/ORR register;
MOV register; MOVW/MOVT; UXT B/UBFX; MOV/LSL register-shifted; PUSH/POP.

**Census.** A linear pass with same-block constant propagation. Constants come from LDR-literal,
MOV/MVN/AND/ORR/ADD/SUB immediate, ADD/SUB/ORR register, MOV register and MOVW/MOVT; a resolved
load from a known address is recorded with its base provenance; write-back bases are tracked.
Unmodelled words drop their destination register. A `BL`/`BLX` drops the AAPCS caller-saved set. A
`B` (conditional or not) **keeps** constants, and only a `POP` that loads PC or an unconditional
`BX` clears them — this is a deliberate over-approximation: it can add hits (the sibling arm of a
diamond) and never hide one. (The conservative variant that clears on every `B` hides the
`0x40047120/124` and `0x40329538/53C` clears; the variant that clears on *any* `POP` hides them
too. Both variants were exercised while developing this script and each hid those sites; the
present census is therefore larger than T-181's summary count.)

**What a hit means.** A resolved instruction *could* access the address. It does not prove
execution, and it does not prove the address is not accessed through a form the census does not
model (see §9). Every window access quoted below is also cross-checked against its actual
instruction word (329 pinned words, T184-C0a).

---

## 3. New evidence: the pre-formula consumer of B24 is the CPU0 reset gate

This is the single most consequential new finding, and it was not in T-157's context. The blob at
slice offset 0 self-identifies as `SPCA6500 V000` / `DRAM CODE` (`0x40000040` / `0x4000004E`, **DETECTED** —
a boot-blob signature, not proof of the fitted SoC), with its vector table at offset 0 and a
far-away loader at `0x401ED080`. The chain is encoded entirely in the image:

```
0x40000000  b 0x40000EC0                 ; reset vector (vector table at slice offset 0)
...
0x40000EC0  mrc p15,0,r1,c0,c0,5         ; MPIDR  (c0,c0,5; NOT MIDR)
0x40000F2C  movw r3,#0    ; 0x40000F30 movt r3,#0x4000
0x40000F34  mcr  p15,0,r3,c12,c0,0       ; VBAR := 0x40000000
0x40000F3C  mrc  p15,0,r0,c0,c0,5        ; MPIDR
0x40000F40  ands r0,r0,#3                ; core id
0x40000F44  bne  0x40000F4C              ; secondary core: handshake at 0x100002F0
0x40000F48  b    0x40000F7C              ; CPU0:
; ---- the B24 gate -------------------------------------------------------
0x40000F7C  mov  r0,#0x10000000
0x40000F80  orr  r2,r0,#0x1000           ; r2 = 0x10001000
0x40000F84  mov  r3,#0x10400000
0x40000F88  orr  r3,r3,#0x1000           ; r3 = 0x10401000
0x40000F8C  ldrb r1,[r3,#0xd18]          ; <-- byte[0x10401D18], B24's byte
0x40000F90  tst  r1,#0x40                ; <-- bit 6 == B24
0x40000F94  bne  0x40000FB0              ;     bit6==1 -> continue boot
0x40000F98  ldrb r1,[r0,#0x3a2]          ;     else read the strap byte 0x100003A2
0x40000F9C  cmp  r1,#0
0x40000FA0  bne  0x40000FB0              ;     any non-zero bit -> continue boot
0x40000FA4  mov  r1,#4                   ;     else: 0x100003A0 := 4
0x40000FA8  strb r1,[r0,#0x3a0]
0x40000FAC  b    0x40000FA4              ;     spin forever
0x40000FB0  mov  r1,#1                   ; pass: 0x100003A0 := 1
0x40000FB4  strb r1,[r0,#0x3a0]
0x40000FB8  ...                          ; 0x10000060 := 2, 0x10000110..11D init
0x40001028  ldr  r3,[pc,#8]              ; -> pool 0x40001038 = 0x4000103C
0x4000102C  blx  r3                      ; call 0x4000103C
0x40001030  mov  r0,#0xf
0x40001034  b    0x400037E8              ; <-- the boot function (sole incoming edge)
```

In the boot function:

```
0x400039A8  bl 0x4001D89C                ; mask builder: reads B15 sources and B24
0x400039AC  bl 0x4001D0DC                ; gate evaluator (formula)
0x400039BC  strb r0,[0x40E38074]         ; boot byte
...
0x40003B38  bl 0x4000219C                ; consumer -- after the formula
```

Links and grades:

| Link | Claim | Evidence | Grade |
|---|---|---|---|
| R1 | reset vector → `0x40000EC0`; `VBAR` is set to `0x40000000` | words at `0x40000000`, `0x40000F2C–F34`; vector table at slice offset 0 | **DIRECT** |
| R2 | CP15 reads are `c0,c0,5` = **MPIDR**; core id is `MPIDR & 3` | `0x40000EC0`, `0x40000F3C`, `0x40000F40` | **DIRECT** |
| R3 | CPU0 path reaches `0x40000F7C`, and that is its **only** incoming edge | `bne` at `0x40000F44` + `b` at `0x40000F48`; whole-slice target scan | **DIRECT** |
| R4 | the gate reads `byte[0x10401D18]` and tests **bit 6** | `ldrb [r3,#0xd18]` (`E5D31D18`), `tst #0x40` (`E3110040`) | **DIRECT** |
| R5 | `bit6==0` continues only if `byte[0x100003A2] != 0`; otherwise the core spins after writing 4 to `0x100003A0` | `0x40000F98–FAC` | **DIRECT** |
| R6 | `0x400037E8` (the boot function containing the formula) has **one** incoming edge, from after the gate | `b 0x400037E8` at `0x40001034`; whole-slice target scan | **DIRECT** (scoped: direct branches only) |
| R7 | the consumer runs **after** the formula and after the arm test, on the joined path | `0x400039AC` vs `0x40003B38`; both arms join at `0x40003A04`, later conditional to `0x40003B34` | **DIRECT** for source order; join membership by CFG read |

**Consequence.** On this image, `bit6(0x10401D18)` is a **precondition of the boot that contains
the formula**, not an incidental data value. A device that reaches the mask builder with
`byte[0x100003A2] == 0` has `B24 = 1`. `byte[0x100003A2]` is itself read-only in the slice and is
used elsewhere as an AND-mask (`r0 & byte[0x100003A2]`, `0x4002C820`), exactly like the neighbouring
`0x100003A3` whose bits feed mask bits 0–7 — i.e. both are capacity/configuration bytes, not
software state.

---

## 4. (a) The per-window access censuses

Method: §2. Each row is `site → address (op)`, with the materialised base. Every word is pinned in
the script. "Role" is the *instruction-level* reading; function roles are tentative (§9).

### 4.1 W1 — `[0x10001300,0x10001310)` (5 accesses)

| Site | Word | Instruction | Address | Base provenance | Role | Grade |
|---|---|---|---|---|---|---|
| `0x40000228` | `E5821300` | `str r1,[r2,#0x300]`, `r1 = 0x12345678` (`movw/movt` at `0x40000220/24`) | `0x10001300` | `r2 = 0x10001000` (`orr r2,r0,#0x1000` at `0x40000204`) | magic write in the early stub (§4.4); no reader of `0x10001300` in the census | **DIRECT** |
| `0x4001D510` | `E5D32305` | `ldrb r2,[r3,#0x305]` | `0x10001305` | pool `0x4001D590` = `0x10001000` | timing/trim function: gate on `0x305 != 0`, then `=0x4001D51C` re-read | **DIRECT** |
| `0x4001D51C` | `E5D33305` | `ldrb r3,[r3,#0x305]` | `0x10001305` | same | split into nibbles (`and #0xF` / `lsr #4`) and scaled by a clock value into a delay byte at `0x10004061` (`0x4001D584`) | **DIRECT** |
| `0x4001D858` | `E5D32306` | `ldrb r2,[r3,#0x306]` | `0x10001306` | pool `0x4001D868` = `0x10001000` | published to `0x40E4AEA8` | **DIRECT** |
| `0x4001D8B0` | `E5D33304` | `ldrb r3,[r3,#0x304]` | `0x10001304` | pool `0x4001D8E8` = `0x10001000` | **B15 source 1**, shifted by 15 into mask bits 15–22 | **DIRECT** |

No store of any width touches `0x10001304/305/306` anywhere in the slice (T184-C12b). The three
bytes form a **read-only trim/configuration field**: `0x305`'s two nibbles are scaled into a delay
count, `0x306` is published as a parameter, and `0x304`'s bit 0 is consumed by the boot gate. The
surrounding page (`0x10001000`) also holds a word at `+0x000` whose bit 0 and a byte at `+0x05C`
are read by an abort decoder that logs *Write to ROM* / *Access Undefined Address*
(`0x40ADA3C0/3CD`), and a register at `+0x0D0` used by the EJTAG/watchpoint code — consistent with
a **system-control block** (PROVISIONAL), not a data buffer.

### 4.2 W2 — `[0x10000020,0x10000022)`, the POCU IRQ status bytes (28 accesses)

The two bytes are the **status bytes of the power-control-unit interrupt bank**
(`hal_pwr/hal_pocu_irq.c`, referenced at `0x4006A268`). Bits 0–4 of each byte are the five
registrable IRQ-pending flags; bits 5–7 can never have a registered handler (§7.1). The companion enable bytes
are `0x10000024` (bank A) and `0x10000025` (bank B); the dispatcher computes
`enable & status` and writes it back (`0x4006A1AC/B0` → `0x4006A1B4/BC`), i.e. **write-1-to-clear**.

| Site | Op | Address | Stored value / role | Class |
|---|---|---|---|---|
| `0x40000218` | `strb` | `0x10000020` | `0x1F` — clears pending bits 0–4 only | const 0x1F |
| `0x4000021C` | `strb` | `0x10000021` | `0x1F` | const 0x1F |
| `0x40047120` | `strb` | `0x10000020` | `0xFF` — clear-all (r0==0 arm of `0x400470CC`) | const 0xFF |
| `0x40047124` | `strb` | `0x10000021` | `0xFF` | const 0xFF |
| `0x40047154` | `strb` | `0x10000020` | `0xFF` (`0x4004712C`, clear path) | const 0xFF |
| `0x40047158` | `strb` | `0x10000021` | `0xFF` | const 0xFF |
| `0x40047164` | `ldrb` | `0x10000021` | read before clear (getter) | read |
| `0x40047168` | `ldrb` | `0x10000020` | read before clear | read |
| `0x40047170` | `strb` | `0x10000020` | `0xFF` (read-and-clear getter) | const 0xFF |
| `0x40047178` | `strb` | `0x10000021` | `0xFF` | const 0xFF |
| `0x400471B4` | `ldrb` | `0x10000021` | read for the echo-clear | read |
| `0x400471B8` | `strb` | `0x10000021` | **read-echo**: writes back the value just read — only meaningful for W1C | echo |
| `0x4006A19C` | `ldrb` | `0x10000020` | dispatcher: status A | read |
| `0x4006A1A4` | `ldrb` | `0x10000021` | dispatcher: status B | read |
| `0x4006A1B4` | `strb` | `0x10000020` | `enable_A & status_A` — clears handled bits | W1C |
| `0x4006A1BC` | `strb` | `0x10000021` | `enable_B & status_B` | W1C |
| `0x4006A2E4` | `strb` | `0x10000020` | `0xFF` (handler count reaches 0) | const 0xFF |
| `0x4006A2EC` | `strb` | `0x10000021` | `0xFF` | const 0xFF |
| `0x4006A324` | `strb` | `0x10000020` | `1 << bit`, `bit ≤ 4` (register path) | shift_bit |
| `0x4006A35C` | `strb` | `0x10000021` | `1 << bit`, `bit ≤ 4` | shift_bit |
| `0x4006A410` | `strb` | `0x10000020` | `1 << bit`, `bit ≤ 4` (unregister path) | shift_bit |
| `0x4006A448` | `strb` | `0x10000021` | `1 << bit`, `bit ≤ 4` | shift_bit |
| `0x4006A488` | `strb` | `0x10000020` | `0xFF` | const 0xFF |
| `0x4006A48C` | `strb` | `0x10000021` | `0xFF` | const 0xFF |
| `0x40329B84` | `strb` | `0x10000020` | `0xFF` — register-image clear routine called from the suspend path (`0x4032A470`; the caller references `hal_glob/hal_glob_suspend.c`) | const 0xFF |
| `0x40329B88` | `strb` | `0x10000021` | `0xFF` | const 0xFF |
| `0x4032A520` | `strb` | `0x10000020` | `0xFF` — resume path, before wake-source enables | const 0xFF |
| `0x4032A524` | `strb` | `0x10000021` | `0xFF` | const 0xFF |

**The decisive negative (T184-C3a–f).** 23 writes, every one classified: 14 × `0xFF`, 2 × `0x1F`,
4 × `1<<bit` with the bit index bounded to 0–4 (`cmp r4,#4` / `movhi r7,#0` at `0x4006A24C/250`,
with `r4 = uxth(r0)` at `0x4006A244`), 2 × `enable & status` (a clear), 1 × read-echo (a clear).
**No in-image path can write a 1 into bit 5 of `0x10000021`**; the only writes that carry bit 5 are
the `0xFF` clear-alls. The early stub's `0x1F` (reachable — §4.4) clears bits 0–4 and deliberately
leaves 5–7 untouched.

**Why write-1-to-clear is the only consistent reading.** (i) the dispatcher writes
`enable & status` back: under write-1-to-clear that clears exactly the handled bits; under a plain
R/W register it would also destroy pending bits of *disabled* sources (an obvious bug) and would
never make the loop terminate. (ii) `0x400471B4/B8` reads the byte and writes the same value back —
under write-1-to-clear this clears all observed bits; under a plain R/W register it is a no-op.
(iii) the getter writes `0xFF` after reading — under a plain R/W register it would *set* all pending
flags. Grade: **DATA FLOW/interpretation** from three independent idioms (not a hardware
datasheet claim).

### 4.3 W3 — `[0x10401D00,0x10401D40)` (2 reads, 0 writes)

| Site | Word | Instruction | Address | Base provenance | Role |
|---|---|---|---|---|---|
| `0x40000F8C` | `E5D31D18` | `ldrb r1,[r3,#0xd18]` | `0x10401D18` | `r3 = 0x10400000 | 0x1000` | **reset gate**: test bit 6, hang if 0 and `0x3A2==0` |
| `0x400471C8` | `E5930D18` | `ldr r0,[r3,#0xd18]` | `0x10401D18` | pool `0x400471D4` = `0x10401000` | **B24 getter**: `ubfx r0,r0,#6,#1` at `0x400471CC` |

No other access to the window exists in the slice, and **no store of any width targets
`0x10401D18`** (T184-C12b). There is no literal-pool word equal to `0x10401D18`; both accesses are
base+offset, which is why a literal-only xref scan misses them.

### 4.4 The enable-byte context (`0x10000024/25`, 38 accesses)

The enable masks are cleared at init (`0x40003854/58`, inside the boot function's conditional
cold-init block guarded by `[0x10000838] != 0` at `0x40003838–40`; and `0x40329538/53C`), set/cleared by the
handler registration path (`and`/`orr` with `1<<bit`, bits 0–4), saved/restored across suspend
(`0x40329148/150`, `0x40329310/18`, `0x40329904/0C`, `0x40329AD0/D4`, `0x40329C84/8C`,
`0x40329E8C/94`, `0x4032A16C/174`, `0x4032A4F8/FC`), and finally programmed from the wake-source
addresses in the resume path (`0x4032A528/52C`: `strb r7,[r4,#0x24/25]` with
`r7 = (r7 | r8) >> 26`, i.e. bits derived from the two wake addresses). This is what makes the
`0x20/21` bytes *status* registers rather than configuration: their companion enables are
programmed from wake sources and IRQ registration, and the status bits are consumed only by the
dispatcher and by the boot getter.

**The early stub and its reachability (T184-C12a).** `0x40000200–0x4000022C` writes
`0x10000020/21 := 0x1F`, `0x10005104 := 0x30`, `0x10001300 := 0x12345678`, then branches to
`0x40000338`. It has **no direct branch target**, but it is **not dead**: the launcher at
`0x401ED14C` does `ldr r3,[pc,#0x1c]` (pool `0x401ED170` = `0x40000200`) and `blx r3` at
`0x401ED150`, guarded by `cmp r4,#0x40000000` (the load address of the DRAM-code blob). Grade:
**INDIRECT-RESOLVED** (pool word `0x401ED170` = `0x40000200`, consumed by the `ldr` at
`0x401ED14C`; single consumer). So the `0x1F` clear of bits 0–4 may well execute on a cold boot,
and bits 5–7 survive it either way.

---

## 5. Mask composition (re-derived; T-181's correction confirmed)

```
0x4001D8A0  bl 0x400470C0          ; byte[0x100003A3]            -> r4  (bits 0..7)
0x4001D8A8  bl 0x40047160          ; latch = b20 | (b21 << 5)    -> r0  (13 bits), then clear
0x4001D8AC  ldr r3,=0x10001000
0x4001D8B0  ldrb r3,[r3,#0x304]    ; B15 source 1
0x4001D8B4  orr r4,r4,r3,lsl#15    ; bits 15..22
0x4001D8B8  orr r4,r4,r0,lsl#5     ; bits 5..17  (latch bits 0..12)
0x4001D8BC  bl 0x400471C4          ; B24 = bit6(u32[0x10401D18]) -> r0
0x4001D8C4  orr r4,r4,r0,lsl#24    ; bit 24
0x4001D8CC  str r4,[0x40E4AEAC]    ; sole mask writer
```

* `mask[15] = b304.0 | b21.5` — `b304 << 15` puts `b304.0` at 15; the latch term `(b20 | b21<<5) << 5`
  puts `b21.5` at `5 + 5 + 5 = 15`. `b20` occupies mask bits 5–12 and **cannot** reach 15
  (T184-C5b: 0/256); `b21` bits 0–4 occupy mask bits 10–14; `b21` bits 5–7 occupy 15–17.
* `mask[24] = b24.6` — no other source reaches bit 24 (T184-C5a: 810 cases, 0 mismatches).
* Consequence: the formula's `B15` is *literally* `bit0(byte[0x10001304]) | bit5(byte[0x10000021])`
  and its `B24` is *literally* `bit6(u32[0x10401D18])`.

---

## 6. (b) The consumer at `0x4000219C` — decode and what it does with the latch

**It is the GICv2 distributor initialisation, not DDR init.** The function
`[0x4000219C,0x4000235C)` is entered once, from the boot function at `0x40003B38`:

```
0x4000219C  ldr r3,=0x10401000         ; distributor base (pool 0x4000235C)
0x400021A0  ldr r2,=0xE0E0E0E0         ; four priorities of 0xE0 (pool 0x40002360)
0x400021AC  push {r4,lr}
0x400021B0  str r2,[r3,#0x420]         ; IPRIORITYR[8..]
   ... 43 priority-bank words to 0x4D4 ...
0x40002270  str r2,[r3,#0x820]         ; ITARGETSR[8..] = 0x01010101 (CPU0)
   ... 44 target-bank words to 0x8D8 ...
0x40002328  str r0,[r3]                ; GICD_CTLR := 1
0x4000232C  sub r3,r3,#0x3f0000
0x40002330  str r2,[r3,#0x50]          ; 0x10011050 := 0xE0E000E0 (second block)
0x4000233C  bl 0x40006EF8              ; register handler for IRQ 0x29, cb 0x40001B10
0x40002348  bl 0x40003D7C              ; register handler for IRQ 0xC7
0x40002358  b  0x40003D7C              ; register handler for IRQ 0xD8
```

Evidence that `0x10400000` is a **GICv2-compatible interrupt distributor** (T184-C9a–c):

* `0x40003E38–50` computes `1 << (irq & 31)` and stores it at
  `base + ((irq>>27) + 0x40) << 2` → `+0x100`/`+0x104` = **ISENABLER0/1** (set-enable).
* `0x40003E68–80` writes the same shape at `+0x180`/`+0x184` = **ICENABLER0/1** (clear-enable).
* `0x40003E98–B0` writes the same shape at `+0xA0 << 2` = **`+0x280`/`+0x284` = ICPENDR0/1**
  (clear-pending) — the `0xA0` offset is an independent corroboration of the GICv2 map, not a guess.
* `0x40003EBC–CC` writes `r1 | (r0<<16)` at `+0xF00` = **SGIR** (software-generated interrupt:
  target list | SGI id).
* The init's `0x400`/`0x800` table offsets are IPRIORITYR/ITARGETSR; `+0x000` is CTLR.

`0xD18` therefore falls in the **architecturally reserved `0xD00–0xDFC` hole** of a GICv2
distributor (between ICFGR at `0xC00–0xCFC` and NSACR at `0xE00`). The SoC uses it as a vendor
register (the reset gate and the mask builder read it), but no image code writes it.

**What it does with the latch state: nothing.** In its own body the consumer performs
**88 stores** to the distributor (all in CTLR/IPRIORITYR/ITARGETSR), **one** store to
`0x10011050`, and **zero loads** (T184-C8a); it never touches `0x10000020/21`, the mask global
`0x40E4AEAC`, or `0x10401D18` (T184-C8e). There is no data-flow edge between the latch state and
this function. Because it runs at `0x40003B38`, *after* the formula at `0x400039AC` and after the
boot byte is stored at `0x400039BC`, it cannot influence the gate's inputs on the same boot.

**Correction (for the lead).** T-157/T-164/T-181 describe `0x4000219C` as the "DDR/memory-controller
init". It is the **interrupt-controller init**. The phrase did no harm to the formula (the address
`0x10401D18` is correct either way), but it mislabels the block and hid the real consumer of B24.

---

## 7. (c) Classification with link grades

### 7.1 B15 = `bit0(byte[0x10001304]) | bit5(byte[0x10000021])`

**Source 1 — `0x10001304` bit 0.** One read in the entire slice (`0x4001D8B0`), no writes, no
literal reference. Its neighbours are trim fields consumed by delay arithmetic. The containing
`0x10001000` page is a system-control block (fault status at `+0x000`, fault info at `+0x05C`,
debug/watchpoint at `+0x0D0`). The value is therefore supplied by hardware or a pre-image stage.

| Link | Claim | Grade |
|---|---|---|
| B15a1 | single read; zero writers; no literal | **DIRECT** (scoped to this slice) |
| B15a2 | read-only trim/configuration field (neighbours are trims) | **PROVISIONAL** |
| B15a3 | strap vs OTP trim vs prior-stage status | **UNKNOWN (offline)** |

**Source 2 — `0x10000021` bit 5.** A bit of the POCU IRQ status byte, above the five registrable IRQ
flags. It is never written as 1 by any in-image path; it is cleared by `0xFF` writes (boot getter,
suspend, resume) and by the read-echo. It is read by three consumers in the slice — the mask getter
(`0x40047164`), the clear-by-echo helper (`0x400471B4`) and the IRQ dispatcher (`0x4006A1A4`) — and
**none of them tests bit 5**: the getter folds it into the mask, the echo helper clears it, and the
dispatcher can only have a handler for bits 0–4 (`cmp r4,#4`), so bit 5's handler slot is always
null. It is hardware-set and software-cleared: a **latched status bit**. Which hardware event
drives POCU bit 5 is not named anywhere in the image.

| Link | Claim | Grade |
|---|---|---|
| B15b1 | the byte is the POCU IRQ status byte (`hal_pwr/hal_pocu_irq.c`) | **DIRECT** (string + dispatch table + enable pair) |
| B15b2 | bits 0–4 are the registrable pending flags; bit 5 can never have a handler | **DIRECT** (`cmp r4,#4`; dispatcher loop; null-slot skip) |
| B15b3 | write-1-to-clear semantics | **DATA FLOW** (three idioms; not a datasheet) |
| B15b4 | no in-image writer sets bit 5 | **DIRECT** (23/23 writes classified) |
| B15b5 | hardware-set latched status | **PROVISIONAL** (consistent with all uses; no setter visible) |
| B15b6 | which hardware event | **UNKNOWN** |

**Net: B15 is not a board strap.** One arm is a static hardware/trim field; the other is a
hardware-latched status bit that any boot can change. `B15 = 1` is therefore *reachable without any
strap being set*, provided the latched arm is implemented as a W1C status bit (the reading the
code idioms support).

### 7.2 B24 = `bit6(u32[0x10401D18])`

* Read exactly twice: the **CPU0 reset gate** (`0x40000F8C`, byte + bit 6) and the mask getter
  (`0x400471C8`, word + `ubfx` bit 6). **Zero writers.** No literal.
* The gate makes it a **boot precondition**: `bit6==1` continues; `bit6==0` continues only if
  `byte[0x100003A2] != 0`; otherwise the core spins.
* It sits in the GICv2 distributor's **reserved `0xD00–0xDFC`** hole. No in-image code initialises
  it; the distributor init runs *after* the read and does not touch `0xD18`.

| Link | Claim | Grade |
|---|---|---|
| B24a | two readers, no writer, no literal | **DIRECT** (scoped) |
| B24b | containing block is a GICv2-compatible distributor | **DIRECT** for the offsets used (ISENABLER/ICENABLER/ICPENDR/SGIR/CTLR/priority/target) |
| B24c | `0xD18` is a reserved GICv2 offset | **DIRECT** (GICv2 map) → the SoC uses it as a vendor register |
| B24d | read-only boot configuration (strap-like) | **PROVISIONAL** |
| B24e | strap (pin/efuse) vs value written by a pre-image stage | **UNKNOWN (offline)** — immaterial to the route (§8) |

**Net: B24 is a per-device boot-configuration bit.** It is *not* computed by any in-image path,
*not* latched at runtime, and *not* software-writable. Whether its source is a pin strap, an efuse
bit, or a boot-ROM write cannot be separated offline without SoC/board documentation or a
read-only runtime read.

---

## 8. (d) Verdict and what changes for the route

Let `N` be the proposition "the unit reaches the gate with `byte[0x100003A2] == 0`". From §3:

```
gate:  B24 = 1   OR   byte[0x100003A2] != 0        (else hang before the formula)
```

* **Case A — `0x3A2 == 0` (the normal, all-zero-strap configuration).** The gate guarantees
  `B24 = 1`. The post-normalisation residual (T-181 §4: `C = 3`, `E = 0`) is then

  > `(B24 ∧ D) ∨ (¬B24 ∧ B15)` = **`D = 1`**

  i.e. **a single persistent record bit**, with a resolved in-image writer that sets and persists
  it (`0x404073D4`; T-181 §3.4) and a P-gated rewrite that deliberately preserves it
  (`App_PreBootProc`). It is *not* a hardware fact and *not* an event: it is software-settable and
  survives power cycles. **The residual is conditionable.**
* **Case B — `0x3A2 != 0` (test/alternate configuration).** `B24` is unconstrained; the residual is
  the full two-armed form. If `B24 = 1`, the `D` arm applies as above; if `B24 = 0`, the residual is
  `B15 = 1`, i.e. the static|latched mix of §7.1. Reachability then depends on the `0x3A2` value
  **and** on B15 — still conditionable through the latched arm, but not reducible to `D`.

**Fork grades.**

| Fork label | Verdict |
|---|---|
| **PASS-straps** | **For B24: yes.** A read-only, boot-gating, per-device constant. The *shape* of the residual is a per-device fact determined by B24 (and by `0x3A2`). |
| **PASS-boot-status** | No in-image computation; a prior stage could supply it, but that changes nothing (the gate still requires 1). |
| **PASS-latched-events** | **For B15 source 2: yes.** Hardware-set, software-cleared, never software-set; cleared on every boot by the getter. |
| **INCONCLUSIVE** | Only the strap-vs-efuse-vs-prior-stage sub-classification of `0x10001304` bit 0 and of B24; both are immaterial to the route. |

**Precise statement for the lead (falsifiable):**

> On a unit whose `byte[0x100003A2]` reads 0, the CPU0 reset gate refuses to boot unless
> `bit6(0x10401D18) = 1`; therefore on every such unit that reaches the gate evaluator,
> `B24 = 1`, and the route's residual is `D = 1` — a persistent, software-writable record bit.
> The persistence-bridged route's next-boot condition is thus **conditionable by a persistent
> software write**, not by a hardware lottery. Only in the `0x3A2 != 0` escape can the residual
> become `B15 = 1`, whose second source is a hardware-latched POCU status bit that no in-image
> path can set.

**What this does *not* establish.** (i) That the writer `0x404073D4` is reachable from the shell —
T-181 lists it as a store site but does not establish shell reachability; (ii) that any specific
retail unit has `0x3A2 == 0`; (iii) whether `0x100003A2` or `0x10001304` are straps or OTP; (iv)
any runtime value. Those are runtime/board facts or out-of-scope reachability questions.

**Why the "closed per device" reading of PASS-straps is wrong here.** Knowing the strap tells you
*which* residual applies, but in the normal case the residual is `D` — and `D` is writable and
persistent. So the route is not closed by the strap; the strap merely *selects* a residual that
software can satisfy. That is a stronger result for the route than "closed", and it is the one the
evidence supports.

---

## 9. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | W1 has exactly 5 accesses; no writer of `0x10001304/305/306` | every aligned word; LDR-literal, MOV/MOVW/MOVT/ADD/SUB/ORR bases, immediate and register offsets, write-back, byte/halfword | parameter-supplied bases, bases from unmodelled arithmetic, double-indirected pointers, DMA/device writes, `LDM/STM` ranges, other images/stages |
| N2 | W2 has 28 accesses; no writer can set `0x10000021` bit 5 | same; plus a per-writer value classification (23/23) | same; the *hardware* setter is by definition outside the image |
| N3 | W3 has 2 readers and **0 writers** of `0x10401D18` | same | same; a boot-ROM or UPD-stage writer is out of scope (UPD slice not opened) |
| N4 | `0x400037E8` (and thus the formula) has one direct incoming edge, from after the B24 gate | direct `B`/`BL`/`BLX(imm)` targets over the whole slice | computed/indirect entry, relocation, other images, Thumb |
| N5 | the consumer has no data dependence on the latch state | 88 GICD stores + 1 store, 0 loads in its body | stores *through* a pointer loaded from memory would evade the base resolution; none observed in the body |
| N6 | the early stub `0x40000200` is reached only indirectly (`blx` via pool `0x401ED170`) | whole-slice target + literal scan | whether the launcher itself runs on the cold boot that reaches the gate |
| N7 | `0x10000021` bit 5 is not a dispatched IRQ source | `cmp r4,#4` / `movhi` + dispatcher loop | a dispatcher variant elsewhere, or hardware semantics for bits 5–7 |
| N8 | the GICv2 map at `0x10400000` | the five primitives that use it | a vendor register deliberately placed in `0xD00–0xDFC` (this is exactly what B24 appears to be) |
| N9 | no literal-pool word equals `0x10001304` or `0x10401D18` | aligned 32-bit words | MOVW/MOVT materialisation (checked: the bases are `0x10001000`/`0x10401000`), byte-wise tables, compressed data |
| N10 | `writer_classes` proves what it checks | 23 writes, each value traced in-block | a value arriving through a path the constant tracker dropped is classified `?` and fails the check rather than passing silently |

**Runtime facts deliberately not claimed:** any bit value of `0x10401D18`, `0x10001304`,
`0x10000021`, `0x100003A2`; whether the getter's `0xFF` writes take effect on the hardware; whether
`0x404073D4` is operator-reachable; whether any retail unit is in Case A or B.

**Assumption stated:** `va = 0x40000000 + offset` is the link address (now supported by the image's
own `VBAR` write and vector table at offset 0); the **physical** load address remains UNKNOWN. A
different physical mapping would move the image but not the layout or the register addresses.

---

## 10. Alternatives considered

1. **"`0x4000219C` is the DDR init; B24 is a DDR status bit."** No. The block's own drivers use
   GICv2 enable/clear/pending/SGIR primitives at `+0x100/+0x180/+0x280/+0xF00`, and the init writes
   IPRIORITYR/ITARGETSR and CTLR. A DDR controller does not have a 64-source enable bitmap at
   `+0x100`. The label was inherited from T-157; the offsets are decisive.
2. **"B24 = 1 because a DDR status says so."** Unsupported: no writer anywhere in the image, and
   the reset gate requires it *before* the DRAM-code module's own init is called (`blx 0x40000200`
   is in the launcher, before the jump to `0x40000000`; the distributor init is later still). A
   prior-stage status remains possible (INCONCLUSIVE), but it cannot be *this* image's DDR init.
3. **"`0x10000021` is write-1-to-set, so the getter's `0xFF` sets all flags."** Refuted by the
   dispatcher's `enable & status` write-back (would never terminate) and by the read-echo idiom.
4. **"Bit 5 of `0x10000021` is unimplemented (reads 0)."** Possible; if so B15 reduces to
   `bit0(0x10001304)` alone and becomes a static field. The mask builder's read of all 8 bits and
   the `0x1F`-vs-`0xFF` distinction cannot settle it offline. This is the main remaining hardware
   fact behind B15 (see §11).
5. **"The reset gate's `0x3A2` escape means B24 can be 0 on a normal unit."** Possible only with a
   non-zero `0x3A2`, which is itself a read-only configuration byte. On an all-zero-strap unit the
   gate is exactly `B24 = 1`.
6. **"A hit in the census means the code runs."** No; the census is lexical. The chain in §3 is
   argued separately from branch targets and the sole-entry property, not from hit counts.

---

## 11. Single best next experiment

**Question:** is `bit6(0x10401D18)`, and are `0x10001304`/`0x100003A2`, written by any **pre-image**
stage (boot ROM / UPD loader), or are they hardware constants?

**Why it decides the remaining INCONCLUSIVE.** A single **offline** census of the already-extracted,
hash-pinned UPD slice (`firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, SHA-256
`4bdcdb06…8976`, 666,112 B) for the same three windows would settle whether the loader **writes**
`0x10401D18`, `0x10001304`, `0x10000020/21`, or the `0x3A2/0x3A3` bytes. A writer there makes B24
"boot status computed by the loader"; no writer strongly supports "hardware/strap constant". It is
bounded (~666 KB, one pass), needs no hardware, and reuses this task's script with the slice name
swapped. It is a **new task**: the UPD slice belongs to T-182's artifact scope, so the lead should
charter it (do not run it under T-184).

**If the lead prefers a hardware step** (owner-gated, read-only): read `0x10401D18`,
`0x10001304`, `0x100003A2`, `0x10000021` on a booted unit, once at the shell and once across a
power cycle. That settles the *values*, not the class; the class question is answered by the UPD
write census.

**Why not something else:** the mount-arm writer/consumer chain is closed (T-179); the formula is
validated 64/64 (T-157/T-164); the register rows are validated. The only decision-relevant static
unknown left on this route is whether a pre-image stage writes these registers.

---

## 12. Reproduction and key ranges

```sh
python3 scripts/disassembly/t184_b15b24_nature.py            # 44 checks, 0 FAIL, exit 0
python3 scripts/disassembly/t184_b15b24_nature.py --tables   # the censuses
python3 scripts/disassembly/t184_b15b24_nature.py --json     # machine-readable
```

The script verifies the slice SHA-256 via `xhalf.load_slice` before the first query (mismatch aborts,
exit 1), re-reads all 329 pinned words, and writes nothing to the repository, the index or the
firmware. Two runs are byte-identical (census digest `0c6c17f2…`).

| region | VA range | slice offset | container offset |
|---|---|---|---|
| vector table / DRAM-CODE header | `[0x40000000,0x40000070)` | `[0x0,0x70)` | `[0x8FE3D20,0x8FE3D90)` |
| reset entry + CPU0 B24 gate + handoff | `[0x40000EBC,0x40001040)` | `[0xEBC,0x1040)` | `[0x8FE4BDC,0x8FE4D60)` |
| early stub (indirect entry) | `[0x40000200,0x40000230)` | `[0x200,0x230)` | `[0x8FE3F20,0x8FE3F50)` |
| launcher indirect call | `[0x401ED130,0x401ED15C)` | `[0x1ED130,0x1ED15C)` | `[0x91D0E50,0x91D0E7C)` |
| boot function | `[0x400037E8,0x40003B4C)` | `[0x37E8,0x3B4C)` | `[0x8FE7508,0x8FE786C)` |
| consumer (GICD init) | `[0x4000219C,0x4000235C)` | `[0x219C,0x235C)` | `[0x8FE5EBC,0x8FE607C)` |
| GIC enable/pending/SGIR APIs | `[0x40003E2C,0x40003ED4)` | `[0x3E2C,0x3ED4)` | `[0x8FE7B4C,0x8FE7BF4)` |
| mask builder | `[0x4001D89C,0x4001D8F0)` | `[0x1D89C,0x1D8F0)` | `[0x90015BC,0x9001610)` |
| POCU status getter (read+clear) | `[0x40047160,0x40047180)` | `[0x47160,0x47180)` | `[0x902AE80,0x902AEA0)` |
| B24 getter | `[0x400471C4,0x400471D8)` | `[0x471C4,0x471D8)` | `[0x902AEE4,0x902AEF8)` |
| POCU set/clear helper | `[0x400470CC,0x4004712C)` | `[0x470CC,0x4712C)` | `[0x902ADEC,0x902AE4C)` |
| POCU clear-by-echo helper | `[0x40047180,0x400471C4)` | `[0x47180,0x471C4)` | `[0x902AEA0,0x902AEE4)` |
| POCU IRQ dispatcher | `[0x4006A194,0x4006A398)` | `[0x6A194,0x6A398)` | `[0x904DEB4,0x904E0B8)` |
| POCU IRQ (un)register | `[0x4006A234,0x4006A3A0)` | `[0x6A234,0x6A3A0)` | `[0x904DF54,0x904E0C0)` |
| trim/delay reader (`0x305`) | `[0x4001D498,0x4001D588)` | `[0x1D498,0x1D588)` | `[0x90011B8,0x90012A8)` |
| `0x306` getter | `[0x4001D854,0x4001D870)` | `[0x1D854,0x1D870)` | `[0x9001574,0x9001590)` |
| strap-byte getters | `[0x4002C820,0x4002C83C)` | `[0x2C820,0x2C83C)` | `[0x9010540,0x901055C)` |
| POCU enable clear (init) | `[0x4032952C,0x40329540)` | `[0x32952C,0x329540)` | `[0x930D24C,0x930D260)` |
| suspend init (`0xFF` clears) | `[0x40329A8C,0x40329C00)` | `[0x329A8C,0x329C00)` | `[0x930D7AC,0x930D920)` |
| resume path (`0xFF` clears + wake enables) | `[0x4032A350,0x4032A530)` | `[0x32A350,0x32A530)` | `[0x930E070,0x930E250)` |

---

## 13. Handoff

* **Result and grade:** **(a) PASS** (censuses: 5 / 28 / 2 hits, 38 context hits, each classified);
  **(b) PASS** (the consumer is the GICv2 distributor init, runs after the formula, and has no data
  dependence on the latch state — plus the new pre-formula consumer, the CPU0 reset gate);
  **(c) B24 = read-only per-device boot configuration (PASS-straps); B15 = static trim/status field
  OR hardware-latched POCU status bit (PASS-latched-events for that arm); (d) PASS-straps for B24,
  with the consequence that the residual collapses to the persistent, software-writable `D` on a
  normally configured unit.** The residual is conditionable, not closed.
* **New evidence:** the reset-gate chain and the `bit6` boot precondition (`0x40000F7C–FB4`,
  `0x40001034`); the GICv2 identification of `0x10400000` (ISENABLER/ICENABLER/ICPENDR/SGIR
  arithmetic); the re-classification of `0x4000219C` as the distributor init; the POCU
  status/enable structure and the 23-writer value census; the `0x1F`-vs-`0xFF` clear distinction;
  the read-echo W1C idiom; the indirect reachability of the `0x40000200` stub; the B15/B24
  composition re-derived over 810 cases.
* **Remaining uncertainty:** whether a pre-image stage writes `0x10401D18` / `0x10001304` /
  `0x100003A2`; whether POCU status bit 5 is implemented as a W1C latch or is a static read-only
  field; the runtime values; the reachability of `0x404073D4` from the shell.
* **Reproducible artifacts:** `scripts/disassembly/t184_b15b24_nature.py` (44 checks, 0 FAIL), this
  report. Commit URL(s) in the task handoff message.
* **Failures/negatives:** no store of any width to `0x10001304` or `0x10401D18`; no in-image writer
  that sets `0x10000021` bit 5; no data-flow edge from the latch state to the consumer; the
  "DDR init" label for `0x4000219C` is refuted by the block's own primitives.
* **Single best next experiment:** the bounded UPD-slice census for the same three windows (§11) —
  it decides strap-vs-boot-status for B24 offline. Charter it as a new task; the UPD slice is
  T-182's artifact scope.
* Nothing is promoted; promotion remains with the lead after independent validation.

**Validator focus.** (1) Re-derive the reset-gate words `0x40000F84–FAC` and the sole-edge claim
for `0x400037E8`; confirm the MPIDR selector is `c0,c0,5` and that `MPIDR & 3 == 0` selects the
gate path. (2) Re-derive the GICv2 identification independently — especially `+0xA0 << 2 = 0x280`
(ICPENDR) and the SGIR operand shape — without assuming my labels. (3) Re-run the W1/W2/W3 censuses
with an independent method and check the two `0x10401D18` readers and the 23 writes to
`0x10000020/21`; confirm no writer can set bit 5. (4) Re-derive the mask builder and the
`mask[15] = b304.0 | b21.5` composition. (5) Re-check the consumer's 88/1/0 access shape and its
position after the formula on both arms. (6) Check the claim "no in-image writer of `0x10401D18`"
against a method that also covers register-offset stores and stores through loaded pointers.
