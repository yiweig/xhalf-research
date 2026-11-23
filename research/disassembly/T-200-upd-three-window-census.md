# T-200 — UPD three-window writer census: `0x10401D18`, `0x10001304`, `0x100003A2` (+ `0x100003A0`)

**Task:** `T-200` (Linear `XHF-357`, In Progress). **Investigator:** disassembly-analyst.
**Date:** 2026-11-22. **Charter:** owner blanket offline-analysis permission (2026-11-22,
recorded on Linear `XHF-13`). Offline, read-only static analysis only. No device, emulation,
network, firmware execution or writes under `firmware/`. The **UPD slice was opened** (this
task's scope); the **APP slice was not reopened** (its censuses are cited from T-184/T-188).
Nothing here is promoted — the lead owns canonical grades after independent validation.

**Question (one, falsifiable).** Finding F71's residual is `D = 1` alone on any
normally-booting unit because the APP's CPU0 reset gate (`0x40000F7C`) refuses to boot
unless `bit6(u32[0x10401D18]) = 1` (B24), or `byte[0x100003A2] != 0` (the escape). Does the
**first-stage/UPD image write** these registers? A writer would make B24 "boot status
computed by the loader"; no writer leaves it a hardware/strap-level (or pre-UPD-stage) fact.

---

## 0. Bottom line and fork grade

**`PASS-no-writers`.** The UPD contains **zero stores of any width** to `[0x10401D18,0x10401D1C)`,
`[0x10001304,0x10001305)` and `[0x100003A2,0x100003A3)`. Its only accesses to those bytes are
three **byte loads**: `0x40000210` (B24), `0x4000021C` (the `0x1304` byte), `0x40073EBC`
(the `0x3A2` AND-mask getter). The only window the image does write is the context byte
`0x100003A0` (nine byte stores: the gate's `4`/`1` and seven read-modify-write bit updates).

The census also produced a **new, consequential piece of context**: the UPD carries its own
copy of the B24 boot gate in the **early stub at `0x40000200`**, and its escape byte is
**`0x10001304`, not the APP's `0x100003A2`**:

```
0x40000200  mov  r0,#0x10000000
0x40000204  orr  r2,r0,#0x1000        ; r2 = 0x10001000
0x40000208  mov  r3,#0x10400000
0x4000020C  orr  r3,r3,#0x1000        ; r3 = 0x10401000
0x40000210  ldrb r1,[r3,#0xd18]       ; B24 read
0x40000214  tst  r1,#0x40
0x40000218  bne  0x40000234           ; pass
0x4000021C  ldrb r1,[r2,#0x304]       ; escape byte 0x10001304 read
0x40000220  cmp  r1,#0
0x40000224  bne  0x40000234           ; pass
0x40000228  mov  r1,#4
0x4000022C  strb r1,[r0,#0x3a0]       ; 0x100003A0 := 4
0x40000230  b    0x40000228           ; spin
0x40000234  orr  r2,r0,#0x1000
0x40000238  movw r1,#0x8888
0x4000023C  movt r1,#0x8888
0x40000240  str  r1,[r2,#0x300]       ; 0x10001300 := 0x88888888
0x40000244  bx   lr
```

| Fork | Grade |
|---|---|
| **`PASS-writers-found`** | **rejected.** Zero stores to any of the three windows; the only `0x3A0` writes are the gate's own status values and RMW bit updates. |
| **`PASS-no-writers`** | **This is the result.** The registers are untouched by the first stage; B24's source is hardware/strap-level (or a pre-UPD Boot ROM) — a per-device fact. |
| **`INCONCLUSIVE`** | not applicable for a compressed/unparsed region: the slice has no container signature and no 4 KiB block above 7.6 bits/byte (`T200-C17d`). Residual scope limits are the pre-UPD Boot ROM, DMA/other bus masters, and runtime-loaded stages (§7). |

**F71 consequence, stated precisely.**

* B24 is **not written by the UPD**, and not by the APP (T-184, sustained by T-188). Its value
  is therefore a **per-device hardware/strap-level fact**, not loader-computed boot status.
  **The CPU0-gate premise stands as a per-device hardware fact.**
* *Additional corroboration (not a writer):* the UPD's own gate enforces the same bit one stage
  earlier. If the stub runs (see §3.2 for the — unreferenced — trampoline edge) and
  `byte[0x10001304] == 0`, then **the loader has already forced B24 = 1** before the APP is
  entered. The APP-level residual reduction is nevertheless unchanged: its condition remains
  `byte[0x100003A2]` (T-184), because the APP gate re-tests B24 and its own escape on entry.
* The two escape bytes are **different registers in the two stages** (`0x1304` in the UPD,
  `0x3A2` in the APP). Both are read-only in their image. A unit can therefore boot the UPD
  with B24 unconstrained only if `0x1304 != 0`; the APP gate then imposes `0x3A2` as T-184
  describes. The `0x1304` escape does not change F71's residual algebra.

---

## 1. Provenance, reproduction, address model, instruction mode

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B (context; not opened) |
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` = container `[0x000200,0x0A2C00)` |
| Size / SHA-256 | **666,112 B** (`0x0A2A00`) / `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` — **recomputed** by `xhalf.load_slice` *and* independently with `hashlib` (both in-script) |
| Pinned hash sources | `scripts/analysis/xhalf.py` line 106 (`UPD_SHA256`); `tests/t162-validate.py` line 31; also `tests/t014/t016/t023/t035/t042` per T-182 §1 |
| Tools | Python **3.14.6**; Capstone **5.0.7** (ARM/LE, detail on) for operand/CFG walking; `scripts/analysis/xhalf.py` for the hash gate, branch targets and literal xrefs. Every asserted word and every raw candidate is re-derived from raw little-endian masks; `xhalf.branch_target` is cross-checked against this task's own branch decoder. |
| Script | `scripts/disassembly/t200_upd_three_window_census.py` — **137 checks, 0 FAIL**, exit 0, ~2.7 s; two consecutive runs byte-identical. Script SHA-256 `3f7b88d1e603b27acfcc6e93fbb7d2ad32a21aecd1ba003f3298858b157d5eb6`. Fails closed (exit 2) on slice size/hash mismatch before decoding a word. |
| APP context | T-184 @ `aff72f8` (`research/disassembly/T-184-b15b24-nature.md`), validated by T-188 @ `35f8606` (`research/validation/T-188.md`). The APP slice was **not** reopened. |
| UPD context | T-182 @ `ca2e71a` (`research/disassembly/T-182-upd-entry-word.md`) — the census methodology, the vector/MPIDR/VBAR picture, the GLOB block table. |

**Address model.** `VA = 0x40000000 + slice_offset` for the UPD (**PROVISIONAL** link mapping
established by T-072/T-156; **physical** load address UNKNOWN). Absolute container offset =
`0x200 + slice_offset`. Every range in this report is **end-exclusive**. The four watched
addresses are SoC register space, outside the slice; the image establishes no initial value
for them.

**Instruction mode (inherited, re-asserted).** A32/LE at `0x40000000`: a 7-entry ARM exception
vector table of `B` words (`EA0000CE EA00008F EA000092 EA000099 EA00009C EA0000A0 EA0000B9`),
word 0 → `0x40000340`; the reset handler uses `mrc p15,0,r0,c0,c0,5` (**MPIDR**, not MIDR
`c0,c0,0`) and programs `VBAR = 0x40000000` (`mcr p15,0,r3,c12,c0,0`). The four-hypothesis
discrimination for this exact slice is T-072 §0.2 as cited by T-182 §1.1 (only LE-A32 resolves
thousands of PC-relative literals to printable text). The script asserts the vector words,
`MPIDR`, `VBAR` and the branch arithmetic on every cited branch (`T200-C1a–f`).

---

## 2. Method — a two-direction census, not a site list

The UPD has **no persisted function index** (`locate.py` / `firmware-2.00-app-index.json`
cover the APP only), so the census is bespoke and hash-gated.

### 2.1 Backward base-resolution (candidate generation)

Every aligned word is decoded. The backward pass enumerates every **store with an immediate
offset** (SDT and `STRH`/`STRD`) and every **register-offset store with a locally-resolved base**;
for each window byte it solves for the **required base** — `target − displacement`, adjusted for
the store width — and compares it with the set **M** of values the image actually materialises
into a register (`mov Rd,#imm`, `movw`+`movt` pairs, `ldr Rd,[pc,#imm]` pool values; 100 distinct
`0x10xxxxxx` values). Result: **69 raw (site, window) candidates**. Pure-mask SDT and
`STRH`/`STRD` censuses (no Capstone) repeat it; `STM` ranges and `VFP` stores are covered by the
forward walk.

### 2.2 Forward base-materialisation (the decisive pass)

A bounded abstract walk is seeded at every materialisation of an address-like value
(`0x0FFFF000..0x10002000` or `0x103FF000..0x10403000`, so that intermediates such as
`0x10400000 → orr #0x1000` are retained). It tracks registers through `mov`, `movw`/`movt`,
`add`/`sub`/`orr`/`and`/`bic` (immediate and register), `ldr` literal, and **write-back bases**;
it resolves register-offset operands from local constants; it **propagates `r0..r3` into `bl`
callees** and **splits conditional instructions into taken/not-taken successors** (exact for the
address-domain). It follows fall-through, conditional and unconditional branch targets, and stops
at `bx`/`blx`, `pop {…,pc}` and `ldm {…,pc}`. Deterministic, capped at 400,000 steps.

**Result:** 292 materialisation seeds, 271 `bl`-argument seeds, **13,626 walk steps**, not capped.
Every memory access whose effective address falls in a watch window is recorded.

### 2.3 What the two directions establish together

* **B24 `0x10401D18`:** *zero* backward candidates anywhere in the slice (`T200-C18c`); the walk
  finds exactly one access — the byte load `0x40000210` (`T200-C11a`). Raw access census for the
  immediate `0xD18` finds the same single site (`T200-C11c`).
* **B15 `0x10001304`:** 16 backward candidates, **none with a matching base** (`T200-C18e`); the
  walk finds exactly one access — the byte load `0x4000021C` (`T200-C12a`). The locally-resolved
  `0x10001000 + 0x304` census finds the same single site (`T200-C12c`).
* **ESC `0x100003A2`:** 12 backward candidates; one is rejected by its local base, eleven are
  unresolved locally and resolved by the walk as object fields/other bases (`T200-C18d`); the
  walk finds exactly one access — the byte load `0x40073EBC` (`T200-C13a`). Raw access census for
  the immediate `0x3A2` finds the same single site (`T200-C13c`).
* **STAT `0x100003A0`:** eight candidates are locally confirmed and the walk adds one across a
  conditional-branch target — nine byte stores, six byte loads (`T200-C14a`, `T200-C14d`).

### 2.4 Positive and negative controls built into the script

**Positive control (same method, known-present store):** the T-182-documented
`0x400003F8` store of `0x40000000` to `0x100002F4` is found by the walk
(`T200-C15a`), and the `0x4000022C`/`0x40000420` gate writes are recovered by both
directions.

**Decoder/scan controls:** the ARM rotated-immediate decoder is exercised by the base
materialisations themselves (`0xE3A03541` → `0x10400000`); an extra load/store decoder control
(`strh r2,[r1,#2]`, `ldrd r2,r3,[r4,#0x30]`, `strh r2,[r1,r3]`) (`T200-C9n`); a synthetic
Thumb-2 `movw #0x03a2`/`movt #0x1000` pair that must decode to `0x100003A2` (`T200-C9j`).

**Negative controls:** the `0x304` byte stores at `0x40074E98/EA0` and `0x400750DC` are in a
**different block** — base `0x10005000`, so the linear form is `0x10005304`
(`T200-C16a/b`); `0x40058F64`/`0x40049008` are object-field `[r4,#0x304]` stores
(`T200-C16c`); the string word `0x40097F40` (`"al "` inside `"Total Elapse Time:%d ms"`)
decodes as a write-back store but is **data**, not an access (`T200-C16f`); the sibling word
`0x40090770` is post-indexed, so its immediate is a write-back and not part of the address
(the mask census handles `P=0`); `0x400095A8`'s base is the in-image pointer `0x400A29AC`, not
`0x10000108` (`T200-C16g`); `0x40045484` stores into an object also read at `[r4,#0x2a0]`
(`T200-C16h`); no word store ever targets `0x100003A0` (`T200-C16e`).

---

## 3. New evidence (a) — the UPD's own B24 gate and its call edge

### 3.1 The stub at `0x40000200` is a gate, not a bare stub

The stub reads B24 (`0x40000210`), tests bit 6, and on failure requires another byte before
continuing; otherwise it writes `4` to `0x100003A0` and spins. On the pass path it writes
`0x88888888` to `0x10001300` and returns. **Its escape byte is `byte[0x10001304]`**
(`0x4000021C`), not the APP gate's `0x100003A2` (`T200-C2d`). The pass-path word store covers
`0x1300..0x1303` only and cannot write `0x1304` (`T200-C2e`).

This is a *third* B24 consumer (after the APP's CPU0 gate and the APP's mask builder), and it is
the earliest held one.

### 3.2 The stub's only static entry: an unreferenced trampoline

```
0x400124B0  cmp r4,#0x40000000
0x400124B4  bne 0x400124C0
0x400124B8  ldr r3,[pc,#0x18]     ; pool 0x400124D8 = 0x40000200
0x400124BC  blx r3                ; call the stub
0x400124C0  blx r4                ; then enter the image (r4 = 0x40000000)
0x400124C4  b   self
```

| Link | Claim | Grade |
|---|---|---|
| L1 | `0x400124D8 = 0x40000200`, consumed only by `ldr` at `0x400124B8`; `blx r3` at `0x400124BC` | **DIRECT/INDIRECT-RESOLVED** (`T200-C3`, `T200-C3a`) |
| L2 | the stub has **no** direct `B`/`BL`/`BLX(imm)` target | **DIRECT** scoped (`T200-C3b`) |
| L3 | the trampoline's function entry `0x400123E0` has **zero** branch and **zero** literal references | **DIRECT** scoped (`T200-C3c`) → its own entry is **UNKNOWN** (runtime/ROM) |
| L4 | the stub runs before the image entry `0x40000000` on any execution that reaches `0x400124B0` with `r4 == 0x40000000` | **conditional**; not statically established |

The stub's *execution* is therefore **not** established by this image alone. This matters only
for the corroboration sentence in §0, not for the writer verdict: the stub is a **reader** in
every case.

### 3.3 The reset handler's boot-core path does not re-check B24

```
0x400003C0  mrc p15,0,r0,c0,c0,5   ; MPIDR
0x400003C4  tst r0,#3
0x400003C8  bne 0x400003D0         ; secondary-core poll (0x2F0, T-182)
0x400003CC  b   0x40000408         ; boot core
0x40000408  mcr p15,0,r0,c7,c5,0   ; ICIALLU
0x40000414  mov r0,#0x10000000
0x40000418  orr r2,r0,#0
0x4000041C  mov r1,#1
0x40000420  strb r1,[r2,#0x3a0]    ; 0x100003A0 := 1 (pass status)
0x40000424  mvn r1,#0
0x40000428  str r1,[r2,#0x60]      ; 0x10000060 := 0xFFFFFFFF
0x4000042C  bl  0x40000438         ; copy/relocate routine
0x40000430  mov r0,#0
0x40000434  b   0x400013CC
```

The boot-core path writes `1` to `0x100003A0` unconditionally; the B24 check exists **only** in
the pre-entry stub. There is no `0x3A2` read in the reset handler.

### 3.4 `0x100003A0` is a software-managed status byte

Nine byte stores in the slice; no word store (`T200-C16e`):

| site | op | stored value | path |
|---|---|---|---|
| `0x4000022C` | `strb` | `4` (`mov r1,#4` @`0x40000228`) | stub fail; then spin |
| `0x40000420` | `strb` | `1` (`mov r1,#1` @`0x4000041C`) | reset-handler pass |
| `0x40066430` | `strb` | RMW `orr #5` | helper `0x40066418`, `r0 == 0` arm |
| `0x4006643C` | `strb` | RMW `and #0xFA` | same helper (read again, clear bits 0/2) |
| `0x40066464` | `strb` | RMW `orr #1` | same helper, `r0 != 0` arm |
| `0x400664F0` | `strb` | RMW `orr #4` | helper `0x400664CC` |
| `0x400664FC` | `strb` | RMW `and #0xFB` | same helper |
| `0x40069CA8` | `strbeq` | RMW `orr #8` | `r4 == 6` arm |
| `0x40069D20` | `strbeq` | RMW `and #0xF7` | same path |

Six byte loads read the byte back (`0x40066424/34/E8/F4`, `0x40069CA0/9D18`,
`T200-C14d`). Bits 0–3 are therefore software state modified by helper routines at `0x40066418`,
`0x400664CC` and `0x40069C9C` (function roles tentative); the gate's `4` (fail) and `1` (pass)
are the two values that matter here.

---

## 4. (a) Per-window census — every store to the three windows and the context byte

"Role" is the instruction-level reading; function roles are tentative. Ranges end-exclusive.

### 4.1 W-B24 `[0x10401D18,0x10401D1C)` — 1 read, 0 stores

| # | site | word | instruction | address | base provenance | classification |
|---:|---|---|---|---|---|---|
| R | `0x40000210` | `E5D31D18` | `ldrb r1,[r3,#0xd18]` | `0x10401D18` | `r3 = 0x10400000` (`E3A03541` @`0x40000208`) `orr #0x1000` (`E3833A01` @`0x4000020C`) | **UPD gate read (bit 6 test)** — DIRECT |

**Stores: none of any width or addressing mode.** No `STR/STRB/STRH/STRD` with a resolved base
and `0xD18`; no register-offset store with a `0x10401000`-family base (the eight register-offset
SoC stores are seven GIC driver primitives and one GLOB halfword, §4.5); no `STM` can reach
`0xD18` from `0x10401000` (16 registers reach `+0x3C`); no literal word equals `0x10401D18`; no
`MOVW/MOVT` pair and no Thumb-2 pair builds it; no `STRH`/`STRD` can reach it (their maximum
immediate is `0xFF`, and the nearest materialised base `0x10401000` is `0xD18` away).

### 4.2 W-B15 `[0x10001304,0x10001305)` — 1 read, 0 stores

| # | site | word | instruction | address | base provenance | classification |
|---:|---|---|---|---|---|---|
| R | `0x4000021C` | `E5D21304` | `ldrb r1,[r2,#0x304]` | `0x10001304` | `r2 = 0x10000000|0x1000` (`E3A00201` @`0x40000200`, `E3802A01` @`0x40000204`) | **UPD gate escape-byte read** — DIRECT |

**Stores: none.** The 16 backward candidates with `required base = 0x10001000` and `disp 0x304`
are resolved to two different things and rejected:

* the **`0x10005000` mirror block** (base from `ldr r3,[pc,…]` → pools `0x40075128` /
  `0x40075460` = `0x10005000`): `0x40074E98`, `0x40074EA0`, `0x400750DC`, `0x4007519C`,
  `0x400751A4`, `0x40075438` → these write `0x10005304`, **not** `0x10001304`;
* **object fields** `[r4/r5/r8,#0x304]` inside structures that also use `+0x2a8/+0x30c/+0x310/
  +0x318` (`0x40049008`, `0x4004966C`, `0x400510F4`, `0x40051B6C`, `0x40055FF0`, `0x400562F8`,
  `0x40058F64`, `0x40059188`, `0x4005B4FC`, `0x4007086C`).
* The stub's pass-path word store goes to `0x10001300` (`0x40000240`, value `0x88888888`) and
  covers `0x1300..0x1303` only.

### 4.3 W-ESC `[0x100003A2,0x100003A3)` — 1 read, 0 stores

| # | site | word | instruction | address | base provenance | classification |
|---:|---|---|---|---|---|---|
| R | `0x40073EBC` | `E5D333A2` | `ldrb r3,[r3,#0x3a2]` | `0x100003A2` | `r3 = 0x10000000` (`E3A03201` @`0x40073EB8`) | **AND-mask getter** (`and r0,r0,r3` @`0x40073EC0`) — DIRECT |

**Stores: none.** Twelve backward candidates, each explained:

| family | required base | sites | resolution |
|---|---|---|---|
| `[rX,#0x310]` | `0x10000090` | `0x40045484`, `0x400455BC`, `0x40048FF4`, `0x400510E4`, `0x40051584`, `0x400588C4`, `0x40059194`, `0x4005B524`, `0x400629F0`, `0x40062A40` | object pointers (`[r4,#0x2a0]`, `[r4,#0x30c]`, `[r4,#0x318]`); the walk resolves no `0x3A2` access |
| `[r3,#0x298]` | `0x10000108` | `0x400095A8` | `r3 = 0x400A29AC` (in-image data pointer from pool `0x40009920`) — **rejected** |
| `[r0,#-0xc61]!` | `0x10001000` | `0x40097F40` | **string data** (`"al "` inside `"Total Elapse Time:%d ms"`) — not code |

(An SDT word at `0x40090770` in the same string table is post-indexed; its immediate is the
write-back, not the address, so it is not a candidate — the mask census handles `P=0`
correctly.)

### 4.4 W-STAT `[0x100003A0,0x100003A1)` — context — 9 stores, 6 reads

See §3.4. Every store is a `STRB`; no `STR`/`STRH`/`STRD` targets the word.

### 4.5 Register-offset stores with a materialised `0x10xxxxxx` base (8 sites)

| site | instruction | base | bounded EA range (from the index arithmetic) | classification |
|---|---|---|---|---|
| `0x40072B5C` | `strh r2,[r1,r3]` | `r1 = 0x10000000`, `r3 = 0x108` | `0x10000108` | GLOB halfword write |
| `0x4007F2CC` | `str r4,[r3,r5,lsl#2]` | `r3 = 0x10401000`, `r5 = (irq>>27)+0x40` | `0x10401100..0x1040111C` | GIC enable set |
| `0x4007F318` | `str r5,[r3,r6,lsl#2]` | `r3 = 0x10401000`, `r6 = (irq>>27)+0x60` | `0x10401180..0x1040119C` | GIC enable clear |
| `0x4007F350` | `str r0,[r3,r2,lsl#2]` | `r3 = 0x10401000`, `r2 = ((irq>>5)&0x1f)+0x40` | `0x10401100..0x1040117C` | GIC enable |
| `0x4007F374` | `str r0,[r3,r2,lsl#2]` | `r3 = 0x10401000`, `r2 = ((irq>>5)&0x1f)+0x60` | `0x10401180..0x104011FC` | GIC disable |
| `0x4007F398` | `str r0,[r3,r2,lsl#2]` | `r3 = 0x10401000`, `r2 = ((irq>>5)&0x1f)+0xA0` | `0x10401280..0x104012FC` | GIC clear-pending |
| `0x4007F5B4` | `str r1,[r2,r0,lsl#2]` | `r2 = 0x10401000`, `r0 = r3+0x60` (`r3 = 0..6`) | `0x10401180..0x10401198` | GIC priority clear loop |
| `0x4007F5C4` | `str r1,[r2,r0,lsl#2]` | `r2 = 0x10401000`, `r0 = r3+0xA0` (`r3 = 0..6`) | `0x10401280..0x10401298` | GIC target clear loop |

**None can reach `0xD18`, `0x304`, `0x3A2` or `0x3A0`.** The index is `(irq>>27)+{0x40,0x60,0xA0}`
or `((irq>>5)&0x1F)+{0x40,0x60,0xA0}`, with `irq` bounded by the driver's own `cmp …,#0x3fc`
(`0x4007F20C`) and by the loop counters `r3 = 0..6`; the largest byte offset is therefore
`0xA0 + 0x1F = 0xBF ⇒ 0x2FC`, i.e. EA ≤ `0x104012FC` — the `0xD00+` hole is not reachable
(`T200-C9e`).

---

## 5. (b) Value semantics — what the UPD does with these registers

* **B24 is only read**, as a bit-6 boot precondition, by the stub gate. It is never written and
  never stored to a shadow location in this image. There is no `0x3A2` read in the stub.
* **`0x10001304` is only read**, as the stub's *escape* byte (`!= 0` passes). It is never
  written; its neighbours `0x1305`/`0x1306` are read as trims in this image (`ldrb [r3,#0x305]`
  at `0x40066BD4`/`0x40066BE0`, after `ldr r3,=0x10001000` @`0x40066BD0`) — the byte keeps its
  read-only trim-function character.
* **`0x100003A2` is only read**, as an AND mask (`r0 & byte[0x3A2]`, `0x40073EC0`), matching the
  APP's use of the same byte as a capacity/configuration mask (T-184 §3/§4.4). It is not a boot
  escape byte in this image.
* **`0x100003A0` is written**: `4` on the stub's fail path (then spin), `1` on the reset
  handler's pass path, and bits 0–3 modified by the helper routines of §3.4. It is software
  state, not a hardware constant.

No "strap constant written unconditionally" path exists for the three windows; no "boot status
computed by the loader" path exists either. The loader *checks* B24 and `0x1304`; it does not
produce them.

---

## 6. (c) Verdict and alternatives

### 6.1 Fork

**`PASS-no-writers`.**

* Zero stores of any width/addressing mode to `[0x10401D18,0x10401D1C)`,
  `[0x10001304,0x10001305)`, `[0x100003A2,0x100003A3)`.
* The two-direction census agrees; every backward candidate is resolved or explained.
* The image reads all three as inputs (bit test / zero test / AND mask).
* Therefore B24's *value* is not supplied or computed by the UPD. Combined with T-184's
  zero-writer APP census, **no held image writes it**.

`PASS-writers-found` is rejected: the only `0x3A0` writes are the gate's own status values, not
the gate's inputs.

### 6.2 Alternatives considered

1. **"The gate's escape byte in the UPD is `0x3A2` like the APP's."** Refuted: `0x4000021C`
   reads `[r2,#0x304]` with `r2 = 0x10001000`, i.e. `0x10001304`.
2. **"`0x40074E98`/`0x400750DC` write `0x10001304`."** Refuted: their base is
   `0x10005000` (pool `0x40075128`), so they write `0x10005304`; the `0x10005000` block
   mirrors the `+0x300` layout.
3. **"The stub's pass-path `0x88888888` write covers `0x1304`."** Refuted: it is a word store
   at `0x10001300`, covering `0x1300..0x1303`.
4. **"A register-write helper is called with the window address."** The walk propagates
   `r0..r3` into callees (271 `bl`-argument seeds), tracks computed addresses
   (`add`/`orr`/`movw/movt`), and finds no such call; no literal/`MOVW/MOVT`/Thumb pair builds
   any window address.
5. **"A compressed/loaded stage inside the slice writes them."** No container signature and no
   high-entropy block exist in the slice (`T200-C17d`). A *runtime-loaded* stage from NAND (the
   updater's `boot <file>` command) remains outside the static slice (§7).
6. **"A DMA engine writes B24."** The address lies in the GIC distributor's reserved
   `0xD00–0xDFC` hole (T-184); a bus master cannot be ruled out statically. Declared blind spot.
7. **"The stub gate guarantees B24 = 1 on every boot."** Only conditional on the trampoline
   path (§3.2) and on `0x1304 == 0`; the trampoline's own entry is unreferenced (UNKNOWN).

### 6.3 Precise statement for the lead (falsifiable)

> The UPD image contains no store to `0x10401D18`, `0x10001304` or `0x100003A2`; it reads each.
> With T-184's zero-writer APP census, no held image writes B24. B24 is therefore a per-device
> hardware/strap-level (or pre-UPD Boot ROM) fact, and Finding F71's "normal boot ⇒ B24 = 1"
> premise **stands as a per-device hardware fact**. Additionally, the UPD's early stub gates on
> the same bit with `0x10001304` as its escape byte; if that stub executes and `0x1304 == 0`,
> the first stage has already forced B24 = 1 before the APP — corroboration, not a writer.
> The APP-level residual reduction (`0x3A2 == 0 ⇒ residual = D`) is unchanged.

**What this does *not* establish:** any runtime value; that the stub executes on a given unit;
whether the pre-UPD Boot ROM or a DMA engine writes B24; whether a NAND-loaded stage does.

---

## 7. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | Zero stores of any width to the three windows | every aligned word; raw SDT both addressing modes, extra load/store (halfword/doubleword, immediate and register), `STM` ranges, `MOVW/MOVT`, literal words, Thumb-2 pairs; forward walk from 292 materialisations + 271 `bl`-argument seeds, 13,626 steps | pre-UPD Boot ROM; runtime-loaded NAND stages; DMA/other bus masters; bases loaded from memory; computed indices outside the resolved set |
| N2 | The stub is the only reader of B24 and `0x1304` | raw access census for immediates `0xD18` / `0x304` with locally-resolved bases | a non-immediate computed access (`Rn`/`Rm` built by arithmetic the walk did not enter) |
| N3 | `0x40000200` has no direct branch target | whole-slice `B/BL/BLX(imm)` scan | computed/indirect entry; the trampoline edge is a pool value, not a branch |
| N4 | Trampoline entry `0x400123E0` is unreferenced | whole-slice branch + literal-word scan | a data pointer stored unaligned or built arithmetically; ROM entry at a fixed offset |
| N5 | No word store to `0x100003A0` (so `0x3A2` is never touched by a word store at `0x3A0`) | every SDT/extra store | `VSTM` multi-register stores (31 sites) are not modelled as ranges; none has a materialised SoC base |
| N6 | The `0x304` family writes `0x10005304`, not `0x10001304` | local base resolution + walk | a base computed across a call the local resolver does not follow (the walk covers `bl` arguments) |

**Blind spots, explicitly:** (i) the pre-UPD Boot ROM (not in the container); (ii) runtime
NAND-loaded stages, which the updater's `boot <file>` command can start; (iii) DMA/other bus
masters writing the GIC-hole register; (iv) bases loaded from memory (opaque) and `VFP`
multi-register stores; (v) execution — nothing here proves the stub runs on a device.

**Register-offset closure:** the walk cannot resolve an index in exactly **11** accesses, and the
set is complete and benign (`T200-C10c`): `0x40072B48`/`0x40072B5C` (`0x10000108`),
`0x40075F04` (`0x10000324`), `0x40075F48` (`0x10000314`) — the same GLOB halfwords T-182 §3.2
resolved — plus the seven GIC driver stores whose index arithmetic is bounded in §4.5 (`EA ≤
0x104012FC`). None reaches a window.

**Runtime facts deliberately not claimed:** the values of `0x10401D18`, `0x10001304`,
`0x100003A2`, `0x100003A0`; whether the trampoline path executes; whether the pre-UPD ROM writes
B24.

---

## 8. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T200-C1** | Provenance and mode: 666,112 B, SHA-256 `4bdcdb…`; A32/LE vectors, MPIDR (`c0,c0,5`), `VBAR = 0x40000000`; branch arithmetic cross-checked | **PASS** |
| **T200-C2** | The UPD stub `0x40000200` is a B24 gate; pass `bit6==1` or `byte[0x10001304]!=0`; fail writes `4` to `0x100003A0` and spins; pass writes `0x88888888` to `0x10001300` | **PASS** (DIRECT words) |
| **T200-C3** | The stub's only static entry is the trampoline `0x400124B8` (`pool 0x400124D8 = 0x40000200`, one consumer); no direct branch; the trampoline entry `0x400123E0` is unreferenced | **PASS** (scoped; stub execution UNKNOWN) |
| **T200-C4** | Reset handler: MPIDR gate → boot core `0x40000408` → `0x100003A0 := 1`; no B24 re-check and no `0x3A2` read on that path | **PASS** |
| **T200-C5** | `0x100003A2` is read only by the AND-mask getter `0x40073EB8`; `0x3A3` getters exist at `0x40073EC8`/`0x4006640C` | **PASS** |
| **T200-C6** | `0x100003A0`: nine byte stores (gate `4`/`1`, seven RMW bit updates), six byte loads; no word store | **PASS** |
| **T200-C7** | Positive control: the walk and the backward pass both find the T-182 `0x400003F8 → 0x100002F4` store of `0x40000000` | **PASS** |
| **T200-C8** | Materialised base set M has 100 `0x10xxxxxx` values, including `0x10000000`, `0x10001000`, `0x10400000`, `0x10401000`, `0x10402000`, `0x10403000` | **PASS** |
| **T200-C9** | Backward/forward agreement: 69 raw candidates; 8 locally confirmed (all `0x3A0`); zero raw B24 candidates; zero confirmed B15/ESC candidates; mask-only SDT census identical; extra load/store cannot reach any window | **PASS** |
| **T200-C10** | Walk coverage: 292 seeds, 271 `bl`-arg seeds, 13,626 steps, not capped; conditional path splitting and write-back modelling enabled; the 11 register-offset accesses with an unresolved index are the exact known set (3 GLOB halfwords → `0x10000108`/`0x10000324`/`0x10000314`, matching T-182 §3.2; 8 GIC sites bounded) | **PASS** |
| **T200-C11** | B24: exactly one access (`0x40000210`, byte load), zero stores, raw `0xD18` census = one site | **PASS** |
| **T200-C12** | `0x10001304`: exactly one access (`0x4000021C`, byte load), zero stores; `0x304` family resolved to `0x10005000`/objects | **PASS** |
| **T200-C13** | `0x100003A2`: exactly one access (`0x40073EBC`, byte load/AND mask), zero stores; raw `0x3A2` census = one site | **PASS** |
| **T200-C14** | `0x100003A0` store/read sets as §3.4 | **PASS** |
| **T200-C15** | Context: `0x10001300` has exactly one writer (`0x40000240`, `0x88888888`) and five reads; `0x10401D00..40` has exactly one access | **PASS** |
| **T200-C16** | Negative controls (other block, object fields, string data, other base, PC-relative) | **PASS** |
| **T200-C17** | Block context: `GLOB` ends at `0x100002FC`; `0x3A0`/`0x3A2`/`0x1304` are in the **CPU** block; `0x10401D18` is outside the table's `0x1000xxxx` range (GIC distributor space per T-184); no compressed region | **PASS** |
| **T200-C18** | Verdict: **`PASS-no-writers`**; F71 premise is a per-device hardware fact, corroborated (conditionally) by the loader gate | **PASS** |

---

## 9. Reproduction

```sh
python3 scripts/disassembly/t200_upd_three_window_census.py            # 137 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t200_upd_three_window_census.py --tables   # raw candidates + walk hits
python3 scripts/disassembly/t200_upd_three_window_census.py --json     # machine-readable summary
```

The script verifies the slice size and SHA-256 (twice) before decoding, re-reads every cited
word, recomputes every branch target (and cross-checks `xhalf.branch_target`), runs the
two-direction census and writes nothing. Two consecutive runs are byte-identical; script SHA-256
`3f7b88d1e603b27acfcc6e93fbb7d2ad32a21aecd1ba003f3298858b157d5eb6`.

Observed bytes (file offsets, `xxd -g4`):

```
0x00200  0102a0e3 012a80e3 4135a0e3 013a83e3   mov r0,#0x10000000 / orr / mov r3,#0x10400000 / orr
0x00210  181dd3e5 400011e3 0500001a 0413d2e5   ldrb [r3,#0xd18] / tst #0x40 / bne / ldrb [r2,#0x304]
0x00220  000051e3 0200001a 0410a0e3 a013c0e5   cmp #0 / bne / mov r1,#4 / strb [r0,#0x3a0]
0x00230  fcffffea 012a80e3 881808e3 881848e3   b self / orr / movw #0x8888 / movt #0x8888
0x00240  001382e5 1eff2fe1                     str r1,[r2,#0x300] / bx lr
0x003c0  b00f10ee 030010e3 0000001a 0d0000ea   mrc MPIDR / tst #3 / bne / b 0x40000408
0x00408  150f07ee 4ff07ff5 6ff07ff5 0102a0e3   ICIALLU / dsb / isb / mov r0,#0x10000000
0x00418  002080e3 0110a0e3 a013c2e5 0010e0e3   orr / mov r1,#1 / strb [r2,#0x3a0] / mvn
0x00428  601082e5 010000eb 0000a0e3            str r1,[r2,#0x60] / bl / mov r0,#0
0x124b0  010154e3 0100001a 18309fe5 33ff2fe1   cmp r4,#0x40000000 / bne / ldr r3,=0x40000200 / blx r3
0x124c0  34ff2fe1 feffffea                     blx r4 / b self
0x124d8  00020040                               pool: 0x40000200
```

---

## 10. Single best next experiment

**Offline, none that changes this verdict.** The held UPD slice has been censused exhaustively
for these windows, and no compressed/unparsed region exists inside it. The only offline work
that could still change a grade is a **lawful image of the pre-UPD Boot ROM** (or of the
NAND-loaded stages the updater's `boot <file>` command starts): run this same script with the
slice swapped. Nothing in the supplied container provides one.

**Runtime, decisive but owner-gated:** a read-only read of `0x10401D18`, `0x10001304`,
`0x100003A2` on a booted unit, once at the shell and once across a power cycle, would settle the
*values* (not the class). It is a hardware step and is **not** authorised under the current
offline-only permission; it is named as the decisive check, not recommended as the next action.

**Do not** re-run the APP census; T-184/T-188 cover it.

---

## 11. Handoff

* **Result and grade:** **`PASS-no-writers`.** Zero stores of any width to `0x10401D18`,
  `0x10001304` and `0x100003A2` in the UPD; one byte read each (`0x40000210`, `0x4000021C`,
  `0x40073EBC`). The context byte `0x100003A0` has nine byte stores (`4`/`1` gate status plus
  seven RMW bit updates) and six byte reads. B24's source is a per-device hardware/strap-level
  (or pre-UPD) fact.
* **New evidence:** the UPD's own B24 gate at `0x40000200` (escape byte `0x10001304`, not
  `0x3A2`); its trampoline edge `0x400124B8` (`pool 0x400124D8 = 0x40000200`, single consumer,
  unreferenced entry `0x400123E0`); the reset-handler pass write `0x3A0 := 1`; the `0x3A0` RMW
  helpers; the `0x10005000` mirror block explaining the `0x304` family; the block-table placement
  (`CPU` block) and the absence of any compressed region.
* **Remaining uncertainty:** whether the pre-UPD Boot ROM (or a DMA master, or a NAND-loaded
  stage) writes B24; whether the stub executes on a device; all runtime values.
* **Reproducible artifacts:** `scripts/disassembly/t200_upd_three_window_census.py` (137 checks),
  this report. Commit URL in the task handoff message.
* **Failures/corrections (mine, fixed before handoff):** (i) my first draft used a single
  linear Capstone sweep, which desynchronises at data islands and decoded only 1,104 words — the
  census now decodes every aligned word independently (T-182's convention); (ii) the first
  extra-load/store decoder treated `STRD` as `SH=10`, but `STRD` is `SH=11` (bits 7:4 `1111`),
  and scaled the offset by 4 — corrected with a control (`strh r2,[r1,#2]`,
  `ldrd r2,r3,[r4,#0x30]`); (iii) a post-indexed SDT's immediate is a write-back, not part of the
  address — the mask census now handles `P=0`; (iv) a conditional-branch normalisation initially
  turned `bne` into unconditional `b` and cut off the stub's fall-through — control flow now uses
  the raw mnemonic, while `moveq`-style seeds are condition-normalised; (v) an early local-base
  resolver passed the raw 4-bit `Rn` field where Capstone expects a register enum, hiding one
  expected hit — fixed and re-asserted. Recorded so the validator does not re-derive them as
  discrepancies.
* **Nothing is promoted**; promotion remains with the lead after independent validation.

**Validator focus.** (1) Re-derive the stub words `0x40000200–0x40000244` and confirm the escape
is `0x10001304` (not `0x3A2`). (2) Re-derive the trampoline edge and the zero-reference census
for `0x400123E0`. (3) Re-run the writer census for the three windows with an independent method,
including register-offset stores and stores through argument registers; check the `0x10005000`
alternative for the `0x304` family. (4) Confirm the raw `0xD18`/`0x304`/`0x3A2` access counts.
(5) Check that the walk's conditional splitting and `bl`-argument propagation do not change the
verdict, and confirm the `0x3A0` store/read sets.
