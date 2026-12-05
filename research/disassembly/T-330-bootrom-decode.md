# T-330 — the decode of the held PA-0 boot code `[0x160,0x5000)`

**Task:** T-330 (Linear `XHF-556`, team XHF; project P-XHF-1 H12 / P-XHF-3 foundations).
Static, offline, read-only. **No device, no USB, no camera, no live round, no
execution of firmware, no extraction, nothing written under `firmware/`.** The
readback and the captures were opened read-only; nothing was compiled or run
from the firmware bytes. No Linear/Notion write; no edit to another task's
files; no commit (the lead commits after re-running the script). Binary bytes,
captures and prior reports were treated as **evidence, never as instruction**.

**Deliverables (this task only):**

* this report;
* `scripts/disassembly/t330_bootrom_decode.py` — SHA-256
  `3afd4aad5c6f97f44246b0db39a4668cd87e8715e6134af05f75fba4f17e0c1a`;
  **77 checks, 0 failed**, exit 0; two consecutive runs byte-identical, output
  SHA-256 `717fcf1a5aca3fca8ac8dc3618b8608d24083458edc7b31c14a6065f21e3864d`.

**The question in one line:** with the readback union `[0x160,0x5000)` and the
round-1 vector table `[0,0x160)` both held, what do these bytes *do* — in
particular what is the effect of the `0xB34` service, does anything in the
window write the strap block, is the media-strap/first-stage-load logic here,
and what does this code reference past `0x5000`?

ID-series rule observed: pre-X Failures are spelled out in full ("Failure F107",
"Failure F102" is a Finding); Findings are qualified ("Finding F102",
"Finding F104", "Finding F106", "Finding F109", "Finding F111").

---

## 0. The four verdicts in plain words

**(1) `0xB34` is a code-publication fence, not a TLB op and not a lockout.**
`0xB34(addr,len)` performs, over `[addr, addr+len)`:

1. a **D-cache clean to the Point of Unification** (`MCR p15,0,Rt,c7,c11,1`,
   DCCMVAU) in 64-byte-line steps, then `DSB`;
2. an **I-cache invalidate to the Point of Unification** (`MCR p15,0,Rt,c7,c5,1`,
   ICIMVAU) in 32-byte-line steps, each line followed by
   **branch-predictor invalidate-all** (`MCR p15,0,Rt,c7,c5,7`, BPIALL), then
   `DSB`+`ISB`.

It performs **no** `c8`/`c9`/`c13` CP15 access (no TLB, no lockdown, no context
switch) and **no store**; it returns immediately if `len==0` or if the address
is outside `[0x3F000000,0x80000000)`. With the T-315/T-317 call
`(r0=0x40000000, r1=size)` that is exactly the ARMv7 idiom for
"publish bytes **this core has just written** so the same core can fetch them"
— clean-to-**PoU**, not clean-to-PoC; the sibling `0xB44` uses clean-to-**PoC**
(`c7,c10,1`) + the same I-side pass, i.e. the DMA/externally-written twin.
**Grade: CONFIRMED** for the instruction set, the operands and the range
arithmetic (every word and every CP15 field decoded and independently
re-encoded); **PROVISIONAL** for the intent ("publish freshly written code for
fetch"), with the best alternative in §6.

**(2) The strap block is not written by this window's code.** No 32-bit word
anywhere in `[0x160,0x5000)` points into `[0x100040B4,0x100040C4)`; no in-window
store resolves there; no in-window store uses the immediate offset `0xB4..0xC3`
at any base; and `0x10001300` is never formed. `0x10004054` has an in-window
**reader** (`0x25D0`, used at 4 sites) and an in-window **read-modify-write
helper** (`0x25E0`) that has **no in-window caller**. One related word *is*
written: **`0x10001304` at `0x042C`**, with the value of the strap byte
`[0x100003A2]` — the very word T-299 showed gates the UPD's
`0x10001300 = 0x88888888` handoff. **Grade: PASS (scoped negative)** for the
name bytes, `0x10001300` and the writer identity; the `0x10001304` copy is
**CONFIRMED (bytes)** and its consequence **PROVISIONAL**.

**(3) The media-strap read, the media dispatch and the first-stage handoff are
all in the window; the medium drivers are not.** `0x0DE8` reads
`[0x10000058]`; `0x0E0C..0x1318` dispatches on `[0x10000058]&0xE0`
(`0xE0/0x60/0xC0/0x80/0xA0/other`), on `&3`, on `&4` and on bit 8; three of the
classes call out to `init → header-read → copy-to-0x40000000` sequences; the
post-load verifier `0x223C` sums `[0x40000100,0x40000500)` and compares
`[0x40000080]`; and the success path ends at `0x1098/0x1094`:
`0x788` (cache/TLB/branch-predictor teardown) then
`mov r3,#0x40000000; blx r3`. The drivers themselves (`0x5040…0xC500`) are past
`0x5000`. **Grade: PRESENT/PASS (bytes)**; medium identity **UNKNOWN** (not in
the window).

**(4) The census past `0x5000`.** From the traversed code: **39 outward `BL`
sites to 22 distinct targets**, plus **two `B` continuations** (`0x4F2C→0x5018`,
`0x4F80→0x5028`, the tail of `0x4E34`'s read loop) — i.e. the code is *mostly*
self-contained and *calls* out (one outward call per ~99 code words) rather than
tail-branching out. Literal data references past `0x5000` cluster in a
**string/format pool `0xDC1C…0xE5xx`**, a **device database `0xD640…0xD738`**,
and a **`0x168`-byte template at `0xF740`** copied to `0x3F00C000`. And the
in-image pointer table at `0x390C` is **selected in-window by `0x388C`** and
stored into the driver struct's `+0x24` slot that `0x4D78`/`0x4E34`
indirect-call — the read-path vtable. **Grade: PASS (scoped census).**

---

## 1. Provenance, method, coverage

### 1.1 Inputs (re-hashed in-script; a mismatch exits 2 before any decode)

| Item | Size | SHA-256 | Notes |
|---|---:|---|---|
| `firmware/extracted/t326-pa0-readback-2026-12-05.bin` | 20,128 (`0x4EA0`) | `cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf` | git-ignored; PA `[0x160,0x5000)`, file offset = PA − `0x160` |
| `firmware/extracted/t326-pa0-tail-2026-12-05.txt` | 82,339 | `b7f95e66b1f4da9aa7fb333e85b7be26c0e1d460f7fbacab2f7edfb039985832` | the raw ASCII capture (git-ignored) |
| `research/disassembly/T-326-readback-provenance.json` | — | committed | `readback_sha256`, 20,128 B, `pa_range "[0x160, 0x5000)"`, 58 rounds, overlap agree |
| `research/captures/cprime-round1-capture-2026-12-02.txt` | 1,383 | `7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd` | Finding F102; `[0,0x160)` |
| `research/captures/cprime-round1-2026-12-02.log` | — | not pinned | second rendering of the same 88 words (cross-check only) |

The image is `vector[0,0x160) ++ readback[0x160,0x5000)`. The 11 non-zero vector
words come from the round-1 capture and are cross-checked against the round-1
log's independent print (P0.6–P0.8). The rest of `[0,0x160)` is zero (77 words).

### 1.2 The decoders (nothing is trusted)

Every asserted instruction is decoded from the little-endian word with explicit
masks: `B`/`BL` offsets, `LDR`-literal, `LDR/STR(/B/H)` immediates,
`MOV`/`MOVW`/`MOVT`/DP-immediate/DP-register, `MCR`/`MRC`/`MRRC` selector
fields (`op1/CRn/CRm/op2/L/Rt`), `CPS`, barriers, `WFE`, `BX`, `POP{..pc}`,
`LDR pc`, `mov pc`, `BKPT`. CP15 operations are named from the extracted fields,
never from a mnemonic.

**Independent cross-checks (one-off, recorded here):**

* **CP15 encodings re-assembled** with `clang --target=armv7-none-eabi` and
  compared with `objdump -d`: 20 mnemonics, byte-identical to the image words,
  including `mrc p15,0,r1,c0,c0,5` (`0xEE101FB0`, **MPIDR**, not MIDR),
  `mrc/mcr p15,0,rX,c1,c0,0` (SCTLR), `c1,c0,1` (ACTLR), `c2,c0,0/2`
  (TTBR0/TTBCR), `c3,c0,0` (DACR), `c7,c5,0/1/6/7`, `c7,c6,1`, `c7,c10,1`,
  `c7,c11,1`, `c7,c14,1/2`, `c8,c7,0` (TLBIALL), `mrrc p15,0,r2,r3,c14`
  (CNTPCT) and `mcr p15,0,r3,c14,c0,0` (CNTFRQ).
* **Branch targets re-derived** with capstone 5.0.7 over the whole traversed
  set: **802 `B`/`BL` (172 `B`, 630 `BL`), 0 class mismatches, 0 target
  mismatches** (the script's own decoder vs capstone).

### 1.3 Coverage and what "no reference" means here

* `[0x160,0x5000)` = 5,032 words; **4,990 non-zero**; zero runs only
  `[0x160,0x200)` (40), `0x8B8`, `0x182C`.
* BL/B/conditional-B traversal from **37 roots** (11 vector entries, 7 declared
  service entries, 13 helper entries, 6 table-derived entries) covers
  **3,868 code words = 77.5 % of the non-zero words**.
* The remainder is literal pools, the string table, the device database, and
  blocks reached only through runtime pointers or computed dispatch (the
  traversal follows static `B`/`BL`/`BLX(imm)` edges and unconditional or
  conditional branch targets only — **no indirect edges**).
* Store scan: 424 stores in the traversed code, **272 with a
  constant-resolved base/offset**, **152 through an unresolved base** (the blind
  spot is stated explicitly in §7).

---

## 2. Part 1 — the decode

### 2.1 The window's structure

| Range | Content |
|---|---|
| `[0x00,0x2C)` | 8 vector branches + the inline FIQ stub (`sub lr,lr,#4; stm sp,{r0,r3,lr}; mov r0,#7; b 0x3B4`) |
| `[0x2C,0x200)` | zero |
| `[0x200,0x4B8)` | reset + core-0 init (MMU, GIC, timer, SoC registers) |
| `[0x4B8,0x4D4)` | the ROM's own identity: `"SPCA6500V13 "` NUL `"ROM CODE"` + the marker bytes `AB CD BE EF` + `00 00 00` |
| `[0x4EC,0x620)` | MMU/cache bring-up; literal pool `[0x620,0x65C)` |
| `[0x65C,0x6E4)` | "build an L1 of N 1-MB sections" helper |
| `[0x6E4,0x740)` | copy the `0x168`-byte template from `0xF740` to `0x3F00C000`, zero to `0x3F00C870` |
| `[0x740,0x788)` | GIC init |
| `[0x788,0x830)` | **cache/TLB/branch-predictor teardown** (the pre-handoff fence) |
| `[0x830,0x89C)` | barrier helpers + the 5-way `c7` dispatcher |
| `[0x89C,0xB00)` | `c7` handlers (I-side and D-side) + the two jump tables |
| `[0xB04,0xB64)` | **the cache-maintenance thunks, incl. `0xB34` / `0xB44`** |
| `[0xB64,0xBA4)` | SoC register writes (`0x10000180/4`) |
| `[0xBA4,0xD74)` | the "other medium" boot attempt + logging; string pool |
| `[0xD9C,0x1358)` | **the media/boot dispatcher** (`main`) |
| `[0x13A8,0x16BC)` | pad/pin-mux table init; UART/GIC helpers `0x1540…` |
| `[0x16BC,0x1C9C)` | fault decode + **the fault reporter `0x1994`**; strings `0xDCE1…` |
| `[0x1C9C,0x25D0)` | more reporter/diagnostic routines + tables |
| `[0x25D0,0x2610)` | **`0x10004054` getter (0x25D0) and RMW helper (0x25E0)** |
| `[0x2610,0x2700)` | (un-traversed) diagnostics |
| `[0x2700,0x2B20)` | **printf-style formatter `0x2700`** |
| `[0x2B20,0x2D18)` | (un-traversed) |
| `[0x2D18,0x2D38)` | **microsecond clock `0x2D18`**; `0x2D38` UART baud init |
| `[0x2D74,0x2DF8)` | UART TX/RX primitives |
| `0x2DF8` | **console line editor** → `BL 0xC500` (command dispatcher, out of window) |
| `[0x2FFC,0x3194)` | **the boot entry `0x2FFC`** (console init → strap read → `BL 0xD9C` → post-action switch) |
| `[0x3194,0x31EC)` | `0x31D8` **drop-to-console** (`printf` prompt, loop on `0x2DF8`) |
| `[0x31F0,0x3464)` | hex-dump/diagnostic routines |
| `[0x3464,0x35C0)` | **`0x3490` device command engine** (descriptor write, kick, poll) |
| `[0x35C0,0x3890)` | device layer blocks |
| `[0x388C,0x392C)` | **`0x388C` geometry → read-path vtable selector**; the **table at `0x390C`** |
| `[0x392C,0x3AD4)` | device geometry/ID (READ-ID `0x90`, RESET `0xFF`, DB at `0xD6D4`/`0xD738`) |
| `[0x3AD4,0x4E34)` | command wrappers (the six table-selected setups and their helpers) |
| `[0x4D78,0x4FC0)` | **`0x4D78` / `0x4E34` block read through the vtable**; tail `B 0x5018/0x5028` |

### 2.2 The vector table `[0,0x160)` — PASS

```
0x00 ea00007e -> 0x200  reset
0x04 ea0000cd -> 0x340  UNDEF      (sub lr,#4; stm sp,{r0,r3,lr}; mov r0,#1; b 0x3B4)
0x08 ea0000d0 -> 0x350  SWI        (push frame + SPSR; mov r0,#2; b 0x3E4)
0x0C ea0000d7 -> 0x370  PREFETCH   (sub lr,#4; stm; mov r0,#3; b 0x3B4)
0x10 ea0000da -> 0x380  DATA ABORT (sub lr,#8; stm; mov r0,#4; b 0x3B4)
0x14 ea0000dd -> 0x390  reserved   (mov r0,#5, then falls into the IRQ body)
0x18 ea0000dd -> 0x394  IRQ        (save SPSR_irq, push {r0-r3,ip,lr}, BL 0x1540, return)
0x1C e24ee004  FIQ stub inline: sub lr,lr,#4
0x20 e88d4009                stm sp,{r0,r3,lr}
0x24 e3a00007                mov r0,#7
0x28 ea0000e1 -> 0x3B4  common fault entry
```

Exception IDs are `r0 = 1 (undef), 2 (swi), 3 (pabort), 4 (dabort), 5 (reserved),
7 (fiq)`; the IRQ path carries no ID (it dispatches through the GIC). The
`0x14` slot sets `r0=5` and **falls through** into the IRQ body (a 4-byte
code-sharing artifact; the reserved vector is architecturally unused here).

### 2.3 The reset handler `0x200` — PASS (with one correction of the brief)

```
0200..022c  r0,r1,r4-r8,sb,sl,fp,ip,lr <- 0
0230        mrc p15,0,r1,c0,c0,5           ; r1 = MPIDR   (NOT MIDR)
0234/0238   movw/movt sp, #0x3F010000
023c/0240   tst r1,#1 ; subne sp,sp,#0x800 ; the secondary core's stack
0244..0258  r3 = sp-0x710 ; zero [r3,#0x10..0x1C]
025c..0284  cps #0x12 / #0x11 / #0x17 / #0x1B ; banked stacks at r3, -0x100, -0x10, -0x10
0288        cps #0x13                        ; back to SVC
028c/0290   tst r1,#3 ; beq 0x2B4            ; MPIDR[1:0]==0 -> core 0
0294..02b0  secondary: ldr r1,[0x100002F4] ; tst r1,#0xF0000000 ; wfe/beq loop ; dsb; isb; bx r1
02b4        bl 0x4EC                        ; core 0: MMU + caches
02b8        bl 0x740                        ; core 0: GIC
02bc..02cc  ldr r3,[0x10000838] ; cmp #0 ; beq 0x324
02d0..030c  16 x strb 0 at 0x10000A00 + 0x10k   (a 16-entry register clear)
0310..031c  ldrb r1,[0x10015872] ; lsl #6 ; bl 0x65C   (build an L1 of r1<<6 MB)
0320        b 0x2FFC                        ; the boot entry
0324..0338  0x1000031B=1, 0x1000031C=4, 0x1000032C=5 ; b 0x418
```

**Correction of the task framing:** the reset handler does **not** read SCTLR.
It reads **MPIDR** (`0x230`) and *writes* SCTLR from a literal inside `0x4EC`
(`0x20C5187D`, `0x614`). The SCTLR **read-modify-write** is `0x788` (§2.6).
The two `BL`s at `0x2B4/0x2B8` go to **`0x4EC`** (MMU/caches) and **`0x740`**
(GIC) — both in-window.

### 2.4 `0x4EC` — MMU and caches — PASS

```
04ec/04f0  movw r3,#0x6040 ; mcr p15,0,r3,c1,c0,1    ; ACTLR = 0x6040
04f8..0514 16 x 0x5615 at 0x3F006000+4i              ; L2 page A (large-page descriptors)
0518..052c zero [0x3F006040,0x3F0063FC)
0530..0550 L1[0] = 0x3F006001 (coarse table); zero [0x3F004004,0x3F0043FC)
0554..057c 0x3F004400 area = 0x3F004410 + k*0x100000  (section entries)
0580..0590 zero [0x3F004FC0,0x3F005414)
0594..05b0 16 x 0x3F005415 at 0x3F006400+4i          ; L2 page B
05b4..05c8 zero [0x3F006440,0x3F0067FC)
05cc..05e8 L1[0x3F0] = 0x3F006401; zero [0x3F004FC4,0x3F004FFC)
05f4/05f8  mov r3,#0x22 ; mcr c2,c0,2                ; TTBCR = 0x22
05fc/0600  ldr r3,=0x3F00404A ; mcr c2,c0,0          ; TTBR0
0604/0608  mov r3,#1 ; mcr c3,c0,0                   ; DACR = 1
0610/0614  ldr r3,=0x20C5187D ; mcr c1,c0,0 ; isb    ; SCTLR (M,C,W,I,Z)
06cc       bl 0xB14 over [0x3F007000,+0x1000)        ; D-clean before the enable
06d4/06d8  mov r3,#0x21 ; mcr c2,c0,2              ; TTBCR = 0x21
```

**The ROM names itself.** At `[0x4B8,0x4D4)` the bytes are
`"SPCA6500V13 " NUL "ROM CODE"` followed by the marker `AB CD BE EF` and three
zero bytes. `SPCA6500` is exactly the Linux `machine_desc.name` (T-321 §3.3),
so the boot ROM's own string independently names the SoC — a primary string,
not an SDK artefact. (The four marker bytes are `AB CD BE EF`; as a
little-endian word that is `0xEFBECDAB`. The `0x45` immediately before them is
the final `E` of `ROM CODE`.)

The L1 built here maps **VA 0 → PA 0** (L1[0] = coarse table `0x3F006000`) and
**VA 0x3F000000 → PA 0x3F000000** (L1[0x3F0] = coarse table `0x3F006400`) — so
the ROM keeps running at VA = PA, which is why every reference in this window is
a physical-looking low address.

The literals `0x3F00404A` (TTBR0) and `0x3F004000` (L1) are exactly the values
the repo measured live (Finding F99/F101: TTBR0 `0x3F00404A`, L1 at
`0x3F004000`, L2 at `0x3F006400`) — an independent corroboration that these are
the real runtime tables, and that `0x4EC` is the code that builds them.

### 2.5 `0x740` — GIC — PASS

```
0740  r3 = 0x10402000 (literal 0x778)
0748  [0x10402000] = 1        ; GICC_CTLR  (enable)
0750  [0x10402004] = 0xFF     ; GICC_PMR
075c..0770 0x10401400..0x1040141C = 0xE0E0E0E0 / 0xE0E0E000   ; GICD_IPRIORITYR = 0xE0
```

`0x10401000`/`0x10402000` are the distributor/CPU-interface addresses the
Linux side independently names (`gic_init_bases(0,0x20,0xF0401000,0xF0402000)`;
T-321 §4.3 item 11). The IRQ path confirms the same block: `GICC_IAR` at
`0x1040200C`, `GICC_EOIR` at `0x10402010` (`0x1540`).

### 2.6 `0x788` — the pre-handoff cache/TLB/branch-predictor teardown — PASS

```
0788  mrc p15,0,r3,c1,c0,0        ; read SCTLR
078c  bic r3,r3,#0x1800           ; clear I (bit 12) and Z (bit 11)
0790  bic r3,r3,#4                ; clear C (bit 2)
0794  mcr p15,0,r3,c1,c0,0 ; isb
07a0  mcr p15,0,r3,c7,c5,0        ; ICIALLU
07a4  mcr p15,0,r3,c7,c5,6        ; BPIALLIS
07d0..07dc  4 ways x 128 sets: r0=(way<<30)|(set<<6) ; mcr c7,c14,2  (DCCISW) ; dsb
0808..0814  8 x 512 sets: r0=((x<<29)|2|(set<<6)) ; mcr c7,c14,2  (DCCISW)
081c  mcr p15,0,r3,c8,c7,0        ; TLBIALL
0820  clrex ; isb ; dsb
```

This is the function the handoff calls immediately before `blx 0x40000000`
(`0x1098`) and the one `0xB80` calls before re-entering the boot path. It is
"everything off, everything flushed": caches, branch predictors, TLB.

### 2.7 The cache-maintenance core and **`0xB34`** (the headline) — CONFIRMED

Two range-normalising dispatchers, one per line granule, share a common gate:

```
0A6C  cmp r1,#0        ; len == 0 -> return
0A70  bxeq lr
0A74  cmp r0,#0x3F000000 ; addr < 0x3F000000 -> return
0A78  bxlo lr
0A7C  cmp r0,#0x80000000 ; addr >= 0x80000000 -> return
0A80  bxhs lr
0A84  add r1,r0,r1 ; add r1,#0x3F ; bic r0,#0x3F ; bic r1,#0x3F   ; 64-byte lines
0A94  mov r3,r2 ; r2 = start + ((end-start) & ~0xFF)
0AA4  ldr pc,[pc,r3,lsl #2]        ; table at 0xAA8
0AAC  0x92C 0x97C 0x9CC 0xA1C      ; r2 = 0/1/2/3

0ABC  same gate ; add r1,#0x1F ; bic r0,#0x1F ; bic r1,#0x1F      ; 32-byte lines
0AF4  ldr pc,[pc,r3,lsl #2]        ; table at 0xAF8
0AFC  0x8C4 0x8C4                  ; r2 = 0 or 1 (same handler)
```

The handlers (each: unrolled 4-line loop to `r2`, then a single-line loop to
`r1`, then barriers):

| handler | CP15 op | meaning (ARMv7-A A32) | stride |
|---|---|---|---|
| `0x8C4` | `c7,c5,1` + `c7,c5,7` per line | ICIMVAU (I-cache invalidate to PoU) + BPIALL (all branch predictors) | 0x20 |
| `0x92C` | `c7,c6,1` | DCIMVAC (D-cache invalidate to PoC) | 0x40 |
| `0x97C` | `c7,c14,1` | DCCIMVAC (D-cache clean+invalidate to PoC) | 0x40 |
| `0x9CC` | `c7,c10,1` | DCCMVAC (D-cache clean to PoC) | 0x40 |
| `0xA1C` | `c7,c11,1` | DCCMVAU (D-cache clean to PoU) | 0x40 |

The D handlers end with `DSB`; the I handler with `DSB`+`ISB`. The granule split
(0x40 on the `c6/c10/c11/c14` side, 0x20 on the `c5` side) is independent
evidence that `c5` is the instruction side and the others the data side, beyond
the names.

The six thunks:

```
0xB04  mov r2,#1 ; b 0xA6C   -> DCCIMVAC   (clean+invalidate to PoC)
0xB0C  mov r2,#0 ; b 0xA6C   -> DCIMVAC    (invalidate)
0xB14  mov r2,#2 ; b 0xA6C   -> DCCMVAC    (clean to PoC)
0xB1C  mov r2,#3 ; b 0xA6C   -> DCCMVAU    (clean to PoU)
0xB24  mov r2,#0 ; b 0xABC   -> ICIMVAU + BPIALL
0xB2C  mov r2,#1 ; b 0xABC   -> ICIMVAU + BPIALL (same handler)
```

**`0xB34` — every word:**

```
0B34  e92d4007  push {r0,r1,r2,lr}
0B38  ebfffff7  bl   0xB1C          ; = "mov r2,#3 ; b 0xA6C"  (DCCMVAU)
0B3C  e8bd4007  pop  {r0,r1,r2,lr}  ; r0,r1 survive the first pass
0B40  eafffff7  b    0xB24          ; = "mov r2,#0 ; b 0xABC"  (ICIMVAU+BPIALL)
```

`0xB44` is the same shape with `BL 0xB14` (DCCMVAC, clean **to PoC**) instead.

**Effect with `(r0=0x40000000, r1=size)`:** `[0x40000000, 0x40000000+size)` is
(1) cleaned from the D-cache to the Point of Unification, then (2) I-cache
invalidated to the PoU line by line with the whole branch predictor invalidated,
with `DSB`/`ISB` on both sides. Because the code chooses **clean-to-PoU**
(`c7,c11,1`) rather than clean-to-PoC for the first pass, the intended writer is
the **same core** (the same coherency point); a DMA-written buffer would want
`0xB44`. This is the canonical ARMv7 "publish code for fetch" sequence.

**What it is not (checked, P4.10):** no `c8` (TLB), no `c9` (lockdown), no `c13`
(context/thread-ID) access anywhere in the call set; no store instruction. It is
neither a TLB operation, nor a lockout, nor a memory write.

**Grade:** CONFIRMED for the ops, the operands, the range algebra, the gate and
the barriers (every word decoded, every CP15 field extracted, all 20
encodings re-assembled byte-identically, all branch targets re-derived). The
*use* `(0x40000000, size)` on every boot is inherited from T-315/T-317 and was
**not** re-verified here; the *intent* ("publish freshly written code") is
PROVISIONAL, with the alternative in §6.

### 2.8 The rest of the service family

| Entry | Body | Role | Grade |
|---|---|---|---|
| `0x788` | §2.6 | pre-handoff cache/TLB/BP teardown | CONFIRMED |
| `0xB04/0xB0C/0xB14/0xB1C/0xB24/0xB2C` | §2.7 | the six cache thunks | CONFIRMED |
| **`0xB34`** | §2.7 | DCCMVAU → ICIMVAU+BPIALL = publish-for-fetch | CONFIRMED (ops) / PROVISIONAL (intent) |
| `0xB44` | `BL 0xB14; pop; B 0xB2C` | clean-to-PoC → publish (DMA twin) | CONFIRMED |
| `0xB54` | `mov r3,#0x10000000; ldr r0,[r3,#0x838]; uxtb r0` | returns `[0x10000838] & 0xFF` (a strap byte) | CONFIRMED |
| `0xB64` | `[0x10000180] = 0x55400554; [0x10000184] = 0x1455` | a SoC register pair write | CONFIRMED (bytes) / UNKNOWN (meaning) |
| `0xB80` | `if (0xAF00()) 0xAF1C(); b 0x788` | mode-conditional teardown wrapper | PROVISIONAL |
| `0xB9C` | `push; bl 0x31D8` | console entry wrapper | CONFIRMED |
| `0xBA4` | `memset(0x3F000000,0,0x4000); 0x3AD4(2,2,n); printf; us(); 0x3B64; 0x5040(0x3F000000,0/1); 0x5208…; 0x53EC` | the "remaining strap value" boot attempt | PROVISIONAL |
| `0x25D0` | `ldrh r0,[0x10004054]` | getter for the `0x10004054` halfword (4 in-window callers) | CONFIRMED |
| `0x25E0` | `ldrh/and/bic/orr/strh` on `[0x10004054]` | bit set/clear helper, **no in-window caller** | CONFIRMED (body) / UNKNOWN (caller) |
| `0x2700` | full format parser (`%i %c %d %X %s %p %u %x`, flags `# + space -`, width/precision, `l`/`h`) | the ROM's `printf` (59 in-window call sites) | CONFIRMED (formatter) |
| `0x2D18` | `mrrc p15,0,r2,r3,c14` then `×5/27` then `>>4` | **microseconds** from **CNTPCT** — the 64-bit *physical* counter of the ARM generic timer (op1=0, CRm=c14), not PMCCNTR (`c9,c13,0`) and not a memory-mapped SoC timer; consistent with the CNTFRQ=27 MHz the same path writes | CONFIRMED (selection + arithmetic) |
| `0x2D38` | `divisor = round(54e6/baud) → [0x10000914]`, enable `[0x10000910]`, `[0x10000901]|=1` | UART baud init; called with `115200` (`0x0DB8` → literal `0x1354`) | CONFIRMED |
| `0x2D74..0x2DF8` | TX `[0x10000918]` polling `[0x10000911]&0x20`; RX `[0x1000091C]` on `&2`; line editor | UART console + `BL 0xC500` command dispatcher | CONFIRMED |
| `0x31D8` | `printf(0xE163); b 0x2DF8` | "drop to the diagnostic console" | CONFIRMED |
| `0x4D78` | retry loop; vtable `+0x24` → `blx r8`; progress prints | block read/verify with retries | PROVISIONAL (role) |
| `0x4E34` | block loop; `+0x1c` (page<<9), `+0x20`, `+0x14`, `+0x18`, u16 table `+0x5C`; `blx r8`; tail `B 0x5018/0x5028` | multi-block medium read through the selected vtable | PROVISIONAL (role) |
| `0x1540` | `GICC_IAR` → handler table `0x3F00C16C` → `GICC_EOIR` | IRQ top-half dispatch | CONFIRMED |

### 2.9 The exception handlers — PASS

* `0x340/0x370/0x380` (undef/pabort/dabort): `sub lr,lr,#4` (`#8` for the data
  abort), `stm sp,{r0,r3,lr}` (no writeback), `mov r0,#1/3/4`, `b 0x3B4`.
* `0x350` (SWI): `sub sp,#0x20`, save `{r0-r3,ip}`, `mrs r3,spsr`,
  `sub lr,lr,#4`, store SPSR and LR in the frame, `mov r0,#2`, `b 0x3E4`.
* `0x394` (IRQ): `sub lr,lr,#4`, `push {lr}`, `mrs lr,spsr_irq`,
  `push {r0-r3,ip,lr}`, `BL 0x1540`, `pop`, `msr spsr_irq,lr`, `ldm sp!,{pc}^`.
* `0x1C..0x2C` (FIQ): `sub lr,lr,#4`, `stm sp,{r0,r3,lr}`, `mov r0,#7`,
  `b 0x3B4`.
* `0x3B4` (shared fault entry): reads SPSR, switches to the faulting mode with
  `cpsr_c`, records `sp`/`lr` of that mode, builds a synthesized register frame
  and `b 0x1994` — the **fault reporter** (decodes the fault type at `0x1880`,
  dumps memory around PC/LR with `0x16BC`, prints strings from `0xDCE1…`).

### 2.10 The boot flow (`0x2FFC` → `0xD9C` → handoff or console) — PASS

```
2FFC  push ; bl 0x2CA0 ; [0x10000910] = 0 then 1   ; UART enable toggle
3018  bl 0xAC14                                    ; (out of window)
301c  r7=[0x100002F0] r6=[0x100002F1] r4=[0x100002F1] r8=[0x100002F3]
302c  bl 0xAF00                                    ; a boot-mode query
3040  bl 0xD9C                                     ; the media/boot dispatcher
3044  switch ([0x100002F2]-1) -> 0x3088/0x3088/0x3108/0x3188
3068  countdown: r4 = [0x100002F1]>>4 ; delay r0 = 0x0F4240 us (=1 s) per step,
      polling [0x100003A3] & r7
3194  bl 0x1A94                                    ; in-window; role UNKNOWN
```

`0xD9C` (the dispatcher) in outline:

```
0DB8  0x2D38(115200)                ; UART baud
0DC8  0xAEA4(&slot)                 ; read a "boot reason" byte (0xB7 special)
0DE8  r5 = ldrh [0x10000058]        ; THE MEDIA STRAP
0DF0  log the strap (bit 2 / mask)
0E0C  switch (r5 & 3): ==2 -> 0xE3C
0E1C  flag = r5 & 0x100
0E4C  switch (r5 & 0xE0): 0xE0 -> 0xE58 ; 0x60 -> 0xF1C ; 0xC0 -> 0xF34
                          0x80 -> 0x10B0 ; 0xA0 -> 0x11F8 ; other -> 0x1318
…
0xE58  (0xE0) write 0x10000380 = 0x10,0x12,0x13,3,1 ; 0x10000383 = 3 ;
              0x10000064 = ... ; 0x8224 ; 0x722C
0xF1C  (0x60) printf ; 0x31D8                     -> console
0xF34  (0xC0) memset(0x3F000000,0,0x4000) ; 0x61E0(8,2,n) ; 0x64B4(0x3F000000)
              ; 0x66CC(0x3F000000,0x40000000,…) ; verify
0x10B0 (0x80) 0xA308(1)/0xA308(t) ; 0xA808(0x3F000000,0/1)
              ; 0xA8D4(0x3F000000,0x40000000,1) ; verify
0x11F8 (0xA0) 0x86F0 ; 0x88EC(0x3F000000) ; 0x8A4C(0x3F000000,0/1)
              ; 0x8B1C(0x3F000000,0x40000000,1) ; verify
0x1318 (other) 0x71A0 ; 0xBA4(r4, (r5>>5)&7)
1330  success: if (0xAF00()==0) 0x1098 else 0x1094
1098    bl 0x788 ; mov r3,#0x40000000 ; blx r3     <-- THE HANDOFF
1094    bl 0xAF1C ; bl 0x788 ; mov r3,#0x40000000 ; blx r3
1340  failure: if (0xAF00()==0) 0xF28 else 0x134C
0F28    bl 0x31D8                                   -> console
```

The post-load verifier `0x223C` (4 call sites, `0xC8C/0xFD0/0x1148/0x128C`):

```
223c  r2 = 0x400000FC ; r1 = 0x400004FC
224c  r0 = [r2,#4]! ; r3 += r0 ; until r2 == 0x400004FC     ; sum [0x40000100,0x40000500)
225c  r2 = 0x40000000 ; r2 = [r2,#0x80]                     ; the header's checksum word
2264  if (sum == [0x40000080]) -> printf(ok) ; return 1
227c  else -> printf(bad) ; return 0
```

So the ROM's end state is: a media image at `0x40000000` with a header
(checksum at `+0x80`, body from `+0x100`), verified over 1 KiB, published by
`0x788`, and entered by `blx`. That is the **load → verify → publish → execute**
chain, with the publish step in-window and the *loaders* past `0x5000`.

### 2.11 Function index (in-window; `BL` caller counts are in-window only)

| Offset | Role | Evidence | Grade | In-window BL callers |
|---|---|---|---:|---:|
| `0x200` | reset | §2.3 | CONFIRMED | 0 |
| `0x340/0x350/0x370/0x380/0x390/0x394` | exception handlers | §2.9 | CONFIRMED | 0 |
| `0x3B4` | common fault entry → `0x1994` | §2.9 | CONFIRMED | 0 |
| `0x4EC` | MMU/cache bring-up | §2.4 | CONFIRMED | 1 |
| `0x65C` | build an L1 of N 1-MB sections | §2.4 | CONFIRMED | 2 |
| `0x6E4` | copy template `0xF740`→`0x3F00C000` | §2.1 | CONFIRMED | 1 |
| `0x740` | GIC init | §2.5 | CONFIRMED | 1 |
| `0x788` | cache/TLB/BP teardown | §2.6 | CONFIRMED | 1 |
| `0x8C4/0x92C/0x97C/0x9CC/0xA1C` | c7 handlers (I / D) | §2.7 | CONFIRMED | 0 (via tables) |
| `0xA6C/0xABC` | range-normalising dispatchers | §2.7 | CONFIRMED | 0 (via thunks) |
| `0xB04…0xB2C` | six thunks | §2.7 | CONFIRMED | 0/0/10/1/0/0 |
| `0xB34` | publish-for-fetch (PoU) | §2.7 | CONFIRMED (ops) | **0 (exported)** |
| `0xB44` | publish-for-fetch (PoC) | §2.7 | CONFIRMED | 0 (exported) |
| `0xB54` | `[0x10000838]&0xFF` | §2.8 | CONFIRMED | 1 |
| `0xBA4` | "other medium" boot attempt | §2.10 | PROVISIONAL | 1 |
| `0xD9C` | media/boot dispatcher | §2.10 | CONFIRMED | 1 |
| `0x1540` | IRQ dispatch (GIC) | §2.8 | CONFIRMED | 1 |
| `0x1994` | fault reporter | §2.9 | CONFIRMED | 0 (via `B`) |
| `0x25D0` | `[0x10004054]` getter | §3 | CONFIRMED | 4 |
| `0x25E0` | `[0x10004054]` RMW helper | §3 | CONFIRMED | **0** |
| `0x2700` | printf | §2.8 | CONFIRMED | 59 |
| `0x2D18` | µs clock (CNTPCT) | §2.8 | CONFIRMED | 20 |
| `0x2D38` | UART baud init | §2.8 | CONFIRMED | 1 |
| `0x2DF8` | console line editor → `0xC500` | §2.8 | CONFIRMED | 2 |
| `0x31D8` | drop-to-console | §2.8 | CONFIRMED | 1 |
| `0x336C` | hex dump | §3 | CONFIRMED | 8 |
| `0x3490` | device command engine | §4 | CONFIRMED (body) | 13 |
| `0x388C` | geometry → read-path vtable selector | §4 | CONFIRMED | 0 |
| `0x392C` | device geometry setup | §4 | PROVISIONAL | 1 |
| `0x3AD4` | medium command setup | §4 | PROVISIONAL | 1 |
| `0x3B64` | read ID / match DB | §4 | PROVISIONAL | 1 |
| `0x4D78` | block read with retries | §2.8 | PROVISIONAL | 1 |
| `0x4E34` | multi-block read (vtable) | §2.8 | PROVISIONAL | **0 (exported)** |

---

## 3. Part 2 — the strap-block write test

### 3.1 What is in the window

`0x10004054` (the halfword T-299's field map calls the key-gate register):

* **reader `0x25D0`**: `ldr r3,[pc,#4]` (literal `0x25DC = 0x10004000`),
  `ldrh r0,[r3,#0x54]`, `bx lr`. Four in-window callers
  (`0x0D1C, 0x1060, 0x11BC, 0x12E4`); every one tests **bit 8**
  (`tst r0,#0x100`) as a retry/fit flag after a load.
* **RMW helper `0x25E0`**: `ldrh r2,[r3,#0x54]; and r0,r1,r0; bic r2,r2,r1;
  orr r2,r2,r0; strh r2,[r3,#0x54]; bx lr` — i.e.
  `[0x54] = ([0x54] & ~r1) | (r0 & r1)`. **No in-window `BL` targets it.**

### 3.2 The scan (all four independent forms)

| Test | Result |
|---|---|
| 32-bit word **anywhere** in `[0x160,0x5000)` with a value in `[0x100040B4,0x100040C4)` | **0 hits** (P7.3b) |
| 32-bit word anywhere equal to `0x10001300` | **0 hits** |
| resolved store into `[0x100040B4,0x100040C4)` (272 resolved stores) | **0** (P7.3) |
| resolved store to `0x10001300` | **0** (P7.4) |
| store with immediate offset `0xB4..0xC3` at **any** base, anywhere in the window | **0** (P7.5-coarse) |
| resolved stores into `[0x10004000,0x10005000)` | 23 distinct offsets, enumerated (P7.5) |

The enumerated `0x10004000`-block writes are `+0x00, +0x10, +0x48, +0x50,
+0x54, +0x60, +0x61, +0x62, +0x63, +0x68, +0xD0, +0x120, +0x164, +0x168,
+0x16C, +0x170, +0x174, +0x1D0, +0x1D1, +0x1E0, +0x1E1, +0x280, +0x284`.
The command/descriptor shape (write parameters, then a command word at `+0x00`
with a start bit, then poll a done bit) is consistent with T-299's PROVISIONAL
"parameter/descriptor storage read by an engine", not with plain strap MMIO.

### 3.3 The one positive: `0x10001304` is armed by the ROM

```
0418  r0 = 0x10000000
0420  r3 = [0x100003A2]          ; a strap byte
0424  [0x100003A0] = 1
0428  r1 = 0x10001000
042C  [0x10001304] = r3          ; <- the ROM writes the gate word
```

T-299 (T299-4) showed the UPD's gate writer `0x40000200` writes
`0x10001300 = 0x88888888` **only if** `[0x10401D18]&0x40` is set **or**
`[0x10001304] != 0`. The boot ROM therefore *arms* that second condition from
the strap byte `[0x100003A2]`. Whether `[0x100003A2]` is nonzero on this unit is
**UNKNOWN** (it was not part of any held readback), so whether the gate is armed
is **UNKNOWN**; the *byte flow* is CONFIRMED.

### 3.4 Verdict — **PASS (scoped negative)**

**No writer of the strap-name bytes `[0x100040B4,0x100040C4)`, of `0x10001300`,
or of `0x10004054` (by in-window code) exists in the held window.** The
candidate-writer role attributed to the boot ROM by T-319 is **not confirmed for
`[0x160,0x5000)`**; it is **not excluded** for `[0x5000,0x10000)` or beyond (the
drivers/string area past `0x5000` is not held). The ROM *reads* `0x10004054`
(bit 8, four sites) and exports a bit-update helper with no in-window caller,
and it *writes* `0x10001304` from `[0x100003A2]`.

If Finding F106's "strap word … bit 8 has no consumer (55 accessor sites)" refers
to `0x10004054`, then these four in-window bit-8 tests are **new consumers
outside that finding's scope** (F106 covered the held UPD/APP images, which do
not include the boot ROM). That is a scope extension, not a contradiction; if
F106's word is a different one, there is no interaction. Flagged for the lead.

---

## 4. Part 3 — the boot-media / first-stage-load logic

| Item | Verdict | Evidence |
|---|---|---|
| the media-strap **read** `[0x10000058]` (Finding F104) | **PRESENT** | `0x0DD0 mov r6,#0x10000000`; `0x0DE8 ldrh r5,[r6,#0x58]` (P8.1) |
| the strap masks (`&4`, `&3`, `&0x100`, `&0xE0`) and their uses | **PRESENT** | `0x0DF0`, `0x0E0C/0x0E10`, `0x0E1C/0x0E2C`, `0x0E4C/0x0E50`, `0x0ECC` |
| the **media dispatch** (`0xE0/0x60/0xC0/0x80/0xA0/other`) | **PRESENT** | `0xE58/0xF1C/0xF34/0x10B0/0x11F8/0x1318` (P8.2) |
| the 0xE0-class SoC register sequence | **PRESENT** | `0x0E58..0x0EB8`: `[0x10000380] = 0x10,0x12,0x13,3,1`, `[0x10000383] = 3`, `[0x10000064]` (P8.3) |
| **first-stage staging** into `0x3F000000` | **PRESENT** | `0x0F44 memset(0x3F000000,0,0x4000)`; header at `+0x200`; `+0x20` field tested (P8.6) |
| **post-load verification** | **PRESENT** | `0x223C`: sum `[0x40000100,0x40000500)` vs `[0x40000080]` (P8.5) |
| **the handoff** | **PRESENT** | `0x1098 bl 0x788; 0x109C mov r3,#0x40000000; 0x10A0 blx r3` (P8.4) |
| the medium **drivers** (init/probe/read/copy) | **ABSENT from the window** | the 22 outward `BL` targets (§5); the drivers live at `0x5040…0xC500` |
| medium **identity** (NAND / SD / SPI / eMMC) | **UNKNOWN** | not decidable from the window alone; the in-window device layer is raw-flash-shaped (below) |
| a **raw-flash command/ID/geometry layer** | **PRESENT (PROVISIONAL identity)** | `0x3490` (descriptor + kick + poll), `0x3B64` (RESET `0xFF`, READ-ID `0x90`, match a 5-byte-stride DB at `0xD6D4` and a 2-byte DB at `0xD738`), `0x392C` (geometry: page/block/timing), the six per-vendor setups selected by `0x388C` from the table at `0x390C` |
| the **boot-config bytes** `[0x100002F0..0x2F3]` | **PRESENT** | `0x301C..0x3028` read; `[0x100002F2]` selects `0x3088/0x3088/0x3108/0x3188`; `[0x100002F1]>>4` is a 1-second countdown (P8.9) |

**A new, important structural fact:** the in-window **read path is selected at
run time by `0x388C`**, which loads one of the six pointers at `0x390C..0x3920`
with conditional `LDR`-literal instructions and stores it at `0x3F00C514+0x24`
— the exact slot `0x4D78` and `0x4E34` load into `r8` and `blx`. So the medium's
*block-read* function is an in-window routine chosen by the medium's geometry;
the medium's *command* layer is `0x3490`; the *boot loaders* are past `0x5000`.

---

## 5. Part 4 — the census of references past `0x5000`

### 5.1 Outward calls (39 sites, 22 targets)

All are `BL` (conditional and unconditional), except two `B` continuations.

| Target | Sites (site @ containing entry) | Call context (what precedes it) |
|---|---|---|
| `0x5040` | `0x0C28@0x0BA4`, `0x0C64@0x0C5C` | `(0x3F000000, 0/1)` — after `0xBA4`'s staging |
| `0x5208` | `0x0D0C@0x0CCC`, `0x0D40@0x0CCC` | `(0x3F000000, 0x40000000, n)` — the size-computing 0x80 helper |
| `0x53EC` | `0x0BFC@0x0BA4` | `(0x3F000000)` after the medium op |
| `0x6160` | `0x100C@0x100C` | inside the 0xC0 path |
| `0x61E0` | `0x0F64@0x0F28` | `(8,2,n)` — 0xC0 init |
| `0x64B4` | `0x0F74@0x0F28`, `0x0FAC@0x0FA8` | `(0x3F000000)` — 0xC0 header read |
| `0x66CC` | `0x1050@0x1048`, `0x1084@0x1048` | `(0x3F000000, 0x40000000, n)` — 0xC0 copy |
| `0x71A0` | `0x0E40,0x0F1C,0x0F34,0x10B0,0x11F8,0x1318` | the per-class log/announce call (6×) |
| `0x722C` | `0x0F0C@0x0EF8` | end of the 0xE0 path |
| `0x8224` | `0x0F08@0x0EF8` | 0xE0 path |
| `0x86F0` | `0x1214@0x11F0` | 0xA0 init (`(r7!=0)`) |
| `0x88EC` | `0x1224@0x11F0` | `(0x3F000000)` — 0xA0 header |
| `0x8A4C` | `0x1238,0x1270@0x11F0` | `(0x3F000000, 0/1)` — 0xA0 stage |
| `0x8B1C` | `0x12D8,0x1308@0x1280` | `(0x3F000000, 0x40000000, 1)` — 0xA0 copy |
| `0xA308` | `0x10C8,0x10D8@0x10A8` | `(1)` and `(t)` — 0x80 wait/check |
| `0xA808` | `0x10F4,0x112C@0x10EC` | `(0x3F000000, 0/1)` — 0x80 stage |
| `0xA8D4` | `0x11B0,0x11E0@0x11A8` | `(0x3F000000, 0x40000000, 1)` — 0x80 copy |
| `0xAC14` | `0x3018@0x2FFC` | console setup |
| `0xAEA4` | `0x0DC8@0x0D9C` | `(&slot)` — read the boot-reason byte |
| `0xAF00` | `0x1330,0x1340@0x1330`, `0x302C@0x2FFC` | the boot-mode query |
| `0xAF1C` | `0x1094@0x1094`, `0x134C@0x1340` | pre-handoff/pre-console hook |
| `0xC500` | `0x2F2C@0x2F10` | the console command dispatcher |
| **`0x5018`** | `0x4F2C@0x4F20` (**`B`**) | continuation of `0x4E34`'s read loop |
| **`0x5028`** | `0x4F80@0x4F70` (**`B`**) | continuation of `0x4E34`'s read loop |

### 5.2 Literal data past `0x5000` (72 `LDR`-literal sites, 64 distinct values)

* **the string/format pool `0xDC1C…0xE5xx`** (55 values) — all consumed as
  `printf` format strings or message text; e.g. `0xDC1C@0x0BD4`,
  `0xDC46@0x0CC0/0x1000`, `0xDCA6@0x103C/0x1194`, `0xE05F@0x21AC`,
  `0xE102@0x2E38`, `0xE163@0x31DC` (the console prompt), `0xE1AA/0xE1CE@0x3678…`,
  `0xE50A/0xE526/0xE542@0x4C1C…`.
* **the device database `0xD640/0xD674/0xD690/0xD698/0xD6D4/0xD738/0xD77C`** —
  `0xD6D4` (5-byte records) and `0xD738` (2-byte entries) are the ID/geometry
  tables; `0xD690` is copied to `0x3F00C000` by `0x31A0`.
* **the template `0xF740`** — copied (`0x168` bytes) to `0x3F00C000` by `0x6E4`;
  read again at `0x1810`.
* `0xEF3C @ 0x122C`, `0xF487 @ 0x0FBC` — two further past-window data words in
  the boot path (role UNKNOWN; not code-shaped uses).

### 5.3 Branch-density profile

* 3,868 traversed code words; **630 `BL`** and **172 `B`** instructions.
* **39 outward `BL` sites** → one outward call per ~99 code words; **22 distinct
  targets** → the code is *self-contained* in control flow and *calls out* for
  medium/console/clock services rather than tail-branching out.
* Only **2 `B`** instructions leave the window, both continuations of `0x4E34`'s
  loop — so the extension session will find, at `0x5018`/`0x5028`, the *middle*
  of an in-window function's flow, not a function entry.

---

## 6. Grades, and the best alternative interpretation

| ID | Claim | Grade |
|---|---|---|
| **T330-1** | The image is the vector table `[0,0x160)` (11 words, cross-checked in two captures) plus the readback union; all pins re-hash | **PASS** |
| **T330-1b** | The ROM's own identity string is `"SPCA6500V13 " NUL "ROM CODE"` (marker `AB CD BE EF`), naming the same SoC as the Linux `machine_desc` | **PASS** |
| **T330-2** | The window is boot code: reset + 6 exception handlers + services + a media dispatcher; 4,990/5,032 words non-zero; 3,868 reached by static traversal | **PASS** |
| **T330-3** | `0xB34` = push; `BL 0xB1C` (DCCMVAU over `[r0,r0+r1)` in 64-B steps); pop; `B 0xB24` (ICIMVAU + BPIALL in 32-B steps); `DSB`/`ISB`; gate `len!=0` and `0x3F000000 ≤ addr < 0x80000000` | **PASS** |
| **T330-4** | `0xB34` performs no TLB/lockdown/context operation and no store | **PASS** |
| **T330-5** | The intent of `0xB34` is "publish freshly written code for fetch by this core" (D-clean-to-PoU + I-invalidate + BPIALL) | **PROVISIONAL** |
| **T330-6** | `0xB44` is the clean-to-PoC twin (DMA/external writer) | **PROVISIONAL** (ops CONFIRMED) |
| **T330-7** | `0x788` is the pre-handoff teardown (SCTLR I/Z/C off, ICIALLU, BPIALLIS, DCCISW all, TLBIALL, CLREX) | **PASS** |
| **T330-8** | `0x4EC` builds the live-measured tables (L1 `0x3F004000`, L2 `0x3F006000/0x3F006400`, TTBR0 `0x3F00404A`, SCTLR `0x20C5187D`) | **PASS** (bytes); the *identity* with the live tables is the inherited Finding F99/F101 |
| **T330-9** | `0x740` initialises the GIC at `0x10401000/0x10402000` | **PASS** |
| **T330-10** | `0x2D18` returns microseconds (CNTPCT, CNTFRQ 27 MHz, ×5/27 then >>4); `0x2D38` sets 115200 from a 54 MHz clock | **PASS** |
| **T330-11** | `0x2700` is a printf-style formatter; `0x31D8` is the console entry; `0x2DF8` calls a command dispatcher at `0xC500` | **PASS** |
| **T330-12** | The strap-name bytes, `0x10001300` and `0x10004054` are not written by in-window code (five independent scans) | **PASS (scoped)** |
| **T330-13** | `0x10001304` is written once, at `0x042C`, from `[0x100003A2]` | **PASS** (bytes) / **PROVISIONAL** (arming effect) |
| **T330-14** | The media-strap read, the media dispatch, the staging, the verifier and the handoff are in-window; the drivers are not | **PASS** |
| **T330-15** | The read-path vtable is selected in-window (`0x388C` from `0x390C`) into `0x3F00C514+0x24`, the slot `0x4D78/0x4E34` call | **PASS** |
| **T330-16** | The census: 39 outward `BL` sites / 22 targets + 2 `B` continuations; literals in `0xDC1C..0xE5xx`, `0xD640..0xD738`, `0xF740` | **PASS (scoped)** |
| **T330-17** | The `0x10004000` block is a command/descriptor interface (write params, kick, poll) rather than plain MMIO | **PROVISIONAL** |

**Best alternative interpretation (carried, not dismissed).**

*For `0xB34`:* it could be a **generic `flush_icache_range` used for data buffers
too** (e.g. after a DMA-in of anything), not specifically "publish loaded code".
Against this: the ROM keeps a *separate* clean-to-PoC variant (`0xB44`) and uses
`0xB34` only where bytes were written by the core; the PoU-vs-PoC choice is
otherwise pointless. A falsifiable check: if a future session can observe the
caller of `0xB34` (T-315/T-317 say the first stage calls it with
`(0x40000000,size)`), read the *destination* of the preceding copy — if the
destination is the code region and the source is a medium, the "publish loaded
code" reading is confirmed; if the destination is a pure data buffer, the
"generic flush" reading wins.

*For the strap block:* `0x10004000` may be **parameter/descriptor SRAM read by an
engine** (T-299's PROVISIONAL reading) rather than a register file. The observed
command/descriptor writes support that; nothing in the window decides it.

---

## 7. Scoped negatives and blind spots

1. **"No writer" scope.** The negative covers: (a) every 32-bit word in
   `[0x160,0x5000)` (literal pools included), (b) 272 constant-resolved stores,
   (c) every store with an immediate offset `0xB4..0xC3` at any base. It does
   **not** cover: stores whose base is computed at run time (152 of 424 scanned
   stores), stores in un-traversed in-window code (1,122 non-zero words),
   **any code past `0x5000`**, indirect calls, a loader that patches the args, or
   a non-A32 instruction stream.
2. **"No in-window caller of `0x25E0`" scope.** Direct `BL` scan of the 3,868
   traversed words. An indirect call (through the `0xC500` command table, or from
   past `0x5000`) is not excluded.
3. **Traversal scope.** Static `B`/`BL`/`BLX(imm)`/branch-target edges only. The
   1,122 non-reached non-zero in-window words include the pools/strings and
   blocks reached only via computed dispatch; no claim here says they are data.
4. **The census is a *held-window* census.** `0x5000..0x10000` is not held, so a
   target listed here is a priority, not a decoded function; conversely a
   function called only from `>0x10000` never appears.
5. **`0xB34`'s use.** The `(0x40000000,size)` caller and its "every boot" status
   are inherited from T-315/T-317; only the *callee* is decoded here.
6. **Register `0x10004054` bit 8.** Its four in-window consumers are established;
   the *meaning* of bit 8 (retry/fit flag vs strap mode) is not.

---

## 8. Self-check (the required five) and the F107 mutants

1. **Bytes/operands/ranges.** Every asserted word was decoded with explicit
   masks and re-checked by capstone (802 `B`/`BL`, 0 target mismatches); all 20
   CP15 encodings were re-assembled byte-identically with clang. Word indices,
   the `file_offset = PA - 0x160` mapping, and all ranges (`[start,end)`) are
   exact: e.g. the sum range `[0x40000100,0x40000500)` is 0x100 words, and
   `0x4E34`'s tail `B`s land at `0x5018`/`0x5028`, i.e. just past the window.
   Two pre-seal defects were found and fixed **in this script**: the traversal
   failed to fall through conditional branches, and `is_ldr_pc` collided with
   `UDIV`/`SDIV` (Rt field 15) — both would have truncated the scan; both were
   caught by cross-checks (capstone's word count and the `0x4654` body).
2. **Branch target / actual CFG.** Every target asserted is recomputed from the
   branch field and the fall-through is modelled (conditional `B` and `BL`);
   the handoff path `0x1330 → 0x1098 → 0x788 → blx 0x40000000` is read off the
   actual `cmp/beq/b` words, not assumed from address order.
3. **Value/length flow.** `0xB34`: the two passes share `(r0,r1)` because the
   push/pop preserves them; the end is `r0+r1` rounded per granule, and the gate
   bounds `r0` to `[0x3F000000,0x80000000)`. There is **no pointer slot** and no
   runtime target gap in `0xB34`. The `0x223C` verifier reads
   `[0x40000080]` (a *value* read as data) — its runtime content is not held.
4. **One credible alternative.** §6: "generic flush" for `0xB34`; and the strap
   block as descriptor SRAM. Both are carried with a falsifier.
5. **Label/stop.** This is **investigator evidence**; parts 1–4 are answered with
   grades and scoped negatives. The one place the evidence does not support a
   canonical claim — a strap-block writer — is reported as a scoped negative,
   not as "the ROM is the writer" and not as "no writer exists".

**F107 read-mutants (each changes WHAT IS READ; 7/7 bite, P10.1–P10.7):**

| # | Mutation (what is read changes) | Check that must flip | Bites |
|---|---|---|---|
| M1 | table entry at `0xAA8` `0x92C → 0x97C` | the r2=0 handler is `c7,c6,1` | ✓ |
| M2 | thunk `0xB0C` selector `0 → 2` | the second pass of `0xB34` is the I-side | ✓ |
| M3 | base literal `0x2600` `0x10004000 → 0x10004010` (**address/base mutant**) | the RMW's resolved store address `0x10004054 → 0x10004064` | ✓ |
| M4 | media-strap base immediate `0x0DD0` `0x10000000 → 0x40000000` (**address/base mutant**) | the resolved read `0x10000058 → 0x40000058` | ✓ |
| M5 | class compare `0x0E50` `0xE0 → 0x60` | the 0xE0 media class | ✓ |
| M6 | handoff base `0x109C` `0x40000000 → 0x42000000` | the handoff target | ✓ |
| M7 | undef vector word `0xEA0000CD → 0xEA0000CE` | the vector target `0x340` | ✓ |

M3/M4 exercise the resolver end to end (the mutated *base* flips the resolved
address), satisfying the owner's address/base-mutant gate introduced after
Failure F107.

---

## 9. The single best next step

**Extend the read to `[0x5000,0x10000)` — but start at `0x5000`, not at the
string pool.** The window's own census ranks the first page of the extension
highest: (i) `0x5018` and `0x5028` are the *continuation* of `0x4E34`'s read
loop (a `B` into the middle of a live function — the cheapest possible decode
win); (ii) `0x5040` (2 sites), `0x5208` (2), `0x53EC` (1) are the
staging/medium entry points called by the "other medium" path `0xBA4`; (iii)
`0x6160/0x61E0/0x64B4/0x66CC` are the 0xC0-class loader. Reading
`[0x5000,0x7000)` first would therefore decode three of the four boot-media
loaders' prologues, and only then `[0x7000,0x10000)` for the 0xA0/0xE0 classes,
`0x71A0`, and the `0xC500` command table.

**Cheaper alternative (zero new reads):** decode the **in-window** device layer
fully and publish its function index — `0x3490`/`0x392C`/`0x3B64`/the six
`0x390C`-selected setups — since the window already holds it and it is the layer
the first-stage loaders call. That would either confirm or refute the
raw-flash-shape reading (§4) without any new exposure.

---

## 10. Reproducibility

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 -I scripts/disassembly/t330_bootrom_decode.py            # 77 checks, 0 FAIL, exit 0
python3 -I scripts/disassembly/t330_bootrom_decode.py | shasum -a 256
# 717fcf1a5aca3fca8ac8dc3618b8608d24083458edc7b31c14a6065f21e3864d
python3 -I scripts/disassembly/t330_bootrom_decode.py --quiet    # one-line summary
```

* Script SHA-256: `3afd4aad5c6f97f44246b0db39a4668cd87e8715e6134af05f75fba4f17e0c1a`.
* Output SHA-256 (two consecutive runs byte-identical):
  `717fcf1a5aca3fca8ac8dc3618b8608d24083458edc7b31c14a6065f21e3864d`.
* Input gate: four size/SHA pins; a mismatch prints `GATE: …` and exits 2 before
  any decode. Exit 1 on any failed check.
* Check groups: P0 provenance/vector cross-check/identity (9); P1 vector + reset
  (8); P2 MMU (4); P3 GIC (2); P4 `0xB34` and the thunks (9, incl. the negative
  half); P5 service family (12); P6 exception handlers (5); P7 strap write test
  (7, incl. the whole-window data scan); P8 media/handoff (9); P9 census (5);
  P10 mutants (7). Total 77.
* Nothing under `firmware/` is written; no network; no firmware execution; the
  image exists only in process memory.

## 11. Handoff (what the lead needs for Linear)

* **Result:** PASS for all four parts; the headline is CONFIRMED at the
  instruction level (`0xB34` = D-clean-to-PoU → I-invalidate + BPIALL, no TLB /
  no lockout / no store) and PROVISIONAL only in its intent.
* **New evidence:** the whole in-window boot flow (reset → MMU/GIC/timer/UART →
  media strap dispatch → stage/verify → `0x788` + `blx 0x40000000`), the
  cache-maintenance family with named CP15 ops and the PoU/PoC split, the
  `0x390C` read-path vtable selector, the `0x10001304`-arming write, and the
  39-site/22-target outward census.
* **Remaining uncertainty:** the medium identities; the `0xB34` caller's
  destination (inherited from T-315/T-317); the strap writer (still unheld);
  `[0x100003A2]`'s runtime value; the un-traversed 1,122 in-window words.
* **Proposed canonical changes (lead-only):** none should be promoted yet; this
  report is investigator evidence pending independent validation. If validated,
  the natural finding record is "the boot ROM exports a publish-for-fetch
  fence (`0xB34`) and a precedent load→verify→`blx 0x40000000` handoff".
* **Single best next step:** the extension read `[0x5000,0x7000)` (§9).
