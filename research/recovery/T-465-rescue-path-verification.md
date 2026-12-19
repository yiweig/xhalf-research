# T-465 — Deep offline verification of the `SPBoot>` rescue path (protocol, `j 0x40000200`, watchdog)

**Date:** 2026-12-18
**Scope:** offline, static, read-only, under the standing HOLD. No camera, no live round, no
build, no flash, no recovery attempt, no Linear writes. The HOLD stands; the recovery fork is
the owner's.
**Task:** T-465 — deep decode of claims 1–3 against the pinned bytes, extending T-464
(`research/recovery/T-464-rescue-verification.md` @ `1e9dd6a`) and the updated notes @
`d24bb6a` (`research/recovery/2026-12-17-spboot-uart-rescue-notes.md`).
**Verification script:** `scripts/disassembly/t465_rescue_path_verify.py`
— **619 PASS, 0 FAIL**, deterministic, hash-gated fail-closed; no input modified.

---

## 0. Verdicts

| Claim | Verdict | Summary |
|---|---|---|
| **1 — SPBoot UART0 protocol + exact syntax** | **PASS** (with caveats) | UART0 init/baud/putc/getc/prompt, 32-entry command table, named handlers, width table (`b=1,h=2,w=2,l=4`), base-0 parser, `0x` requirement and `r`/`w`/`j` parse paths confirmed. **`r` `<size>` is in BYTES** (`r l 0x40000b94 4` = one 4-byte word). **RX pull-up/down: no UART0 pull/pad configuration exists in the ROM** (`0x13A8` is GIC priority/target init + `cpsie if`, not pin-mux; console functions do not touch `0x10004048/4C`); RX idle state is not set by software. 8N1 framing remains not byte-programmed (115200 only; T-464 caveat stands). |
| **2 — end-to-end `j 0x40000200` rescue path** | **PASS (static mechanics/state) / INCONCLUSIVE (IRQ safety)** | Verifier failure path writes only the AD record `[0x40000AD0,0x40000AE0)` (plus stack); header `[0x3F000000,0x3F004000)`, driver context `[0x3F00C514,0x3F00C57C)`, table `0x40000B00`, expected word `0x40000B94`, trampoline `[0x40000200,0x40000230)` and APP body are intact relative to the loaded signed image (its V1 byte at `0x9A0` is part of the load). UPD handoff clears I (`MRS CPSR/AND #0x7F/MSR`); no CPSR/CP15 write on the APP trampoline/verifier/failure or PA-0 console path. Stack is the boot-task stack (`0x10000` argument) and APP main resets SP at `0x40000EC0` (`MPIDR c0,c0,5`); MMU section 0 maps PA-0 RO (`0x1D406`), SCTLR `0x20C5187D`. **No second checksum/verifier gate exists after `0x40000598`** (full tail walked; `0x6C4 b 0x724` skips `0x6C8..0x720`). **Corrections:** (a) `loadfw` does **not** cleanly reload APP + return to the prompt (see §3.4); (b) `0x3F00E000..0x3F00E700` is zeroed, not copied; (c) **IRQ safety is INCONCLUSIVE** — UPD reset sets `VBAR=0x40000000`, so under the first-stage UPD→APP path the active vectors are the **APP's** (`0x400018A0→0x40003CA0`/table `0x40E38790`), not the PA-0 `0x1540`/`0x3F00C16C` null table; UPD handoff GIC quiesce disables/clears IDs 0..223, but APP runtime state is uninitialized, so a taken IRQ is UNKNOWN. Stock-revert version gate re-confirmed. |
| **3 — watchdog / auto-power-off at `SPBoot>`** | **PASS (timer 3 off under first-stage model) with corrected reasoning; notes' specific claims FAIL as worded** | Reset clear is **conditional** on `[0x10000838]!=0` and clears **16** channel control bytes `0x10000A00..0x10000AF0` (`0x2D0..0x30C`), not 8/`0xA70`; the `0x6E4` template copy runs on the opposite (`[0x10000838]==0`) arm, so the two are mutually exclusive. `0x2CEC` is called only by `0xAF1C`; `0xAF1C` has **three** callers `{0xB90 (dead), 0x1094, 0x134C}`. `0x1094` is the media-success pre-handoff path; the ROM-loaded first-stage UPD `+0x200` stub returns (`0x40000244 bx lr`), so the notes' "jumps from inside +0x200 ⇒ 0x1094 unreached" argument is only valid if ROM loads APP directly. Independent of that: **UPD startup `0x4000125C → 0x4007A840` clears all 16 timer channel controls (including channel 3 `0x10000A30`) and writes 0xFFFF to `0x10000800` before the APP load**, so timer 3 is off at the prompt under the first-stage boot model. No PMIC/power-off/timer-start write on the reset→prompt path; **no software timeout/power-off found — the limit is the battery** (work promptly; reset defaults of the timer block if the conditional clear was skipped are unproven). |

**Script:** `.venv/bin/python3 -u scripts/disassembly/t465_rescue_path_verify.py --check`
→ `=== TOTALS: 619 PASS, 0 FAIL ===`, exit 0; two runs byte-identical.

---

## 1. Inputs (hash-gated fail-closed)

| Artifact | SHA-256 / provenance |
|---|---|
| Rescue notes @ `d24bb6a` (`research/recovery/2026-12-17-spboot-uart-rescue-notes.md`) | `0fe6721349751f2d27cb75460f92fa9a778f251fdc0cc1b7c410e65e61616cc0` |
| PA-0 page (`firmware/extracted/pa0-page-composed-2026-12-05.bin`) | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211`, 65,536 B |
| Stock APP slice (`main-app_0x8FE3D20-0x9E1C120.bin`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`, 0xE38400 B |
| UPD first-stage slice (`updater_0x000200-0x0A2C00.bin`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`, 0xA2A00 B |
| Signed C1 image (`build/images/t461-c1-lever-fix-signed.dat`) | `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f`; APP part `[0x8FE3D20,0x9E1C120)` = `7557e15704c6d2e25c36504bd80efd21f560b1e10f99a131cfc438f33e48c44a` |
| Genuine stock container (`firmware/original/2.00/FPUPDATE.DAT`) | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| T-464 report / script | `8162eda6…0cf3cd` / `3b10b767…b689b30` |
| T-463 report / script | `3470c318…a644e` / `748d2155…4fd27` |
| T-461 build report / T-462 validation | `8268a10f…65e669` / `2b1b7ca2…48ed0` |
| T-087 / T-297 / T-302 / T-315 / T-337 / T-293 / T-316 / T-336 / T-330 / T-334 / T-041 / T-085 / T-177 / T-308 | exact hashes pinned in `t465_rescue_path_verify.py` `INPUTS` (all pass) |

Note: the worktree at verification time was `main` @ `49134de` (a concurrent T-466 report
exists in the tree; it was **not** modified by T-465; where it shares a premise with the
notes, the correction is recorded in §4.2/§5).

---

## 2. Claim 1 — SPBoot UART0 protocol + exact command syntax

### 2.1 UART0 init, baud, putc/getc, prompt — PASS

- `0x0DB8 ldr r0,=0x1354` → `[0x1354] = 0x0001C200 = 115200`; `0x0DBC bl 0x2D38`.
- `0x2D38`: `mov r2,#2`; `ldr r3,=0x0337F980` (pool `0x2D70` = **54,000,000**); `sdiv r2,r0,r2`;
  `add r3,r2,r3`; `sdiv r0,r3,r0`; `sub r0,r0,#1` → **divisor 468 (0x1D4)**;
  `str r0,[r3,#0x914]`; `strb r2,[r3,#0x910]` (`r3=0x10000000`); RMW `[0x10000901] |= 1`.
  With the usual divisor+1 interpretation, 54,000,000 / 469 = 115,138.6 baud (−0.05%); the
  exact hardware divider formula is not in the bytes.
- putc `0x2D74` polls `[0x10000911]&0x20` and writes `[0x10000918]` (CR→LF special case);
  getc `0x2DB4` polls `[0x10000911]&2` and reads `[0x1000091C]`, else returns `-1`.
- Prompt string `0xF740` = `"SPBoot>"`; `0x6E4` copies `0x168` bytes `0xF740→0x3F00C000`
  and zeroes through `0x3F00C870`; console prints from `0x3F00C000` at `0x2F40`; `0x2F2C` calls
  dispatcher `0xC500`. `0x31D8` prints `0xE163` `"Entering SP-Boot\n"` and loops `0x2DF8`;
  `0x2DF8`→`0x26EC`→`0x2DB4`.
- **Caveats:** (a) the only byte-proven line rate is the 115200 divisor request; **8N1 framing
  is still not programmed anywhere in PA-0** (T-464 caveat stands); (b) the `0x6E4` template
  copy/zero has only one direct caller, `0x4B0` inside the `0x418` reset path selected when
  `[0x10000838]==0`; the `0x2FFC` path (`[0x10000838]!=0`) does not call it. The live
  `[0x10000838]` path is not captured; the prompt requires the copy.

### 2.2 NEW — UART0 RX pull-up/down — no ROM configuration (negative, scoped)

- The only PA-0 accesses in the UART window `0x10000900..0x10000924` are offsets
  `{0x901, 0x910, 0x911, 0x914, 0x918, 0x91C}`. `0x2D38` writes only divisor `0x914`, byte
  enable `0x910`, and RMW bit 0 of `0x901`. **No pad-control / pull-up / pull-down register is
  written by the UART init.**
- The boot dispatcher calls `0x13A8` at `0xDAC`. Despite T-330's function-index label
  ("pad/pin-mux table init"), the bytes show **GIC priority/target table initialization**:
  base `0x10401000`, writes to `+0x420..+0x4d4` (`0xE0E0E0E0` / `0xE0E0C0E0` / …) and
  `+0x820..+0x8d8` (`0x01010101` / `0x101`), then `[0x10401000]=1` and **`0x1524 cpsie if`**.
  It references no `0x10004000..`/`0x10000800..` pad register.
- PA-0 UART/console functions `0x2D38..0x3194` reference no `0x10004xxx` pin config.
  T-087 shows the UPD/APP console-open functions likewise never access `0x10004048/0x1000404C`
  (the `hal_peripheral_uart` pin-config pair, diagnostic-only); they write an aux block
  `0x10000810/818/832` whose semantics are UNKNOWN — and PA-0 `0x2D38` does not even write those.
- **Answer:** nothing in the ROM sets UART0 RX pull-up/pull-down. RX idle level depends on the
  SoC default/external board state and cannot be decided from the bytes; the bench must measure
  it and may need its own pull/level arrangement. The notes' "without explicitly toggling GPIO
  pull-ups" is correct in this narrow sense; its guess ("may idle HIGH … or float low") remains
  a bench question.

### 2.3 Command table, width table, parser, and NEW `r` size-units answer

- `0xD814..0xDA14`, 16-byte stride, 32 entries (name + handler at +8 + help at +12); dispatcher
  `0xC500` matches via `0x2B20`, passes `argc−1`/`argv+1`, loops `cmp r4,#0x20`.
  All nine notes-named handlers confirmed: `r 0xC978`, `w 0xC9B0→0xC5AC`, `j 0xB97C`,
  `cachef 0xB6D8`, `loadfw 0xBC04`, `uartld 0xBCD4`, `usbld 0xB0F4`, `chksum 0xB2F4`,
  `dump 0xC930`.
- Width table `0xDBC8`: `b=1,h=2,l=4,w=2`; valid flags at `0xDBDE` only for `b,h,l,w`.
  Uppercase `L` (0x4C) is outside `0x62..0x77` → default width 1 **and** then parsed as the
  address token (error); lowercase `l` is required. Bare `w <addr> <val>` defaults to width 1
  (one-byte write) — always include `l`.
- Base-0 parser `0xC9C0`: `0x/0X`→hex, leading `0`→octal, else decimal; supports sign; returns
  endptr if non-NULL. Call sites: `w` addr `0xC658` and value `0xC6EC` (base 0) and validates
  endptr (`0xC664/0xC668/0xC66C`); `r` addr `0xC860` (`mov r2,#0` at `0xC858`) and size
  `0xC898` (`r2` is the zero endptr byte `ldrb r2,[r3]` at `0xC86C`, else error branch);
  `j` at `0xB994` (`r1=0`, `r2=r1=0`) and **does not check endptr** (`blx r0` immediately at
  `0xB998`). `j 40000338` = decimal 0x02625B52 → crash; `j 0x40000200` fine; `0000da0e`
  without `0x` stops at `d` and `w`/`r` reject it.
- **`r` `<size>` units — BYTES.** Worker `0x31F0` receives `r0=addr`, `r1=size`, `r2=width`:
  - `0x3228 rsb r3,r5,#0` (`r3=-width`);
  - `0x322C and r4,r3,r6` (`r4=align_down(addr,width)`);
  - `0x3230 add sl,r8,r6` (`addr+size`); `0x323C sub sl,sl,#1`; `0x3248 add sl,sl,r5`;
    `0x3250 and sl,sl,r3` → **`sl = align_down(addr+size-1+width, width)`**;
  - loop reads width bytes at `r4` (`0x32B0 blx sb`, read-fn table `0xD698`), then
    `0x32E8 add r4,r4,r5` and `0x32EC cmp r4,sl`; header `0x3220` prints `sz0x%x` = `r8` raw.
  - For `r l 0x40000b94 4`: width=4, addr=0x40000B94 → `r4=0x40000B94`,
    `sl=align_down(0x40000B94+4-1+4,4)=0x40000B98` → **one iteration** (one 4-byte word).
    size=16 → 4 iterations; size=4,width=1 → 4 iterations; size=5,width=4 → 2 words (8 bytes
    read, rounded up). So the `4` is **4 bytes**, not 4 elements. If the size were elements,
    `r l ... 4` would read 16 bytes/4 words — it does not.
- Output: header `..dump[40000b94]sz0x4\n`; line prints aligned base `40000b90`, separator
  `         ` (9 spaces for width 4), value `%08x` → **`00008e05`** (and `0000da0e` after
  write), ASCII column and ` | %s\n`. The notes' "MUST print 00008e05" holds as a substring.

### 2.4 Handler bodies

- `w 0xC9B0`: sets `r2=0xCBC0` write loop, `r3=1`, branches `0xC5AC`. Parse width (`l`→4),
  addr `0x40000B94` (4-aligned check `and r3,r4,#3` at `0xC744`; bus-error string otherwise),
  value `0xDA0E`; write loop `0xCBC0` selects function from `0xDBF4`: `[1]=strb`, `[2]=strh`,
  `[4]=str` (`0xCBB8 str r1,[r0]`); for width 4 it stores one word at `0x40000B94`.
- `j 0xB97C`: parses `argv[0]` base 0, `blx r0`; no endptr check; returns 0 after return.
- `cachef 0xB6D8`: no args → `sync all cache\n`, `bl 0x870` (cache-all thunk); args parsed
  base 0, `sync cache %p, %u\n`, `bl 0xB34` (T-330: DCCMVAU → ICIMVAU+BPIALL, no TLB, no store),
  `flush done\n`.
- `loadfw 0xBC04`: `bl 0x3B64`; `0x5040(0x3F000000,0)` (reads/validates the `0xBEEF`/`0x32`
  header into `0x3F000000`, clears bit 0 of `[0x10004054]` at `0x5148` on success);
  `0x1B68(0x3F000200)` (DRAMPAR3 validator); `0x5208(0x3F000000,0x40000000,mode 0)`.
  **The critical correction is in §3.4.**
- `uartld 0xBCD4`: parses address base 0; loops `0x2DB4` getc, stores each byte at `[r7],#1`
  (`0xBD18`), updates `0x2D18` timestamp; exits after >`0x1E8480` µs (2 s) idle following a
  byte, prints `Load %u bytes\n`, returns 0. With zero received bytes (`r4=0`) it loops on getc
  forever. It is a **write primitive with no bound/checksum**, not a read tool.
- `usbld 0xB0F4`: writes `[0x10000380]` sequence, `[0x10000064]=0x80200`, reads
  `[0x10000058]&0xE0` to print `USB2.0`/`USB1.1`, writes `[0x3F00C008]`, calls `0xB54`,
  conditional `0x13A8`, `0x8224`, `0x722C`, returns 0. It enables USB PHY/endpoints/vendor
  handler; "Mask-ISP download" is not a self-contained command here (host protocol/servicing
  unproven; T-334/T-401). It mutates controller state; safer not to use.

---

## 3. Claim 2 — end-to-end `j 0x40000200` path

### 3.1 State preservation at the `SPBoot>` prompt

Exact writes of the failed verifier/gate + SP-Boot entry path:

| Region | Status | Evidence |
|---|---|---|
| `[0x3F000000,0x3F004000)` header | intact | Gate reads `+0x0C` and conditionally `+0x14/+0x1C` or `+0x18/+0x20` (`0x82C/830/834/838/83C`); no store to header on failure/console path; PA-0 console/printf functions have no literal reference in this range; `0x878` header snapshot only on accept tail (not taken). |
| `[0x3F00C514,0x3F00C57C)` driver context | intact along failed-boot→prompt→`r/w/j` path | Gate/verifier only read header/AD; APP verifier has no literal reference to the context. The PA-0 prompt/printf path and the `r/w/j` handlers (`0xC500..0xCC00`) reference no literal in the context; no CP15/CPSR writes there. Other commands/loader helpers do use it (`loadfw` 0x3B64 writes `ctx+4..8` at `0x3BC0/BC8/BD8`; `0x5040`/`0x5208` read it) and are outside the minimal sequence. Line editor buffer is `0x3F00C4D1` with count max `0x3E` → last byte `0x3F00C510` < `0x3F00C514` (`0x2F54/0x2F5C`). Console scratch `0x3F00C84C`/`0x3F00C858` (dump/other commands) lies beyond the driver context and is separate. The `0x6E4` template copy/zero (which wipes `0x3F00C168..0x3F00C870`) runs earlier at reset, before media load repopulates the context. |
| `[0x40000000,0x40040000)` APP low window | intact **except AD record** `[0x40000AD0,0x40000AE0)` | Gate stores four words to `0x40000AD0+0/+4/+8/+C` (`0x85C/864/868/86C`); verifier updates `AD+0xC` (`0x530`); all other stores in the failure path are stack slots (`0x3E0,0x4C0,0x4C4,0x500`); the reset-request store at `0x400005C8` is bypassed because `0x40000910` returns 1 (`0x5B0/5B4 bne`). Table `0x40000B00..0x40000B98` (incl. expected `0x40000B94=0x8E05`), trampoline `0x40000200..0x40000230` (branch at `0x22C`) and APP body are unchanged. The signed image's own diff V1 at `0x9A0` is part of the loaded image (first diff 0x9A0, last 0xE38347; no signed diff in trampoline/table/direct sum range `[0x20000,0x40000)`). |

**Notes wording correction:** the notes' broad "`[0x40000000..0x40040000)` remain intact" is
not byte-exact because the gate/verifier own the AD record `[0x40000AD0,0x40000AE0)`. The
notes @ `d24bb6a` now acknowledge the AD record; the exact written range is 16 bytes at
`0x40000AD0..0x40000ADF` (not the whole low window). Also `0x40000878`/accept-tail stores
(header snapshot to `0x40000C80`, etc.) happen only after the second-pass match, not on the
failed-boot path to the prompt.

### 3.2 NEW — CPSR / VBAR / IRQ / stack / MMU state at `SPBoot>`

- **CPSR:** UPD's handoff stub (`0x400124A4..0x400124AC`) is `E10F3000` (`MRS r3, CPSR` —
  R=0; capstone prints the `apsr` alias; it is the CPSR read), `E203307F` (`AND r3,r3,#0x7F`),
  `E121F003` (`MSR cpsr_c,r3`). This **clears I (bit 7)** and preserves F (bit 6) and the
  mode bits; it also clears the high condition/reserved bits. No `cps*`/`msr* cpsr*` occurs
  in the APP trampoline (`0x40000200..0x40000230`), verifier/failure path
  (`0x40000338..0x400005E8`), or the PA-0 console/printf/dispatcher path. Within the APP
  `[0x40000200,0x40000790)` range the only CPSR writes are `0x40000310 msrne cpsr_c,r2` and
  `0x40000330 cps #0x13`, both inside the APP exception-dispatch block
  `[0x40000230,0x40000338)` (fault/SVC vectors), not on the normal call path. UPD reset
  (`0x40000340` vector → `0x40000358`) executes `msr cpsr_c,#0xd2` (IRQ mode, I=1, F=1) and
  then `cps #0x13` (SVC mode preserves I/F=1). Not every UPD scheduler `msr cpsr_c,rX` path
  was traced; no `cpsie f` exists in UPD and the handoff preserves F, so **I=0 at prompt; F
  is likely 1 but inherited (unproven); mode is inherited (likely SVC)**. If the direct
  ROM→APP path executed `0xD9C→0x13A8` (`cpsie if` at `0x1524`), I=0 and F=0.
- **VBAR / active vectors — correction:** PA-0 never writes VBAR (no `mcr p15,0,Rt,c12,c0,0`).
  UPD reset sets **`VBAR=0x40000000`** (`0x400003B0/B4/B8`), and the UPD handoff stub does
  not change VBAR. After the first stage loads the APP at `0x40000000`, the vector table
  there is the **APP's** table (`0x40000000 b 0x40000EC0`; `0x40000018 b 0x400018A0`).
  Therefore at the prompt under the normal first-stage path **VBAR=0x40000000 points at
  APP's vectors**; the APP reset (`0x40000EC0`, which writes VBAR again at `0x40000F34` and
  initializes APP state) never ran. Under a direct ROM→APP load with no UPD, ROM never sets
  VBAR, so the reset VBAR value (UNKNOWN; likely 0 but not proven) governs; only then would
  the PA-0 vectors `0x18→0x394→0x1540` apply.
- **IRQ safety — corrected to INCONCLUSIVE:** PA-0 `0x1540` uses handler table `0x3F00C16C`
  (null entries skipped, EOIR written), which lies in the `0x6E4` zero range — but that is
  **not** the active handler under VBAR=0x40000000. Under the first-stage path an IRQ enters
  APP vector `0x400018A0 → 0x40003CA0`, reads `GICC_IAR` (`0x10402000+0xC`), and dispatches
  through table `0x40E38790` (0x390 bytes past the APP image; accept-tail BSS zeroing has
  not run), using APP runtime/BSS state that is uninitialized at the prompt (the handler's
  spurious/fault paths were not fully validated). Mitigation in bytes: UPD handoff does
  `cpsid i` (`0x4001231C`) and calls GIC quiesce `0x4007F5A4`, which writes `-1` to
  `GICD_ICENABLER0..6` and `GICD_ICPENDR0..6` (IDs 0..223 disabled, pending cleared),
  before the stub clears I; UPD reset `0x40000724` sets `GICC_CTLR=1` and `GICC_PMR=0xFF`,
  and ROM `0x13A8` sets `GICD_CTLR=1`. IDs ≥224 are outside the quiesce. No enabled
  source is left in 0..223, but no proof exists that no IRQ can arrive; a taken IRQ is
  **UNKNOWN**, not a proven no-op. FIQ: vector 0x1C is the APP inline FIQ stub; F is likely
  masked (above) but unproven.
- **Stack:** the APP verifier is called from the UPD boot-task stack (T-308: task `"boot"`
  stack argument `0x10000`; T-315 heap base `0x4012BA00`, outside the low APP window). The
  verifier pushes `{r0,r1,r2,r3,r4,r7,fp,lr}` (`0x33C`) plus console frames; PA-0 console
  `push` frames are small. No instruction on the path resets/uses an invalid SP. On
  second-pass accept, APP main `0x40000EC0` executes `MRC MPIDR (c0,c0,5)` then
  `movw sp,#0; movt sp,#0x3F01` and `sub sp,sp,(MPIDR&3)<<11` **before any push/call**
  (`0x40000EC0..0x40000ED0`), so console frames do not carry into APP main. The exact runtime
  base of the UPD task stack is not static; the 0x10000 stack argument and the small frame
  footprint are consistent with a single rescue, while repeated nested console frames
  (notably via `loadfw`) accumulate.
- **MMU/cache:** UPD reset `0x40000390 → 0x400006F4 → 0x400006B4` sets ACTLR `0x6040`, TTBR0
  `0x3F00404A`, TTBCR `0x21` (`0x400006CC` with `r0=1|0x20`), DACR 1, and SCTLR
  `0x20C5187D` (M,C,W,I,Z) at `0x400006DC/6E0`. On the handoff path `0x400007C0..0x400007E8`
  writes L1[0] = `0x1D406` (VA `0..1 MiB` → PA 0; AP=101 = PL1 read-only, PL0 no access per
  T-290 AFE=1) and invalidates TLB/I-cache; so low-PA-0 calls (`0x31D8`) are mapped. No CP15
  `mrc`/`mcr` occurs in the APP trampoline/verifier/failure path or the PA-0 console path
  (script-checked; the APP exception block has its own MRCs, not on this path). The patched
  word is data read by the verifier's LDR; the accept tail later calls ROM `0x788` (clears
  SCTLR I/Z/C, cleans/invalidates caches, invalidates TLB) before `blx 0x40000000`.
  `j 0x40000200` therefore runs in the same mapping/cache context as the original first-pass
  APP entry.

### 3.3 Accept tail `0x400005E8..0x40000764` — no second gate (walked)

| Site | Instruction / action | Check? |
|---|---|---|
| `0x400005E8` | `bl 0x40000878`: copies header `0x200` B `0x3F000000→0x40000C80`, `0x24` B `0x3F00C518→0x40000E80`, clears `0x40000C00`, copies `AD+0xC→0x40000C40` | no checksum |
| `0x400005EC` | `bl 0x4000DF48`: literals `0x40D5DE24`/`0x3F000200`, `mov r2,#0x3e00`, tail `0x40008B8C` memcpy | no checksum |
| `0x400005F0..0x4000061C` | copy `0x674` B `0x40E37C00→0x3F000000` (loop ends at `0x3F000674`) | no checksum |
| `0x40000620..0x4000063C` | `bl 0xB34` flush/d-clean range `0x3F000000` length `0x674` | cache maintenance only |
| `0x40000644..0x40000680` | `0x644`/`0x648` both load `0x3F00E000` → copy loop `0x650` is skipped; `0x674` loads `0x3F00E700`, loop `0x66C` writes **zeros** `0x3F00E000..0x3F00E700` | zeroing only (notes/T-334 say "copies"; corrected) |
| `0x40000684..0x400006C0` | table `0x40000B00`: `table[7]=0xE37C00`, `table[11]=0xE68858` align64 → `0xE68880`; zeroes `[0x40E37C00,0x40E68880)` (BSS) | no checksum (bounds only) |
| `0x400006C4` | `b 0x40000724` — **skips `0x400006C8..0x40000720`** | `0x6C8` referenced only from `0x40000370` (table count 0 path) |
| `0x40000724` | `bl 0x400008D4`: writes byte 1 to `[0x10004000+0x63]` | device register only |
| `0x40000728..0x4000073C` | time `0x2D18`, printf `bk OK(%d)\n` (`0x40000A4E`) | no check |
| `0x40000740` | `bl 0x40000918` writes four pointers at `0x40000BC0` (`0x40029DBC,0x40029314,0x40029E04,0x4002A174`) | no check |
| `0x40000744..0x40000754` | waits until `[0x10000911]&0xF0 == 0xE0` | hardware wait (interpretation "TX empty" PROVISIONAL; same condition as stock boot) |
| `0x40000758..0x4000075C` | `ldr r3,=0x788; blx r3` absolute 0x788 teardown | no check |
| `0x40000760..0x4000078C` | `mov r3,#0x40000000; b 0x4000078C; blx r3` → APP base | no check |

No branch/call in the tail references the verifier/gate/compare (`0x40000338/0x40000580/
0x40000598/0x4000081C/0x400005A0/0x40000778`), table expected word `0x40000B94`, or any
checksum. Called helpers `0x878`, `0xDF48`, `0x8B8C`, `0x8D4`, `0x918`, `0x788`, `0x2700`,
`0x2D18`, `0xB34` contain no content check. The only conditional waits are the copy/zero loop
counters and the `[0x10000911]&0xF0 == 0xE0` hardware wait. **No second gate.**

### 3.4 Alternatives and handler comparison

- **`j 0x40000338` (skip trampoline):** verifier/accept tail do not read the trampoline's
  three MMIO writes (`0x10005104=0x30`, `0x10000020/21=0x1F`, `0x10001300=0x12345678`), so
  they are not load-bearing for the checksum pass. But they are the normal APP-entry prelude:
  `0x10000020/21` are read-clear latches used by APP main's own B15 gate (T-316),
  `0x10001300` is the next-boot UPD handoff marker (already `0x12345678` from the first entry;
  T-316/T-299), and `0x10005104` is a USB config field. Skipping them deviates from the normal
  entry with no benefit; keep `j 0x40000200` as the notes say. It is also not a shorter path
  (the first pass already executed the trampoline).
- **`loadfw` first — CORRECTION to notes and T-464:** `loadfw 0xBC04 → 0x5208(mode0)`
  reads only the **first block** (`r6 = [0x3F00C514+0x1c] >> 9 = 0x200` sectors = `0x40000`
  bytes; `[ctx+0x1c]` is filled from `hdr+0x0C` blkSize = `0x40000` in the captured header,
  T-293/T-337) into `0x40000000`, compares the returned 16-bit sum against header `+0x42`
  (captured stock value `0x3828`; stock first-block sum = `0x3828`; signed first-block sum =
  **`0x3829`** because V1 changed byte `0x9A0`), then at `0x5318..0x5340` (only on a pass)
  calls `bl 0xB24` and `add r3,r7,#0x200; blx r3` = **`0x40000200`, the APP trampoline →
  verifier**, and only afterward (`0x5344..0x5360`) would read the remaining sectors
  (`r1 = total_sectors − block_sectors`; checksum2 against `+0x44`; captured value `0x3FA3`,
  stock remainder sum `0x3FA3`, signed remainder sum **`0x8B36`**). `0x52D4/0x52D8/0x52DC`
  also treats a `0x88888888` read sentinel as pass. The on-flash header's `+0x42/+0x44`
  after the C1 install is **not held**.
  - If header +0x42 does not match the signed first block (e.g. still stock `0x3828` vs
    `0x3829`), `0x52CC` fails; `0x5208` returns 1 and `loadfw` prints `nandLoadFW failed`
    (`0xBC4C/0xBC50`, returns 1 at `0xBC54`). By then `0x5040` has **already reloaded the
    header at `0x3F000000`** (0x20 sectors = 0x4000 bytes) and `0x4E34` has **already
    written the first `0x40000` bytes of APP to `0x40000000`** (including resetting
    `0x40000B94` to `0x8E05`); the remaining APP bytes are **not** reloaded by `loadfw`.
  - If header +0x42 matches, the APP `+0x200` callback runs: unpatched
    `[0x40000B94]=0x8E05` → verifier mismatch → `blx 0x31D8` **re-enters SPBoot console
    without returning through `loadfw`/`0x5208`**; the remaining-sector read at `0x5344`
    never executes. With the patch already applied to `0xDA0E`, the callback matches and
    boots `0x40000000` immediately (also never returning; accept tail reads `0x40E37C00`
    from existing RAM, not from `loadfw`'s unread remainder).
  - Therefore the notes' "`loadfw` reloads NAND header + APP and returns to `SPBoot>`" and
    the optional "run `loadfw` first, then confirm ... then steps 2–4" are **not accurate**
    as a clean reload-and-return: no full-APP reload occurs (only header + first 0x40000
    before the checksum/callback), and on the callback branch it never returns. The fallback
    is not needed; never run it after the `w` patch (it rewrites `0x40000B94`).
  - The same correction applies to T-464 §4d ("success returns 0 to the dispatcher, prompt
    continues"), which missed the `dst+0x200` callback; the correct static chain is above.
- **`cachef 0x40000b94 4` — not needed, harmless:** the target is data read by the verifier's
  LDR; the `w` CPU store and verifier LDR share the same core/VA/cache coherency. `0xB34`
  (DCCMVAU → ICIMVAU+BPIALL, no TLB/store; T-330) is publish-for-fetch; the accept tail also
  flushes the blob and calls `0x788`. No I-cache operation is required for a data word. Running
  it is harmless but unnecessary. (`cpuinv`-style D-invalidate between `w` and `j` would
  discard the dirty line and fail safe only by returning to SP-Boot; not part of the rescue.)
- **`uartld` / `usbld`:** `uartld` is a byte-store write primitive with no bound/checksum and a
  2 s idle-exit (see §2.4); never use as a read. `usbld` initializes USB registers/endpoints
  and returns; it needs a host and mutates controller state; not needed. `cachef`/`r`/`w`/`j`
  remain the minimal set.

### 3.5 Stock revert re-confirmed

- Stock container APP slice hash = stock APP slice (`80350bd2…`); signed APP part
  `7557e157…c44a`.
- Running signed words at `0x40486094`/`0x40486228` = `0xE3A02000`/`0xE3530000` (`mov r2,#0`,
  `cmp r3,#0` → CurrVer 2.00.00); stock = `0xE3A02006`/`0xE3530006` (2.00.06).
- T-461 §3.1/§8.1: only `NewVer > CurrVer` passes; row `mod (CurrVer 2.00.00) | stock 2.00.06
  | **OK**` = true rollback; §13.3 signed×stock install. T-462 places the T-443 key-swap on the
  self-signed install sitting and holds the genuine-stock revert open. Genuine stock hash
  matches. **No key-swap needed for the genuine stock revert.**

---

## 4. Claim 3 — watchdog / auto-power-off at `SPBoot>`

### 4.1 BootROM reset clear — correction

- `0x2C4 ldr r3,[r0,#0x838]; 0x2C8 cmp r3,#0; 0x2CC beq 0x324` → the timer clear is
  **conditional on `[0x10000838] != 0`**. When taken, it executes **16** `strb r1(=0)` at
  `0x2D0..0x30C` to offsets `0x10000A00 + 0x10*k`, `k=0..15` → `0x10000A00..0x10000AF0`
  (stride `0x10`, last byte `0xAF0`). Notes say "all 8 watchdog control regs
  `0x10000A00..0x10000A70` at `0x02D0..0x02EC`": the range is a subset; the actual clear is
  16 channels through `0xAF0`/`0x30C` and conditional.
- The block is the per-core hardware timer block used by APP `0x4002A200/0x4002A274`
  (T-177: `0x10000000 + (id<<4) + 0xA00/A04`); "watchdog" is a functional label, not proven
  by the bytes. `0x2CEC` (channel arg r0=3) writes `+0xA00` control 0→5 with magic
  `0x6977` at `+0xA02` and period `r1` at `+0xA04`; channel 3 base = `0x10000A30`.

### 4.2 Armer call graph and reachability — correction

- PA-0 direct branches to `0x2CEC`: only `0xAF5C` (inside `0xAF1C`). `0xAF1C` callers in PA-0
  are exactly **`0xB90`, `0x1094`, `0x134C`**; `0xB80` (containing `0xB90`) has no direct
  branch/literal reference (dead). The notes' "sole watchdog armer" omits `0xB80/0xB90`.
- `0x134C` is the ROM-level media-failure path (`0x1340 → AF00 → AF1C → 0xF28 → 0x31D8`).
  `0x1094` is the **media-success pre-handoff path**: `0x1330 bl 0xAF00; 0x1334 cmp r0,#0;
  0x1338 beq 0x1098; 0x133C b 0x1094; 0x1094 bl 0xAF1C; 0x1098 bl 0x788; 0x109C mov
  r3,#0x40000000; 0x10A0 blx r3`. It is reached after the loaded image's `+0x200` callback
  returns.
- **The notes' argument is not sound as written:** "because `0x40000338` jumps directly to
  `0x31D8` from inside `+0x200`, no BootROM watchdog is armed." If the ROM-loaded image is the
  first-stage UPD, its `+0x200` stub (`0x40000200..0x40000244`) writes `0x88888888` and
  **returns (`bx lr`)**; then `0x5208` returns, the media arm returns, and the success path
  reaches `0x1094`. Under the T-297/T-302/T-315 first-stage boot model, if `0xAF00() != 0`
  (`0xAF00` = `(service-0x53 byte & 0xF) != 0`, an unheld runtime mailbox byte) then `0xAF1C`
  runs **before** UPD main and before the APP verifier ever executes. Conversely if the ROM
  loads APP directly (T-302/T-337 image0=APP), the APP `+0x200` never returns and `0x1094` is
  skipped. The held bytes do not settle which load path ran on this unit; therefore the
  notes' claimed reachability proof is invalid/incomplete (verdict on that sub-claim:
  **FAIL as worded / INCONCLUSIVE on the unheld `0xAF00` byte**).
- The concurrent T-466 §3 repeats "0x1094 … Off the failure path" — that holds only under the
  APP-direct load branch, not under the documented first-stage model.

### 4.3 Why timer 3 is nevertheless off at the prompt (independent proof)

- **Reset-arm mutual exclusion (new):** the `0x6E4` template copy/zero runs only via
  `0x418→0x4B0→0x6E4` on the `[0x10000838]==0` arm (`0x2CC beq 0x324`), while the 16-store
  reset timer clear runs only on the `[0x10000838]!=0` arm (`0x2CC` not taken → `0x2D0..0x30C`
  → `0x320 b 0x2FFC`). On a cold-boot template-initialized prompt path the reset timer clear
  is therefore skipped; the UPD timer-init clear below is the only software timer clear in
  the first-stage model (direct APP model: hardware reset state unproven).
- Under the first-stage boot model, UPD's startup task `0x4000125C` starts with
  `0x40001260 bl 0x4007A840`. `0x4007A840` loops `r4 = 0..0xF` (`0x4007A848..0x4007A874`)
  calling `0x400690DC(r4)`; `0x400690DC` computes `0x10000000 + (r4<<4)` and writes **0** to
  `[.., #0xA00]` (`0x400690E4/E8`) — clearing the control byte of all 16 timer channels,
  including channel 3 `0x10000A30`. After the loop it does `movw r0,#0xFFFF; b 0x40069140`,
  which writes `0xFFFF` to `[0x10000000+0x800]` (register semantics not proven in this
  page; same block as the T-177/T-087 timer registers).
- This runs **before** `0x400009C4` boot decision/APP load (T-297/T-315 chain), so even if
  `0x1094 → 0xAF1C → 0x2CEC` armed channel 3 earlier, UPD startup clears it before the APP
  verifier failure that enters `SPBoot>`.
- If instead the ROM loaded APP directly (no UPD), `0x1094` did not run; only the conditional
  reset clear (`0x2D0..0x30C`) applies; if `[0x10000838]==0` skipped it, the hardware reset
  state of the timer controls is unproven (no software re-arm occurs in the APP failure path).
- **Other timer / watchdog / power writes on the reset→prompt path:** PA-0 code stores to the
  timer-channel immediate window `0xA00..0xAF0` are exactly the 16 reset stores `0x2D0..0x30C`
  and the `0x2CEC` body (`0x2D00/0x2D04/0x2D0C/0x2D10`); the only other raw decode hit
  (`0xB2F0`) is a data word outside the `0xB2F4` chksum handler, not code. `0x418`/`0x2FFC`
  reset paths write SYS/GIC/UART registers (`0x10000060/64/68/6C`, `0x10000800/804/818/81C`,
  `0x100003A0`, GIC `0x10401xxx/0x10402xxx`, UART `0x100009xx`) but no PMIC/shutdown sequence.
  PA-0 writes no `0x10000311/0x10000321/0x10000340`; no `PMIC`/`power`/`shutdown` string.
  APP stub/verifier/accept-helper ranges have no timer-block immediate store and no literal
  reference to `0x10000A00..0x10000B00`; APP failure path has no power-off pulse. The only
  known power-off pulse (`0x400470CC`) is APP-side (T-316), not reached pre-main. UPD timer
  start API `0x4007A88C` has direct callers only in `0x40008DA4`/`0x4007A3D4`, whose containing
  functions have no direct branch callers in the slice (indirect/function-pointer blind spot
  noted, but not on the traced boot-decision chain); `0x400690C8` has none.
- **Time-safety answer:** no software watchdog/timer/power-off writer is active on the
  traced prompt path under either boot model (first-stage UPD clear; direct APP no armer);
  the prompt loop `0x31D8→0x2DF8→0x2EC` polls UART getc `0x2DB4` forever. The practical limit
  is **battery**, not a proven code timer. Do not rely on the notes' "unlimited calm typing
  time" as a hardware guarantee: reset values of the timer block when the conditional clear
  was skipped are unproven, and on a *different* failure class (ROM-level failure to console
  via `0x134C`) the armer may run without UPD's later clear. Work calmly but promptly.

---

## 5. Discrepancies and corrections (exact)

1. **Notes §3/pre-rescue item 3:** "BootROM zeroes all 8 watchdog control regs
   (`0x10000A00..0x10000A70`) at reset (`0x02D0..0x02EC`)" → **actual:** conditional on
   `[0x10000838] != 0` (`0x2CC beq 0x324`), **16** `strb` stores `0x2D0..0x30C` to
   `0x10000A00..0x10000AF0` stride `0x10`.
2. **Notes §3/pre-rescue item 3:** "sole watchdog armer `0xAF1C -> 0x2CEC` is only called after
   `+0x200` returns (`0x1094`) or on a ROM-level load failure (`0x134C`). Because `0x40000338`
   jumps directly to `0x31D8` from inside `+0x200`, no BootROM watchdog is armed" → **actual:**
   callers are `{0xB90 (dead 0xB80), 0x1094, 0x134C}`; `0x1094` is on the media-success
   pre-handoff path, and the ROM-loaded first-stage UPD `+0x200` stub **returns** (`0x40000244
   bx lr`), so the APP verifier's non-return does not exclude `0x1094`; `0xAF00` (service-0x53
   low nibble) is an unheld runtime input. The "off at prompt" conclusion survives via the
   independent UPD timer-init clear at `0x40001260→0x4007A840`, not via the notes' argument.
3. **Notes §4/pre-rescue item 4:** "`loadfw` (`0xBC04`, reloads NAND header + APP and returns
   to `SPBoot>`)" and the optional "run `loadfw` first … then steps 2–4" → **actual:** `0x5208`
   mode 0 reads only the first `0x40000`-byte block, checksums it against header `+0x42`
   (stock `0x3828`; signed first-block `0x3829`), then calls `dst+0x200` = APP trampoline →
   verifier (`0x533C/0x5340`) **inside the command**; unpatched mismatch re-enters the SP-Boot
   console via `0x31D8` (never returns through `0x5208`), patched match boots `0x40000000`;
   header checksum failure returns an error after overwriting header + first 0x40000 bytes,
   without reloading the remaining APP. The remaining-sector read `0x5344..0x5360` is never
   executed. **Same correction to T-464 §4d** ("success returns 0 to the dispatcher, prompt
   continues").
4. **Notes §4/pre-rescue item 1 / T-334 §3.4 wording:** the accept tail does **not** copy
   bytes to `0x3F00E000..0x3F00E700`; `0x644/0x648` both load `0x3F00E000` (copy loop
   skipped), then `0x66C` **zeroes** `0x3F00E000..0x3F00E700` (0x700 bytes), followed by BSS
   zeroing `[0x40E37C00,0x40E68880)`.
5. **Notes §4/pre-rescue item 2:** "`[0x3F000000..0x3F004000)`, `[0x3F00C514..]`, and
   `[0x40000000..0x40040000)` remain intact" → **exact:** header intact; driver context
   `[0x3F00C514,0x3F00C57C)` intact, but console scratch `0x3F00C84C`/`0x3F00C858` (dump/other
   commands) lies above it and is not part of the driver context; in the low APP window the
   verifier writes only AD record `[0x40000AD0,0x40000AE0)` (16 bytes; gate 4 words + `AD+0xC`);
   table `0x40000B00`, word `0x40000B94`, trampoline `[0x40000200,0x40000230)`, body intact
   relative to the loaded signed image (whose V1 diff at `0x9A0` is part of the load).
6. **Notes §3 "8N1":** still not programmed in PA-0 (115200 divisor only); treat 8N1 as
   assumption/bench check.
7. **Notes §4 "waits for UART0 TX empty":** actual wait is `[0x10000911]&0xF0 == 0xE0`; bit
   meaning ("TX empty") is PROVISIONAL. Same condition ran on stock boot.
8. **Notes §4 "r l ... MUST print 00008e05":** actual output is a dump header
   `..dump[40000b94]sz0x4` + aligned line; `00008e05`/`0000da0e` appear as the `%08x` value
   substring. Correct as stated for the value.
9. **`j 0x40000338` vs `j 0x40000200`:** skipping the trampoline is not needed for the verifier
   (none of its MMIO writes are read by verifier/tail), but it bypasses the normal APP-entry
   latch clear/marker/USB config; keep `j 0x40000200`.
10. **IRQ/vector assumption (T-465 draft):** the draft used PA-0 `0x18→0x394→0x1540`/null
    table `0x3F00C16C` as the prompt's IRQ safety. **Actual:** UPD reset writes
    `VBAR=0x40000000` (`0x400003B8`), so the first-stage UPD→APP path leaves the **APP's**
    vector table active (`0x40000018→0x400018A0→0x40003CA0`, table `0x40E38790`); PA-0's table
    only applies if VBAR=0 (direct path; ROM never writes VBAR, reset value UNKNOWN). UPD
    handoff quiesce disables/clears GIC IDs 0..223 before clearing I; any taken IRQ would run
    the uninitialized APP handler → **IRQ safety INCONCLUSIVE** (corrected in this report).
11. **Template copy vs reset timer clear:** `0x6E4` template copy is only on the
    `[0x10000838]==0` arm (`0x2CC beq 0x324→0x418→0x4B0`); the 16-store timer clear is only
    on the `[0x10000838]!=0` arm (`→0x2FFC`). They cannot both run on one cold boot.
12. **T-330 label:** the function-index label "pad/pin-mux table init" for `0x13A8` is wrong;
    the bytes at `0x13A8..0x1528` are GIC priority/target/control init + `cpsie if`, with no
    `0x10004xxx`/`0x100008xx` pad references.

---

## 6. Self-check (pre-handoff)

1. **Bytes/operands/ranges:** every quoted word was checked as a raw A32 word at its exact
   offset/VA; PA-0 offsets vs APP VAs distinguished; `MRS CPSR` confirmed from raw `E10F3000`
   (capstone's `apsr` is an alias; R=0 reads CPSR), `0x13A8` proven to be GIC target/priority
   init (addresses `0x10401000+`) not pad control; store-target analysis of the failure path
   lists all 6 failure-path stores (+ gate 4). VBAR write locations checked by exact A32
   mask (PA-0 none; UPD `0x400003B8`; APP reset `0x40000F34`), and the UPD handoff GIC
   quiesce sites checked.
2. **Branch targets/CFG:** `0x6C4 b 0x724` skips `0x6C8..0x720` (only `0x40000370` references
   `0x6C8`); accept-tail branches/calls enumerated; `0x5208` callback `0x533C/0x5340` traced
   to APP `+0x200 → 0x40000338`; media-arm convergence `0x1328..0x133C` to `0x1094/0x1098`
   checked; `0xAF00`/`0xAF1C`/`0x2CEC` callers enumerated; UPD reset=VBAR/the APP
   vector-table handoff and GIC quiesce traced.
3. **Source→dest/value/length flow:** `w l 0x40000b94 0x0000da0e` writes one 32-bit word to
   `0x40000B94`; `r l ... 4` worker end formula reads exactly one word (bytes, not elements);
   accept-tail copy lengths `0x200/0x24/0x3e00/0x674/0x700/BSS` derived; `loadfw` first-block
   flow `0x5208` (`0x200` sectors = `0x40000` bytes) and callback destination `dst+0x200`
   derived; runtime gaps: live `0xAF00` byte, `[0x10000838]` reset-path selection, live
   on-flash header `+0x42/+0x44` after C1 install, live VBAR/reset state under a direct
   path, software IRQ delivery/APP-handler state, hardware timer reset values, exact UPD
   task-stack base, and live execution under HOLD remain UNKNOWN.
4. **Credible alternatives:** (i) direct APP ROM load vs UPD first-stage boot changes
   `0x1094` reachability, VBAR/reset-vector state, and timer/MMU state — both analyzed;
   (ii) if `[0x10000838]==0`, the reset timer clear is skipped and ROM takes `0x418→0xD9C`
   (template copy runs there, not `0x2FFC`, and is mutually exclusive with the clear);
   (iii) if `loadfw`'s first-block checksum fails against signed bytes (`0x3829` vs captured
   stock `0x3828`), it returns an error after overwriting header + first 0x40000 bytes
   (remaining APP not reloaded); (iv) `0x40000910` returning 0 would take the reboot path,
   but its bytes return 1 unconditionally.
5. **Labels/stop conditions:** all input hashes pass (no BLOCKED); 619 PASS / 0 FAIL; no live
   action, no camera/build/flash/Linear write; HOLD stands. Notes' item 3 and the `loadfw`
   claims are reported as FAIL-as-worded with exact corrections rather than silently fixed.

---

## 7. Handoff / next smallest experiment

- **Deliverables:** this report + `scripts/disassembly/t465_rescue_path_verify.py`
  (619 PASS, 0 FAIL, deterministic).
- **Answers requested:** RX pull = **no ROM pull-up/down config** (measure at bench); `r`
  size = **bytes** (`r l ... 4` = one word); CPSR/stack = I=0 at prompt and valid boot-task
  stack (APP main resets SP), **but IRQ safety is INCONCLUSIVE**: under the first-stage path
  the active exception vectors are the APP's (`VBAR=0x40000000`), not the PA-0 null table;
  the GIC quiesce disables/clears IDs 0..223, but IRQ handling before APP main is not proven
  safe (F/mode residual noted); accept tail = **no second checksum gate** (full walk;
  `0x6C4` skip; zero at `0x3F00E000..E700`); watchdog = **timer 3 cleared by UPD init; notes'
  reset-clear/armer reasoning corrected**; no code-enforced prompt timeout (battery-limited).
  `loadfw` has the **dst+0x200 callback defect**; `cachef` not needed; `uartld`/`usbld` not
  helpful/riskier; keep `j 0x40000200`.
- **Next smallest experiment (offline/owner decision, HOLD stands):** none on the camera until
  the owner's fork; for the bench, measure the UART0 RX pad voltage/idle level and external
  pull requirement first (listen-only), then confirm the exact banner before driving RX;
  discard/avoid the `loadfw` fallback as a full reload and keep `j 0x40000200`.
