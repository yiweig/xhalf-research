# T-464 (XHF-712) — independent verification of the `SPBoot>` UART rescue notes

**Date:** 2026-12-17
**Scope:** offline, static verification only, under the standing HOLD. No camera, no live
round, no build, no flash, no recovery attempt, no Linear writes. The recovery fork remains
the owner's.
**Task:** `XHF-712` — verify the notes at
`research/recovery/2026-12-17-spboot-uart-rescue-notes.md` (`84198490…8dcab`) from the held
bytes: the `SPBoot>` specs (V1), the rescue sequence's RAM-state claims (V2), the stock
revert version gate (V3), the H13 citations (V4), the risk register (V5).

**Verification script:** `scripts/disassembly/t464_rescue_verify.py`
(SHA-256 `3b10b76779e7d6fd493d3306e45fe926f5f51d2b3e4620ef94f553456b689b30`).
**Run:** 483 PASS, 0 FAIL, deterministic on re-run (exit 0 with `--check`; hash mismatch
exits 2 `BLOCKED`).

---

## 0. Verdicts

| Claim | Verdict | Summary |
|---|---|---|
| **V1 — SPBoot> specs decoded from PA-0** | **PASS** (with one sub-item not byte-proven: 8N1 framing) | UART0 init/putc/getc, 115200 divisor, prompt, command table, handlers, width quirk (`w`=2, `l`=4), base-0 parser and `0x` requirement all confirmed from bytes. **8N1 framing is not programmed anywhere in the PA-0 page** — 115200 is confirmed; the framing assumption is not. |
| **V2 — rescue RAM-state claims** | **PASS (static; live not executed)** | (a) loaded APP and `0x40000B94=0x00008E05` present at SP-Boot (static no-store; note the verifier writes its own AD record at `0x40000AD0`, so the notes' broad "remain intact" is not byte-exact); (b) `0xB94 < 0x20000`; second pass computes `0xDA0E`; patched expected `0xDA0E` → `beq 0x400005E8`; (c) `j 0x40000200` → trampoline → second pass → accept tail → absolute `0x788` teardown → `0x40000000` → APP entry `0x40000EC0` (reads MPIDR `c0,c0,5`, resets SP); (d) `loadfw` reloads header→`0x3F000000` and APP→`0x40000000`. |
| **V3 — stock revert version gate** | **PASS** | Signed C1 APP running words are `0xE3A02000`/`0xE3530000` (CurrVer 2.00.00); stock container APP words are `0xE3A02006`/`0xE3530006` (2.00.06); T-461 cycle matrix row mod×stock = `OK` (true rollback, `6>0`); genuine stock file hash matches; record puts the key-swap on the self-signed install, not the genuine stock revert. |
| **V4 — H13-unreachability citations** | **PASS** | checkpoint-3 S2: card path only on a first-stage LOAD failure, and no held post-handoff route returns to it; T-300 capture: `0x100040B4..B8 == 0` (actually `0xB4..0xC3` all zero); UPD `0x40000A04 beq 0x40000C68` skips the button loop when `[0x100040B4]==0`. |
| **V5 — risk register** | **PASS** | Width trap, mandatory `0x` prefix, measure-first pad voltage, VOUT prohibition, listen-only + 1 kΩ RX series and volatile-only patch all present and consistent with the bytes/records. Two nuances: `w w` happens to yield the same word for this exact target (high half already zero), though `l` is the documented 32-bit width; the hardware items are engineering mitigations, not byte-proven (T-085 makes no electrical claim). |

**Root-cause numbers reconfirmed:** stock `0x8E05`, signed `0xDA0E`, range 6
`[0xE37C00,0xE38400)` containing the cave `[0xE38274,0xE38348)`, `[0x40000B94]=0x8E05`
(stock and signed APP), compare at `0x40000598`. **One exact notes error:** the assert
renders **`(1)ASSERT:load failed`**, not `(3)ASSERT:load failed` (see §8).

---

## 1. Inputs (hash-gated, fail-closed)

| Artifact | Path | Size | SHA-256 |
|---|---|---:|---|
| Rescue notes | `research/recovery/2026-12-17-spboot-uart-rescue-notes.md` | — | `84198490d6347a83e0b73c886e3b0ac9cfe0a929fb28a84f4467054c0388dcab` |
| PA-0 composed boot ROM page | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| Stock 2.00 APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD first-stage slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| Signed C1 image | `build/images/t461-c1-lever-fix-signed.dat` | 165,795,434 | `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f` |
| Genuine stock container | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| T-300 strap capture | `research/captures/t300-strap-block-2026-12-03.txt` | — | `711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6` |
| checkpoint-3 | `research/checkpoints/2026-12-06-checkpoint-3.md` | — | `4cab7f7f0d4b316a327d57efbbc145a3be8417c92af0010dc65d4a50a730b835` |
| T-041 report | `research/disassembly/T-041-cold-recovery-selection.md` | — | `10a74a4468877795678c9a2124d5a29dd23ce2b214a77d0d5d8c77012dfa55b8` |
| T-085 report | `research/recovery/T-085-uart-hardware-evidence.md` | — | `49cd904d17a12159170a091fda9df35123e728939f0ee7538ec2efdc6a3e0cce` |
| T-308 report | `research/disassembly/T-308-f270-plainfile.md` | — | `6f55675c6e8f40b1415f9b26883d6aeb7293d344703b34277dcba7805f6c4383` |
| T-330 report | `research/disassembly/T-330-bootrom-decode.md` | — | `a3692c2f475805324e8565f4243cd2c2cdee3ae77ef4965d35159dda354c5c0d` |
| T-334 report | `research/disassembly/T-334-full-page-decode.md` | — | `f99d2a60e78c0d160493b3a480277323a41910e524d78972ffda5097e8032522` |
| T-461 build report | `research/images/T-461-c1-mod-image-build.md` | — | `8268a10f6d33cdea4f56f7a8114d6d7835f7750f45d6ff1c6af750b56265e669` |
| T-462 validation report | `research/validation/T-461-flash-readiness.md` | — | `2b1b7ca2303c547398bb36170c92b44d9094a9db6b4d40eb66c561c02b548ed0` |
| T-463 report | `research/disassembly/T-463-bootverifier-verification.md` | — | `3470c318769e6d04e9f3c98795ecff6f70f55fc26211b208b19657c3fd6a644e` |
| T-463 script | `scripts/disassembly/t463_bootverifier_verification.py` | — | `748d2155ba043e6e38eb1b903581ebc0c9c342f3282a17b92b92bb6e5df4fd27` |

Container APP-part offset: `0x8FE3D20`. The stock container's APP slice hashes byte-identical
to the stock APP slice (`80350bd2…`); the signed container's APP part hashes
`7557e15704c6d2e25c36504bd80efd21f560b1e10f99a131cfc438f33e48c44a` (matches T-463).
APP VA convention: `VA = 0x40000000 + APP_offset`; PA-0 page addresses are offsets in the
64 KiB page.

## 2. Reproduction

```sh
.venv/bin/python3 -u scripts/disassembly/t464_rescue_verify.py --check
```

Output: `=== TOTALS: 483 PASS, 0 FAIL ===`, exit 0. Two consecutive runs byte-identical.

---

## 3. V1 — SPBoot> specs decoded from PA-0

### 3.1 UART0

| Item | Evidence |
|---|---|
| UART0 init | `0x2D38`: `mov r2,#2`; `ldr r3,=0x0337F980` (pool `0x2D70` = 54,000,000); `sdiv r2,r0,r2`; `add r3,r2,r3`; `sdiv r0,r3,r0`; `sub r0,r0,#1` (=(54e6+baud/2)/baud − 1 = **468 = 0x1D4** for 115200); `str r0,[r3,#0x914]`; `strb r2,[r3,#0x910]` with `r3=0x10000000`; RMW `[0x10000901] |= 1` (`0x2D60..0x2D68`). |
| Caller / baud | `0x0DB8 ldr r0,[pc,#0x594]` → pool `0x1354` = `0x0001C200` = 115200; `0x0DBC bl 0x2D38`. |
| putc | `0x2D74`: polls `[0x10000911]&0x20` (`0x2D80..0x2D8C`), writes `[0x10000918]` (`0x2D98` CR-first special case for `\n`; `0x2DAC` write); `bx lr`. |
| getc | `0x2DB4`: polls `[0x10000911]&2`; reads `[0x1000091C]`; else returns `-1` (`mvneq r0,#0`). |
| Prompt | `0xF740` = `"SPBoot>"`; `0x6E4..0x728` copies `0x168` bytes from `0xF740` to `0x3F00C000`; `0x2F40` prints from `0x3F00C000`; `0x2F2C bl 0xC500` is the dispatcher call. |
| SP-Boot entry | `0x31D8` prints `0xE163` (`"Entering SP-Boot\n"`) via `0x2700` and loops `0x2DF8` (`0x31E4 b 0x31E4`); `0x2DF8` reads a line via `0x26EC → 0x2DB4`. |

**Framing caveat.** The PA-0 32-bit stream touches only UART-window offsets
`{0x901 (ldrb/strb), 0x910 (strb), 0x911 (ldrb), 0x914 (str), 0x918 (strb), 0x91C (ldrb)}`
in `0x10000900..0x10000924`. **No frame-format/line-control register is written**; the
image programs only the divisor, enables the UART/HW path, and uses status/TX/RX bytes.
Thus **115200 is byte-confirmed; "8N1" is not encoded in the PA-0 image** (it may be the
SoC reset default or a convention; verify at the bench with the logic analyser). Also note
the init touches `[0x10000901]` bit 0, outside the notes' stated `0x10000910..0x1000091C`
window.

### 3.2 Command table and dispatcher

`0xD814..0xDA14`, 16-byte stride, **32 entries** (not only the 9 named by the notes):
8-byte name, handler pointer at +8, help pointer at +12. Dispatcher `0xC500`: matches via
`0x2B20` (`0xC52C`), loads handler from `0xD80C + 16*idx + 0x10` (`0xC548`), passes
`r0 = token_count−1`, `r1 = tokens+4` (`0xC540/0xC54C/0xC550`), loops `cmp r4,#0x20`
(`0xC574/0xC578`), prints help via pointer at +0x14.

Named entries verified (name → handler, help):

| Command | Handler | Help string |
|---|---|---|
| `r` | `0xC978` | `r [b|w|h|l] [<saddr> [<size>]]` |
| `w` | `0xC9B0` (`→0xC5AC`) | `w [b|h|w|l] <startaddr> <val>` |
| `j` | `0xB97C` | `j <addr>` |
| `cachef` | `0xB6D8` | — |
| `loadfw` | `0xBC04` | `loadfw` |
| `uartld` | `0xBCD4` | `uartld <addr>` |
| `usbld` | `0xB0F4` | — |
| `chksum` | `0xB2F4` | `chksum <addr> <size>` |
| `dump` | `0xC930` | `dump [b|w|h|l] [<saddr> [<[+]eaddr>]]` |

Handler basics confirmed in bytes: `cachef 0xB6D8` (no args → `bl 0x870` cache-all thunk;
args parsed via `0xC9C0`, `bl 0xB34`; prints `sync all cache\n`/`sync %p, %u\n`/`flush done\n`);
`loadfw 0xBC04` (see §4d); `uartld 0xBCD4` (`bl 0xC9C0`, loops `bl 0x2DB4`, timeout
`0x1E8480` µs, prints `Load %u bytes\n`); `usbld 0xB0F4` (USB register init, `USB2.0`/
`USB1.1`); `chksum 0xB2F4` (parses addr/size, defaults `0x40000000`/`0x100000`, word-sum);
`dump 0xC930` (`bl 0xC7AC` with `r1=0x3F00C84C`).

### 3.3 Width table (the critical quirk)

`0xDBC8` (widths for char `-0x62`, valid flags at `0xDBDE`):

| Specifier | Index | Width byte | Valid flag |
|---|---:|---:|---:|
| `b` | 0 | 1 | 1 |
| `h` | 6 | 2 | 1 |
| `l` | 10 | **4** | 1 |
| `w` | 21 | **2** | 1 |

Only `b/h/l/w` have flag 1; all other chars in `b..w` have flag 0. The write loop
`0xCBC0` selects from `0xDBF4` indexed by width: `[1]=0xCBA8 strb`, `[2]=0xCBB0 strh`,
`[4]=0xCBB8 str`; the read printer `0x31F0` selects from `0xD698`: `[1]=0xCB90 ldrb`,
`[2]=0xCB98 ldrh`, `[4]=0xCBA0 ldr`. Alignment is checked: width 2 requires `addr&1==0`
(`0xC738`), width 4 requires `addr&3==0` (`0xC744`), else `bus error[%x], terminated`.

**`w` really is 16-bit and `l` is 32-bit.** The notes' quirk is confirmed exactly.

### 3.4 Base-0 parser and mandatory `0x`

`0xC9C0` is a custom base-0 parser (not a libc call):

- skips whitespace, optional `+`/`-`;
- `0x` or `0X` (`and r1,r1,#0xdf; cmp r1,#0x58` at `0xCA74..0xCA78`) → base 16
  (`0xCA80 mov r6,#0x10`);
- otherwise leading `0` → base 8 (`0xCA94 movne r6,#8`); otherwise base 10 (`0xCAA4`).
- digits `0-9`, `A-Z`/`a-z` down-cased; returns value and writes endptr if non-NULL
  (`0xCB84 cmp sl,#0; 0xCB88 strne r5,[sl]`).

Call sites: `w` calls `0xC9C0` at `0xC658` (address) and `0xC6EC` (value) with base `r2=0`;
`w` validates `*endptr == 0` (`0xC664 ldrb`, `0xC668 cmp`, `0xC66C beq`; error string
`addr/data value error >%.10s<` at `0xF617`; extra token warning at `0xF65B`). `r` calls
`0xC9C0` at `0xC860` (addr, `r2=0`) and `0xC898` (size; `r2` is zero from the previous
`ldrb` endptr check `0xC86C`) and validates endptr. **`j` (`0xB97C → 0xB994`) passes
`r1=0` (endptr NULL) and `r2=0`, and immediately `blx r0` (`0xB998`) with no check** —
hence `j 40000338` parses decimal **40000338 = 0x02625B52** and jumps there (crash).
`j 0x40000200` parses hex `0x40000200` correctly.

Consequences: `0x0000da0e` parses as hex `0xDA0E`; without `0x` it stops at `d` (after
octal `0000`) and `w`/`r` reject it (error), while a purely decimal-looking `j` target such
as `40000338` is silently accepted as decimal and jumps. The notes' mandatory-`0x` warning
is correct.

### 3.5 r output format

`r` handler `0xC978` calls `0xC7AC` with a default width slot = 1 and an argument-array
pointer. `0xC7AC` reads width char(s) (`b/h/l/w` → 1/2/2/4 at `0xC800/0xC81C/0xC820`,
`r7=1/2/4` at `0xC830/0xC83C/0xC848`), parses address and size via `0xC9C0`, then calls
`0x31F0(addr, size, width)` at `0xC918`. `0x31F0` prints header format `0xE175`
(`"..dump[%08x]sz0x%x\n"`) and per-word format `0xE196` (`"%08x"`), printing the line
address then the value (for `l`: 4-byte little-endian word, via `0xCBA0 ldr r0,[r0]`).
Thus `r l 0x40000b94 4` prints header `..dump[40000b94]sz0x4`, an aligned line at
`40000b90` with the word `00008e05` (from RAM `0x00008E05` = bytes `05 8e 00 00`), then
the ASCII column. After `w`, the same command prints `0000da0e`. The "MUST print
`00008e05`/`0000da0e`" checks are satisfied as substrings of the printed line.

### 3.6 w/j mechanics used by the rescue

- `w` wrapper `0xC9B0` loads `r2=0xCBC0`, `r3=1`, branches to `0xC5AC`. For
  `w l 0x40000b94 0x0000da0e`: width `l`→4, address `0x40000B94` (4-byte aligned),
  value `0xDA0E`; `0xC5AC` calls `0xCBC0` with `r0=addr`, `r1=width=4`, `r2=value`.
  `0xCBC0` selects `str` (`0xCBB8` at index 4) and performs a single 4-byte store at
  `0x40000B94` (`r7=r0+r1`, loop `cmp r4,r7`). Volatile RAM write only.
- `j` handler `0xB97C`: if args, parses `argv[0]` via `0xC9C0` (base 0, endptr NULL) and
  `blx r0`. `j 0x40000200` transfers to the APP trampoline.

---

## 4. V2 — rescue RAM-state claims

### 4a. RAM state at SP-Boot entry

- The first stage loads the flashed APP into `0x40000000` and hands to `0x40000200`
  (T-308 Q3: for `r1==0`, base constant `0x40000000`, entry `0x40000200`; UPD handoff stub
  `0x400124B0 cmp r4,#0x40000000`, `0x400124B8 ldr r3,[pc,#0x18]` → literal `0x40000200`,
  `0x400124BC blx r3`, `0x400124C0 blx r4`; checkpoint-3: APP linked at VA `0x40000000`,
  entered `+0x200` on both paths; the same buffer/handoff sequence runs for the normal
  `:DEF_FW2` boot). The normal boot therefore loads the signed C1 APP at `0x40000000`
  before the verifier runs.
- The APP `+0x200` trampoline writes `0x12345678` to `0x10001300` (`r2=0x10001000`,
  `str r1,[r2,#0x300]` at `0x40000228`) and branches `0x4000022C` to `0x40000338`.
- Before the verifier: the gate `0x4000081C` reads header fields at `0x3F000000`
  (`+0x14=0x31B`, `+0x1C=0xE38400`, `+0x0C=0x40000` per the captured state) and writes
  `AD0/AD4/AD8/ADC` into the AD record `0x40000AD0..0x40000ADF`: `AD0=0x63600`,
  `AD4=0x71C2`, `AD8=0x200`, `ADC=0`. The verifier at `0x40000524..0x40000530` also
  updates `[0x40000AD0+0xC]`.
- **Nuance (correction of "remain intact"):** `[0x40000000..0x40040000)` is not byte-exact
  untouched: the verifier/gate modify the AD record `[0x40000AD0,0x40000AE0)`. The table at
  `0x40000B00` and the expected sum word `0x40000B94` are unchanged (`0x8E05` in both stock
  and signed APP); no literal reference to `0x40000B94` exists in the verifier range, and
  the console path uses only `0x3F00C000`/`0x3F00C4D1` state (template/buffer). The header
  at `0x3F000000` fields are read, not written, on this path. Exact console stack placement
  is not byte-fixed; the APP entry resets SP itself (see 4c), so stale console stack frames
  are not carried into APP main.

### 4b. Patch below the summed ranges; second pass matches

- All six summed logical ranges start at byte offset `>= 0x20000` (smallest byte is
  `0x100*0x200 = 0x20000`; range 1 splits `[0x20000,0x40000)` direct RAM +
  `[0x40000,0xB9800)` ROM). `0xB94 < 0x20000`, so the forced expected word at
  `0x40000B94` is outside every summed range and does not alter `r7`.
- Signed C1 APP sum: `uxth(r7) = 0xDA0E`; stock = `0x8E05`; `[0x40000B94]` stock and
  signed = `0x00008E05` (C1 cave is `[0xE38274,0xE38348)`, 170 changed bytes, all inside
  range 6 `[0xE37C00,0xE38400)`; V1/V2/V3/site edits are outside all summed ranges).
- Mismatch path `0x400005A0..0x400005E4`: prints `cksum: %04x != %04x` (`0x40000A14`) →
  `cksum: da0e != 8e05`; calls `0x40000910` which is `mov r0,#1; bx lr`; `r6=1`,
  `bne 0x400005D4`; prints `can't recovery\n` (`0x40000A31`); table index `r3=3` selects
  `0x40000A95` format `"(%d)ASSERT:load failed\n"` with `r1=r6=1` → **`(1)ASSERT:load
  failed`**; then `0x40000788 ldr r3,=0x31D8; 0x4000078C blx r3` enters the BootROM
  `SPBoot>` console before APP main/peripheral init.
- After the patch, second pass: `0x40000200` trampoline → `0x40000338`; gate recomputes
  the AD record fresh from the header; verifier initializes `r7` fresh (`0x400003EC
  mov r7,fp` with `fp=0` at `0x3CC`); sums are identical to the signed-image sums
  (`0xDA0E`); `0x40000598 cmp r1,r2` with `r2=[0x40000B94]=0x0000DA0E` → equal →
  `beq 0x400005E8` accept tail.

### 4c. `j 0x40000200` → accept tail → APP main

- `j` `0xB994` parses `0x40000200` and `blx r0` (`0xB998`); trampoline writes marker and
  branches to verifier; second pass matches; accept tail `0x400005E8`:
  `bl 0x40000878` (snapshot), `bl 0x4000DF48`, copy `0x674` bytes from `0x40E37C00` to
  `0x3F000000` (`0x400005F4..0x4000061C`), `bl 0xB34`, copy `0x40E38274` to `0x3F00E000`
  region, then `0x40000740 bl 0x40000918` (writes four pointers at
  `0x40000BC0..0x40000BCC` from literals: `0x40029DBC`, `0x40029314`, `0x40029E04`,
  `0x4002A174`), waits, `0x40000758 ldr r3,[pc,#0x88]` → pool value **absolute `0x788`**
  (BootROM pre-handoff teardown: `mrc p15,0,r3,c1,c0,0`; clears SCTLR bits; cache
  maintenance), `0x40000760 mov r3,#0x40000000`, `0x40000764 b 0x4000078C`, and
  `0x4000078C blx r3` jumps to `0x40000000`. Note the address trap: the pool literal
  `0x788` is the BootROM teardown, not the APP offset `0x40000788` (which is the console
  helper at `0x40000788 ldr r3,=0x31D8; blx r3`).
- `0x40000000` is `b 0x40000EC0` (word `0xEA0003AE`). APP entry `0x40000EC0` reads
  `mrc p15,0,r1,c0,c0,5` (**MPIDR**, not MIDR), then sets SP = `0x3F010000` minus
  `(MPIDR&3)<<11` (`movw sp,#0; movt sp,#0x3F01; …`), and initializes VBAR etc. Thus the
  console's stack frames are discarded at APP main entry.
- This is a **static** path verification; no live execution was performed under the HOLD.
  The only residual runtime unknown is the real device's execution of the path itself
  (outside offline scope), not a byte-level mismatch.

### 4d. `loadfw` fallback

Handler `0xBC04`: `bl 0x3B64` (ID/match), then
`mov r1,#0; mov r0,#0x3F000000; bl 0x5040` (`nandGetRsvHeader failed` on error; 0x5040
reads the header into `r6=0x3F000000` via vtable `blx sl`, checks signature `0xBEEF` via
`movw r3,#0xBEEF; cmp r2,r3`, and clears bit0 of `[0x10004054]` at `0x5148 bl 0x25E0`
with `r0=0,r1=1` on success; T-300's measured `0x0100` already has bit0=0, so no net
change); `ldr r0,=0x3F000200; bl 0x1B68`; then
`mov r0,#0x3F000000; mov r1,#0x40000000; bl 0x5208` (`r2=0`, `r7=r1=0x40000000`; 0x5208
reads the APP via `0x4E34` to `r7` and checks header sums, returning 0 on match). Errors
print `dramParam failed`/`nandLoadFW failed`; success returns 0 to the dispatcher, prompt
continues. After reload the signed C1 APP is back at `0x40000000` with
`[0x40000B94]=0x00008E05`. No NAND write call is made by the handler.

Optional `cachef 0x40000b94 4` calls `0xB34` (publish-for-fetch) after parsing; it is not
required for the CPU store/load coherence of the patch and is harmless.

---

## 5. V3 — stock revert version gate

- Stock container APP slice at `0x8FE3D20` hashes equal to the stock APP slice
  (`80350bd2…`); signed APP part `7557e157…c44a`.
- Signed (running) C1 APP: word at `0x40486094` (APP offset `0x486094`) =
  `0xE3A02000` (`mov r2,#0`), word at `0x40486228` (offset `0x486228`) = `0xE3530000`
  (`cmp r3,#0`) → running CurrVer (2,0,0). Stock: `0xE3A02006`/`0xE3530006` → 2.00.06.
  V1 byte at APP offset `0x9A0`: `0x36 '6'` → `0x37 '7'` (candidate FFSD revision).
- T-461 build report §3.1/§8: only `NewVer > CurrVer` passes; table row
  `mod (CurrVer 2.00.00) | stock 2.00.06 | **OK**` — "2.00.06 > 2.00.00 → install the
  genuine stock (true byte-identical rollback)"; §13.3 "signed×stock install (true
  rollback)". T-462 validation: "genuine-stock `2.00.06` revert held open"; the T-443
  key-swap is on the install sitting for the self-signed image, not on the genuine stock
  file. Genuine stock file hash equals the notes' pin.
- Therefore the notes' claim that the genuine stock 2.00.06 passes the gate directly
  without key-swap is supported by the record and the bytes.

---

## 6. V4 — H13-unreachability citations

- **checkpoint-3 S2 (CONFIRMED-static, scoped):** "the card path is reached **only on a
  first-stage LOAD failure**"; "No held route returns a post-handoff APP failure to the
  card path." The held post-handoff verifier failure goes to the ROM `0x31D8` console
  (confirmed in §4). The "first stage loads the flashed APP cleanly" half is supported by
  the boot model (T-308 Q3/handoff; checkpoint-3 APP linked at `0x40000000`, entered
  `+0x200`), while S2 itself establishes only the load-failure trigger; the first stage
  overwrites its own area at `0x40000000` because the APP is loaded to the same base.
- **T-300 capture:** `round 1b src 0x100040b4: 00000000 00000000 00000000 00000000` and
  the decode line `0x100040B4..B8 (the key-gate descriptor) = 0000000000`; the capture
  actually covers `[0x100040B4,0x100040C4)` all zero, stronger than `B4..B8`.
- **UPD cold-boot skip-load:** `0x400009EC ldrb r1,[r3,#0xB4]`;
  `0x400009F8 cmp r1,#0`; `0x40000A04 beq 0x40000C68` (verified target). With
  `[0x100040B4]==0` it jumps over the button loop (which contains `Button pressed`
  `0x4008F04D`, `for %d/%d ms` `0x4008F05D`, `skip load FW\n` `0x4008F06C` at
  `0x40000C60..0x40000C64`) directly to `0x40000C68`; T-041 records the same strap reads.
  The notes' beq claim is exact.

---

## 7. V5 — risk register

| Risk / property | Byte/record evidence | Mitigation / assessment |
|---|---|---|
| Wrong width (`w` vs `l`) | Width table: `w=2`, `l=4`; write table `0xDBF4[4]=str`, `[2]=strh`, `[1]=strb`; `w` requires addr alignment. | Use `l` (4 bytes). **Nuance:** for this exact target/value, `w w` would also yield `0x0000DA0E` because the high halfword of `0x00008E05` is already zero; `w b`/omitting width writes only the low byte → `0x00008E0E` (mismatch) and is the real trap. `l` remains the correct 32-bit choice. |
| Missing `0x` prefix | Base-0 parser: `0x`→hex, leading `0`→octal, else decimal; `j` skips endptr validation, `w`/`r` validate it. | Always use `0x`-prefixed hex. `j 40000338` → `0x02625B52` crash confirmed; `w l ... 0000da0e` errors rather than writing (stops at `d`). |
| Pad voltage measure-first | T-085: logic level `1.8 V vs 3.3 V` is UNKNOWN — do not assume 3.3 V; no electrical claim; C2/C3 candidates not grounded. | Mandatory order: battery out → measure pad DC voltage with normal battery/DC source → only then attach Bus Pirate with matching logic level; never feed 3.3 V into a 1.8 V pad. This is hardware advice, not byte-proven by the firmware. |
| RX drive protection / VOUT | T-085 warns a logic-analyser capture before the electrical map risks driving an unknown-voltage pad. | Listen-only first (high-Z + 1 kΩ series); never connect Bus Pirate `VOUT` to camera; only drive RX through a 1 kΩ series resistor after `SPBoot>` is confirmed. Engineering mitigations (not firmware facts). |
| Volatile-only patch | `w` handler path calls only parser `0xC9C0` + CPU store loop `0xCBC0` → `str`; no NAND/flash writer call; target `0x40000B94` is loaded APP RAM (and below CodeSentry Region 0 start `0x40001820` per T-461 §9). | Power loss clears RAM; next boot reloads the signed C1 APP from NAND, verifier computes `0xDA0E` vs `0x8E05` → mismatch → SP-Boot again; rescue repeatable. Notes says "RAM only (volatile)"; the return-to-assert consequence is implied and verified here (suggest stating explicitly in a future notes revision). |
| `w` is a general write command | `0xC5AC` accepts arbitrary address/value; only the exact sequence targets `0x40000B94`. | Copy the exact commands; step 1 read check (`00008e05`) and step 3 (`0000da0e`) gate the write. |

---

## 8. Discrepancies and nuances vs the notes (exact)

1. **Assert argument:** notes §2 says `(3)ASSERT:load failed`. The bytes select the format
   `"(%d)ASSERT:load failed\n"` (`0x40000A95`) with table index `r3=3` (`0x40000A95` via
   `0x40000A00 + 3*4`), but the printed argument is `r1=r6=1` (`0x400005DC mov r1,r6`)
   because `0x40000910` returns 1 (`0x400005AC..0x400005B4`). The rendered text is
   **`(1)ASSERT:load failed`**. All other root-cause numbers and strings match.
2. **Trampoline end-exclusive range:** notes §2 says `0x40000200..0x4000022C`; with the
   notes' own end-exclusive convention the branch instruction at `0x4000022C` is outside
   that range. Complete span: **`[0x40000200,0x40000230)`** (writes through `0x40000228`,
   branch at `0x4000022C`).
3. **8N1 framing:** the PA-0 image programs 115200 (divisor 468) and UART enable/status/data
   only; no frame-format register write exists in the image (scan of `0x900..0x924`). Treat
   `8N1` as an assumption/default to verify with the logic analyser, not as a byte-proven
   fact.
4. **UART MMIO range:** the notes say `0x10000910..0x1000091C`, but `0x2D38` also RMWs
   `[0x10000901]` bit 0. Minor omission, no behavioral conflict.
5. **"[0x40000000..0x40040000) remain intact in RAM":** not byte-exact — the gate
   (`0x4000081C`) writes the AD record `0x40000AD0..0x40000ADF`, and the verifier updates
   `[0x40000AD0+0xC]`; the table `0x40000B00` and `[0x40000B94]=0x00008E05` are intact.
   The header fields at `0x3F000000` are read-only on this path; the prompt template/buffer
   live at `0x3F00C000`/`0x3F00C4D1`, outside the header.
6. **"`w w` wrong width":** confirmed `w=2`; however on this exact word the upper half is
   zero so `w w` would also produce `0x0000DA0E`; `w b`/no-width gives `0x00008E0E` and
   fails. Keep `l`.
7. **`loadfw` side effect:** on header validation success `0x5040` clears bit 0 of
   `[0x10004054]` (`0x5148 bl 0x25E0`, `r0=0,r1=1`); the measured T-300 state `0x0100` has
   bit0 already 0, so no net change. Header and APP are reloaded from NAND; no NAND write.
8. **`r l ...` output:** the exact output is a `..dump[...]sz0x4` header plus an aligned
   line; `00008e05`/`0000da0e` appear as the `%08x` value word (substring requirement
   satisfied).
9. **Notes' command list:** lists the 9 commands used by the rescue; the table actually has
   32 entries (also `fill`, `memcpy`, `nandrd`, `nandblk`, `help`, etc.). Not a conflict,
   just scope.
10. **Power loss consequence:** notes says the patch is volatile/RAM-only; the explicit
    "power loss returns to the assert state and repeating works" is verified by the bytes
    here (signed sum `0xDA0E` vs unpatched `0x8E05` → SP-Boot), not by an explicit sentence
    in the notes.

---

## 9. Pre-handoff self-check

1. **Bytes/operands/ranges:** all quoted instructions were checked as raw A32 words at their
   exact offsets/VAs (PA-0 offsets and APP VAs distinguished; literal-pool targets computed
   from the instruction encoding, e.g. `0x400124B8` pool `0x400124D8` = `0x40000200`;
   `0x40000758` pool `0x788` = BootROM teardown, while `0x40000788` is the APP console
   helper). End-exclusive ranges are stated; the trampoline correction is called out.
2. **Branch target/CFG:** `b`/`bl`/`blx` targets recomputed mechanically
   (`0x4000022C→0x40000338`, `0x4000059C→0x400005E8`, `0x40000764→0x4000078C`,
   `0x40000A04→0x40000C68`); actual accept-tail path and mismatch tail are followed from
   the bytes, not source order.
3. **Source→destination flow:** `w l` parses `0xDA0E` and stores one 32-bit word at
   `0x40000B94` (aligned); `r l` reads 4 bytes and renders `%08x`; `loadfw` reads NAND →
   `0x3F000000`/`0x40000000`; `j` transfers to `0x40000200`. Runtime gaps: no live
   execution (HOLD), exact console stack not byte-fixed (APP entry resets SP), 8N1 not
   byte-proven, hardware voltage not measured.
4. **Credible alternative interpretations:** (i) if the board's BootROM/default UART
   framing is not 8N1, the banner may be garbled — bench check with logic analyser first;
   (ii) if a stale/wrong `[0x3F000000]` header makes the gate select other ranges, the
   notes' optional `loadfw` restores header+APP before the patch; (iii) if the verifier
   state were not reinitialized on `j`, the second pass might differ — the gate rewrites
   the AD record and `r7` initializes fresh, and `0x40000B94` is outside all reads;
   (iv) `w w` would work here only accidentally (zero high half), so do not generalize.
5. **Labels/stop condition:** V1–V5 are PASS with the one 8N1 sub-item not byte-proven and
   the listed nuances; V2 is static-only under the HOLD (no live claim); all input hashes
   are pinned and the script fails closed on drift; no Linear writes, no camera/build/live
   action, bytes stay out of git.

---

## 10. Handoff / next smallest experiment

- **Deliverables:** this report + `scripts/disassembly/t464_rescue_verify.py`
  (483 PASS / 0 FAIL, deterministic; script SHA-256 `3b10b767…b689b30`).
- **Strongest evidence:** all V1 command/width/parser facts, V2 `0x40000B94`/range-6 sum
  logic, the accept tail and `j` path, V3 readback words, V4 S2/T-300/UPD branch, and V5
  volatile/store facts are directly byte-backed. The only unproven facts are physical:
  8N1 framing, the pad's actual logic level/pin assignment, and live execution.
- **Recommended next smallest experiment (offline/owner decision):** the owner decides the
  fork; under the HOLD nothing runs. If the bench route is chosen, first confirm the two
  physical premises with battery/measure/current-limited listen-only setup per §5 (measure
  pad voltage first; confirm the exact banner/strings on a high-Z logic analyser before
  driving RX), and keep the notes corrections (`(1)ASSERT`, 8N1 assumption, `[0x40000AD0]`
  AD-record write) in the session card. No camera action was taken or authorized by this
  task.
