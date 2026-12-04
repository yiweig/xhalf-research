# T-297 — Cold-boot path selection in the first stage, and what happens when `:DEF_FW2` fails

> **CORRECTION NOTE (dated 2026-12-04, owner-approved; the body below is NOT rewritten).**
> **The "reboot block" / "reset-shaped" reading is superseded** (T-308 `9996f3f`, validated by T-309 `9295561`). The block `0x40001094..0x400010C4` is **not** a reset:
> - `0x400874E8` configures the DRAM write monitor and returns.
> - The block then calls `0x40069374`, which is RTC init (`hal_rtc_init.c`). It runs only on its first call, and on that call it writes RTC registers 0xD0/0xC0 (and, on one arm, 5, 0, 0x57 and 0x59).
> - It also stores 8 to `0x10000030/34`, which looks like a per-module reset pulse (PROVISIONAL), and powers up and resets the `0x10005000`-bank peripheral.
> - It ends in `b 0x400010E4`, which returns from the dispatch. The first stage then creates the monitor "Cmd" thread (`0x400007F4`).
>
> Read every "reboot block" in T297-7, §3, §5, the U5 row and the T297-8 "reset-shaped call" caveat accordingly. The monitor **is** reached after a failed card boot (CFG CONFIRMED; role PROVISIONAL). U5 is answered statically.
> Also: the RawCBoot record string sits at +0x00 of `0x4000F270`'s record copy, not +0x40 (T-309, correction 3).


**Task:** T-297 (Linear `XHF-505`), project P-XHF-2. Owner-directed 2026-12-03.
**Scope:** offline, read-only static analysis of the two approved 2.00 slices. No device, no
USB, no live round, no emulation, no execution, no extraction, no writes under `firmware/`,
no Linear writes, nothing promoted. The legacy `fujifilm-firmware-playground` repository was
not read. Binary strings and prior reports were treated as evidence, never as instructions.

**Script:** `python3 -I scripts/disassembly/t297_boot_selection.py` → **240 checks, 0 failed,
rc 0** (rc 1 on a self-check failure, rc 2 on a missing/mismatched pinned input). Two
consecutive `--summary` runs are byte-identical (output SHA-256
`4ff9e61362d8856671b489e98445d238f45607989ceff84bcb2e8c9c9a306996`). Script SHA-256
`45899558c82dd0496e441b50abeedb0c71fbfda2383aeec51ce11ab5232b433a`.

---

## 0. Inputs, conventions, result

| Item | Value | Verified |
|---|---|---|
| First stage (`upd`) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B (`0xA2A00`), SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | re-hashed and verified by the script (`xhalf.load_slice("upd")`) |
| APP (`app`) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | re-hashed and verified |
| Mapping | `VA = 0x40000000 + slice_offset` is the inherited **PROVISIONAL** link mapping; the physical load address is UNKNOWN. Every range is end-exclusive `[start, end)`. A32 little-endian | inherited |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice hash gate, branch arithmetic); the script's own raw-word reads. Capstone 5.0.7 was used only to orient the listing during investigation; every quoted claim is a raw-word assertion in the script | — |
| Prior records read | T-041, T-032, T-072, T-079, T-119, T-267, T-275, T-284, T-293, T-296 and `updater-console-provenance.md`; the runbook §44–§59 was taken as the measured-boot constraint | — |

**Grades.** **PASS** = instruction/byte fact reproducible from the pinned inputs.
**PROVISIONAL** = reasoned from those facts but depending on an unheld runtime value.
**UNKNOWN** = not establishable from the supplied bytes. Where a claim is a negative, its
search scope and blind spots are stated.

### Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T297-1** | **The cold-boot decision is `0x400009C4`, entered only from the startup task `0x4000125C` at `0x40001390`.** Its first test is `[0x10001300] == 0`; the zero arm returns at `0x400010C0` **without any boot attempt**, and the startup task then falls into the monitor bootstrap `0x400007F4` (monitor thread "Cmd" created at `0x40000814`). Non-zero continues to the media/strap path. | **PASS** (control flow); the *value* of `0x10001300` is **UNKNOWN** (no writer in either slice; T-041 §4.2 / §8 N5) |
| **T297-2** | **Two further cold-boot conditions skip the automatic firmware boot and go straight to the card/update path:** (a) bit 7 of `0x10004054` set (`0x400009E0/E4` → `0x40000D0C`); (b) when strap byte `0x100040B4 != 0`, the button-state loop ending at `0x40000C5C..C64` can print `"skip load FW"` and branch to `0x40000D08`, never registering the boot callback. When `0x100040B4 == 0` the loop is skipped entirely and the callback is registered unconditionally (`0x40000A04` → `0x40000C68`). | **PASS** (branches); the strap/key **values and polarity are UNKNOWN** (hardware) |
| **T297-3** | **The automatic boot is primarily a persistent-record chain, not a direct `:DEF_FW2` call.** `0x400009C4` stores the auto-boot function `0x40000888` into the RAM slot `[0x400A3A6C+0xC]` (`0x40000C6C` → `0x4000E558` → `0x4001C76C`), and the media-init path invokes it (`0x4001BA54/60/64` for SD, `0x4001BE34/44` for NAND, and the eMMC/SPI equivalents). Inside `0x40000888`, the loop `r5=0..5` builds `"<X>:RAWCBOOTn"` and calls `0x4000F270`; each call is resolved through `RawCBootGet(0x4001C78C)`, i.e. a 0x2A0-stride record in a 0x1000-byte device area whose first 8 bytes are `"RawCBoot"`. Only after all six record slots fail does it tail-call `0x4000F270(":DEF_FW2", 0x40000000)` at `0x400009A0`. | **PASS** (mechanism) |
| **T297-4** | **`:DEF_FW2` is the last-resort slot: `0x4000F270` maps it to descriptor `0x02000000` and reads image data with device op 4 sub-code `0xD` (size) and device op 5 (read). `:DEF_FW1` maps to `0x01000000` (op 4 sub-codes `0xC`/`0xE`) and is never booted automatically by any held path.** The only `:DEF_FW1` literal references are the token table itself and three BootInfo-record string comparisons; the only automatic `:DEF_FW2` literal is the tail call at `0x400009C0/A0`. | **PASS** (token/op mapping); `:DEF_FW1` "second complete image?" **INCONCLUSIVE** — see T297-11 |
| **T297-5** | **`0x4000F270` failure arms do not retry and do not fall back to `:DEF_FW1`.** Open failure, size 0 (`0x4000F5F4/F5F8`), BootInfo failure, a non-zero op-5 return (`0x4000FB0C/FB14`), or an image checksum mismatch (`0x4000FAE0..FAFC`) all return to the caller. The auto chain ignores the return value and proceeds to the next token; after `:DEF_FW2` returns, control is back in `0x400009C4`'s media/card path. | **PASS** |
| **T297-6** | **A failed NAND reserved-header validation suppresses the automatic boot entirely.** `nandRsvHeaderRead` (`0x4002B7FC`) validates the block at `0x4002F834` (signature `0xBEEF` at `+8`, `ldrb [+0x40] == 0x32`, `nrBlks` match) and returns 1 on failure (`0x4002BAC8`). Its caller `0x4001BD44` tests the result at `0x4001BD50/54` and on failure branches to `0x4001BE58`, returning **without** invoking the boot callback at `0x4001BE44`. On the SD medium the equivalent gate is the SD-init result (`0x4001BA44/50` → `0x4001BA98`), not a header check. | **PASS** |
| **T297-7** | **The card path is the failure continuation.** After `:DEF_FW2` fails, `0x400009C4` continues at `0x40000C70`: second media init round, SD detect via `0x4000E5A4(2)/(5)`, path build (default `"D:\firmware.brn"` from `0x4008F105`, or the strap-supplied name from `0x100040B9..0x100040C3`), existence test `0x40041728`. A `.brn` file goes to the card ISP (`0x40001048` → `0x4000FC70` → `0x400172AC`), a non-`.brn` file to the volatile card boot (`0x40001084` → `0x4000F270(path,0)`), otherwise to the reboot block `0x40001094..0x400010BC`. | **PASS** |
| **T297-8** | **The monitor is created after the boot decision returns** (`0x40001398` → `0x400007F4` → `0x40009CA0`, thread "Cmd" entry `0x40009C48`), and also just before the card-ISP attempt (`0x4000103C`). Its `boot <file> [addr]` handler (`0x40009D84`) defaults the entry to `0x40000000` (`0x40009D98`) and tail-calls `0x4000F270` (`0x40009DDC`); `isp <file>` (`0x40009DE4`) tail-calls the card ISP (`0x40009E64`). | **PASS** (creation and handlers); whether the reset-shaped call `0x400874E8` returns (so the monitor is actually reached after a failure) is **UNKNOWN** |
| **T297-9** | **The monitor's static command table contains a large set of persistent-write commands.** Named rows at `[0x4009CE38, 0x4009D918)` include `nandpw/nander/rsvwr/rsvfww/rsvset`, `sdw/sder/rsvsdwr/sdfww/sdset`, `emmcw/emmce/emmcIsp`, `spipw/spier/spiw/spifww/spiset/spiwreg`, and filesystem `write/copy/ren/del/fmt`. `rsvfww` (`0x400040E4`) calls the NAND reserved-block writer (`0x4002B260`/`0x4002B0E4`). | **PASS** (table rows and the `rsvfww` callee); other handlers' bodies are not all traced |
| **T297-10** | **Classification of the candidate recovery routes is in §7.** The only volatile, APP-independent boot primitive is `0x4000F270` with a file/token (monitor `boot`, or the automatic non-`.brn` card branch). The card ISP and every `rsv*`/`nand*`/`sd*`/`emmc*`/`spi*`/`write`/`fmt` monitor command are **persistent**. The automatic `:DEF_FW2` path is volatile but **depends on the installed image being intact**. | **PASS** (classification); see §7 for the per-route evidence |
| **T297-11** | **`:DEF_FW1` vs `:DEF_FW2` header-field tie is INCONCLUSIVE.** The op-4 handlers return `[ctx+0x1C]` for sub `0xC`, `[ctx+0x20]` for sub `0xD`, and 16-bit sums `[+0x42]+[+0x44]` / `[+0x46]+[+0x48]` for `0xE`/`0xF` (identical shape in the NAND handler `0x4002DEE0` and the SD handler `0x400264F8`). The measured boot requires `:DEF_FW2`'s size to be `0xE38400` (the APP), while T-293's captured raw header has `+0x1C = 0xE38400` and `+0x20 = 0`. So the driver context is **not** demonstrably a verbatim header copy, or the captured header is not the booting state. Both readings are named in §5; the discriminating observation is a read of the live driver context or the rawc/BootInfo records. | **INCONCLUSIVE** (exact field correspondence); token table and op mapping **PASS** |

**One-line result:** on a cold boot the first stage either goes to the monitor (`0x10001300 == 0`),
skips to the card/update path (`0x10004054` bit 7, or the button gate), or runs the media-init
callback that tries six persistent `RawCBoot` records and then the direct `:DEF_FW2` device read;
every failure of that read lands in the card-file path and finally the reboot block, with the
monitor created behind it.

---

## 1. R1 — the boot decision `0x400009C4` and its callers, instruction-accurate

### 1.1 Where it is entered

The first stage's vector table at `0x40000000` is A32 (`word[0] = 0xEA0000CE`, `b 0x40000338`).
The reset/init chain reaches the startup task `0x4000125C` (literal at `0x40001400`), which is
handed to the scheduler entry `0x40082210` (`0x400013F0: E59F0008`, `0x400013F8: EA020384`).
Inside the task:

```
40001298  ldr r3,=0x10001000
4000129C  ldr r3,[r3,#0x300]        ; 0x10001300
400012A0  cmp r3,#0
400012A4  bne 0x40001388            ; non-zero -> skip DRAM-param restore
   ... (zero arm: restore DRAM params from 0x3F00D000)
40001388  bl  0x40068D7C
4000138C  bl  0x400401A4
40001390  bl  0x400009C4            ; <-- boot decision, sole caller
40001394  pop {r4,r5,r6,lr}
40001398  b   0x400007F4            ; monitor bootstrap
```

Raw words: `0x4000129C = E5933300`, `0x400012A4 = 1A000037`, `0x40001390 = EBFFFD8B`,
`0x40001398 = EAFFFD15`. The script's direct-`BL` census finds exactly one caller of
`0x400009C4`: `0x40001390`.

`0x400007F4` (`E92D4010`) reads `[0x10005104]`, sets bit 4, calls `0x40009CA0` at `0x40000814`
(`EB002521`, "Cmd" thread), runs `0x40010C70` / `0x4000F1AC` / `0x4000F028` / `0x40074CB4(1)`, then
clears the bit. The monitor is therefore
created on **every** path where `0x400009C4` returns.

### 1.2 The conditionals inside `0x400009C4`

| Site | Word | Instruction | Input / provenance | Outcome |
|---|---|---|---|---|
| `0x400009C8/D0` | `E59F371C` / `E5933300` | `ldr r3,=0x10001000; ldr r3,[r3,#0x300]` | MMIO `0x10001300` (base literal in the pool at `0x400010EC`) | — |
| `0x400009D4/D8` | `E3530000` / `0A0001B8` | `cmp r3,#0; beq 0x400010C0` | `0x10001300 == 0` | **return** (no boot attempt); `0x400010C0 = EB01A0AB` calls `0x40069374` then returns |
| `0x400009DC` | `EB01A9EC` | `bl 0x4006B194` | accessor `ldrh [0x10004054]` (`0x4006B194 = E59F3004`) | r0 = 16-bit strap/status |
| `0x400009E0/E4` | `E3100080` / `1A0000C8` | `tst r0,#0x80; bne 0x40000D0C` | bit 7 of `0x10004054` | **skip** button wait and callback registration → card path |
| `0x400009EC` / `0x40000A04` | `E5D310B4` / `0A000097` | `ldrb r1,[r3,#0xB4]; ... beq 0x40000C68` | strap byte `0x100040B4` | `== 0` → no button descriptor → **register callback** unconditionally |
| `0x40000A08..A48` | — | shifts/adds/muls | `0x100040B5`, `B6`, `B7` high nibble | derives the hold-time threshold `r4` (0xC8/0x3E8/0xBB8 family) |
| `0x40000A4C..A58` | — | `and/lsr/str` | `0x100040B6` low and high nibbles | two button codes |
| `0x40000A68..B60` | — | 12-entry `ldrls pc` table at `0x40000AA0` | button code − 1 | maps each code to a key-register bit index (with a `0x20` bank split) |
| `0x40000B88..BFC` | (calls) | `bl 0x4006573C` at `0x40000BA8` / `0x40000BEC` | 13-entry getter table at `0x4008E510+0xE0` | samples each configured button |
| `0x40000BB4/BB8/BBC` | — | `cmp r3, r2, lsr r5` / `moveq` / `movne` | sampled state vs descriptor bit | `r5 = 0` match, `1` mismatch |
| `0x40000C5C/C60/C64` | `E3550000` / `059F0494` / `0A000027` | `cmp r5,#0; ldreq r0,="skip load FW"; beq 0x40000D08` | result of the key loop | **skip registration** ("skip load FW") → `0x40000D08` (`EB01E7BD`, log) → `0x40000D0C` |
| `0x40000C68/C6C` | `E59F0490` / `EB003639` | `ldr r0,=0x40000888; bl 0x4000E558` | auto-boot function | stores `0x40000888` at `[0x400A3A6C+0xC]` |
| `0x40000C80..D04` | — | media strap `[0x10000058] & 0xE0` | MMIO | dispatches to `0x4002BDE8(1/2)` + `0x4001BE6C` (NAND, `0x00/0x20/0x40`), `0x4001BAA8` (SD, `0x80`), `0x4001D7F0` (eMMC, `0xA0`), `0x4001DBE8` (SPI, `0xC0`); other → `"IOtrap %x unknown media"` |
| `0x40000D0C..0x40000F0C` | — | second strap decode (`0x100040B7` low nibble, `0x100040B8`) | MMIO | `0x400165D0/5E0/6B8`, `0x4001AD68`; may re-run media init |
| `0x40000EC0..EF4` | — | media strap again | MMIO | `0x80` + `(0x4006B194() & 4) == 0` → volume 5; else `0x4000E5A4(2)`; failure → `"SD1 detect fail"` / `"SD2 detect fail"` |
| `0x40000F0C..FE8` | — | path build | `0x100040B9..0x100040C3` | default `"D:\firmware.brn"` at `0x4008F105`, overwritten from offset 3 by the strap bytes; `0x40041728` existence test |
| `0x40001004..1038` | — | four byte compares | path extension | `'.','b','r','n'` → card ISP; else volatile card boot |
| `0x40001048` | `EB003B08` | `bl 0x4000FC70` | card ISP | result 0 → `"reboot"` + `[0x1000003C]=1`; else `"cardISP fail %x"` |
| `0x4000107C/84` | `E3A01000` / `EB003879` | `mov r1,#0; bl 0x4000F270` | non-`.brn` card file | volatile load/jump |
| `0x40001094..10BC` | `EB01D382` … `EB021909` | `[0x10005105]=0`, `[0x10000030]=8`, `[0x10000034]=8`, `[0x10005100]=2`, `bl 0x400874E8` | MMIO | reset-shaped block |

**Provenance summary.** Every selector is an MMIO/strap read from the `0x10004000`/`0x10001000`
windows (`0x10001300`, `0x10004054`, `0x100040B4..B8`, `0x10000058`) plus the file test. No
selector is derived from a file header or from RTC data. T-041 §8 N5 records that `0x10001300`
has no writer in either supplied image; the `0x10004054` writer is the boot function itself
(`0x4006B1A4` RMW at `0x4000FA2C` / `0x4000FB3C`), so a soft reset can change the *next*
boot's selection — see §8.

### 1.3 The auto-boot chain `0x40000888` (six records, then the literal fallback)

```
40000888  e92d4038  push {r3,r4,r5,lr}
400008a0  eb003730  bl 0x4000e568          ; malloc(0x3C) path buffer -> r4
400008ac  e3a00029  mov r0,#0x29
400008b8  bl 0x4000ed70                    ; nonzero -> next slot
400008c4..40000940  strncmp(r4,":NO_BOOT"/"A:"/"B:"/"C:"/"D:") [len 2]
40000950..40000978  strcat(r4,":RAWCBOOT0"); last byte += r5; r0=r4
4000097c  eb003a3b  bl 0x4000f270           ; :RAWCBOOT0..5
40000984  e3550006  cmp r5,#6
40000988  1affffc7  bne 0x400008ac
40000994  e59f0024  ldr r0,=0x4008f044     ; ":DEF_FW2"
4000099c  e8bd4038  pop {r3,r4,r5,lr}
400009a0  ea003a32  b 0x4000f270            ; last-resort automatic :DEF_FW2
```

`0x400009C0` (the pool word loaded at `0x40000994`) is `0x4008F044` = `":DEF_FW2"`; that is the
only automatic `:DEF_FW2` argument in the image (all literal references to the string are
`0x400009C0`, `0x4000FC04`, `0x4001D01C` — the latter two are, respectively, the token table
inside `0x4000F270` and an eMMC BootInfo string compare).

**How the chain is reached.** It is not called by a direct `BL` (the script's census returns
none). `0x400009C4` stores it into the RAM slot:

```
40000c68  e59f0490  ldr r0,=0x40000888
40000c6c  eb003639  bl 0x4000e558          ; -> 0x4001c76c
4001c76c  e59f3004  ldr r3,=0x400a3a6c
4001c770  e583000c  str r0,[r3,#0xC]        ; callback slot
```

The media-init registrants read the slot through `0x4001C77C` and `blx` it:

| media | getter / call sites | invoke |
|---|---|---|
| SD | `0x4001BA54 EB000348`, `0x4001BA60 EB000345` | `0x4001BA64 E12FFF30` |
| NAND | `0x4001BE34 EB000250`, `0x4001BE40` | `0x4001BE44 E12FFF30` |
| eMMC | `0x4001D79C`, `0x4001D7A8` | `0x4001D7AC` |
| SPI | `0x4001DBB0`, `0x4001DBBC` | `0x4001DBC0` |

So the automatic boot is performed **inside media init**, before `0x400009C4` reaches its card
path. If the callback boots successfully the CPU leaves the first stage there; if it returns,
`0x400009C4` continues at `0x40000C70`.

### 1.4 What the six `:RAWCBOOTn` attempts actually do — the `RawCBoot` record area

For `:RAWCBOOTn` the descriptor is `0xN0000000` (`0x10000000`..`0x60000000`). In `0x4000F270`
that sets `fp = r4 & 0x70000000 != 0` and `r5 = (fp>>28)-1`, then:

```
4000f514  ands fp,r4,#0x70000000
4000f520  mov r0,#0x2a0
4000f524  bl malloc                        ; 0x2A0-byte record buffer
4000f550  lsr r5,fp,#0x1c ; sub r5,r5,#1   ; index 0..5
4000f564  bl 0x4001c78c                    ; RawCBootGet(index, buf, -1)
4000f568  subs sb,r0,#0
4000f570  beq 0x4000f588                   ; 0 = record found
4000f588  strcmp(buf,":NO_BOOT")
4000f594  moveq r0,r6 ; beq 0x4000fbd4     ; ":NO_BOOT" -> free, return 1
```

`RawCBootGet` (`0x4001C78C`):

```
4001c78c  cmp r0,#5                        ; six slots
4001c7ac  bl 0x4001a874                    ; dev = key 1
4001c7b8  ldr r3,[r0,#0x60]; mov r0,#4; blx r3   ; op4(0)
4001c7c4  ldr r3,[r4,#0x60]; mov r1,#1; mov r0,#4; blx r3 ; op4(1)
4001c7ec  mov r0,#0x1000; bl malloc
4001c824  ldr r3,[r6]                      ; [0x400A3A6C] = rawc read callback
4001c83c  blx r3                           ; read the 0x1000-byte record area
4001c848  strncmp(buf,"RawCBoot",8)        ; magic at 0x4009534B
4001c860  bl 0x4006b130                    ; checksum over 0x1000
4001c86c  cmp r0,#0 ; beq 0x4001c898       ; 0 = good
4001c8c4  mov r0,#0x2A0 ; mul r0,r0,r7     ; index * 0x2A0
4001c8d0  ldr r3,[r3,#0x64]                ; record valid word
4001c8e8  add r0,r0,#0x40                  ; record string
4001c904  mov r2,#0x2A0 ; bl memcpy         ; copy record out
4001c91c  ldr r0,="info not set"
4001c934  mov r0,r5                        ; 0 success / 1 absent
```

The magic string is `"RawCBoot\0chksum "` at `0x4009534B`; the record field string is
`"Boot cfg%d get, ofs:%xh, sz:%xh, str:%s, opt:%xh, rsvA:%xh+%xh, rsvB:%xh+%xh\n"`
(`0x400935CA`). The caller consumes the record as `{string at +0x40, offset +0x20, size +0x24,
flags +0x38, checksum +0x9C}` (usage sites `0x4000F784..0xF970`, `0x4000F9C4..0xF9EC`).

**Consequence for the premise.** The task's "automatic call `0x400009A0 → :DEF_FW2`" is real but
is the **fallback**; the six attempts before it are driven by persistent on-device `RawCBoot`
records. A valid record can therefore name a different image (or the string `:DEF_FW2`) and be
booted *before* the literal tail call. Which of the seven attempts produced the measured boot is
**UNKNOWN** from the bytes: the runbook's ":DEF_FW2-class path" is consistent with either
candidate (a slot-0 record naming `:DEF_FW2`, or the literal fallback).

---

## 2. R2 — the failure arms of `0x4000F270` and its callers

### 2.1 Every non-success return inside `0x4000F270`

| Failure | Site (raw word) | Message | Return |
|---|---|---|---|
| BootInfo record malloc fails | `0x4000F528/F530` | `"Buffer create error"` (`0x4009031D`) | `0x4000FBD8 E3A0B001` → 1 |
| `RawCBootGet` fails | `0x4000F568/F570` → `0x4000F57C/F584` | `"RawCBootGet%x error"` (`0x40093767`) | `0x4000FBD8` → 1 |
| Record string is `":NO_BOOT"` | `0x4000F588/F594` | — | `0x4000FBD4` (free) → 1 |
| Record header read fails | `0x4000F5B8/F5D8` | `"Header read error"` (`0x4009381D`) | `0x4000F648` → 1 |
| Size is zero (op 4 `0xC`/`0xD`) | `0x4000F5F4 E3550000` / `0x4000F5F8 0AFFFFF1` | `"file Size is 0"` (`0x4009377C`) | 1 |
| Image-buffer malloc fails | `0x4000F708/F718` | `"imem buffer create error"` (`0x400937A2`) | `0x4000FBD8` → 1 |
| Rawc map/callback fails | `0x4000F8B0/F8B4` → `0x4000F8BC` | `"FW map get error"` (`0x400937BC`) | `0x4000FBDC` → fp (nonzero) |
| Image checksum mismatch | `0x4000FAE0..FAF8` → `0x4000FB08` | `"chksum:%08x != %08x"` (`0x400937CE`) | `0x4000FBD8` → 1 |
| op-5 read short/failed | `0x4000FB0C/FB14` | `"%s read error"` (`0x4009380E`) | `0x4000FBDC` → fp (1) |
| op-0xA header read fails | `0x4000FB58/FB60` | `"Header read error"` | **not** a branch; logged only |
| Success | `0x4000FB24..FBD4` | — | `0x4000FBD8 E3A0B001` → **1** |

Note the return value is **1 on success and on most failures**. The auto chain ignores it
(`0x4000097C` is a plain `bl`, `0x40000984` tests only the loop counter), and the monitor's
`boot` handler tail-calls the function so its return is the shell's. The value is not a usable
success signal.

### 2.2 What the caller does

- **Auto chain (`0x40000888`).** On failure the loop advances `r5` (`0x40000984/88`), tries the
  next `:RAWCBOOTn`, and after slot 5 falls into the literal `:DEF_FW2` tail call. There is **no
  retry of the same token and no `:DEF_FW1` attempt**. If `:DEF_FW2` also returns, control is
  back in the media-init caller and then in `0x400009C4` at `0x40000C70`.
- **Monitor (`0x40009DDC`).** `b 0x4000F270` — the handler's own stack frame is popped first
  (`0x40009DD8 E8BD8070`), so the boot function returns to the shell dispatcher.
- **Card-file branch (`0x40001084`).** The result is moved to `r1` (`0x40001088`) and logged with
  `"FW boot error %x"` (`0x4008F0F3`), then the reboot block runs.

### 2.3 The NAND reserved-header failure (the first stage's own check)

`nandRsvHeaderRead` `0x4002B7FC` ends by returning the validator's result:

```
4002f834  push {r4,r5,r6,r7,lr}
4002f854  ldrh r2,[r4,#8]          ; signature
4002f858  movw r3,#0xBEEF
4002f85c  cmp r2,r3
4002f868  ldrne r0,="NAND header signature err"
4002f870  ldrb r3,[r4,#0x40]       ; checksum low byte
4002f874  cmp r3,#0x32
4002f87c  ldrne r0,="NAND header chksum err"
4002f888  ldr r1,[r6,#0x80] ; ldr r2,[r4,#0x24] ; cmp ; beq
4002f898  ldrne r0,="Hdr tolblk wrong %d %d"
4002f8ac  mov r0,#1                ; failure
...
4002bac8  mov r0,r6                ; propagate to the caller
```

`0x4001BD44` (the NAND registrant's init callback) tests it and suppresses the boot:

```
4001bd44  push {r0,r1,r4,r5,r6,lr}
4001bd4c  bl 0x4002b7fc            ; nandRsvHeaderRead(1)
4001bd50  subs r5,r0,#0
4001bd54  bne 0x4001be58           ; header bad -> early return
   ... (good: prints "Boot from priority %d, rsvA:%xh+%xh, rsvB:%xh+%xh",
        stores the RAM descriptors, then:)
4001be34  bl 0x4001c77c            ; get auto-boot callback
4001be38  cmp r0,#0
4001be3c  beq 0x4001be48
4001be40  bl 0x4001c77c
4001be44  blx r0                   ; <-- only here is the auto chain invoked (NAND)
4001be58  mov r0,r5                ; early return, no boot
```

So **a bad NAND RSV header does not halt and does not retry: it prevents the automatic
`:DEF_FW2`-class boot from being attempted at all**, and the first stage proceeds to the card
path.

**Asymmetry with SD.** The SD registrant `0x4001BAA8` registers the disk (`0x4001BB3C bl
0x4001ABA0`) and then calls `0x4001BA40` (`0x4001BB44 EBFFFBFD`), which invokes the callback only
if the SD init succeeded: `0x4001BA44 mov r0,#1; bl 0x40021D78; 0x4001BA50 beq ...` — on failure
it branches to `0x4001BA98` and does **not** call the boot callback. So the automatic boot is
gated by *SD init* on the SD medium and by the *RSV-header read* on NAND. The eMMC/SPI
registrants use the same getter shape (`0x4001D79C/7A8`, `0x4001DBB0/BC`); their specific gates
were not re-traced. The NAND validator `0x4002F834` is the only header check traced here; the
SD/eMMC/SPI header readers are `0x40025F10` / `0x40033DB0` / `0x4003A884` per T-079 §5.

### 2.4 What "failure" does *not* prove

- The reset-shaped block `0x40001094..0x400010BC` writes `0x10005000+0x105 = 0`,
  `0x10000030 = 8`, `0x10000034 = 8`, `0x10005000+0x100 = 2` and calls `0x400874E8`
  (`0x40069E64(1,1)`, `0x40069E64(2,0xF)`, `0x4006A064`). Whether that resets the SoC (and
  therefore whether the monitor behind it ever runs) is **UNKNOWN** — the callee is a generic
  system-service call, not a documented reset.
- If it returns, `0x400010C0` calls `0x40069374` and `0x400009C4` returns to `0x40001398` →
  `0x400007F4` → monitor. That static edge is CONFIRMED; the runtime sequence is PROVISIONAL.

---

## 3. R3 — the pseudo-path table and the `:DEF_FW1` / `:DEF_FW2` device parameters

### 3.1 The token table (raw words in the pool `[0x4000FBE8, 0x4000FC18)`)

| Token | Pool word | Value | Descriptor `r4` | Site |
|---|---|---|---|---|
| `:RAWCBOOT0` | `0x4008F039` @`0x4000FBE8` | `0x10000000` | `0x10000000` | `0x4000F2A8` |
| `:RAWCBOOT1` | `0x400936F4` @`0x4000FBEC` | `0x20000000` | `0x20000000` | `0x4000F2C4` |
| `:RAWCBOOT2` | `0x400936FF` @`0x4000FBF0` | `0x30000000` | `0x30000000` | `0x4000F2E0` |
| `:RAWCBOOT3` | `0x4009370A` @`0x4000FBF4` | `0x40000000` | `0x40000000` | `0x4000F2FC` |
| `:RAWCBOOT4` | `0x40093715` @`0x4000FBF8` | `0x50000000` | `0x50000000` | `0x4000F318` |
| `:RAWCBOOT5` | `0x40093720` @`0x4000FBFC` | `0x60000000` | `0x60000000` | `0x4000F334` |
| `:DEF_FW1` | `0x4009372B` @`0x4000FC00` | `0x01000000` | `0x01000000` | `0x4000F350` |
| `:DEF_FW2` | `0x4008F044` @`0x4000FC04` | `0x02000000` | `0x02000000` | `0x4000F36C` |
| `:DEF_RAWC*` | `0x40093734` @`0x4000FC08` | prefix (strlen/strncmp) | `0x08000000` | `0x4000F394` |
| `:MB_FW1` | `0x4009373E` @`0x4000FC0C` | `0x81000000` | `0x81000000` | `0x4000F3B0` |
| `:MB_FW2` | `0x40093746` @`0x4000FC10` | `0x82000000` | `0x82000000` | `0x4000F3CC` |
| `:MB_RAWC*` | `0x4009374E` @`0x4000FC14` | prefix | `0x88000000` | `0x4000F3F4` |

A non-token argument is opened as a VFS path (`0x4000F408`/`0x4000F40C` → `0x4004061C`); a
failure prints `"%s file open error"` (`0x400902F1`). The descriptor bits used later:
`[26:24]` = 1/2 for `:DEF_FW1`/`:DEF_FW2`, bit 27 = rawc class, bit 31 = MB/record class,
bits `[30:28]` = record/rawc slot index, low 8 bits = the VFS fd.

### 3.2 The op-4 / op-5 parameter computation

```
4000f4a0  e2043407  and r3,r4,#0x07000000
4000f4a4  e3530401  ; cmp r3,#0x01000000   (:DEF_FW1)
4000f4c4  e5983060  ldr r3,[r8,#0x60]      ; dev->op
4000f4c8  e3a0100c  mov r1,#0x0C
4000f4cc  e3a00004  mov r0,#4
4000f4d0  blx r3                           ; size1 = op4(0x0C)
4000f4d8  mov r5,r0
4000f4dc  e3a0100e  mov r1,#0x0E
4000f4e0  e3a00004  mov r0,#4
4000f4e4  b 0x4000f508
4000f508  blx r3                           ; chk1  = op4(0x0E)
4000f50c  str r0,[sp,#0x10]
   ; :DEF_FW2 arm:
4000f4e8  e5983060  ldr r3,[r8,#0x60]
4000f4ec  e3a0100d  mov r1,#0x0D
4000f4f0  e3a00004  mov r0,#4
4000f4f4  blx r3                           ; size2 = op4(0x0D)
4000f4f8  e5983060  ldr r3,[r8,#0x60]
4000f4fc  mov r5,r0
4000f500  e3a0100f  mov r1,#0x0F
4000f504  0400a0e3  mov r0,#4
4000f508  33ff2fe1  blx r3                     ; chk2  = op4(0x0F)
...
4000f5f4  e3550000  cmp r5,#0                ; size must be non-zero
4000f6f4  ... round_up(size,0x200) ; malloc
4000f940  e2143407  ands r3,r4,#0x07000000
4000f95c  e3a00005  mov r0,#5               ; op5 = firmware read
4000f960  e1a02009  mov r2,sb               ; length
4000f964  e2433001  sub r3,r3,#1            ; slot index
4000f968  blx ip
4000fae0  e5960010  ldr r0,[r6,#0x10]       ; destination
4000fae4  mov r1,r5
4000fae8  bl 0x4006b108                     ; checksum(dest, size)
4000faec  ldr r2,[sp,#0x10]                 ; expected = op4(0xE/0xF)
4000faf0  e1a03000  mov r3,r0
4000faf4  e1500002  cmp r0,r2
4000faf8  0a000009  beq 0x4000fb24           ; else "chksum:%08x != %08x"
```

The op-4 handlers are the per-media dispatchers reached through `dev = 0x4001A874(1)` and
`[dev+0x60]` (NAND `0x4001BB80`, SD `0x4001B810`, eMMC `0x4001D5A8`, SPI `0x4001D8C8`;
T-079 §4). For NAND (`0x4002DEE0`) and SD (`0x400264F8`) the sub-code tables are identical in
shape:

| sub | NAND entry | SD entry | Value returned |
|---|---|---|---|
| `0x0C` | `0x4002DFE4 E594001C` | `0x400265BC` → `[ctx+0x1C]` | 32-bit field at `ctx+0x1C` |
| `0x0D` | `0x4002DFEC E5940020` | `0x400265CC` → `[ctx+0x20]` | 32-bit field at `ctx+0x20` |
| `0x0E` | `0x4002DFF4 E1D404B2` + `E1D434B4` | `0x400265DC` | `(u16[+0x42] + u16[+0x44]) & 0xFFFF` |
| `0x0F` | `0x4002E000 E1D404B6` + `E1D434B8` | `0x400265F0` | `(u16[+0x46] + u16[+0x48]) & 0xFFFF` |

`:DEF_FW1` therefore reads slot index 0 with `size = ctx[+0x1C]` and
`checksum = (u16[+0x42]+u16[+0x44]) & 0xFFFF`; `:DEF_FW2` reads slot index 1 with
`size = ctx[+0x20]` and `checksum = (u16[+0x46]+u16[+0x48]) & 0xFFFF`.

### 3.3 Is `:DEF_FW1` a second complete image? — INCONCLUSIVE

What is established:

- `:DEF_FW1` is a **distinct device slot** (op-4 `0xC` size, op-4 `0xE` checksum, op-5 index 0)
  parallel to `:DEF_FW2` (op-4 `0xD`/`0xF`, op-5 index 1).
- **Nothing boots it automatically.** The only `:DEF_FW1` literal references are:
  `0x4000FC00` (the token table inside `0x4000F270`), `0x4001BE64` (NAND BootInfo record string
  compare), `0x4001D010` (eMMC), `0x4001DBE0` (SPI). The auto chain's only literal argument is
  `:DEF_FW2` (`0x400009C0`). There is no direct `BL` to `0x4000F270` whose argument is
  `:DEF_FW1` (script check `R6.b`). A `:DEF_FW1` boot is reachable only through an explicit
  monitor `boot :DEF_FW1` or a `RawCBoot` record naming it.
- T-293's captured raw header has `+0x1C = 0xE38400` (image-0 size = the APP) and `+0x20 = 0`
  (image-1 size). If the driver context were a verbatim header, `:DEF_FW1` would be the
  0xE38400-byte image and `:DEF_FW2` would be zero-sized — the opposite of the measured boot.
  The measured boot (`:DEF_FW2`-class, APP size 0xE38400) therefore requires either that
  `ctx[+0x20] = 0xE38400` (i.e. the context is re-ordered/shifted relative to the raw header,
  candidate A) or that the measured boot used a `RawCBoot` record whose own `+0x20/+0x24`
  describe the APP (candidate B).

**Not established:** the exact serialization from the raw `"NAND RSV"` header (T-293's map) to
the driver context `[ctx+0x1C]`/`[ctx+0x20]`. T-293's field labels are for the raw header; the
op-4 handler reads the driver context. The scripts make no claim that `ctx == header + 0`.

### 3.4 `:DEF_FW1`/`:DEF_FW2` in the record chain

A `RawCBoot` record whose string begins with `:DEF_FW1`/`:MB_FW1` (NAND: `0x4001BDDC..BE10`)
causes the record's own descriptor to be used and the auto-boot callback to be invoked; this is
the only in-image route by which a persistent record can select the FW1 slot. It still requires
the operator/installer to have written such a record; who writes the `RawCBoot` area and what
the stock records contain is UNKNOWN here (T-293 covers the `"NAND RSV"` header, not this record
area).

---

## 4. R4 — the monitor: entry and boot-relevant commands

### 4.1 How it is entered on a cold boot

There is **no key combination or UART escape sequence that pre-empts a successful boot**. The
monitor thread is created:

1. after `0x400009C4` returns (`0x40001398 b 0x400007F4` → `0x40000814 bl 0x40009CA0`), i.e.
   after a gate-zero return or after every boot attempt failed; and
2. immediately before the card-ISP attempt when a `.brn` card file exists
   (`0x4000103C bl 0x40009CA0`, `0x40001048 bl 0x4000FC70`).

`0x40009CA0` creates a thread named `"Cmd"` (`0x400954EF`), priority 1, entry `0x40009C48`
(`0x40009D14`), and installs the line source. `0x40009ABC` is the line dispatcher; it reads a
line through `0x40009944`/`0x4007AAB0` (the console getc, with an override slot at
`[0x400BA7CC+4]`) and prints `"cmd>"` (`0x4009D6B8`) when no prompt override exists. No boot
gate is consulted inside the monitor: its only precondition is having been created.

**Therefore the monitor is the failure landing zone, not a pre-boot selector.** Whether it is
actually reached after a failed `:DEF_FW2` depends on the reset-shaped call at `0x400010BC`
returning (§2.4) — UNKNOWN.

### 4.2 The command table

The static table starts at `0x4009CE38`; rows are `{name_ptr, handler, help_ptr, 0}` at a
mostly-0x10 stride with a few empty/differently-shaped slots. 100+ named rows are present;
the boot-relevant and persistent-write rows are:

| name @ row | handler | declared behaviour | class |
|---|---|---|---|
| `boot` @`0x4009D718` | `0x40009D84` | `To boot from card ... boot <filename>`; default addr `0x40000000` (`0x40009D98 E3A04101`), tail `0x40009DDC b 0x4000F270` | **volatile** |
| `isp` @`0x4009D708` | `0x40009DE4` | `To do isp from card ...`; flags `preserveC`, `Force FW2`; tail `0x40009E64 b 0x4000FC70` | **persistent** |
| `sdboot` @`0x4009D44C` | `0x40005A98` | `SD FW boot to an address` | volatile candidate (not traced) |
| `nandpw` @`0x4009D178` | `0x400037D8` | write a physical NAND sector | **persistent** |
| `nander` @`0x4009D188` | `0x4000378C` | erase one NAND block | **persistent** |
| `rsvwr` @`0x4009D1D8` | `0x40004330` | write NAND reserved block | **persistent** |
| `rsvfww` @`0x4009D1F8` | `0x400040E4` | write F/W into NAND reserved blocks; calls `0x4002B260` / `0x4002B0E4` | **persistent** |
| `rsvset` @`0x4009D218` | `0x4000404C` | allocate NAND reserved blocks | **persistent** |
| `sdw` @`0x4009D39C` | `0x40005FC8` | write an SD page | **persistent** |
| `sder` @`0x4009D3AC` | `0x40005EE8` | erase an SD page | **persistent** |
| `sdfww` @`0x4009D3DC` | `0x40005B64` | write F/W into SD reserved blocks | **persistent** |
| `emmcw` @`0x4009D5BC` | `0x40006E5C` | eMMC write | **persistent** |
| `emmcIsp` @`0x4009D5EC` | `0x40006DB8` | eMMC ISP | **persistent** |
| `spipw` @`0x4009D758` | `0x4000B188` | write an SPI page | **persistent** |
| `spifww` @`0x4009D7C8` | `0x4000B594` | write F/W into SPI reserved blocks | **persistent** |
| `write` @`0x4009CF48` | `0x40002F30` | write a file to the mounted card | **persistent** (filesystem) |
| `fmt` @`0x4009CFB8` | `0x40002570` | format a drive | **persistent** (filesystem) |

Also present: `copy`, `ren`, `del`, `mkdir`, `rmdir`, `wrloop`, `attr` (filesystem writes),
`fill`/`dump`/`search` (RAM only), and the NAND/SD/eMMC/SPI test/scan/tuning commands. The
`rsvfww` handler's direct calls include the reserved-block writer (`0x4002B260`, `0x4002B0E4`);
the other handlers' bodies were not all traced, so their class rests on the declared behaviour
plus the library they call (grade noted per row in the script).

**Hazard:** any of the persistent rows issued at the monitor attempts a NAND/flash write. This
is exactly the operation H12/H13 must avoid without owner approval.

---

## 5. R5 — every file path the first stage opens or tests

| Path / token | Where | Trigger | Consequence |
|---|---|---|---|
| `"D:\firmware.brn"` (default) | `0x4008F105`, copied at `0x40000D0C..D18` | media init success, no strap name | existence test `0x40041728` |
| `<strap bytes 0x100040B9..0x100040C0>.<0x100040C1..0x100040C3>` | `0x40000F0C..0xFCC` | strap `0x100040B9 != 0` | same; extension defaults to `brn` |
| `.brn` file | `0x40001004..1038` | extension is `.brn` | **card ISP** `0x4000FC70` → `0x400172AC` (persistent) |
| non-`.brn` file | `0x4000107C..1088` | extension is not `.brn` | **volatile boot** `0x4000F270(path, 0)` |
| `:RAWCBOOT0..5` | `0x400008AC..978` | automatic chain | `RawCBoot` record lookup (index 0..5) |
| `:DEF_FW1`, `:DEF_FW2` | `0x4000F290..F36C` | token argument | device op-4/op-5 read (§3) |
| `:DEF_RAWC*`, `:MB_FW1/2/RAWC*` | `0x4000F374..F3F4` | token/prefix argument | record/rawc read via callbacks |
| monitor `boot <file>` | `0x40009D84` | UART command | volatile `0x4000F270` |
| monitor `isp <file>` | `0x40009DE4` | UART command | persistent card ISP |
| monitor `sdboot` | `0x40005A98` | UART command | SD FW boot (not traced) |

The path builder copies up to 8 bytes from `0x100040B9..0x100040C0` over the default name from
offset 3 (replacing `\firmware`), writes `'.'` at `buffer+3+len`, and appends up to 3 bytes from
`0x100040C1..0x100040C3` (or `"brn"`). The result for a strap-supplied name is therefore
`"D:<8-byte name>.<3-byte ext>"`; with no strap name it stays `"D:\firmware.brn"`.

`0x40041728` opens the path with `movw r1,#0x8001` (`0x40041744 E3081001`) and closes it; a
non-positive handle returns 1 ("not present"). The `"card file %s"` message (`0x4008F0BC`) is
printed just before the test (`0x40000FE0/FE4`).

---

## 6. R6 — the recovery-route table (the deliverable)

Legend: **V** = volatile (loads to RAM and transfers control, no NAND write); **P** = persistent
(writes NAND/flash/RTC); **APP-indep** = does not need the installed APP image to be intact.

| # | Trigger (cold boot) | Path | Class | APP-indep | Evidence | Grade |
|---|---|---|---|---|---|---|
| 1 | `[0x10001300] == 0` | `0x400009C4` returns at `0x400010C0`; monitor created | none (no boot) | — | `0x400009D4/D8`, `0x40001398` | **PASS** (flow); value UNKNOWN |
| 2 | normal, no button, media header valid | media init → callback `0x40000888` → six `RawCBoot` records → `:DEF_FW2` (device op 4 `0xD` + op 5) → `boot` thread `0x4000F1B0` → `0x4001219C` → DMA to entry → `blx` | **V** | **NO** (needs the installed image + a valid RSV header) | `0x40000C68/C6C`, `0x4001BE44`, `0x4000F95C`, `0x4000FBAC`, T-275/T-284 | **PASS** (mechanism); measured attribution UNKNOWN (§1.4) |
| 3 | `[0x10004054] bit 7 set` | `0x400009E4 → 0x40000D0C`: no auto-boot; card path | — | — | `0x400009E0/E4` | **PASS** |
| 4 | strap `0x100040B4 != 0` and key-state match | `"skip load FW"`; no auto-boot; card path | — | — | `0x40000C5C..C64` | **PASS** (branch); polarity UNKNOWN |
| 5 | card file `*.brn` present (auto path, or monitor `isp`) | `0x4000FC70` → `0x400172AC` → `0x40016F3C` Card ISP | **P** | **YES** (runs in the first stage; overwrites firmware images) | `0x40001048`, `0x400172AC`, banner `0x4009468B` | **PASS** (writer); success/recovery UNKNOWN |
| 6 | card file not `.brn` at the strap-derived name | `0x4000F270(path, 0)` → `boot` thread | **V** | **YES** (bytes come from the card) | `0x4000107C/84`, `0x4000FA68`, `0x4000FBAC` | **PASS** (mechanism); automatic only with a non-`.brn` strap name |
| 7 | monitor `boot <file> [addr]` | `0x40009D84` → `0x4000F270` | **V** | **YES** | `0x40009D84..DDC` | **PASS** |
| 8 | monitor `boot :DEF_FW1` | `0x4000F270` descriptor `0x01000000` (op-5 index 0) | **V** | **YES** if slot 1 holds an image (size 0 in the capture) | §3 | **PASS** (reachability); image presence UNKNOWN |
| 9 | monitor persistent commands (`rsvfww`, `rsvset`, `nandpw`, `nander`, `sdw`, `sdfww`, `emmcw`, `emmcIsp`, `spipw`, `spifww`, `write`, `fmt`, …) | handlers above | **P** | **YES** | §4.2 | **PASS** (table); per-handler body not all traced |
| 10 | dead battery / `.txt` + key combination (historic calibration mode) | not in either held slice | — | — | absent | **UNKNOWN** (out of scope; legacy repo prohibited) |

**What the table means for H13.** There is exactly one volatile, APP-independent *automatic*
route in the held first stage: a non-`.brn` file at the strap-derived card name (row 6) —
and it requires the strap name (`0x100040B9`) to be non-zero *and* the file extension to be
anything but `brn`. Everything else volatile is operator-driven (monitor `boot`, §6.7/6.8).
The normal `:DEF_FW2` boot is volatile but depends on the installed image, so it is not a
recovery route. The card ISP and the monitor's `rsv*`/`nand*`/`sd*`/`emmc*`/`spi*`/`write`
commands are persistent and must stay behind the owner-approval gate.

---

## 7. Consistency with the measured boot (runbook §44–§59)

Every observed boot reached the APP, i.e. a `:DEF_FW2`-class path. The static map admits exactly
two such mechanisms, both inside the same automatic chain:

1. a `RawCBoot` record (slot 0..5) whose string is `:DEF_FW2` and whose offset/size describe the
   APP; or
2. the literal tail call `0x400009A0` with `[ctx+0x20]` describing the 0xE38400-byte APP.

Both require `[0x10001300] != 0`, no `0x10004054` bit-7 force, and (if `0x100040B4 != 0`) a key
state that does not match the "skip" descriptor, and a valid boot-medium init: on NAND a valid
RSV header (otherwise `0x4001BD44` never invokes the callback), on SD a successful SD init. The map is therefore consistent with the runbook; it
does not by itself say which of the two mechanisms ran.

---

## 8. Remaining unknowns (named, with a way to observe each)

| # | Unknown | Why it matters | Smallest read-only observation |
|---|---|---|---|
| U1 | `0x10001300` value at cold boot and who sets it (no writer in either slice) | selects monitor vs boot | read the word over the existing read channel at the earliest reachable point; or a boot-ROM dump |
| U2 | `0x10004054` bit 7 / bit 2 and the button straps `0x100040B4..B8` | select skip/card path; the boot function itself writes bits `[6:4]` and `0x80/0x82` (`0x4006B1A4`) | capture the register at reset and after a `:DEF_FW2` boot; no write |
| U3 | the `RawCBoot` record area (0x1000 B, magic at +0, six 0x2A0 records) | decides which of the seven attempts boots | a read of that area (address from op 4 / the read callback at `[0x400A3A6C]`) — read-only |
| U4 | the driver context `[ctx+0x1C]`/`[ctx+0x20]` vs the raw header `+0x1C`/`+0x20` | resolves T297-11 (`:DEF_FW1` vs `:DEF_FW2`) | read the context fields after media init; or find the routine that fills them (not found by the `str #0x1C/#0x20` scan in the NAND module) |
| U5 | whether `0x400874E8` actually resets the SoC | decides whether the monitor is reached after a failed boot | observe a failed boot on hardware (read-only) |
| U6 | SD/eMMC/SPI header validation | whether a non-NAND medium has the same suppress-boot arm | trace `0x40025F10` / `0x40033DB0` / `0x4003A884` (T-079 §5) against `0x4002F834` |

**Next smallest experiment (read-only, no NAND/RTC writes):** read the 0x1000-byte `RawCBoot`
record area (or at least record slot 0, 0x2A0 bytes at the base the read callback uses) and dump
it. That single read discriminates mechanism 1 from mechanism 2 in §7 and resolves most of U3;
it needs no write and no execution of new code (it is the same read `RawCBootGet` performs).

---

## 9. Negative controls and scoped negatives

- **Word-table mutation control:** a one-bit flip in the asserted word fails the check
  (`R6.a`), and every cited word (78 entries) is re-read from the hash-verified slice.
- **Caller censuses** cover aligned A32 `B/BL/BLX(imm)` words only. They cannot see computed
  targets, `ldr pc`, `mov pc`, other instruction modes, other cores or the boot ROM. "No direct
  caller" is never "never called": the auto chain has **no** direct `BL` and is reached only
  through the `[0x400A3A6C+0xC]` slot.
- **`:DEF_FW1` negative** is scoped to: literal-pool words equal to `0x4009372B` in the UPD
  slice (four sites, all accounted for) and direct `BL` arguments to `0x4000F270` (four sites,
  none loading `:DEF_FW1`). A record string or a computed path could still select it at runtime.
- **Persistent-write classification** is based on the command table's own name/handler addresses
  and, for `rsvfww`, the direct callees `0x4002B260`/`0x4002B0E4`. The other handlers' bodies
  were not fully traced; the class rests on their declared behaviour and library calls.
- **The `0x1000`-byte rawc area geometry** (header at +0, six 0x2A0 records) is inferred from
  the magic + checksum + `index * 0x2A0` + `+0x40` string offset. The exact record origin
  (0 vs 0x40) is not asserted; the copy length `0x2A0` from `record+0x40` is quoted as-is.

---

## 10. Reproduction

```bash
shasum -a 256 firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin \
              firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
python3 -I scripts/disassembly/t297_boot_selection.py            # 240 checks, rc 0
python3 -I scripts/disassembly/t297_boot_selection.py --summary  # deterministic listing
```

The script asserts `4bdcdb06…4048976` / `80350bd2…f1d923` before reading any byte; a mismatch
exits 2. No file is written; the slices are opened `O_RDONLY` through `xhalf.Slice`.
