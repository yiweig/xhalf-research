# T-486 (XHF-738) — Q1: on-demand `SPBoot>` / pre-handoff entry triggers (offline static census)

**Date:** 2026-12-31. **Role:** `disassembly-analyst`. **Mode:** offline, read-only static
analysis under the standing HOLD / owner Option B. No camera, SD, USB, PTP, live tool, build,
flash, or Linear write was performed. Linear was read read-only once (`XHF-738` = T-486,
In Progress, H13 project — matches the task prompt; no writes).

**Script:** `scripts/disassembly/t486_ondemand_spboot_entry.py` —
**107 PASS, 0 FAIL**, exit 0, deterministic (two runs byte-identical).
Run: `python3 -B scripts/disassembly/t486_ondemand_spboot_entry.py`

## 0. Verdicts

| Subquestion | Result | Grade | One-line answer |
|---|---|---|---|
| Overall Q1 | **PASS (bounded negative)** | CONFIRMED (static, scoped) | No on-demand trigger into PA-0 `SPBoot>` or a USB-ISP console exists at power-on under the owner's live state (stage 9 healthy, `[0x100040B4..B8]==0`, blank strap, `[0x10004054]=0x0100`). Every `SPBoot>` entry requires a load/verifier failure or a hardware media strap. The one pre-handoff UART console that *is* created on the normal path (UPD `Cmd` monitor thread) is not a usable safety net: it dies when the APP overwrites UPD RAM, has no jump-to-`SPBoot>` command, and its boot/NAND commands are banned or flash-writing. |
| Q1a UART hotkey/break/char poll | **FAIL** (no such poll found) | CONFIRMED (static, scoped scans §3) | No UART RX poll, break detect, or timeout-bounded character sequence in PA-0 media dispatch, UPD boot decision, or APP entry verifier/accept tail diverts boot flow. UART RX is read only inside already-entered consoles (PA-0 prompt/`uartld`, UPD `Cmd` thread, APP `Cmd`/`DEAD>`). |
| Q1b Entry census | **PASS** (bounded enumeration) | CONFIRMED (static) | All `SPBoot>` entries are failure/strap arms (§4, E1–E5); none is reachable by button/USB/UART under the owner's state. |
| Q1c Strap/button/USB readers | **PASS** (bounded enumeration) | CONFIRMED (static) | `[0x100040B4]==0` skips the UPD button loop; `[0x10004054]` bit 7 = 0 (live `0x0100`) does not force the card path. All other readers go to media/board logic or the banned card paths (§5). |
| Q1d BootROM boundary + in-software entry | **PASS** (static) | CONFIRMED / UNKNOWN split (§6) | `SPBoot>` loop is PA-0 code at `0x31D8`, not UPD code. Code beyond the composed PA-0 page is UNKNOWN. A software `blx 0x31D8` from APP is mechanically trivial (the verifier already does it) subject to the T-465 state caveats. |

---

## 1. Provenance (hash-gated in-script, fail-closed; mismatch → `BLOCKED`, exit 2)

| Input | Path | Size | SHA-256 |
|---|---|---:|---|
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 (`0xA2A00`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| PA-0 page | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| Stock container (read-only check only) | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (verified in-session via `hashlib`) |

Tools: Python 3.14.6, Capstone 5.0.7, `scripts/analysis/xhalf.py` (`VA_BASE = 0x40000000`).

**PA-0 scope note (explicit deviation from the task §2 input list):** the task listed UPD/APP
slices and prior reports, but Q1b/Q1d explicitly ask about `0x31D8`, `0x2DB4`, `0xBCD4`, `0xD814`.
Those are **PA-0 page offsets** (§2), so the pre-existing approved composed PA-0 page — already
materialized in the repo and hash-pinned by T-464/T-465/T-467 — was read read-only. No new
extraction/materialization was performed, and nothing was written under `firmware/`.

Prior reports used as context (all byte claims re-verified here): T-464, T-465, T-466, T-467,
T-297/T-308/T-089/T-073 (UPD monitor), T-483 FR-8 (`thrMboot` hangs).

## 2. Address-space map — resolving the shorthand numbers (CONFIRMED)

`VA = file_offset + 0x40000000` for **both** slices (UPD and APP share the link base — the
T-415/F2 false-lead trap applies; APP-index hits for UPD VAs were never used here). Byte anchors
(script S1):

- UPD offset 0 word `EA0000CE` = `b 0x40000340` (UPD reset); APP offset 0 word `EA0003AE` =
  `b 0x40000EC0` (APP main). Same VA `0x40000000`, different slices/bytes — proven distinct.
- APP VA `0x40000A14` bytes = `cksum: %04x != %04x\n` (entry-verifier format string).
- UPD VA `0x4008F06C` bytes contain `skip load FW` (decision-function logger string).
- UPD `0x400003B8` = `mcr p15,#0,r3,c12,c0,#0` (VBAR := `0x40000000`, per T-465).

| Shorthand | Real address space | Real location |
|---|---|---|
| `0x31D8` SPBoot entry, `0x2DF8` line reader, `0x26EC` getc-wait, `0x2DB4` getc, `0x2D38` UART init, `0xBCD4` `uartld`, `0xB0F4` `usbld`, `0xBC04` `loadfw`, `0xD814` command table (32×16 B, inline name/+8 handler/+12 help), `0xF740` `"SPBoot>"`, `0xE163` `"Entering SP-Boot\n"`, `0x788` cache/MMU teardown, `0xB9C` dead wrapper, `0x31A0` `DEAD>` entry | **PA-0 page offsets** (`VA = PA = offset` under L1[0] `0x1D406`, T-465) | `firmware/extracted/pa0-page-composed-2026-12-05.bin` |
| `0x40000788`, `0x40000A14`, `0x4000F290`, `0x4000F35C`, `0x401EFC90` | **APP VAs** (`VA = 0x40000000 + app_offset`) | APP slice |
| `0x400009C4` decision, `0x40009C48` monitor entry, `0x4000F270`, `0x4000FC70`, `0x400172AC`, `0x40079F18`, `0x4006B194` | **UPD VAs** (`VA = 0x40000000 + file_offset`) | UPD slice |

Negative space proofs (script S2): UPD and APP contain **no** `SPBoot`/`Entering SP-Boot`/
`uartld`/`usbld`/`loadfw` strings, **no** aligned word `0x31D8` in UPD (APP has exactly two:
the verifier pool at APP file offset `0x7F0` and a coincidence at VA `0x40B78F94` inside an
increment table `…,0x31D7,0x31D8,0x31D9,…`, ruled out by neighbours + zero literal refs),
**no** A32 MOVW/MOVT adjacent or Thumb MOVW/MOVT (adjacent or ≤16 B window) constants
`{0x31D8,0x0B9C,0x2DB4,0x10004054,0x100040B4}`. The task prompt's hypothesis that table
`0xD814` implies SP-Boot code linked in UPD is therefore **refuted**: `0xD814` is a PA-0 offset.

## 3. Q1a — UART RX hotkey / break / character sequence at power-on: FAIL (none found)

Every UART RX read site reachable before APP handoff, and its entry precondition:

| # | Site (space) | RX mechanism | Reached only after |
|---|---|---|---|
| U1 | PA-0 getc `0x2DB4` ← wait-loop `0x26EC` (polls `[0x10000911]&2`, reads `[0x1000091C]`, else −1) ← line reader `0x2DF8` (`bl 0x26EC` at `0x2E00`, `0x2F4C`) | polled UART0 | `SPBoot>` entry `0x31D8` (bl at `0x31E4`) or PA-0 `DEAD>` entry `0x31A0` (bl at `0x31C4`) — both failure entries (§4). Branch census (S3): `0x26EC` callers = `{0x2E00, 0x2F4C}`, `0x2DF8` callers = `{0x31C4, 0x31E4}`. **No caller in PA-0 reset/media dispatch `0xD9C`.** |
| U2 | PA-0 `uartld` handler `0xBCD4`: `bl 0x2DB4` at `0xBD0C`, 2 s idle exit (T-465) | polled UART0 | Operator typing `uartld` at an already-entered `SPBoot>` prompt (table `0xD814`). |
| U3 | UPD UART0 IRQ ISR `0x40087C8C` (IRQ 0x23) → queue `"Uart0Rx"`; consumer getc wrapper `0x4007AAB0` → queue receive (timeout −1 per T-089) ← line reader `0x40009944` (`bl 0x4007AAB0` at `0x40009948`; `blt 0x400099DC` → `mov r0,#0` → monitor thread exit) ← monitor loop `0x40009B0C` | IRQ-driven queue | UPD `Cmd` monitor thread creation (§4, M1) — itself unconditional-on-decision-return, **not** gated by any received character. No break/char/timeout test exists before creation (see below). |
| U4 | APP getc chain `0x4002A650`/`0x4000E55C` ← APP `Cmd` line reader (T-467) | IRQ queue | APP `sysAppInit` after stage-9 accept + APP main init (`0x400034D0 bl 0x4000E2E8` uartInit; `Cmd` creation §4 A1). Post-handoff, not pre-handoff. |
| U5 | APP `DEAD>` polled getc `0x40296BB8` (`"DEAD>"` string VA `0x40B18810`) | polled UART0 | APP fault hook only (T-467 §6.1). Post-main. |

Negative evidence (script S3/S4/S6, positive-controlled in §7):

- PA-0 UART init `0x2D38` has exactly **one** caller (`0xDBC`, inside media dispatcher `0xD9C`
  after GIC/timer setup) — there is no second, hotkey-driven init+read path in the page census.
- UPD boot decision `[0x400009C4, 0x400010EC)` contains **zero** direct branches to the getc
  wrapper `0x4007AAB0` (4 such sites exist in the whole UPD slice, none in the decision range).
  The decision reads only `[0x10001300]`, the `[0x10004054]` getter, strap bytes `B4..B8`,
  the key-state dispatch `0x4006573C`, and timers — no UART status/data window access.
- APP entry verifier + accept tail `[0x40000338, 0x40000790)` and `thrMboot`
  `[0x4000F064, 0x4000F314)` contain **zero** branches to APP getc (`0x4002A650`: whole-APP
  sites `{0x4002A6F8, 0x401EF654, 0x401EF998, 0x401EF9C8, 0x4030C59C}`; `0x4000E55C`:
  `{0x4000E5E4}` — none in either range).
- No break condition, magic character compare, or receive-timeout branch was found on any
  pre-console path: the only timeouts near UART are *inside* entered consoles (`uartld` 2 s
  idle exit; UPD/APP queue waits are unbounded, timeout −1).

**The UPD `Cmd` monitor qualification (why "no hotkey" ≠ "no console").** UPD startup task
`0x4000125C` calls `uartInit` (`0x40079F18(0,115200,0,0)` at `0x40001274`, pool
`0x4000139C = 0x1C200`; open routine writes `[0x10000910]=1` at `0x40087DE4`, full-duplex per
T-467), then the boot decision `0x400009C4` at `0x40001390`, then `b 0x400007F4` at
`0x40001398`. `0x400007F4` creates thread `"Cmd"` (`bl 0x40009CA0` at `0x40000814`; entry pool
`0x40009D14 = 0x40009C48`, name pool `0x40009D10 → "Cmd"`). The decision function has exactly
one `pop {…,pc}` return (`0x400010E8`, script-scanned), so creation follows **every** returning
decision path unconditionally — no UART input, button, or strap gates it (T-089/T-297, re-pinned
here). The thread prints the banner (`0x40001150`, `"* Press 'Enter' to continue *"` at
`0x4008F115`), registers 11 command arrays (script-decoded: base `0x4009D6C0` + 10 registration
arrays), and blocks in the line reader. **But** it is created in `0x400007F4` immediately before
the NAND APP load chain (`0x40010C70`, `0x4000F1AC → b 0x40012100`, …) that overwrites UPD RAM
at `0x40000000`: its lifetime is the brief, scheduler-dependent load window before handoff, it
cannot survive into APP (post-stage-9 hangs are in APP), and its command set (§4 M1) contains
**no `j`/jump-to-PA-0 command** (names decoded exhaustively by the script; closest are
`boot → 0x40009D84` (card file → generic loader `0x4000F270`, banned/UNKNOWN effects),
`isp → 0x40009DE4` (→ `0x4000FC70`, **writes NAND**), raw NAND write/erase commands
(`nandpw`, `nander`, `rsvfww`, `rsvwr`, …), and memory `r`/`w`/`dump`/`fill` in UPD context).
Whether the thread is ever scheduled before the overwrite is a runtime scheduling question —
**UNKNOWN** statically (thread priorities/tick timing not modelled; see §8).

## 4. Q1b — Exhaustive `SPBoot>` / recovery-console entry census

Owner live state for every row: stage-9 sum+stored word both `0x8E05`, UPD/APP stage sums
match, `[0x100040B4..B8]==0`, blank strap name (T-300), `[0x10004054]=0x0100` (bit 7 = 0,
bit 8 = 1, all other bits 0).

| ID | Entry (VA/PA + bytes) | Trigger condition (exact) | Reachable under owner state? | Safe net? |
|---|---|---|---|---|
| E1 | APP verifier fail tail: `0x40000788` `E59F3060` ldr r3,=pool `0x400007F0`→`0x31D8`; `0x4000078C` `E12FFF33` blx r3 (entered from `0x400005E4` `b 0x40000778` on checksum mismatch; helper `0x40000778` prints `(1)ASSERT:load failed`) | Stage-9 (or header `+0x1C==0` early) **mismatch** only. Script: sole APP literal ref to `0x31D8` in the whole slice. | **No** — stage 9 healthy → accept tail → APP main. Typing/button/USB has no influence (verifier reads header + NAND sums only). | n/a (failure-only; the known T-465 rescue) |
| E2 | PA-0 `0xF28` `EB0008AA` bl `0x31D8`, arm from `0xE14 beq 0xE3C` (`[0x10000058]&3 == 2`, `cmp r3,#2` at `0xE10`) → `0xF24` printf → `0xF28` | PA-0 media-strap low bits == 2 at `0xD9C` dispatch. Hardware config strap, not a user action. | **No** on a unit that boots NAND APP (strap selects the NAND arm; exact `[0x10000058]` value not in the supplied live state — mechanism CONFIRMED, owner-unit value UNKNOWN, §8) | n/a |
| E3 | PA-0 `0xF28` ← `0xF14 cmp r3,#0x60` / `0xF18 bne 0xF2C` (`[0x10000058]&0xE0 == 0x60` with bit8==0, `and r3,r5,#0xE0` at `0xE4C`) | PA-0 media-strap `0x60` arm. | **No** (same strap caveat as E2) | n/a |
| E4 | PA-0 failure converge `0x1340`: `bl 0xAF00; cmp r0,#0; beq 0xF28; bl 0xAF1C; b 0xF28` — 17 branch sites `{0xF10,0xF6C,0xFB8,0x1008,0x1068,0x1074,0x1090,0x10A4,0x1138,0x11C4,0x11D4,0x11EC,0x1278,0x12EC,0x12FC,0x1310,0x132C}` inside `0xD9C` loader arms (incl. the USB-strap arm exiting `0xF10`) | PA-0 loader **failure/completion converge** — every `0xD9C` arm that ends without a successful handoff to `0x40000000`. Requires PA-0-level load failure. | **No** — UPD loads successfully under owner state; if a PA-0 loader did fail, entry also arms the watchdog via `0xAF1C` when `AF00()!=0` (T-465). | n/a |
| E5 | PA-0 wrapper `0xB9C` (`push; bl 0x31D8` at `0xBA0 EB00098C`) | — | **Dead**: zero branch callers and zero literal words `0xB9C` in PA-0, UPD, and APP (script S3, 3 slices). Computed-address callers: blind spot §8. | n/a |
| E6 | PA-0 `DEAD>` entry `0x31A0` (clear buffer, print via `0x2DD4`, loop `bl 0x2DF8` at `0x31C4`): callers `0x1A78`, `0x1AA8` (in fatal handler `0x1A94`); arm-B reach `0x3054 b 0x3194; 0x3194 bl 0x1A94` | Fatal-exception handlers, or PA-0 reset arm B (`[0x10000838]!=0`) with `AF00()==0` skipping `0xD9C` into the `0x3044` key-timing switch → `0x3194`. AF00/reset-arm values are runtime mailbox/reset state, not user-controllable at power-on. | **No** under a normal UI boot (either arm A, or arm B with `AF00()!=0` → `0xD9C` load). Exact owner-unit arm/AF00 values UNKNOWN (§8). Leads to `DEAD>` line loop, not `SPBoot>` prompt. | n/a |
| M1 | UPD `Cmd` monitor thread: create `bl 0x40009CA0` at `0x40000814` (and redundant `0x4000103C` on the card-ISP arm); entry `0x40009C48` | **Unconditional** on the decision function returning (single `pop{…,pc}` at `0x400010E8`). No UART/button/strap gate. Banner + `cmd>` prompt when first scheduled. | **Created: yes** (on every normal UPD boot where the decision returns — incl. owner state, card attempt fails → return). **Usable window: UNKNOWN** (scheduler race vs NAND load overwrite, §3). | **No** — no `j` command; `boot` needs an SD file (`.brn` banned; plain-file volatile boot effects UNKNOWN); `isp`/`nandpw`/`nander`/`rsvfww` write NAND. Dies at APP overwrite; cannot help post-stage-9 hangs. |
| A1 | APP `Cmd` task: `CmdTaskInit 0x401EFC90` branch sites whole-APP = `{0x4000360C, 0x400F8758}`; `0x40003608 beq 0x4000361C` on boot-mode byte `[0x40E38074]` (pool `0x4000374C`), zero-branch reaches it via `appInit` (T-467, re-pinned) | APP main init (`sysAppInit 0x40003498`, uartInit at `0x400034D0`) — **after** stage-9 accept | **No** (pre-handoff). Exists only once APP OS is up; if `thrMboot` later hangs, whether this task is scheduled during the spin is a dynamic UNKNOWN (§8) — and even then it is a post-handoff APP console, not a power-on entry. | n/a |
| A2 | APP `DEAD>` fault console (string `0x40B18810`) | APP fault hook after main init | **No** (post-handoff, fault-only) | n/a |
| U-ISP | PA-0 `usbld` command handler `0xB0F4` (table `0xD814` entry 30) | Typing `usbld` at an entered `SPBoot>` prompt (E1–E4 only). Handler itself: USB register writes, prints `USB2.0`/`USB1.1`, calls `0xB54/0x8224/0x722C`, returns to prompt (T-465) — no NAND write in the handler body; host download protocol beyond the page UNKNOWN. | **No on-demand path**: reachable only via a failure entry. Plugging USB at power-on does not set the PA-0 strap bit-8 arm (§5) and does not enter this handler. | n/a |

**Explicit answer to Q1b's reachability question:** under `[0x100040B4..B8]==0`, stage 9
healthy, blank strap, `[0x10004054]=0x0100`, with the owner holding a button, sending UART
bytes, or plugging USB at power-on — **no `SPBoot>` entry, no USB-ISP entry, and no
`DEAD>` entry is reachable**. The only console created is M1 (UPD `Cmd`), whose creation the
owner's inputs neither trigger nor prevent.

## 5. Q1c — `[0x100040B4]`/`[0x100040B8]`/`[0x10004054]`/strap readers, button & USB branches

UPD decision function `0x400009C4` (sole caller: startup task `0x40001390`; pools
`0x400010EC = 0x10001000`, `0x400010F0 = 0x10004000`):

| Reader | Site(s) | Consequence / destination | Owner-state behaviour |
|---|---|---|---|
| `[0x10001300]` (next-boot marker, base `0x10001000+#0x300`) | `0x400009D0 ldr [r3,#0x300]; 0x400009D8 beq 0x400010C0` | `==0` → return immediately (no card attempt, no button loop) | Marker is `0x88888888` (UPD `+0x200` stub) / `0x12345678` (APP trampoline) on any warm path; cold value UNKNOWN (T-297). Either way: no console fork. |
| `[0x10004054]` via getter `0x4006B194` (`ldrh r0,[r3,#0x54]`, pool `0x4006B1A0`) | `0x400009DC bl getter; 0x400009E0 tst r0,#0x80; 0x400009E4 bne 0x40000D0C` (force-card) | bit 7 → skip NAND/media prep, straight to card filename/boot (`0x40000D0C` → `0x40001048` ISP if `.brn` name matches, else `0x40001084 bl 0x4000F270` generic loader) — **both banned/unsafe** | Live `0x0100`: bit 7 = 0 → **not taken**. Button/USB-UART cannot set this register bit (it is a strap/status halfword; only the RMW setter `0x4006B1A4` and PA-0 helpers mutate it). |
| Strap bytes `B4,B5,B6,B7` | `0x400009EC ldrb [r3,#0xB4]`; `0x400009F4 #0xB5`; `0x40000A00 #0xB6`; `0x40000A08 #0xB7` (base `0x10004000` from pool `0x400010F0`) | Decoded into a button-hold duration/key mask; loop polls key state via dispatch `0x4006573C` + timer `0x40001AB8`; match → print `skip load FW` (`0x40000C60`, string `0x4008F06C`) → `0x40000D08` → card path `0x40000D0C` | **`[B4]==0` → `0x40000A04 beq 0x40000C68`** (word `0A000097`, recomputed §7): entire button loop skipped. Holding any button at power-on has **no effect** in UPD. |
| Strap bytes `B7,B8` (second read) | `0x40000D20 ldrb [r3,#0xB7]; 0x40000D24 ldrb [r3,#0xB8]` | Filename-extension selection nibbles in the card-path builder | No console fork. |
| Strap name `B9..C0` + ext pointer `C1` | Exact-value literal refs (whole UPD): `0x100040B9` ← site `0x40000F0C` only; `0x100040C1` ← sites `0x40000F10`, `0x40000F70` only | Builds `D:\<strap-name>.<ext|brn>`; existence test `0x40041728` at `0x40000FEC`; `.brn` name → ISP `0x40001048`, else generic loader `0x40001084` | Blank strap → default `D:\firmware.brn` name → generic loader `0x4000F270` if such a file existed (**standing `.brn` ban: it must not exist**). No `.brn` on card → falls through return → monitor creation/backup NAND boot. |
| Getter `0x4006B194` other 20 callers | Sites listed in §7/script output; follow-ups are `tst #1/#2/#4/#0x200/#0x400`, `ubfx #4,#3`, `and #1`, `ands #0xC` — media/board/USB-config bit tests (e.g. second decision site `0x40000EE8 tst #4`) | None branches to any console entry | No effect under owner state beyond normal media selection. |
| PA-0 getter `0x25D0` (`ldrh [pool 0x10004000,#0x54]` at `0x25D4`; RMW `0x25E0`) | 11 callers `{0xD1C,0x1060,0x11BC,0x12E4,0x8B48,0x8BAC,0x8C04,0xA918,0xA924,0xA938,0xA998}` (script census; T-467 §5.1 agrees) | Media second-copy/board decisions only | No console fork. PA-0 literal-base `B0..C3` scan: **zero hits** (script S5). |

Census completeness (script S5): UPD literal-base (`0x10004000`) loads with offset
`0xB0..0xC3` within 8 instructions = **exactly 6**, all in the decision function (above);
exact-value literal refs to `0x100040B4`/`0x10004054` = none (base+offset form used);
MOVW/MOVT (A32 adjacent + Thumb window) constants for these addresses = none in UPD/APP.
Computed bases (ADD-chains, table-driven pointers) are the stated blind spot (§8).

**USB-on-demand check:** the only USB boot arm in PA-0 is the `0xD9C` dispatch arm gated by
`[0x10000058]` bit 8 (`and r6,r5,#0x100` at `0xE1C`, branch at `0xE2C→0xE58`): a hardware
boot-source strap read once during PA-0 media dispatch, after which it writes USB config
registers (`[0x10000380]` sequence at `0xE58..0xEAC`), calls `0x8224/0x722C`, and converges at
`0x1340` → `SPBoot>` (E4). Plugging in USB does not set this strap bit in code (no USB-detect
read precedes the dispatch in the census), and on a unit strapped for NAND boot the arm is
unreachable. Whether entry itself writes NAND: the arm body in `0xD9C` writes only USB/SYS
config registers before converging; no NAND-write call appears in the arm (host-side download
semantics beyond `0x8224/0x722C` are outside the traced path — UNKNOWN, T-334/T-401 agree).
UPD has no USB-boot arm at all in the pre-handoff path (USB appears in UPD only as device
peripheral init in the loaded APP/UPD runtime).

## 6. Q1d — BootROM boundary and in-software entry capability

**Boundary (CONFIRMED statically, UNKNOWN beyond the page).** The `SPBoot>` handler loop
(`0x31D8`: print `"Entering SP-Boot\n"` via `0x2700`, loop `bl 0x2DF8` at `0x31E4` /
`b 0x31E4` at `0x31E8`; line reader `0x2DF8` → getc-wait `0x26EC` → getc `0x2DB4`; dispatcher
`0xC500` over table `0xD814`) lives **entirely in the PA-0 page**, mapped executable at
PA 0 under L1[0] (`0x1D406`, AP=101 PL1-RO, XN=0 — T-465 §3.2, not re-derived here). It is
**not** in the UPD slice (no strings/words, §2) and not callable by any UPD direct branch
(PA-0 is ~1 GB away in VA space; any UPD/APP→PA-0 transfer must be literal+`blx reg`, and the
sole such `0x31D8` literal in either slice is the APP verifier's). What is **not** in our
slices and remains UNKNOWN: PA-0 code at/after `0x10000`, the reset value of VBAR if UPD never
ran (direct ROM→APP path), and the composed page's own provenance gaps (T-326 readback
composition; T-334 resolver coverage). Console state the loop needs, when entered via E1
(T-465 §3.2, cross-checked against the pins here): valid boot-task stack (console frames are
small; APP main resets SP at `0x40000EC0` on accept), MMU L1[0] identity mapping PA-0,
UART0 already initialized at 115200 by `0xD9C→0x2D38` (arm A) or UPD `uartInit`, driver
context `[0x3F00C514,0x3F00C57C)` intact on the failure path, CPSR I=0 (UPD handoff stub
clears I), VBAR=`0x40000000` → **APP vectors active** (UPD reset writes VBAR at
`0x400003B8`; IRQ safety at the prompt remains INCONCLUSIVE per T-465 — GIC quiesce IDs
0..223 disabled, ≥224 unproven).

**In-software entry capability — context for future design (brief, not a payload design):**
APP (or UPD) code *can* enter `SPBoot>` cleanly by the exact mechanism the verifier uses —
load the constant `0x31D8` and `blx reg` — provided it runs in PL1 with the L1[0] PA-0 mapping
live, a valid stack, and display/UART state at least as good as at verifier-fail time. The
UPD monitor is a concrete in-image example of a software-created console (M1), though its
command set offers no jump command. No such in-software entry is reachable *on demand at
power-on* from outside the running code (Q1a/E1–E6), and designing one is out of this task's
scope.

## 7. Negative controls / self-check

Script S7 + positive controls embedded throughout (scanner must find known positives before
its negatives are trusted):

- **Planted-word mutant (in-memory copy only):** literal `0x31D8` planted at UPD offset
  `0x7000` and `bl 0x40009C48` (`EB000B0F`) at `0x40007004` — both scanners (raw-word +
  branch census) find exactly the planted sites. PASS.
- **Address/base mutant:** decision B4 identification depends on pool base `0x10004000` at
  `0x400010F0`; mutant base `0x10004010` puts `+0xB4` outside the `B0..C3` window — the
  census would (correctly) miss it, proving the base value is load-bearing and pinned. PASS.
- **Branch recompute:** `beq` at `0x40000A04` word `0A000097` → `0x40000A04+8+(0x97<<2) =
  0x40000C68` (independent arithmetic, not capstone). PASS.
- **Known-positive sites found by every scanner class:** APP `0x40000788` literal→`0x31D8`
  (literal scan), PA-0 `0xF28/0xBA0` direct `bl 0x31D8` (branch scan), UPD `0x40001048 bl
  0x4000FC70` + monitor tail `0x40009E64` (branch scan), getter callers = 22 (matches T-467),
  PA-0 getter callers = 11 (matches T-467), `CmdTaskInit` sites = 2 (matches T-467).
- **Credible-alternative check:** the one raw `0x31D8` word in APP data (`0x40B78F94`) was
  tested against the pointer interpretation and rejected (increment-table neighbours, no
  literal refs) — the census does not merely count words.

Pre-handoff self-check: (1) bytes/operands re-decoded per site with raw words quoted in §4–5;
(2) targets recomputed mechanically (S7) and CFG followed from reset, not source order;
(3) base+offset arithmetic (`0x10004000+0xB4`, getter `+0x54`) verified at pools, with mutant;
(4) alternatives considered: direct ROM→APP load (changes VBAR/arm state — T-465, §6),
UPD-monitor scheduling race (§3/§8), hardware strap values not supplied (§5); (5) labels fit
evidence: bounded negatives are scoped to the scans named, UNKNOWNs kept UNKNOWN (§8).

## 8. What was NOT emulated or tested

- **No execution/emulation at all.** Static capstone + aligned-word lexical scans only.
  Thread scheduling (UPD `Cmd` vs NAND-load task; APP `Cmd` vs spinning `thrMboot`), tick/GIC
  delivery, and DMA timing are unmodelled — the monitor-window usability question is UNKNOWN.
- **BootROM beyond the composed page UNKNOWN:** PA ≥ `0x10000`, direct-path VBAR reset value,
  `AF00`/`[0x10000838]`/`[0x10000058]` live values on the owner unit (not in the supplied
  state), and the page's composition provenance (T-326/T-334) are not re-verified here.
- **Computed/indirect targets are a blind spot:** branch census covers A32 B/BL/BLX(imm)
  (H-bit included), LDR-literal pools, raw aligned words, A32 MOVW/MOVT adjacent pairs, and
  Thumb MOVW/MOVT (adjacent + ≤16 B window; singles check for `0x31D8`). It does **not** cover
  computed addresses (ADD-chains to a base, table-driven `blx reg` dispatch beyond the
  consoles themselves), unaligned constants, or Thumb code paths that build constants
  non-locally. "0 callers" in §4 means *no direct/literal caller in these slices*, never
  "never called" (APP index 38.5% limit likewise not used for UPD claims).
- **Handler bodies not traced exhaustively:** UPD monitor command handlers (incl. `uartfw`,
  `dkboot`, `sdboot` names observed in the decoded arrays) and PA-0 `usbld` host protocol
  (`0x8224/0x722C`) were classified by name/entry/tail only, not body-audited.
- **MMIO semantics** (UART status bits, strap-register meaning beyond the decoded offsets,
  USB strap bit) are taken from prior validated reports where noted; no hardware model.
- Loader-chain return behaviour after `0x400007F4` (`0x4000F1AC → 0x40012100` head not traced
  here) — the exact instruction at which UPD transfers to APP `+0x200` is prior-validated
  (T-308/T-315) but not re-pinned in this script; it bounds M1's lifetime (§9).

## 9. Handoff / next smallest experiment

- **Deliverables:** this report + `scripts/disassembly/t486_ondemand_spboot_entry.py`
  (107 PASS / 0 FAIL, deterministic, exit 0).
- **Answer:** **No on-demand pre-handoff safety net exists** — no UART hotkey/break/sequence,
  no button path (`B4==0` skips it), no USB-plug path, and no strap the user can influence
  enters `SPBoot>`/USB-ISP while stage 9 is healthy. Post-stage-9 hangs (`0x4000F290`/
  `0x4000F35C`, `EAFFFFFE`) remain "NEITHER" (T-483 FR-8 stands; nothing here contradicts it).
  The always-created UPD `Cmd` monitor is documented for completeness but is brief-lived,
  racy, jump-less, and armed with banned/flash-writing commands — it must not be relied on
  as the net.
- **Single best next offline verification step (for the independent validator):**
  fresh-code recheck of the three load-bearing pins — (a) decision single-return +
  `0x40000A04 beq` target, (b) monitor-create sites `{0x40000814, 0x4000103C}`, (c) PA-0
  `0x1340` converge — **plus** tracing the head of `0x40012100` (target of `0x4000F1AC`'s
  `b`) to pin where the `0x400007F4` chain transfers to APP `+0x200`, which closes M1's
  lifetime bound statically. No live/bench check is proposed under the HOLD.
