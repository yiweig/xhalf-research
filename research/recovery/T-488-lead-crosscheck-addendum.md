# T-488 lead cross-check addendum — fault-hook gate, boot order, and exact `DEAD>` list heads

**Date:** 2026-12-31. **Author:** research lead (direct primary disassembly + standalone read-only script). **Mode:** offline read-only under HOLD; no camera/card/USB/flash/Linear writes by agents here (Linear writes done separately by lead). Option A package untouched (`f4d2e13`, signed image `579872bb…a9a4`, wrapper `93afa3ba…cc85`).

**Scope:** small number of targeted cross-checks performed after reading T-486, T-487, and T-488 (`8a682d62c53087230dcb870a2be1fd43722945ff`) to close exact operational details for the owner's Q1–Q3 synthesis. These items are direct primary-byte verifications by the lead (not part of T-488's 187-check script run) and are labelled `CONFIRMED (static, direct primary disassembly)` with exact VAs and instruction encodings below. Companion generated full command tables: [`deadshell-command-tables.md`](./deadshell-command-tables.md) from `scripts/disassembly/lead_shell_command_tables.py` (262 global rows + 61 mini-shell rows = 323 static nodes, matching T-487/T-488 node census exactly).

Inputs (hash-verified):
- APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`, `VA = 0x40000000 + file_offset`.

## 1. `PROGRAM DEAD, press <ENTER>` does NOT itself poll `<ENTER>` — the hook pointer decides between `DEAD>` and a `b .` loop

Common non-IRQ exception vector stubs at `0x40000230` (UND, `r1=1`), `0x40000250` (SVC, `r1=2`), `0x40000280` (Prefetch Abort — reads `c6,c0,#2` IFAR and `c5,c0,#1` IFSR, `r1=3`), `0x400002B0` (Data Abort — `r1=4`), and FIQ/abort path `0x400002E4` (`r1=5` → `bkpt #0` at `0x400002E8`) converge at `0x400002EC` → `cps #0x13` at `0x40000330` → `b 0x40001E40`. In the common handler `0x40001E40`:
- Re-entrancy byte `[ctx+0x30]` checked at `0x40001E68..0x40001E74` and later `0x4000207C`: if nonzero, `0x40002088 bl printf` then **`0x4000208C: b 0x4000208C` infinite loop** (double-fault terminal loop).
- Normal first-fault path reaches `0x4000212C: ldr r0, [pc, #0x64]` (pool `0x40002198 = 0x40ADA48A` = `"\nPROGRAM DEAD, press <ENTER>\n"`), `0x40002130 bl printf`, then:

| VA | Hex | Instruction |
|---|---|---|
| `0x40002134` | `E59F3154` | `ldr r3, [pc, #0x54]` → pool `0x40002190` (`=0x40E37C00` hook struct, inside `.bss` `[0x40E37C00,0x40E68880)`) |
| `0x40002138` | `E5933004` | `ldr r3, [r3, #4]` → loads hook callback `[0x40E37C00 + 4]` |
| `0x4000213C` | `E3530000` | `cmp r3, #0` |
| `0x40002140` | `0A000001` | `beq 0x4000214C` |
| `0x40002144` | `E12FFF33` | `blx r3` |
| `0x40002148` | `EA000000` | `b 0x40002150` |
| `0x4000214C` | `EAFFFFFE` | **`b 0x4000214C` (`b .` infinite loop — no UART read, `<ENTER>` never read here)** |

(Note: pool offset above is computed by capstone; raw words at `0x40002134` etc. are reproduced by decoding from APP slice offset `0x2134`.)

Registrar `0x40001D9C` is `ldr r3,[pc,#4]; stm r3,{r0,r1,r2}; bx lr` with pool = `0x40E37C00` — stores `{r0,r1,r2}` to `[0x40E37C00, 0x40E37C04, 0x40E37C08]`. **Whole-APP direct `BL` census to `0x40001D9C`: exactly ONE caller, `0x401EFC54` inside `CmdThreadEntry` (`0x401EFC38`):**
```
0x401EFC48 ldr r0, [pc, #0x14]  ; = 0x401EF108
0x401EFC4C ldr r1, [pc, #0x14]  ; = 0x401EFB48  (DEAD> entry)
0x401EFC50 ldr r2, [pc, #0x14]  ; = 0x401EEDCC
0x401EFC54 bl  0x40001D9C       ; stores DEAD> into [0x40E37C00+4]
```
**Consequence (CONFIRMED static):**
- Because hook struct `0x40E37C00` is in `.bss` zeroed at startup (Finding F124 / T-488 Q1-B10), **any exception reaching this handler before `CmdThreadEntry` executes `0x401EFC54` prints `"\nPROGRAM DEAD, press <ENTER>\n"` and then spins forever at `0x4000214C b .` — pressing `<ENTER>` does nothing there.**
- Once `CmdThreadEntry` has run past `0x401EFC54`, hook `[0x40E37C00+4]` is `0x401EFB48` (`DEAD>`), which sets polled getc override `0x40296BB8` and enters `0x401EFB78 b 0x401EFB78` — an **infinite outer loop that never returns to the faulted context** (`0x401EFB7C b 0x401EFB78`). Dec-30 Boot 1 (`CORE#0 DEAD` UNDEF at preview draw, after `CmdThreadEntry` and UI startup) reached `DEAD>` live because the hook was already registered.
- `thrMboot` thread is created earlier in `sysAppInit` (`0x4000354C bl 0x4000F39C` → `0x4000F404 bl 0x4000C420` with `r1 = #0x1E` priority 30 and entry pool `0x4000F450 = 0x4000F064`), while `Cmd` task creation (`CmdTaskInit 0x401EFC90`, thread priority `0x0E` = 14, T-488 Q3-D1) happens later in `sysAppInit` (`0x4000360C bl 0x401EFC90` on `[0x40E38074]!=0` branch `0x40003608 beq 0x4000361C`; `[0x40E38074]==0` branch reaches `0x40003700 bl 0x400F86F4` path — T-488 Q3-D1 confirmed both `Cmd` create sites `{0x4000360C, 0x400F8758}` and execution order `tick → UART → thrMboot → Cmd`). Therefore **during a `thrMboot` `b .` spin, whether `CmdThreadEntry` has already registered the `DEAD>` hook and command list is runtime-scheduling-dependent** (and ThreadX `Cmd` thread cannot run if its registration has not run unless preempted/scheduled during the spin — INCONCLUSIVE statically, consistent with T-488 Q2e).

## 2. Exact `DEAD>` / `cmd>` top-level command list vs separate mini-shell lists

Cross-checking what T-487 called "235 tier-1 / 88 tier-2 commands of one table" against list-head pointers shows the 323 static nodes populate **different lists**:

- **`DEAD>` and `cmd>` both run `0x401EFB1C` → `0x401EFACC`:** dispatcher `0x401EFACC` reads `[0x40FD1210 + 4]` as list head (`0x401EFB14` pool = `0x40FD1210`, `0x401EFB00 ldr r2, [r2, #4]`) and calls `0x401EFA00`. Lookup walks `next` (`[node+0xC]`) comparing `strcmp` on `[node]` and calling `blx [node+4]` with `(argc-1, argv+1)` (`0x401EFA48 sub r0, r8, #1`; `0x401EFA4C add r1, r6, #4`). **No attribute/mode filter exists in `0x401EFACC` or `0x401EFA00`.**
- **`FC18` (`0x401EFC18`) is the registrar into that global list** (`[0x401EFC34] = 0x40FD1210`, `ldr/str [r4,#4]`). Its 26 `B`/`BL` sites (2 direct `BL`, 24 tail-`B` wrapper thunks) cover **262 unique static nodes with 262 unique names**.
- **The 61 remaining nodes** (from 8 direct `FB90` sites outside `FC18`) insert into `[r4 + slot]` on **7 distinct non-global struct bases** (`0x4136CAF8` slots `+4` and `+8`, `0x4136CB5C+4`, `0x4136CB88+0`, `0x4136CBB0+0x17C`, `0x4136CD30+0x3D4`, `0x4136D1B8+0x1E4`, `0x4138E284+0x4C` — all ≠ `0x40FD1210`), and each function tail-branches `b 0x401EFA00` on its own list. All 8 are wrapped by top-level global commands so they are reachable as **sub-shells via a wrapper command**:
  - `dma` (`0x402F3BB8`, 7 cmds), `cpu` (`0x402F3C04`, 16 cmds incl. `sramtask` and `sramexec`), `os` (`0x402FA188`, 10 cmds), `ampfs` (`0x403010EC`, 3 cmds), `msw` (`0x40309FCC`, 1 cmd), `snap` (`0x4030A144`, 8 cmds), `audio` (`0x4030FB0C`, 10 cmds incl. `rst` which is audio-only reset), `media` (`0x4035AA5C`, 6 cmds). Sub-shell lazy-registers its array on first wrapper call (`if head==0` insert) so sub-shell membership does not depend on prior init order — it is populated on first invocation of the wrapper!

**`DEAD>` capabilities summary from this exact membership:**
- **Memory read/write/fill/dump:** `r` (`0x402F9DE8`), `w` (`0x402F9B40` → shared width-switched worker `0x402F9948`), `dump` (`0x402F9E20`), `fill` (`0x402F9B60`), `search` (`0x402F9B50`), `rr` (`0x402F9DAC`), `regdump`, `chksum`/`chksum32` — all in the global FC18 list. Numeric handlers call `strtol`-like parser `0x4004B428` with `r2 = 0` base (e.g. `0x402FAFE0..0x402FAFE8 mov r1,#0; mov r2,#0` in `write`) → **base 0 auto-detect: hex numbers MUST carry `0x` prefix** (bare `40000000` parses decimal, same trap as `SPBoot>`).
- **Jump to arbitrary PC / clean system reset command:** **no general `j`/`go`/`jump`/`reboot` command name** exists in the 262 global names or 61 mini-shell names. `mapExe`/`mapVar` print memory maps (read-only); `sramexec` (`cpu` sub-shell, `0x402F7588`) is a fixed `halCpuSramEngage` / `SramExec` hardware engine sequence with 3 numeric args (T-487 Q3c), not a general `blx addr`; `rst` (`audio` sub-shell) only toggles audio resets `[0x10000030/34]` (not system reset). Arbitrary RAM writes via `w` exist, but `DEAD>` never returns to faulted code (`b 0x401EFB78`), so RAM writes alone do not redirect PC. Writing `[0x1000003C]=1` via `w` might trigger reset **only if** the PROVISIONAL reset-request identity (T-488 Q2d) holds — **unverified, not a validated net**.
- **Dangerous NAND/disk/SD/update commands ARE directly at top level of `DEAD>`** (in global FC18 list): `nander`, `nandpw`, `nandmove`, `nandtw`, `nandrw`, `Test_NandRW`, `rsvwr`, `rsvfww`, `rsvwr`, `rsvsdwr`, `dkerase`, `dkwr`, `dkcpy`, `fmt`, `sdfww`, `sdboot`, `uartfw`, `ampupgrade`, plus `w`/`fill` arbitrary RAM writes. Any `DEAD>` bench session must treat `help`/read-only `r` as the only safe exploratory inputs until a specific handler is verified.

## 3. Consistency with CONFIRMED findings
None of these cross-checks contradicts Finding F124 (`.bss` zero range), Finding F125 (`SPBoot>` failure-only entry), Finding F126 (six stage sums + `+0x44`), T-465, or T-488's node count (323 total nodes reproduced exactly; only list-head assignment is refined).
