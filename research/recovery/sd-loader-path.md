# SD-card loader / `boot <file>` path — volatile execution + boot selector (H12/H13)

**Task:** chase the SD-loader lead (updater strings `iCatch sd loader II` / `sysboot`
/ card-ISP, T-065) toward a path that **boots modified firmware from SD without
flashing NAND** — the owner's stated precondition for persistent-feature work
(alongside a recovery net). Builds on `research/recovery/cold-recovery-surface.md`.

**Status:** investigative report; findings graded. Does not edit single-writer
files; proposed deltas in §6.

**Date:** 2026-11-13. **Tool:** REA (`rea-agents@6.7.0`) / Ghidra 12.1.4, raw-binary
ARM @ `0x40000000`, read-only; plus local `strings`. Slice:
`firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`,
SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`
(the 2.00 "updater", item 31 peer reset image). VA = `0x40000000 + file_offset`.

## 1. The updater is the iCatch 2nd-stage boot / ISP monitor — CONFIRMED

The slice is a **UART command monitor + card/flash ISP tool**, not just an updater.
Evidence (strings): `available sub command(s):`, `command >%.10s< not found`,
`please enter command :`, `PeriUART0/1/2Rx`, `hal_peripheral_uart.c`,
`err uart#%d`. Banner: `Copyright (c) 1996-2015 Express Logic Inc. * ThreadX
Cortex-A7/GNU Version G5.7.5.2 …`.

- **Bonus (resolves H9b):** `ThreadX Cortex-A7` names the core explicitly →
  **ARMv7VE (Cortex-A7)**, independent of the decoder debate. H9b ("v7VE vs v8-A")
  resolves to v7VE for this platform.

Command vocabulary observed (one monitor, many verbs):
- **`boot <file>`** — `Boot File %s 0x%x`, `boot Addr = %x`, `Example: boot D:\5000TEST.BIN` (§2);
- memory: `dump`/`r` (b/w/h/l), `chksum <addr> <sz>`, `dcacheinv`/`dcachewb <addr> <sz>`;
- storage read: `nandpr <sect> <nrSect> <dram> <noECC>`, `sdpr`, `spipr`, `rsvfwr`
  (read F/W from reserved blocks), `fmt <drive> …`, `fat/exfat mount`;
- flash write/erase: `isp <firmware bin>` / `isp <*.BRN>`, `dkburner <offset> <ratio>`,
  `nander`/`spier`/`rsvrd` (erase), `emmctx`;
- boot config: `Boot from bootinfo%d`, `Boot from priority %d`, `Boot cfg%d get/set`,
  `BootInfo Set%d`/`clear`/`priority %d wrong` (§3).

Note the **write/flash verbs (`isp`, `dkburner`, `nander`) are separate commands**
from `boot` — `boot` does not write NAND.

## 2. `boot <file>` = load card file into the `0x3F000000` boot window and execute — PROVISIONAL (strong)

The handler containing `boot Addr = %x` (ref at `0x40011ea4`; evidence xref
`ev_140bb83b`, bytes `ev_f36e6d18` / `ev_c39b3ea6`) does, in order:
- `printf("boot Addr = %x", …)`;
- `r2 = *(obj+0x20)` — the **boot/load address** for the image;
- `disp(3, r5, addr)` via a pointer at `0x40012094 → 0x4001a22c`;
- `STRB #6` to a state global — i.e. **arms "state 6"**.

Its literal pool (`0x40012090`) contains **`0x3F000200`** (`0x400120bc`). That is the
*same* staging address the APP-side mechanism uses (`confirmed.md` item 32 / H12:
`0x4F3` bulk-RXs host data to `0x3F000200`; **state 6** then copies `0x4000` bytes to
`0x3F000000`, invalidates I-cache over `[buf,buf+0x800)`, and `blx buf`). So the
monitor's `boot` command feeds the **already-CONFIRMED copy-and-execute boot path**
from a **card file** instead of from USB.

**Grade PROVISIONAL (strong):** the copy→I-cache-invalidate→`blx` execute mechanism
is CONFIRMED (item 32); this handler's feed into it is shown by the `0x3F000200`
literal + state-6 arm + the printed boot address. **Not yet re-read here:** the
`0x4001a22c` dispatcher body and the exact file-read→`obj+0x20` wiring — the single
remaining static confirm. Net: **`boot D:\file.bin` is a load-from-card →
`0x3F000000` → execute path (volatile; no NAND write).** This is the volatile
SD-execution route the owner asked for.

## 3. BootInfo / priority boot selector is partly in this slice — lead (H13)

The monitor carries a **boot-selection subsystem** — `Boot from priority %d`,
`Boot from bootinfo%d`, `Boot cfg%d get/set` (with `ofs/sz/str/opt/rsvA/rsvB`
fields), `BootInfo Set%d err`, `BootInfo priority %d wrong`, `BootInfo clear`,
`no boot info`. Prior work (H13 / T-041/T-043) said the pre-main selector lived in an
*unavailable earlier-stage artifact*; a **priority-ordered BootInfo selector is in
fact present here**. It may not be the *first* selector (BootROM still precedes it),
but it is concrete boot-selection logic we can analyze — a real new H13 lead. Not yet
traced.

## 4. Reachability — the open question that decides usability

The `boot` path exists; whether the owner can *reach* it is the next question:
- It is a **UART monitor** (`please enter command :`, `PeriUARTnRx`) — so UART access
  (test points + 3.3 V adapter) is the baseline way in.
- A **`Button pressed`** string and the legacy T-058 finding (a card-file +
  FLASH-ON + MOVIE + PLAY button combo entering a loader/calibration mode on fw 2.00)
  suggest a **user-triggerable entry** may exist that does not require UART. Not yet
  tied to this monitor in code.
- Whether the monitor (updater image) is reached at all depends on the §3 selector /
  BootROM — the standing H13 gap, now partly studyable here.

## 5. What this means for the owner's plan

- **A volatile "boot modified firmware from SD" path appears to exist** (`boot
  D:\file.bin` → `0x3F000000` → execute). If reachable, it satisfies the owner's
  precondition directly: run a modified image from a card, reversible by removing the
  card / power-cycling — **no NAND write, no brick risk.** This is strictly safer and
  cheaper than the NAND-dump route (`nand-dump-plan.md`), which can now be treated as
  a fallback.
- It also reframes recovery: the same monitor has `rsvfwr`/`nandpr` (read) and
  `isp`/`dkburner` (write) — i.e. a **built-in re-flash/recovery console**, if
  reachable. Combined with the CardUpdate flow's backup step
  (`create backup dir`, `keep original Firmware1/2`, `backup files section`), the
  stock mechanisms are more recovery-capable than the Linux subsystem alone suggested.
- **Everything hinges on reachability (§4).** Confirming a user-triggerable entry
  (card+button, per T-058) vs. UART-only is the decisive next step before any of this
  is actionable — and it is still **static** work.

## 6. Proposed deltas for the research-lead (not applied)

- **confirmed.md:** core is **Cortex-A7 (ARMv7VE)** from the updater's ThreadX banner
  (resolves H9b); the 2.00 updater is the iCatch 2nd-stage UART boot/ISP monitor with
  the command set in §1.
- **hypotheses.md H12:** add the monitor's **`boot <file>`** command as a card-driven
  feed into the item-32 `0x3F000000` state-6 copy-and-`blx` execute path (PROVISIONAL
  strong); remaining confirm = dispatcher `0x4001a22c` + file-read wiring. This is a
  **card/SD** ingress to the same volatile-execution mechanism previously seen only
  from USB.
- **hypotheses.md H13:** a **priority-ordered BootInfo selector** (`Boot from
  priority`, `Boot cfg get/set`) is present in the updater slice — a concrete,
  analyzable piece of the pre-main selection the prior assessment deemed absent.
  Still gated above by the BootROM.

## 7. Next step (static, no device)

Decide reachability before anything else: **trace the monitor's entry** — what calls
the command loop, whether a `Button pressed` / card-file condition enters it without
UART (reconcile with T-058's card+button mode), and read the §3 BootInfo selector to
see what chooses the monitor vs the main app. Secondary: finish §2 by resolving
`0x4001a22c` and the file→`obj+0x20` load. All on this approved slice; no device.
