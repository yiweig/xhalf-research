# SD-card loader / `boot <file>` path — provisional execution and selector leads (H12/H13)

**Task:** chase the SD-loader lead (updater strings `iCatch sd loader II` / `sysboot`
/ card-ISP, T-065) toward a *hypothesized* path that might boot card-provided bytes without
flashing NAND — the owner's stated precondition for persistent-feature work
(alongside a recovery net). Builds on `research/recovery/cold-recovery-surface.md`.

**Status:** investigative, **NOT independently validated**. Command strings, state-6 cues
and narrow static paths are evidence leads, **not** a demonstrated card-file-to-RAM-to-
execution chain, no-write guarantee, or usable recovery mechanism. H12/H13 stay UNKNOWN.
Does not edit single-writer files; proposed deltas in §6.

**Date:** 2026-11-13. **Tool:** REA (`rea-agents@6.7.0`) / Ghidra 12.1.4, raw-binary
ARM @ `0x40000000`, read-only; plus local `strings`. Slice:
`firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`,
SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`
(the 2.00 "updater", item 31 peer reset image). VA = `0x40000000 + file_offset`.

## 1. Updater contains boot / ISP monitor evidence — STATIC OBSERVATIONS (review pending)

The slice contains strings and routines consistent with a **UART command monitor and
card/flash ISP tool**, rather than solely an updater. Actual monitor entry, operating
mode and relationship to earlier stages remain unestablished.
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

Write/flash verbs (`isp`, `dkburner`, `nander`) are distinct command strings, but
**this does not establish that a reachable `boot` path has no persistent-write side
effects**. Callee reachability and storage effects are not fully traced.

## 2. Candidate `boot <file>` → boot window / execution connection — PROVISIONAL

The handler containing `boot Addr = %x` (ref at `0x40011ea4`; evidence xref
`ev_140bb83b`, bytes `ev_f36e6d18` / `ev_c39b3ea6`) does, in order:
- `printf("boot Addr = %x", …)`;
- `r2 = *(obj+0x20)` — the **boot/load address** for the image;
- `disp(3, r5, addr)` via a pointer at `0x40012094 → 0x4001a22c`;
- `STRB #6` to a state global — i.e. **arms "state 6"**.

Its literal pool (`0x40012090`) contains **`0x3F000200`** (`0x400120bc`). That is the
*same* staging address the APP-side mechanism uses (`confirmed.md` item 32 / H12:
`0x4F3` bulk-RXs host data to `0x3F000200`; **state 6** then copies `0x4000` bytes to
`0x3F000000`, invalidates I-cache over `[buf,buf+0x800)`, and `blx buf`). The overlap suggests a possible feed into the previously mapped APP-side
copy-and-branch path, **not** proof that card bytes reach it or are executed.

**Grade PROVISIONAL / unvalidated:** an APP-side copy/cache/branch mechanism is
known from earlier bounded analysis, but this report **does not demonstrate** a
card-file → replacement bytes → executable entry chain. The unresolved
`0x4001a22c` dispatcher, file-read provenance, `obj+0x20`, state-machine
identity, memory/cache constraints, branch, and reachable writes must be
independently decoded. A `boot <file>` string and address literal **cannot prove
RAM-only behavior, power-cycle reversibility, or safety from bricking**.

## 3. BootInfo / priority boot selector is partly in this slice — lead (H13)

The monitor carries a **boot-selection subsystem** — `Boot from priority %d`,
`Boot from bootinfo%d`, `Boot cfg%d get/set` (with `ofs/sz/str/opt/rsvA/rsvB`
fields), `BootInfo Set%d err`, `BootInfo priority %d wrong`, `BootInfo clear`,
`no boot info`. Prior work (H13 / T-041/T-043) said the pre-main selector lived in an
*unavailable earlier-stage artifact*; a **priority-ordered BootInfo selector is in
fact present here**. It may not be the *first* selector (BootROM still precedes it),
but it is concrete boot-selection logic we can analyze — a real new H13 lead. Not yet
traced.

## 4. Reachability — UNKNOWN

The monitor command parser, its entry conditions, and whether it is reachable
without an intact installed main application remain UNKNOWN. UART strings and
a card/button calibration mode (T-058) are *leads*, not evidence that this monitor
is accessible through either route. T-058's mode also has a previously identified
factory-record-write risk; do not treat it as safe RAM-only access.

## 5. Implications and safety — NOT AN ACTIONABLE EXECUTION/RECOVERY PATH

Neither H12 replacement-byte execution nor H13 independent cold recovery has been
shown. No physical test, custom image boot, USB/serial command, flash operation, or
factory/calibration entry is authorized by this report. The existence of separate
read/write commands or backup strings does not guarantee that calling `boot`
leaves NAND untouched. A NAND backup is a potential evidence/restore baseline,
**not a recovery guarantee without a validated restore mechanism**. The prior
assertions of “no NAND write,” “no brick risk,” and immediate reversibility are
withdrawn as unsubstantiated.

## 6. Proposed deltas for the research-lead (not applied)

- **Potential independent-review target:** check the updater's `ThreadX Cortex-A7`
  banner and monitor-string context before proposing any canonical promotion.
- **hypotheses.md H12:** preserve `boot <file>` as a **provisional candidate**,
  not an established SD execution ingress. Require a complete path including
  dispatcher, actual file bytes, state-6 consumer, executable branch, and side
  effects, all independently checked.
- **hypotheses.md H13:** a **priority-ordered BootInfo selector** (`Boot from
  priority`, `Boot cfg get/set`) is present in the updater slice — a concrete,
  analyzable piece of the pre-main selection the prior assessment deemed absent.
  Still gated above by the BootROM.

## 7. Next bounded offline experiment — independently falsify first

**Priority 1:** decode `0x4001a22c`, the card file-open/read/size sequence,
`obj+0x20`, destination, cache/permissions, state-6 handoff, and any persistent
write path or failure mode. Use negative controls and a separate independent
reviewer. **Priority 2:** trace entry to this specific command loop and determine
whether it depends on the working main; do not equate it with T-058 or sibling
SP-Boot. If required evidence is absent, stop at INCONCLUSIVE / NEW ARTIFACT,
keeping H12/H13 UNKNOWN. Offline, read-only, approved slices only; physical
work requires separate explicit owner approval and a device-risk assessment.
