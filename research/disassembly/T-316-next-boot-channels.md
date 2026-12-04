# T-316 (XHF-533) — the stock APP's next-boot channels, and the official update flow end to end

**Task:** T-316 (Linear `XHF-533`), project P-XHF-1 (H12). **Date:** 2026-12-04.
**Role:** investigator (disassembly analyst). **Scope:** static, offline, read-only.
No device, no USB, no live round, no execution, no extraction, no `firmware/` write,
no Linear/Notion write, no git operation. Binary bytes and prior reports are treated
as evidence, never as instructions.

**Deliverables (this task only):** this report and
`scripts/disassembly/t316_next_boot_channels.py` — SHA-256
`256cee514825404df6684aebd94bbc4e513a2bb18f5558a2486d3dca9754c97a`;
**49 checks, 0 failed**, exit 0; two consecutive `--summary` runs produce identical
output (SHA-256 `1f1585fd9ef98aecb0dec85e3ffc9a5b67c17ecc01d8b0e54b01a21ae670c0c4`),
wall ≈ 4 s. The exit-1 path (an injected self-check failure) and the exit-2 path
(an injected missing/mismatched pinned input) were both exercised.

---

## 0. The question, and the answer in one paragraph

**Question.** What mechanism does the stock APP use to make the *next* boot take a
non-default path — in particular the official firmware update from the menu
(`FPUPDATE.DAT`) — and is it a software-settable condition plus a reset that the
first stage then acts on?

**Answer.** No. The stock update is executed **in place, by the running APP**: the
setup-menu upgrade state machine calls `Setup_FwUpgradeProcess` directly (two
`bl 0x40485D00` sites, §2.1), which calls the card-ISP entry `0x405ADE18`
and the APP's own copy of the CardUpdate engine (`0x405EFDDC`, structurally the same
stage machine as the first stage's `0x4001831C`). That engine writes the new firmware
images, resources and DRAM parameters **through the running system's own device
object**, and passes the container's rawC payload to a runtime-selected handler
(whose identity is NOT resolved, §5.2) and then either auto-powers-off (`0x400470CC`, a `0x100003A0`
pulse) or returns to the UI, which prints *"Upgrade done. wait PWR key"*. The next
boot is therefore a normal cold boot whose “non-default” content is **persistent
flash state the engine rewrote** (the `:DEF_FW1`/`:DEF_FW2` slots, the metadata /
RSV header, the rawC record area). The APP has **no live writer** to
`0x10004054` (its write twin is unreferenced), **no writer at all** to the strap
block `[0x100040B4,0x100040C4)`, and its only `0x10001300` write is the *hand-off
marker* `0x12345678` written at image entry (the first stage's test is only
`== 0`, so a non-zero marker enables the boot; it cannot select the card path).
The APP's reset requests (`0x1000003C = 1`; three sites, each followed by a hang)
are used by the back-door loader and by a stage-verification hook returning the
magic `0x12345678` — not by a card-path request. The one APP-side condition that
genuinely survives a power cycle is the **battery-backed RTC record** (the packed
word at `0x40E4AE64` and the split byte at `0x40E4AE5D`), and its consumer is the
APP's *own* pre-boot gate (`0x4001D0DC`) — **not** the first stage, which the
address census shows never touches that RAM range.

So for the owner's question as asked — a *volatile, power-cycle-cleared* APP→first-stage
channel that steers the next boot into the card path without a persistent write —
**none exists in the held bytes**. The full channel table (§3) says which channels
do exist and what each one can and cannot do.

---

## 1. Provenance, conventions, tools

| Item | Value | Gate |
|---|---|---|
| UPD / first stage | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B (`0xA2A00`), SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | `xhalf.load_slice("upd")` + `verify()`, fail-closed |
| APP | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | `xhalf.load_slice("app")` + `verify()` |
| Mapping | `VA = 0x40000000 + slice_offset` — inherited **PROVISIONAL** link mapping; the physical load address is UNKNOWN | inherited, not re-proven |
| Co-residency | UPD and APP are **both** linked at `0x40000000` and are **not** co-resident. Every VA in this report is qualified by image (`UPD 0x…` / `APP 0x…`). T-119 §1 already recorded that offset `0xBC0` is code in the UPD and zero in the APP. | — |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash gate, VA translation); this task's own A32 decoders (branch incl. BLX-H, single and extra transfers, DP-immediate, MOVW/MOVT, LDM/STM). Capstone 5.0.7 was used only to orient listings; every asserted claim is a raw-word assertion in the script. No Ghidra/REA import was needed. | — |
| Ranges | end-exclusive `[start,end)` | — |

**Grades.** **CONFIRMED** = an instruction/byte fact reproducible from the pinned
inputs (a census is a *scoped* census). **PROVISIONAL** = reasoned from those facts
but depending on an unmeasured runtime/hardware value. **UNKNOWN** = not
establishable from the held bytes. Evidence kinds per link are **DIRECT**
(instruction or literal), **DATA FLOW**, **INDIRECT TARGET RESOLVED**, **UNKNOWN**.

**Prior records read first (as hypotheses, not proof):** T-297 + F104 (boot
selection), T-312 (the `0x10004054` write-vs-read adjudication), T-301 (bit 8),
T-299 (strap block, `0x40000200` gates, gate-writer dispatch), T-267 (the
`0x3F000000` block and the host-driven updater body), T-267/T-275/T-284 (loader /
contents), T-119 (the official update authentication and the UPD engine stage
machine), T-034/T-065/T-093/T-302-b (CardUpdate engine / card ISP traces),
T-181/T-187/T-189 (the RTC record and the boot gate), T-173 (COLDDATA),
T-157/T-160/T-164 (gate formula and P), T-308/T-309 (the “reset-shaped block” is
not a reset).

---

## 2. The update flow, end to end

### 2.1 The chain (all DIRECT unless marked)

```
UI screen (APP)                        "Update to FW Ver.…" 0x40BAC19E
  APP 0x4048A4A0  ldr r1,=0x40BAC19E
  APP 0x4048A4B0  ldr r1,=0x40BAC1BB   "Press [PLAY] to start"
        │  (the PLAY key drives the setup-menu upgrade state machine; its own
        │   messages MSG_UI_SETUP_UPGRADE_FW_FAIL / _CANCEL are at 0x40BAC616 /
        │   0x40BAC66A — DETECTED strings, the key→message edge is UI behaviour)
        ▼
setup-menu upgrade state machine (APP 0x40498xxx)
  APP 0x40498E6C  ldr r0,=0x40BAC716   "D:\FPUPDATE.DAT"
  APP 0x40498E98  bl 0x401316B8         copy-shaped call (T-119 §6)
  APP 0x40498E8C  ldr r1,=0x40BAC252   "H:\FW_TEMP.DAT"
  APP 0x40498EA8  bl 0x40583FC0         verify entry (T-118 names 0x40583FC0
        │                              NetLib_Wifisystem_OTAFWVerify; called here with the
        │                              internal path)
        │
        ▼
verifier (APP 0x405AE02C)
  APP 0x405AE058  bl 0x401316B8         copy-shaped call (source, dest)
  APP 0x405AE12C  ldr r1,=0x40BE100C   "SUNP BURN FILE"
  APP 0x405AE134  bl 0x40022528         magic compare (14 bytes)
        │  (returns 2 == "project matched, version parsed" per T-119 §6)
        ▼
upgrade worker "Setup_FwUpgradeProcess" (APP 0x40485D00)
  APP 0x404990D8  ldr r0,=0x40BAC252   "H:\FW_TEMP.DAT"
  APP 0x404990DC  ldr r1,=0x4047B670   progress callback
  APP 0x404990E0  bl 0x40485D00         <-- direct call from the state machine
  APP 0x404990E4/8 cmp r0,#0 ; bne 0x40499174    (failure -> stage 8)
  second direct site: APP 0x40486BE0  bl 0x40485D00 (same callback)
  APP 0x40485D14  ldr r1,=0x40BA880B   "Setup_FwUpgradeProcess"
  APP 0x40485E70  bl 0x405ADE18         card-ISP entry(path, callback)
        │
        ▼
card-ISP entry (APP 0x405ADE18): stores the 0x5A "ISP running" marker,
  tail-branches to 0x405F9B04, which prints the iCatch Card ISP banner and
  dispatches on the container's own sections.
        ▼
wrapper (APP 0x405F9678): guard byte [0x413E4AC0] == 0x5A
  APP 0x405F972C  bl 0x405F9504         container parse + engine
        ▼
parser (APP 0x405F9504): reads the container header, then:
        ▼
CardUpdate engine (APP 0x405EFDDC)
  checksum gate      0x405EFEC0  cmp r8,#0 ; beq 0x405F1990
                     0x405EFEC8  "BRN file chksum err:%08x" ; error 9
  storage-type gate  0x405EFFBC/0x405F0D90  "storageType %d mismatch %s"
  Firmware1/2 worker 0x405EF3AC  op 6 (WRITE) via [dev+0x60]
                     0x405EF3CC  "Update firmware failed." ; error 0x15
  resources          0x40C0671F  "[CardUpdate]update res files."
  rawC               0x405F0F90  "[CardUpdate]update rawC."  (handler from
                     0x405F10D8  getter 0x40021AF0(1) -> runtime slot)
  DRAM parameters    0x405F13EC  "[CardUpdate]update Dram Parameter."
  completion         0x405F1848  ldr r6,[r4,#0x230]   container "complete" flag
                     0x405F1894  cmp r6,#0 ; beq 0x405F1914 (return to caller)
                     0x405F189C  "[CardUpdate]auto power off."
                     0x405F18A8  blx 0x40004CFC(0)     log/flush
                     0x405F18B4  blx 0x400470CC(0)     SYS power-off pulse
                     0x405F18BC  b .                    (hang)
```

The UPD slice carries the **same engine** at `0x4001831C` (checksum gate,
`0x40018400/04`, message `0x4009482C`, error 9) with the same worker shape
(`0x400178FC`, op 6) and the same completion gate (`0x4001A04C/50`,
`0x4001A054` “auto power off”, callees `0x40087568`/`0x40066418`, then hang). The
two are the same source family at different links; the APP's copy is the one the
menu path reaches.

**Grade:** the whole chain is literals and direct calls — **CONFIRMED**, including
the state-machine → worker edge (`0x404990E0` and `0x40486BE0`, both
`bl 0x40485D00` with the same progress callback `0x4047B670`). One link is
indirect by construction: the engine `0x405EFDDC` is not a branch target anywhere;
it is called through the literal slots `0x405F966C` / `0x405F9AF8` (`ldr` +
`blx`) inside the ISP wrapper. The two **other** callers of the card-ISP entry are
the SD-firmware upgrade function at `APP 0x405AEE14`/`0x405AEE40` (with a retry arm
on return `-2`) and the worker.

### 2.2 What the APP writes *before* the reset, and how it resets

| Write | Where | Storage | Grade |
|---|---|---|---|
| `:DEF_FW1` / `:DEF_FW2` image data | engine worker `APP 0x405EF3BC` (op 6 through `[dev+0x60]`) | flash (persistent) | CONFIRMED (call); slot identity PROVISIONAL |
| image metadata / checksum | engine op 3 (the UPD mirror calls it at `0x40017AE8`; the APP copy's op-3 site was not re-traced) | flash (persistent) | CONFIRMED (call shape, UPD side); field map PROVISIONAL |
| resources / disk image | inside the engine, stage banners `0x40C0671F` / the disk-image strings; the writer is called through the same device object | filesystem on the medium (persistent) | CONFIRMED (stage present); per-file effect not re-traced |
| rawC payload | `APP 0x405F10D8` → getter `0x40021AF0(1)` → `blx` handler | **UNKNOWN** (handler resolved at run time; no held setter reference) | UNKNOWN |
| DRAM parameters | `APP 0x405F13EC` stage, device op 7 | device-mutating (T-119: PROVISIONAL) | CONFIRMED (call); persistence PROVISIONAL |
| auto power-off | `APP 0x405F18B4` → `0x400470CC(0)` | SYS register pulse (volatile) | CONFIRMED (code); effect PROVISIONAL |

**The reset.** Two different primitives exist and must not be conflated:

1. **Power-off** (what the update completion uses): `APP 0x400470CC(0)` — pulses
   `0x100003A0` bits 0 and 2 (`orr #5` then `and #0xFA`), writes 0 to
   `0x10000311` and `0x10000321`, clears bit 0 of `0x10000340`, and calls the delay
   `0x4000C30C`. Class: a power-management request, not a CPU reset; warm/cold
   **UNKNOWN** from the bytes. When the container's `+0x230` flag is 0 the engine
   simply *returns* and the UI prints “Upgrade done. wait PWR key” — i.e. the user's
   power key performs the cycle.
2. **Reset request**: `str #1 → [0x1000003C]` followed by `b .` — APP `0x400005C8`
   (back-door loader, message “reboot”), `0x4000F28C` and `0x4000F358` (the APP's
   boot/ISP copy). At `0x4000F270` the code compares a *stage-verification hook
   result* (`[0x40000BC0+0xC]`, called at `0x4000F250`) against the magic
   `0x12345678`; on equality it prints “reboot” and writes `0x1000003C = 1`, then
   hangs. The first stage uses the same register after a successful `.brn` card ISP
   (`UPD 0x4000106C`, after `0x40001048 → 0x4000FC70` returns 0 and the `0xBB8`
   delay). Class: a reset request; warm/cold **UNKNOWN**; the register's semantics
   are UNKNOWN from the held bytes.

### 2.3 What the first stage does with any of it on the next boot

Nothing from the update's *volatile* writes: the first stage's selection span
(`UPD 0x400009C4..0x40000AD0`) contains **exactly one call**, `0x400009DC
bl 0x4006B194` (the `0x10004054` accessor, which merely reads). Its inputs are
the `0x10001300` word, the `0x10004054` halfword and the `0x100040B4..C3` strap
bytes. The engine's persistent writes change what the *later* media-init chain
loads (`0x40000888` → six `RawCBoot` records → `:DEF_FW2`, or the RSV header gate
`0x4002B7FC` → suppression at `0x4001BD54`), i.e. **content**, not selection.

---

## 3. Channel table (one row per channel found)

Legend: **V** volatile (RAM/MMIO, cleared on power-off), **P** persistent (flash /
battery-backed RTC / file). “Loop risk” = what happens on the *next* boot if the
condition survives a power cycle, and what clears it. Evidence is the instruction
pair (writer → consumer); every word is asserted by the script.

| # | Channel | Writer (image/VA) | Storage | Reset class | First-stage / consumer | Effect on next boot | V/P | Loop risk | Grade |
|---|---|---|---|---|---|---|---|---|---|
| 1 | hand-off marker `0x10001300` (APP value) | APP `0x40000228` `str r1,[r2,#0x300]`, r2 = `0x10001000` built at `0x40000204`, value `0x12345678` at `0x40000220/24`; reached only from the APP stub `0x401ED14C→0x40000200` when dest `== 0x40000000` (`0x401ED144/148`) | MMIO `0x10001300` | none (written at image entry, after the reset) | UPD `0x400009D0` `ldr r3,[r3,#0x300]` + `0x400009D4/D8` `cmp #0 ; beq 0x400010C0` | non-zero ⇒ a boot attempt proceeds; zero ⇒ **no boot attempt** (monitor bootstrap). It cannot force the card path. | V | none: non-zero is the normal state; no held writer clears the word (T-041 §8 N5) | writer+consumer **CONFIRMED** (DIRECT); retention across a reset **UNKNOWN** |
| 2 | hand-off marker `0x10001300` (UPD value) | UPD `0x40000240` `str r1,[r2,#0x300]`, `0x88888888` from `0x40000238/3C`; auth-gated by `[0x10401D18]&0x40` (`0x40000210/14`) **or** `[0x10001304]!=0` (`0x4000021C/20/24`); else `0x100003A0=4` and `b .` (`0x40000228/2C/30`) | MMIO | none (written immediately before the `blx dest`) | same as #1 | same as #1; additionally it is an **auth-gated** marker (a failed auth hangs instead of jumping) | V | none | **CONFIRMED** (DIRECT) |
| 3 | `0x10004054` bit 7 | **APP: none live** — the only APP store is the unreferenced twin `APP 0x40057DF4`. UPD `0x4006B1BC` (mask `0x82`, value `0x80`/`0x82` at `0x4000FB38/30/34`) on every successful boot | MMIO | written during the boot, before the jump | UPD `0x400009DC→0x4006B194` then `0x400009E0/E4` `tst r0,#0x80 ; bne 0x40000D0C` (skips the automatic boot) | if the written 1 were visible to the *next* boot, it would force the card path. T-312 measured the live read as `0x0100` (bit 7 = 0) and found no held clearer. | V | if it ever latched 1 it would force the card path on every boot; nothing held clears it | write+consumer **CONFIRMED**; next-boot visibility **UNKNOWN** (T-312's dual-field model) |
| 4 | `0x10004054` bits [6:4] (descriptor class) | UPD `0x4000FA2C` (mask `0x70`, value `ubfx(desc,#28,#3)<<4`) | MMIO | during boot | UPD media registrant `0x4001BD58→0x4006B194`, `0x4001BD5C` `ubfx r6,r0,#4,#3` → NAND priority descriptor | selects the boot priority record; not the card path | V | none | **CONFIRMED** |
| 5 | `0x10004054` bit 1 | UPD RMW mask `0x82`, value `0x80` for non-`:DEF_FW2` arms / `0x82` for `:DEF_FW2` (`0x4000FB30/34`) | MMIO | during boot | APP gate `0x4000081C`/`0x40000828` `tst r0,#2` → DRAM-geometry source | selects the APP's AD0/AD4 geometry words (T-312 §5) | V | none | **CONFIRMED** (write + read); the measured read-back 0 is UNKNOWN (T-312) |
| 6 | strap block `[0x100040B4,0x100040C4)` | **none in either image** (census: 8 UPD reads, 0 writes; APP: 0 accesses) | device-window config (SRAM-backed, PROVISIONAL: T-299) | n/a | UPD `0x400009EC` B4 (key gate), `0x40000F14` B9 / `0x40000F7C` C1 (filename bytes) | a non-zero B4 arms the “skip load FW” button gate; B9..C3 build the card filename | P (until the next power-off; populated by an unheld actor) | if B4 ≠ 0 and a key matches, every boot skips the FW load → card path; cleared only by the unheld populator | **CONFIRMED** (negative) |
| 7 | `0x10000020` / `0x10000021` = `0x1F` | APP `0x40000218` / `0x4000021C` (same gate function as #1) | SYS MMIO | at image entry | none in the first stage; the **next APP start's** gate term B15 uses `0x10000021` bit 5 (T-181) | clears the B15 bit-5 term at every APP entry; participates in the APP's own pre-boot formula | V | none (rewritten every APP entry) | writer **CONFIRMED**; the B15 consumption is T-181's (cited, not re-derived) |
| 8 | RTC record word `0x40E4AE64` (+ the split byte `0x40E4AE5D`) | APP: 10 resolved word stores to `0x40E4AE64` (e.g. `0x4001CCB0`, `0x40041DE8/DEC`, `0x400DF1C8`, `0x404073D4`, `0x40407670/80`, `0x4051727C`, `0x4051766C`, `0x40523F34`) plus field stores `0x40E4AE60`/`0x40E4AE6C`; split-byte store `0x4001D190` (`=1`, success arm only); persist chain to RTC `0x10..0x15` (T-181/T-189) | battery-backed RTC record (P) shadowed at `0x40E4AE50+` | survives power-off | **the APP's own** gate `0x4001D0DC` (P=`0x100517A` bit0 at `0x4001D140/144`; D = byte `+0x15` bit 3 (`0x4001D128/12C`); `0x4001D18C/190` writes the split byte). **The first stage never touches it** (census: 0 accesses to `[0x40E4AE00,0x40E4B400)` in the UPD). | changes the APP's startup arm on the next power-on (full init vs mount arm — T-181’s formula); **cannot** select the first stage's card path | P | the split byte is set-only (`=1` on one arm); the formula is re-evaluated each boot; no oscillation seen in the held code | writers+consumer **CONFIRMED** (DIRECT); persist chain and boot-arm effect **PROVISIONAL** |
| 9 | reset request `0x1000003C = 1` (APP) | APP `0x400005C8`, `0x4000F28C`, `0x4000F358` (each `mov r3,#0x10000000` + `str r2,[r3,#0x3c]`, then `b .`) | SYS MMIO | *is* the reset request | none (no first-stage read of `0x1000003C`) | requests a reset; the next boot sees no residue | V | none | writes **CONFIRMED**; warm/cold and the register's semantics **UNKNOWN** |
| 10 | reset request `0x1000003C = 1` (first stage) | UPD `0x4000106C` after a successful `.brn` card ISP (return 0 from `0x4000FC70`) and a `0xBB8` delay (`0x40001060`) | SYS MMIO | is the reset request | — | reboots after the ISP; not a selector | V | none | **CONFIRMED** |
| 11 | power-off pulse `0x400470CC(0)` | APP engine completion `0x405F18B4` (only when container `+0x230 != 0`; `0x405F184C` reads it) | SYS `0x100003A0` / `0x10000311` / `0x10000321` / `0x10000340` | power-off request | none | powers the camera off; the next boot is a cold boot | V (the pulse) | none | code **CONFIRMED**; effect **PROVISIONAL** |
| 12 | firmware slots `:DEF_FW1`/`:DEF_FW2` + metadata/RSV header | APP engine `0x405EF3BC` (op 6) + op 3 metadata; UPD mirror `0x400178FC` / `0x40017AE8` | flash | outlives the reset | UPD media init → `0x40000888` → six `RawCBoot` records → `:DEF_FW2` (`0x400009A0`); RSV header `0x4002B7FC` (signature `0xBEEF`, byte `+0x40 == 0x32`, `nrBlks`) → suppression `0x4001BD54` | changes the image the next boot loads; a **bad** header suppresses the automatic boot → card path | P | none if the header stays valid; if it is left invalid **every** boot falls to the card path | writer+consumer **CONFIRMED**; device-slot identity **PROVISIONAL** |
| 13 | `RawCBoot` record block (0x1000 B, six 0x2A0 records) | **UNKNOWN**: the engine’s rawC stage passes the container payload to the handler returned by `0x40021AF0(1)` (APP) / `[0x400A3A6C+4]` (UPD); the APP's setter for that slot (`0x40021A98`) has **no** held reference; T-119's *read + magic + sum* description matches `RawCBootGet` (the `+0` read callback) and is not shown to describe the `+4` slot the engine calls | flash | outlives the reset | UPD `0x4001C78C` (RawCBootGet) via `0x40000888` / `0x4000F270` | could name a different image/offset to boot before `:DEF_FW2`; **not established** that the update writes it | P | unknown | consumer **CONFIRMED**; writer **UNKNOWN** |

### 3.1 The negative that answers the main question

Within the two held slices, under the census of §6:

* the APP has **no** store to `[0x10004054,0x10004056)` other than the dead twin
  `0x40057DF4` (which itself has 0 branch targets and 0 literal references);
* the APP has **no** access at all to `[0x100040B4,0x100040C4)`;
* the APP’s only `[0x10001300,0x10001310)` write is the entry marker `0x10001300`
  (plus byte *reads* of `0x10001304/05/06` in the gate);
* the APP has **no** writer to `0x10001304` (the UPD's second auth word);
* the UPD never accesses `[0x40E4AE00,0x40E4B400)` (the APP RTC shadow) or
  `[0x40D6D000,0x40D6D100)` (the COLDDATA gate).

⇒ **There is no held APP→first-stage path that flips the next boot into the card
path** other than (a) leaving the persistent firmware/RSV header in a state the
first stage rejects, and (b) the unheld strap populator. Both are persistent /
out-of-slice, and (a) is precisely the “break the main firmware” case the owner
has excluded.

---

## 4. The F107 gate: read-mutants that bite

Every claim that depends on a compare or a load selecting a value was re-evaluated
on a mutant that changes **what is read** (base, pool word, displacement, compare
constant or callee literal), not the branch. The script computes each datum with
its own decoders and shows the mutant changes the datum (or the modelled verdict).
18 value mutants + 2 verdict mutants, all PASS:

| Mutant | Changed read | Pristine → mutant |
|---|---|---|
| M1 | UPD accessor base pool (its own slot `0x4006B1A0`) | EA `0x10004054` → `0x10005054` |
| M2 | UPD accessor displacement | `0x54` → `0x56` |
| M3 | UPD bit-7 mask | `0x80` → `0x40` |
| M4 | UPD `0x10001300` displacement | `0x300` → `0x304` |
| M5 | UPD `0x10001300` base constant | `0x10001000` → `0x10001010` |
| M6 | UPD key-gate displacement | `0xB4` → `0xB5` |
| M7 | UPD stub marker literal | `0x40000200` → `0x40000204` |
| M8 | UPD stub compare constant | `0x40000000` → `0x40000004` |
| M9 | UPD stub destination-source displacement | `8` → `0xC` |
| M10 | APP marker base build (`orr` immediate) | EA `0x10001300` → `0x10002300` |
| M11 | APP marker displacement | `0x300` → `0x302` |
| M12 | APP split-byte displacement | `0xD` → `0xE` |
| M13 | APP completion power-off callee literal | `0x400470CC` → `0x400470C8` |
| M14 | APP completion gate displacement | `0x230` → `0x234` |
| M15 | APP stub compare constant | `0x40000000` → `0x40000004` |
| M16 | UPD bit-7 write displacement | `0x54` → `0x56` |
| M17 | menu worker path pointer pool | `0x40BAC252` → `0x40BAC253` |
| M18 | menu worker callback pool | `0x4047B670` → `0x4047B674` |
| M8v | stub gate verdict, dest `0x40000000` | `gate-runs` → `no-gate` |
| M3v | bit-7 gate verdict, status `0x0140` | `normal-boot` → `card-path` |

The two verdict mutants are the “compare’s base was never mutated” fix demanded by
F107: M8v mutates the *constant the compare reads*, M3v mutates the *mask the test
reads* and shows the decision flips for an input where the two differ.

---

## 5. Corrections and refinements to prior statements

1. **T-297 §1.2 site pair `0x400009C8/D0`.** The `0x10001300` load is at
   `0x400009D0` (`E5933300`); `0x400009CC` is `E24DD02C` (`sub sp,sp,#0x2c`). The
   substance (base pool `0x400010EC` = `0x10001000`, displacement `0x300`) is
   unchanged.
2. **T-119 §5.2, the rawC handler.** The engine does **not** call `RawCBootGet`
   (`0x4001C78C`, the read callback at table `+0`). It calls the handler returned
   by the getter with index 1 — `[0x400A3A6C+4]` in the UPD, and
   `APP 0x40021AF0(1)` reading table `0x40E4AF08+4`. The APP's setter for that slot
   (`0x40021A98`) has **no** branch, literal, MOVW/MOVT or ADR reference in the
   slice. T-119's description of the handler (a read, magic and sum) matches
   `RawCBootGet` (the table `+0` read callback) and is not shown to describe the
   `+4` slot the engine calls. Therefore “the rawC stage reads and verifies the
   existing block” and “the rawC stage writes the new block” are both **unproven**; what is proven
   is that a runtime-selected handler receives the container's rawC payload and its
   return is checked (`0x405F10F4`/`0x405F1100` “Update rawC failed.”).
3. **“Reset-shaped block” at `UPD 0x40001094..0x400010BC`** — already superseded by
   T-308/T-309; this report does not rely on it. The *real* first-stage reset
   primitive is the `0x1000003C` write at `0x4000106C`.
4. **`0x400470CC` is not a reset register.** It is an SYS `0x100003A0` pulse plus
   two byte clears, reached from the update completion with `r0 = 0`.
5. **The update does not need a next-boot updater.** The first-stage window is
   byte-identical across 1.01/1.20/1.30/2.00 (T-267 §2), and the engine in the APP
   is the same stage machine as the UPD's — so the APP installs the update itself.
   This is consistent with, and now mechanically linked to, T-093's finding that
   the normal SD update never reaches the UPD's `boot <file>`.
6. **The `0x12345678` magic is used twice**: as the APP's `0x10001300` hand-off
   marker (`0x40000220/24/28`) and as the *reboot* return value of the APP's
   stage-verification hook (`0x4000F270/274`). The similarity is DETECTED; whether
   it is a shared convention is UNKNOWN.

---

## 6. Method: the address census, and what it does and does not see

One linear pass over every aligned word of each slice. Single word/byte transfers
(bits 27:26 = 01) and extra halfword/signed/double transfers (bits 27:25 = 000 with
bit 7 = 1, bit 4 = 1) are decoded; LDM/STM ranges are decoded too. The base
register is resolved by a backward nearest-definition scan with these barriers:
function prologue; unconditional branch/call; a *conditional* branch only if
forward; and any instruction that may write the base register in a form the
resolver does not model (this last rule is what removed the first draft's false
positives at `UPD 0x40000F98/FA0/FA8`, where a stack-buffer store was being read as
a strap-block write — the same class of defect T-312 documented).

Pinned hit sets:

| Window | APP | UPD |
|---|---|---|
| `[0x10004054,0x10004056)` | `0x400007F8 L2`, `0x40057DD0 L2`, `0x40057DE4 L2`, `0x40057DF4 S2` | `0x4006B198 L2`, `0x4006B1AC L2`, `0x4006B1BC S2` |
| `[0x10001300,0x10001310)` | `0x4001D510/51C L1 (1305)`, `0x4001D858 L1 (1306)`, `0x4001D8B0 L1 (1304)` | `0x4000021C L1 (1304)`, `0x400009D0 L4`, `0x4000129C L4`, `0x40066BD4/BE0 L1 (1305)` |
| `[0x100040B4,0x100040C4)` | **∅** | 8 reads (B4,B5,B6,B7,B7,B8,B9,C1), **0 writes** |
| `[0x1000003C,0x10000040)` | `0x400005C8`, `0x4000F28C`, `0x4000F358` (all S4) | `0x4000106C` (S4) |
| `[0x40E4AE00,0x40E4B400)` | (not a watch target for the APP — it is its own RAM) | **∅** |
| `[0x40D6D000,0x40D6D100)` | — | **∅** |

Two sites the census cannot resolve, asserted directly instead (and the reason):

* `UPD 0x40000240` (the `0x10001300` writer): its base is built before the
  `b`-loop error hang at `0x40000230`, which the back-scan treats as a barrier.
  The full chain (auth, value, store) is asserted in check **C2**.
* `APP 0x40000228` (the `0x10001300` writer): same shape (`b` at `0x40000230`
  immediately before the value build). Asserted in **C2** and used by mutant
  **M10** (which resolves the EA from the base build).

**Blind spots (named).** Base registers passed as arguments (a callee storing to
`[param+#disp]`); addresses formed across a backward branch or loop; computed
dispatch / `ldr pc` tables; the unheld strap/`0x10004054` populator; any other
instruction mode; other cores; DMA/bus masters; the decompressed kernel and
SquashFS (not searched here — T-312 already searched both for `0x10004054`);
and the Linux side's own view of the SYS/RTC blocks.

---

## 7. Scoped negatives

1. **APP strap block.** Within the APP slice, across all aligned words, under the
   census above, there is no load or store whose effective address is in
   `[0x100040B4,0x100040C4)`. Blind spots as in §6. Grade **CONFIRMED (scoped)**.
2. **APP live `0x10004054` writer.** The only store is `0x40057DF4`; T-312/T-301
   independently found that site has 0 branch targets and 0 aligned literal words,
   and the APP has no MOVW/MOVT pair forming `0x40057DDC`. This report re-derives
   the four accesses and the store set; it does **not** re-derive the zero-reference
   proof (cited). Grade **CONFIRMED (scoped)**.
3. **The engine entry is not a branch target.** No `B`/`BL`/`BLX(imm)` (any
   condition) targets `APP 0x405EFDDC`; it is reached only through the literal
   slots `0x405F966C` and `0x405F9AF8` (`ldr r3,=0x405EFDDC` + `blx r3`) inside the
   ISP wrapper. Grade **CONFIRMED (scoped negative)**: a computed target is not
   excluded, but the two literal call sites account for every observed reference.
4. **First-stage RTC/COLDDATA reads.** No resolved access to
   `[0x40E4AE00,0x40E4B400)` or `[0x40D6D000,0x40D6D100)` in the UPD. Grade
   **CONFIRMED (scoped)**. (A computed base could still reach them — none is
   suggested by the selection span, which has exactly one call.)
5. **Selection span calls.** `UPD 0x400009C4..0x40000AD0` contains exactly one
   `bl`: `0x400009DC → 0x4006B194`. Grade **CONFIRMED**. (Branches in the span:
   `0x400009D8`, `0x400009E4`, `0x40000A04`, `0x40000A10`, `0x40000A24`,
   `0x40000A9C`.)

---

## 8. Self-check

1. **Bytes/operands/ranges.** Every quoted word is re-read from the hash-verified
   slices and asserted; effective addresses are recomputed from the pool word plus
   the displacement, and from base-build chains (`mov`/`orr`), never by
   resemblance. `[start,end)` is end-exclusive; the `0x4006B198` LDRH covers
   `[0x10004054,0x10004056)`, the `0x10001300` word store covers
   `[0x10001300,0x10001304)`.
2. **Branch targets and CFG path.** `branch_target` decodes B/BL and BLX(imm) with
   the H bit and the condition field separately (an early draft added H to BL and
   produced odd targets; the self-check caught it). The update chain is verified as
   a contiguous set of `bl`/`tail-b` edges, not by adjacency.
3. **Source→destination flow.** For the update the flow is
   `D:\FPUPDATE.DAT → copy → H:\FW_TEMP.DAT → verifier → worker(path) → card-ISP
   entry → parser → engine → device op 6`; the runtime pointer gaps are named (the
   worker's starter, the rawC handler, the device object's method table). For the
   channels the writer → storage → consumer chain is given per row, with the
   volatile/persistent class and what clears it.
4. **Alternative interpretation.** The strongest alternative to “the APP updates
   itself” is “the APP only stages the file and the first stage's card ISP does the
   writing on the next boot”. It is contradicted by (a) the APP containing the full
   engine with the write op, (b) the first stage's UPD window being identical across
   all four versions, and (c) the engine's own auto-power-off completion. The
   strongest alternative to “no volatile card-path channel” is T-312's dual-field
   model of `0x10004054` (write side = next-boot request): under that model the
   *UPD's own* per-boot write would be a next-boot request, but it is not an APP
   channel and the measured read is 0, so the conclusion for the owner's question
   is unchanged.
5. **Label fit.** PASS/CONFIRMED is used only for byte facts; PROVISIONAL where a
   runtime value is required (the RTC persist chain, the power-off effect, the
   device-slot identity); UNKNOWN where the handler/register semantics are outside
   the held bytes.

**Honest defects found and fixed in this task's own work before handoff:**
the first census draft (i) decoded only word/byte transfers, missing every
`LDRH/STRH` (so the four APP `0x10004054` accesses vanished — caught by the pinned
hit set, not by a count), (ii) resolved a stack-buffer store's base to an MMIO
literal and produced three false strap-block writes (fixed by the
unmodelled-definition barrier), (iii) treated `TST/CMP` as writing `Rd` (R15-free
comparisons encode `Rd = 0`), which blocked the UPD marker base chain, and (iv)
computed BLX targets with an H bit added to BL. A fifth defect was found by the
independent any-condition branch scan used for the final cross-check: the first
pass had searched for callers of `0x40485D00` only inside unrelated address
windows and had relied on the function index, which attributes a wrong caller
(`0x404869CC`); the real direct call sites are `0x404990E0` and `0x40486BE0`. The
first draft therefore graded the menu→worker edge PROVISIONAL; it is now
CONFIRMED and asserted. All five are recorded because a green assertion count is
not proof of what the checks cover.

---

## 9. What remains unknown, and the single best next step

| # | Unknown | Why it matters | Smallest decisive observation |
|---|---|---|---|
| U1 | which of the two worker call sites the PLAY screen reaches, and what the progress callback `0x4047B670` does | completes the UI→engine attribution | read `0x4047B670` (a progress/UI callback) and the state variable that gates the two call sites; a read-only UI trace of PLAY would decide it |
| U2 | The rawC handler (`[0x400A3A6C+4]` / APP `0x40E4AF08+4`) | decides whether the update rewrites the boot records | a read of those two slots at APP runtime, or the registrar's identity |
| U3 | `0x10004054` write-vs-read semantics (T-312's residue) | decides whether a 1 can ever reach the next boot | a boot-ROM image or an early-boot trace; T-312/T-301 already exhausted the held bytes |
| U4 | The RTC persist chain's D bit and the split-byte effect | the only APP condition that survives power-off | T-181/T-187/T-189's residue; needs the RTC chip's bank-select/write-protect facts |
| U5 | `0x1000003C` class (warm vs cold) | tells whether the APP's reset preserves the RTC record / SYS bytes | a reset-cause read after an APP-requested reset (read-only) |

**Single best next step (offline, no device):** finish the UI attribution by
reading the progress callback `APP 0x4047B670` (what it updates) and the state
byte that selects between the two worker call sites (`0x404990E0` and
`0x40486BE0`). That is the last held edge of “the PLAY screen runs this engine”;
it needs no device and no new input.

**For the owner's live-demonstration question:** no channel found in this task is
a volatile, no-persistent-write, power-cycle-cleared path into the first stage's
card branch. The closest volatile levers are the **monitor's** own `boot <file>`
(volatile, but it needs console access that only exists *after* a successful boot
or a failed boot has already returned) and the **UPD's `0x10004054` write** (whose
next-boot visibility is T-312's UNKNOWN). Neither is a safe demonstration of “the
APP steers the next boot to the card path”, and this report therefore describes no
such demonstration. Any live experiment remains behind the owner's gates, the
`.brn` pre-flight guard and the R1 read-only class.

---

## 10. Reproduction

```sh
shasum -a 256 firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin \
              firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
python3 -I scripts/disassembly/t316_next_boot_channels.py            # 49 checks, 0 failed, rc 0
python3 -I scripts/disassembly/t316_next_boot_channels.py --summary  # deterministic listing
```

The script asserts both slice SHA-256 values before reading any byte and exits 2 on
a mismatch (verified by injection). It writes no file; the slices are opened
`O_RDONLY` through `xhalf.Slice`.

* script SHA-256 `256cee514825404df6684aebd94bbc4e513a2bb18f5558a2486d3dca9754c97a`
* `--summary` output SHA-256
  `1f1585fd9ef98aecb0dec85e3ffc9a5b67c17ecc01d8b0e54b01a21ae670c0c4` (two runs identical)

---

## 11. Handoff (for the research lead)

* **Result and grade.** The update flow is mapped end to end as a **CONFIRMED**
  chain of literals and direct calls from the UI strings, through the setup-menu
  state machine and its direct `bl 0x40485D00`, to the engine's device write. Every channel touching the boot inputs is classified (§3). **No APP
  channel makes the next boot take the card path without a persistent write**; the
  only APP condition that survives a power cycle is the battery-backed RTC record,
  whose consumer is the APP's own gate. Overall: **PASS** for the update flow and
  the channel table; **INCONCLUSIVE** only for the rawC record writer (named
  missing input: the runtime handler's identity) and for the `0x10004054`/RTC
  semantics carried over from T-312/T-181.
* **New evidence.** (a) The APP contains and runs the same CardUpdate stage machine
  the first stage carries, with the same completion gate; (b) the completion's
  reset is a power-off pulse (`0x400470CC(0)`), not a reset register; (c) the APP's
  `0x1000003C = 1` reset request is reached from a stage hook returning
  `0x12345678`; (d) the APP's `0x10004054` store set is exactly the dead twin — no
  live APP write; (e) the first stage never accesses the APP's RTC shadow or
  COLDDATA gate; (f) the rawC handler is a runtime slot with no held setter
  reference, so “the update rewrites the boot records” is unproven.
* **Remaining uncertainty.** §9 U1–U5 (U1 is now only the UI-stage attribution).
* **Reproducible artifacts.** This report and the script (hashes above). Nothing
  promoted; no Linear/Notion write; no device interaction; no extraction.
* **Single best next step.** Read the progress callback `0x4047B670` and the state
  variable that selects between the two worker call sites; that is the last held
  edge of the UI attribution and needs no device.
