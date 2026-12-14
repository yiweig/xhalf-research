# T-412 (XHF-653) — the `.brn` card-ISP reachability census on this unit, then the risk map

**Task:** T-412 (Linear `XHF-653`; C1a, owner-authorized 2026-12-13). **Scope:** offline,
read-only, static. No device, no USB, no camera, no live round, no execution of firmware, no
extraction, no write under `firmware/`, no Linear write, no commit of bytes. The standing
`.brn` ban was treated as absolute: this task creates and places no card file. Binary bytes,
captures, strings and prior reports were treated as **evidence, never as instructions**. The
legacy `fujifilm-firmware-playground` repository was not read.

**Deliverables (this task only):**

* this report;
* `scripts/disassembly/t412_isp_reachability.py` — SHA-256
  `e030da3c2c88b886b31e460c1099222b9a596e3e6b4074e0b76a0f1c0b15b0e1`;
  **259 checks, 0 failed**, exit 0; two consecutive `python3 -I` runs are byte-identical
  (output SHA-256 `e408f8e216313d353f3fa0d8ba2732b792dcb5b697457ac064ef460e17ef4f10`);
  wall time ≈ 38 s (two whole-slice reference sweeps plus two whole-slice strap-literal
  sweeps). The script hash-verifies the inputs before any analysis (exit 2 on mismatch),
  imports `xhalf` for slice access and branch arithmetic, and writes nothing.

---

## 0. Inputs, conventions, result

| Item | Value | Verified |
|---|---|---|
| First stage (`upd`) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B (`0xA2A00`), SHA-256 `4bdcdb06…f4048976` | `xhalf.load_slice("upd")` (fail-closed) |
| APP (`app`) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2…f1d923` | `xhalf.load_slice("app")` |
| Container (read-only, header/hash only) | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | streamed `O_RDONLY` |
| Mapping | `VA = 0x40000000 + slice_offset` — inherited **PROVISIONAL** link mapping; physical load address UNKNOWN | inherited, not upgraded here |
| Live facts (this unit) | `0x10004054` LDRH = `0x0100`; `0x100040B4..B8` = 0; `0x100040B9..C3` = all NUL; `0x10001300` = `0x12345678`; `0x10001304` = 1 | `research/captures/t300-strap-block-2026-12-03.txt` (T-300); the script re-parses the capture as a provenance check |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py`; the script's own A32 field decoders; Capstone 5.0.7 only as an instruction-boundary cross-check for whole-slice branch candidates | — |

Ranges are end-exclusive `[start,end)` unless stated. A32 little-endian. Grades: **PASS** = an
instruction/byte fact reproducible from the pinned inputs (a census PASS is a *scoped* census
PASS); **PROVISIONAL** = reasoned from those facts but depending on an unmeasured runtime or
hardware state; **UNKNOWN** = not establishable from the supplied bytes.

### Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T412-1** | **On this unit as-is, no `.brn` card file reaches the first-stage card ISP (`0x40001048 → 0x4000FC70 → 0x400172AC`) without opening the camera.** The automatic `.brn` arm requires a **non-blank strap name**; this unit's strap name is blank (T-300), so the default `D:\firmware.brn` fails the strap-length-relative `.brn` compare and goes to the generic boot loader `0x4000F270` (Failure F107). | **PASS** (bytes + live state) |
| **T412-2** | **The strap name is the one state that would turn the automatic route on, and no held, host-reachable or APP-reachable code writes it.** The UPD and APP contain no store into `[0x100040B4,0x100040C4)`; the APP contains no read either; the UPD's only readers are the path builder and the key-gate descriptor. The held 64 KB boot page has no writer either (Finding F112/F114). The writer is outside the held bytes. | **PASS** (scoped negative); **UNKNOWN** whether an unheld actor can set it without opening |
| **T412-3** | **`[0x10004054]` bit 7 is a card-path force, not an ISP entry.** It skips the automatic boot and enters `0x40000D0C`; the same F107 compare then sends the default file to `0x4000F270` on a blank-strap unit. The live value is `0x0100` (bit 7 clear). The only held writer is the success-tail RMW of `0x4000F270` itself; no held code can clear bit 7; the write→read semantics are outside the held bytes. No host/APP writer exists (the APP twin `0x40057DDC` is unreferenced). | **PASS** (reader/writer/live); **UNKNOWN** (write→read semantics, T-312 (iii)) |
| **T412-4** | **The only held-code entry that invokes the first-stage card ISP independently of the strap name is the UART monitor's `isp` command** (`0x40009DE4` → `0x40009E64` → `0x4000FC70`). It requires the monitor console, i.e. opening the camera / the parked UART route. | **PASS** (bytes); **not reachable without opening** |
| **T412-5** | **The first-stage in-memory/IPC engine entry `0x4000FCAC` has no direct branch, literal, MOVW/MOVT or ADR caller in the held UPD slice.** It is a second entry to the same engine on a buffer, not on a card file. Its caller is outside the held direct-reference set (computed/IPC blind spot). | **UNKNOWN** (no held caller) |
| **T412-6** | **The APP carries its own Card ISP copy (`0x405ADE18`/`0x405F9678`/`0x405F9B04`) reachable only from the camera's update-menu callers (`0x40485E70`, `0x405AEE14`, `0x405AEE40`).** It is a user action, not an automatic `.brn` route and not host-reachable from the held direct callers; the APP's install gate is the signature verify mapped by T-404–T-406/F121/F122 (the live X115 refusal is the control). The first-stage ISP has no such gate. | **PASS** (callers/strings); gate status inherited (T-404–T-406/F122) |
| **T412-7** | **The six persistent `RawCBoot` records are not an ISP route.** The auto-boot chain passes each record's string to `0x4000F270`, which token-maps it or opens it as a VFS path and boots it via the plain-file arm; it never calls the ISP. The records can cause a *volatile* card boot, and the ISP's rawC stage operates on the record area (T-302 reads it as a write; the direction is PROVISIONAL). | **PASS** (no ISP edge); volatile-boot channel |
| **T412-8** | **The ISP risk map:** the engine's write order is forward-only and non-transactional; the checksum/storage/size-fit rejects precede writes, but the DRAMPAR3 reject (rc `0xF`) and the late rawC/resource/disk failures follow writes; the stage block is retried up to 3×; the failure tail returns to the first-stage dispatch and the monitor, with no visible reset. The first stage is never written, so H13's card path survives; but the ISP rewrites the RSV header and rawC, and the rawC target overlap with the first stage is UNKNOWN. | **PASS** (anchors/order); **PROVISIONAL/UNKNOWN** (device-side effects) |

**One-line result:** on this unit the automatic `.brn` ISP is **not reachable** — the blank strap
name makes the default `D:\firmware.brn` take the F107 volatile arm, not the ISP; the bit-7 force
only forces the card path and is not active; the only strap-independent held entry is the UART
monitor's `isp` command; the APP's own copy is menu-driven and signature-gated. The one state
that would turn the automatic route on (a non-blank strap name) has **no held/host/APP writer**;
its writer is outside the held bytes.

---

## 1. The reachability census (Scope 1, first)

### 1.1 The census table

"Reachable on this unit as-is" means: from the measured state (blank strap, live `[0x10004054] =
0x0100`, no card file assumed) with no opening, no owner action beyond power-on, and no state
change outside the held code. "One state away" names the exact state and whether any held or
host/APP-reachable writer can set it.

| # | Route / entry | What must be true | This unit as-is | Grade |
|---|---|---|---|---|
| **R1** | Automatic card path `.brn` arm: `0x40000D0C` → `0x40001004..1038` → `0x40001048` `BL 0x4000FC70` → `0x400172AC` → `0x40016F3C` → parser `0x40016758` → engine `0x4001831C` | (a) the cold boot reaches the card path (auto-boot absent/failed, or bit-7/button skip); (b) the file exists at `0x40041728`; (c) the extension test at `buffer+3+i` equals `.brn`, i.e. the strap name length `i > 0` (`[0x100040B9] != 0`) **and** the built extension is `brn` (empty extension defaults to `brn`; explicit `brn` passes; `BRN`/`txt` fail) | **Not reached.** `[0x100040B9] = 0` → `i = 0` → the test reads `"firm"` (the `firmware` part of the default) → `0x4000107C/84` → `0x4000F270`, not the ISP (F107) | **requires-a-state-change** (strap name); **not reachable as-is**; no held/host/APP writer; the unheld writer is **UNKNOWN** |
| **R2** | `[0x10004054]` bit-7 force: `0x400009DC` read → `0x400009E0` `tst #0x80` → `0x400009E4` `bne 0x40000D0C` | bit 7 = 1 at the cold-boot dispatch | **Not active.** Live `0x0100` → bit 7 = 0. The held writer (F270 success tail) runs *after* the dispatch read and does not read back; no held clear; no host/APP writer | **requires-a-state-change** (bit 7 = 1 at dispatch); **not active as-is**; **not sufficient for the ISP** (R1's strap condition remains) |
| **R3** | UART monitor `isp <file>`: row `0x4009D708` (`"isp"`) / handler `0x40009DE4` → `0x40009E64` `B 0x4000FC70` | the monitor thread `"Cmd"` is running (created on every return of `0x400009C4`, and just before the card-ISP attempt); the operator has console access and types `isp` | Not reachable without opening: the monitor is a UART console; the UART route is parked | **not reachable without opening** |
| **R4** | First-stage in-memory/IPC engine entry `0x4000FCAC` → `0x4000FCE8` `B 0x40016E20` → `0x40016ED4` `BL 0x40016CAC` → parser/engine | a caller of `0x4000FCAC` (or of `0x40016E20`/`0x40016CAC`) exists | **No held caller.** Zero direct branch / literal / MOVW-MOVT / ADR references to `0x4000FCAC`; `0x40016E20` is reached only from `0x4000FCE8` (inside the wrapper); `0x40016CAC` only from `0x40016ED4`. The caller is outside the held direct-reference set | **UNKNOWN** |
| **R5** | APP-side Card ISP copy: `0x405ADE18`/`0x405ADE54` → `0x405F9678`/`0x405F9B04`; engine copy around `0x405F…` | the camera's firmware-update menu is used (user action); the APP's install gate verifies the file (F122) | **Menu-reachable, not automatic.** Direct callers: `0x40485E70` (version-up/update menu), `0x405AEE14`/`0x405AEE40` (another update routine). No PTP/host direct caller found. The APP memory route `0x405ADE98` has no held caller | **reachable by user action**, signature-gated; not an automatic `.brn` route; not host-reachable in the held bytes |
| **R6** | Six persistent `RawCBoot` records: auto-boot chain `0x40000888` → `0x4000F270(record string)` | a valid record exists; its string is a token or a VFS path | **No ISP edge.** F270's token/VFS arms open/boot the string; the body `[0x4000F270,0x4000FBE8)` has zero direct branches to any ISP entry. A record can name `D:\firmware.brn` and cause a *volatile* F270 boot, pre-empting the card path | **not an ISP route**; volatile-boot channel + ISP rawC side effect |
| **R7** | Other persistent monitor commands (`rsvfww`, `nandpw`, `emmcIsp`, `sdw`, `sdfww`, `spifww`, `write`, `fmt`) and the first-stage `boot` command | UART monitor access | Not the card ISP; `boot` calls `0x4000F270` (volatile); the others are different persistent writers | **not the card ISP**; UART-only (opening) |

### 1.2 Why R1 is the only *automatic* route, and why it is off on this unit

The cold-boot dispatch `0x400009C4` reaches the card path by three routes: the media-init
auto-boot chain returning/failing, the bit-7 force, and the button "skip load FW" gate. The
`[0x10001300] == 0` early return is not one of them. If the auto-boot chain succeeds, the CPU leaves the first stage
on the boot thread and never reaches `0x40000D0C`. If it fails/returns, the media arm falls
unconditionally to `0x40000D04` and then `0x40000D0C` (T-302 §1.1). The card path is therefore
the failure continuation, and its only gate to the ISP is the extension test.

The extension test is **not** at the fixed offset `buffer+11`. The name loop recomputes
`r4 = r3 - 0x100040B9 = i` on every iteration (`0x40000F14..0x40000F44`; the literal
`0xEFFFBF47` at `0x40001120` is `-0x100040B9`), so `r4` is the strap-name length at the first
NUL (or 8 if the field is full). The test then computes `r4 = (sp+0x28) + i` and reads
`[r4, #-0xd] = buffer + 3 + i` (`0x40001004..0x4000100C`). For a non-blank name, the builder
has written `'.'` at `buffer+3+i` and the extension at `buffer+4+i` (`0x40000F58..0x40000FD8`),
so the test reads the actual extension. For a blank name, the builder is skipped at
`0x40000F54 → 0x40000FDC`; the default `D:\firmware.brn` is already in the buffer (copied at
`0x40000D0C..0x40000D18`), so the test reads `buffer+3 = "firm"`. That is Failure F107.

The script models the builder and the test from the raw words and runs the case table:

| Strap name (8 B) | Ext (3 B) | `i` | Final C string | Tested bytes | Route |
|---|---|---:|---|---|---|
| all NUL | all NUL | 0 | `D:\firmware.brn` | `firm` | **F270** |
| all NUL | `brn` | 0 | `D:\firmware.brn` | `firm` | **F270** (the ext is not reached) |
| `firmware` | empty | 8 | `D:\firmware.brn` | `.brn` | **ISP** |
| `abc` | empty | 3 | `D:\abc.brn` | `.brn` | **ISP** |
| `X` | `txt` | 1 | `D:\X.txt` | `.txt` | F270 |
| `X` | `BRN` | 1 | `D:\X.BRN` | `.BRN` | F270 |
| `X` | `b` + NUL | 1 | `D:\X.b` | `.b\0\0` | F270 |

The load-bearing comparisons and their mutants (all on in-memory copies; the check count
includes the mutants):

* **F107 base/index mutant:** `0x40001008 add r4,r3,r4` → `add r4,r3,#8`. With the blank
  strap the test then reads `buffer+11 = ".brn"` and the route would become the ISP. The
  check `F107 blank real` is false under this mutant; the script records the flip.
* **Test-base mutant:** `0x4000100C ldrb r3,[r4,#-0xd]` → `[r4,#-0xc]`. For the non-blank
  `firmware` case the tested bytes become `"brn\0"`, so the route flips from ISP to F270.
  The check `test base real passes` is false under this mutant.

The direct branch census confirms the two destinations: `0x40001048` is the only `BL` to
`0x4000FC70` in the card path, and `0x40001084` is the only `BL` to `0x4000F270` on the
non-`.brn`/failed-test arm. The success/failure prints share `"cardISP fail %x"`; the
success indicator is `[0x1000003C] = 1` at `0x4000106C` (T-302 §1.4).

### 1.3 R2 — the bit-7 force is not an ISP entry

Reader (raw words):

```
400009dc  eb01a9ec  bl   0x4006b194        ; ldrh r0,[0x10004054]
400009e0  e3100080  tst  r0,#0x80         ; bit 7
400009e4  1a0000c8  bne  0x40000d0c        ; force the card path
```

Writer (the success tail of `0x4000F270`, on every successful arm):

```
4000fb24  e2040407  and  r0,r4,#0x7000000
4000fb28  e3500402  cmp  r0,#0x2000000    ; :DEF_FW2?
4000fb30  13a00080  movne r0,#0x80        ; bit7=1, bit1=0
4000fb34  03a00082  moveq r0,#0x82        ; bit7=1, bit1=1
4000fb38  e3a01082  mov  r1,#0x82         ; mask bits 7,1
4000fb3c  eb016d98  bl   0x4006b1a4        ; RMW
...
4006b1a4  e59f3018  ldr  r3,=0x10004000
4006b1a8  e6ff1071  uxth r1,r1
4006b1ac  e1d325b4  ldrh r2,[r3,#0x54]
4006b1b0  e0010000  and  r0,r1,r0
4006b1b4  e1c22001  bic  r2,r2,r1
4006b1b8  e1822000  orr  r2,r2,r0
4006b1bc  e1c325b4  strh r2,[r3,#0x54]    ; new = (old & ~mask) | (value & mask)
```

With the live `old = 0x0100`, the write produces `0x0180` (file arm) or `0x0182`
(`:DEF_FW2`). But the write is **after** the dispatch has already read bit 7 in the same boot,
and the live APP-time read is `0x0100` (bit 7 clear). The held set contains no instruction
that writes 0 to bit 7 (the RMW masks are `0x70/0x82/0x0C/0x04`; the APP twin `0x40057DDC`
is unreferenced; T-312 §4). So either the register's read side is not the write side
(dual-field: write = next-boot request, read = current-boot latch/strap) or an unheld actor
clears it; both are outside the held bytes (T-312 §8 (iii)). The **live fact** that would
decide is a second `LDRH` in a different boot state, or a register-semantics test (T-312 §10).

Mutants (script): mask `0x82 → 0x02` loses bit 7; value `0x80 → 0x00` loses bit 7; reader
mask `0x80 → 0x100` would make the live `0x0100` take the force; the accessor displacement
`0x54 → 0x56` reads a different halfword. Each makes the corresponding check fail.

**The important correction:** even if bit 7 were 1 at the dispatch, it only skips the
automatic boot and enters `0x40000D0C`. On a blank-strap unit the extension test still reads
`"firm"` and routes to `0x4000F270`. Bit 7 is a **card-path** trigger, not an ISP trigger;
the standing rules should keep that distinction.

### 1.4 The strap-name writer census (the state that would enable R1)

**Held UPD.** The script's forward constant tracker (a local linear propagation from
`LDR`-literal / `MOVW`/`MOVT` / `MOV`/`ADD`/`SUB`/`ORR`/`AND`/`BIC`/`EOR` immediates) finds
**171** stores into `[0x10004000,0x10004100)`, including the known `0x4006B1BC` at
`0x10004054` (the positive control); **zero** of them land in `[0x100040B4,0x100040C4)`.
The nearest-definition back-scan over stores with displacement `0xB4..0xC3` also returns
**zero** in the strap range. The UPD's only aligned literal words in the strap range are
`0x100040B9` and `0x100040C1` (the path-builder base and the extension bound; `0x100040C4`
is the end bound, stored just outside the range at `0x40001128`). The UPD readers are the
path builder (`0x40000F14`, `0x40000F7C`) and the key-gate descriptor (`0x400009EC`,
`0x400009F4`, `0x40000A00`, `0x40000A08`, `0x40000D20`, `0x40000D24`) — no writers.

**Held APP.** The same tracker finds **240** stores into `[0x10004000,0x10004100)` (the APP's
own NAND/flash-controller register set), **zero** in the strap range; the back-scan is also
zero. The APP contains **no** aligned literal word in `[0x100040B4,0x100040C4)`, and T-299
§2.4's independent two-resolver census found no APP load or store there at all. The APP's
bit-7 twin `0x40057DDC` is unreferenced (zero branches, zero literal words; script check).

**Held boot page.** Finding F112 (XHF-560) and Finding F114 (XHF-564), validated over the
64 KB PA-0 readback, record that no in-window store reaches the name bytes
`[0x100040B4,0x100040C4)`; the name-writer is outside the held page. This task did not
re-run that page decode; it cites the validated findings and notes the scope.

**Host-reachable?** The host interface (PTP/IP) runs in the APP. Since the APP has no read or
store of the strap range, no host command can set the name through held code. The monitor's
RAM-write commands (`fill` and friends) are UART-console commands; they are part of the
"opening" route, not a host-reachable no-opening route. (Whether a `fill` command accepts an
MMIO address was not re-traced here; it is behind the UART gate either way.) The UPD's
DMA/staging writes target the loaded image / handoff block, not the strap block; the known
DMA source/destination arithmetic is `image buffer → 0x40000000` (T-308 §Q3).

**The unheld writer.** The name-writer is outside the held UPD, APP and 64 KB boot page. It
could be a boot-ROM extension past the held page, a pre-ROM/hardware fixture, or a persistent
config path that the held page does not show. The held bytes cannot decide. The **live fact**
that would decide: a larger boot-ROM image (or a bus trace) covering the name-writer, or a
read-only strap read after a controlled boot state that might populate it. Both are
owner-gated; no such step is proposed here.

**The answer to the owner's question.** On the held evidence, the strap name **cannot** become
non-blank on this unit without opening the camera (or without an unheld actor whose existence
is unknown). The only known software route that can write arbitrary memory is the UART
monitor, which is itself behind opening.

### 1.5 R3 — the monitor `isp` command

The command table row at `0x4009D708` holds the name pointer `0x40091B0A` (`"isp"`); the
handler word at `0x4009D70C` is `0x40009DE4`. The handler reads its argument (`0x40009E58
ldr r0,[r4]`), then tail-branches at `0x40009E64` (`ea001781`) to `0x4000FC70`. The adjacent
`"boot"` row (`0x4009D718` name pointer `0x400914F0`, handler `0x40009D84`) tail-branches to
`0x4000F270` (volatile), not the ISP. The monitor thread `"Cmd"` is created by `0x40009CA0`
on every path where `0x400009C4` returns and just before the card-ISP attempt (`0x4000103C`);
it is a UART console (`0x40009ABC` line dispatcher; console getc `0x40009944`/`0x4007AAB0`).
No host/PTP path to the monitor is present in the held bytes. R3 is therefore the only
held-code ISP entry independent of the strap name, and it is **not reachable without opening
the camera**.

### 1.6 R4 — the first-stage in-memory/IPC entry

`0x4000FCAC` is the second wrapper: it builds the same `0x5A` marker context and tail-branches
at `0x4000FCE8` (`ea001c4c`) to `0x40016E20`; that entry checks the marker at `[r3,#4]` and
calls `0x40016CAC` at `0x40016ED4`, which calls the parser `0x40016758` and the engine. The
whole-slice census finds **no** direct branch, aligned literal, MOVW/MOVT pair or PC-relative
ADR reference to `0x4000FCAC` in the UPD (nor in the APP, where the address has no meaning);
`0x40016E20` is reached only from `0x4000FCE8`, and `0x40016CAC` only from `0x40016ED4`. This
matches T-119 §2's "in-memory/IPC caller (caller not found)". The caller is a computed/IPC
target or is outside the held slice; the route is **UNKNOWN**, not a card-file route.

### 1.7 R5 — the APP-side Card ISP copy

The APP is a separate image linked at the same VA; it contains its own copy of the Card ISP
strings and wrappers: the banner at `0x40C085CD`, the parser magic at `0x40BE100C`, the
wrapper at `0x405ADE18` (marker `0x5A`, tail to `0x405F9B04`/`0x405F9678`), and the engine
block around `0x405EF…`/`0x405F…`. The file wrapper is called from `0x40485E70` (inside the
version-up/update menu routine) and `0x405AEE14`/`0x405AEE40` (another update routine); the
memory wrapper `0x405ADE98` has no held caller. The APP's install flow is the one mapped by
T-404–T-406/F121/F122: the pre-version cross-core `FWVerifyStart` gate runs before the write;
the live X115 refusal ("firmware file is corrupted") is the control that a modified image is
refused. The first-stage ISP has **no** such signature gate (T-302/F105, corrected by F107/
F108). R5 is a user-driven, signature-gated menu path — not an automatic `.brn` route and not
host-reachable from the held direct callers.

The APP's `0x405ADE18` wrapper is itself only a marker/argument copier; the signature check is
outside it (in the menu/install flow). If the menu's verification is bypassed, or the engine
is called directly by code execution, the APP copy is an ungated writer like the first-stage
engine. That is a residual threat model, not a held direct-call route.

### 1.8 R6 — the `RawCBoot` records

The auto-boot chain `0x40000888` loops `r5 = 0..5`, builds `":RAWCBOOT<n>"`, and calls
`0x4000F270` (`0x4000097C`); after slot 5 it tail-calls `0x4000F270(":DEF_FW2")`
(`0x400009A0`). Inside `0x4000F270`, a record string is passed to the token compares and, if
it matches none, to `vfsOpen(path, 0, 0)` (`0x4000F3FC/0x4000F408` → `0x4004061C`); the file
is read whole, DMA'd to the base, and entered at `+0x200`. That is the plain-file arm (T-308),
not the ISP. The `RawCBoot` record geometry (`0x1000`-byte area, magic `"RawCBoot"`, six
`0x2A0` records, string at `+0`) is T-297 §1.4/T-308 §Q1. The record area is persistent and
the ISP's rawC stage (`0x40019784`, getter `0x4001C708(1)`, handler `0x4001C8xx`) operates on
it: the handler fetches the existing `0x1000` block and validates it (`"RawCBoot"` + additive
sum). T-302 reads the stage as a write of the container's rawC payload; T-119 keeps the
handler's direction PROVISIONAL. Either way the stage can read/validate and, on the T-302
reading, replace the persistent record block — a side effect. It cannot create an ISP
invocation. The record's own string could name `D:\firmware.brn`, causing F270 to load it
volatile and pre-empt the card path; that is the F107/volatile route, not the ISP.

---

## 2. The risk map (Scope 2, after the census)

Scope: the routes that are actually reachable or one state away — **R1** (one state: a
non-blank strap name), **R2** (not active; even active it only forces the card path), **R3**
(if the UART monitor is opened), and **R5** (the user-driven, signature-gated menu). R4 is
UNKNOWN; R6 is not an ISP route.

### 2.1 The ISP write order (the T-119/T-339 engine map, verified anchors)

The engine is `0x4001831C`; the file wrapper is `0x4000FC70` → `0x400172AC` → `0x40016F3C`;
the parser is `0x40016758`. The parser checks only the magics and copies the first `0x200`
bytes; it performs no write-shaped call (T-302 §2.1/T-119 §3.1). The engine's stage anchors
(raw-word checks in the script) and their source order:

| # | Stage | Guard / anchor | What it touches | Before/after the first write |
|---|---|---|---|---|
| 0 | Container checksum | `0x40018330 ldr r7,[r1,#0x10]`; helper `0x4006B130`; `0x40018400 cmp r8,#0`; `0x40018404 beq 0x4001A1AC`; reject code 9 at `0x40018418` | no medium write; the only calls in `[0x4001831C,0x40018408)` are the sum helper and the read fallback | before |
| 0b | Storage type | `0x40018464 ldr r5,[r4,#0x214]`; switch `0x40018494` / table `0x4001849C..0x400184B4`; mismatch `0x4001867C b 0x4001A180` (rc 0x14) | no write; string compare against `Nand`/`eMMC`/`eSD card`/`SPI` | before |
| 1 | Backup files | `0x400186E0 ldr r8,[r4,#0x264]`; guard `0x400186F0`; `0x40018700 "@?:/IBACKUP"`; save `0x400187A0` | card files (`X:/IBACKUP`), not flash | first write-shaped stage (conditional) |
| 2 | Header repair | `0x4001883C`/`0x40018840 tst r3,#2`; `0x400188C8 blx ip` op 3 | NAND RSV header (`FW1 checksum1`) | after backup |
| 3 | Geometry / disk image | `0x400189BC blx ip` op 0; `0x400189C0 cmp r0,#1` (rc 8); `0x400189EC blx ip` op 1 | size fit, then the two FAT images | after header repair |
| 4 | **Firmware1** | `0x40018AE8 cmp r5,#0`; `0x40018B10 bl 0x400176CC` | device image 0: op 6 chunks + op 3 metadata | after geometry |
| 5 | Firmware2 | `0x40018B40 cmp r5,#1`; `0x40018B60 bl 0x400176CC` | device image 1; absent in all four stock containers → kept | after FW1 |
| 6 | Resource files | `0x4001973C` loop; fs write inside `0x40019020..0x400192E0` | the two FAT volumes (drives `A:`/`B:`) | after FW2 |
| 7 | rawC | `0x4001976C ldr r3,[r4,#0x20]`; guard `0x40019774`; getter `0x400198C8`; handler `0x400198C4..` | the `0x1000` `RawCBoot` block (via `0x4001C708(1)`) | after resources |
| 8 | DRAM parameters | `0x40019B8C ldr r6,[r4,#0x28]`; guard `0x40019B94`; `DRAMPAR3` compare `0x40019C3C..0x40019C60`; op 7 `0x40019CF0` | DRAM parameter block | after rawC |
| 9 | Reconcile / complete | `0x40019E20..`; `0x4001A04C cmp r7,#0`; `0x4001A054 "auto power off."` | backup reconciliation; optional power-off | after DRAM |

The stage sequence is **forward-only, non-transactional**: FW1 is written (`0x40018B10`)
before the FW2 guard is even read (`0x40018B40`); a later failure returns an error with the
earlier writes in place. The disk-image write body at `0x40018DC0` (the T-302 stage 7) lies
between the FW2 guard and the resource loop; T-302 §3 groups the two FAT-image writes with
the geometry/op-1 stage. The exact op-1 grouping does not change the risk ordering the script
checks: FW1 precedes the FW2 guard, and the DRAMPAR reject follows FW1/FW2. The whole block
after the storage gate is retried up to **3** times:
`0x40018690 mov ip,#3`, `0x400186B4 str ip,[sp,#0x40]`, `0x4001A0CC subs sl,sl,#1` /
`0x4001A0D4 bne 0x400186C8`, log `"***** Card ISP Retry! *****"` at `0x400186D4`. The backup
stage is skipped on retry; partial firmware writes can be rewritten up to three times. The
script's retry mutant (`0xE3A0C003 → 0xE3A0C001`) changes the modeled count from 3 to 1.

### 2.2 Reject-after-write (Failure F108's class)

* **Before any write:** checksum reject (rc 9), storage-type reject (rc `0x14`), the geometry
  size-fit reject (rc 8 at `0x400189C0`), and the firmware size-fit reject (rc 8 at
  `0x40018AB4`). The script's checksum mutant (`beq → bne` at `0x40018404`) makes a nonzero
  sum accepted; the storage table mutant (index 5 `Nand` → `eMMC`) flips the gate.
* **After writes:** the DRAMPAR3 reject (rc `0xF` at `0x40019C88`) is reached after the op-1
  write at `0x400189EC` and the FW workers at `0x40018B10`/`0x40018B60`; the rawC/resource/
  disk late failures are also after earlier writes. The script's DRAMPAR base mutant
  (`DRAMPAR3` → the `DRAMPAR3S` string at `0x40067DDC`) and branch mutant (`beq → bne` at
  `0x40019C60`) show the reject depends on the exact string/match branch.
* The per-chunk read-back is **optional and container-controlled** (`+0x22C`; T-119 §5.1):
  a container that clears the field gets no read-back, so "completed" does not imply
  "verified".
* The consequence, in the owner's terms: a container with a valid checksum but bad late data
  can write Firmware1 (and more) and then reject; the retry can rewrite a partial image but
  cannot undo a completed stage.

### 2.3 The failure tail

On engine failure the engine unwinds to its epilogue `0x4001A200`; the wrapper `0x400172AC`
prints `"[CardUpdate]err: 0x%x"`; `0x4000FC70` returns to `0x40001048`; the card path prints
`"cardISP fail %x"` (`0x40001070`) and falls into `0x40001094..0x400010C4`:
`0x40075EA4` (IRQ mask), `[0x10005105]=0`, `[0x10000030]=8`, `[0x10000034]=8`,
`[0x10005100]=2`, `0x400874E8` (DRAM write-monitor configuration, per T-308 §Q4 — not a
reset), `0x40069374` (RTC init), then `b 0x400010E4` and return to `0x400009C4`; the startup
task then falls into the monitor bootstrap `0x400007F4` (`"Cmd"` thread). **No reset
instruction is visible** in the tail. Whether the unit resets or idles/watchdogs is UNKNOWN.

On success the card-ISP path prints `"reboot"` (`0x40001054`), waits 3000 ms
(`0x400824A4(0xBB8)` at `0x40001060`), and stores 1 to `[0x1000003C]` (`0x4000106C`); it then
falls through the same `"cardISP fail"` print and the same block. Whether `[0x1000003C]=1`
causes a reset/boot-select is UNKNOWN; the first stage does not retain a return path from the
APP (both images carry their own vector table at `0x40000000`; T-302 §1.3), so a reset is the
only way back into the cold-boot chain.

### 2.4 Recovery against H13

H13 (XHF-27, regraded 2026-12-04) is the **volatile card-boot recovery via `0x4000F270`'s
plain-file arm**: no content check; the APP slice fits the heap; the handoff equals
`:DEF_FW2` except `[0x10004054]` bit 1; not live-demonstrated; the ISP route is not automatic
on this unit (Failure F107).

The ISP and H13 are different routes with a shared card path:

* **The first stage is never written by the ISP.** No write source is the loader region
  `[0x200,0xA2C00)` (T-302 §3, E13). The first stage remains the recovery agent.
* **The ISP rewrites the NAND RSV header** (stage 2, op 3) and **operates on the rawC block**
  (stage 7; T-302 reads it as a write, T-119 keeps the direction PROVISIONAL). A corrupted
  RSV header is itself a route to the card path (T-302 §1.2), so an interrupted ISP can lose
  the *automatic* boot but not the card path.
* **On this unit the card path still reaches H13's volatile arm**: with a blank strap, a file
  at the default `D:\firmware.brn` goes to `0x4000F270` (F107), which loads it as a plain
  image and enters `+0x200`. That is H13.
* **The coupling and the tension:** the file H13 needs on this unit is the **default
  `D:\firmware.brn`**, i.e. a `.brn`-named file. The standing `.brn` ban forbids placing it.
  The ban is exactly what keeps R1 off if the strap state ever changes. The owner must decide
  how to reconcile H13 recovery with the ban; this report does not propose a design, a build
  or a live step.
* **Residual device-side unknowns:** whether the rawC target area overlaps the first stage's
  flash storage is UNKNOWN (T-302 §3, B3); whether the DRAM-parameter op 7 reaches persistent
  flash is UNKNOWN (T-119 §5.3); whether the RSV-header rewrite leaves the automatic boot
  valid is device-side. These are the failure modes that could turn an ISP run into a
  recovery-only camera or worse. They are not decidable from the held slices.

### 2.5 Risk statements scoped to the reachable/one-state-away routes

| Route | What could go wrong | Control / current state |
|---|---|---|
| **R1** (one state: strap name) | A `D:\firmware.brn` would reach an **ungated** flash writer (no signature/MAC/hash; T-302/F105), write the APP slot and the RSV header/rawC, and can reject after writing. | The strap name is blank (T-300); no held/host/APP writer; the `.brn` ban is the second control. If a non-blank strap name ever appears, the ban is the only remaining control. |
| **R2** (bit 7) | If bit 7 were 1 at the dispatch, it would skip the auto-boot and force the card path; on a blank strap that is still F270, not the ISP. | Live bit 7 = 0; no held/host/APP writer; the write→read semantics are outside the held bytes. |
| **R3** (monitor `isp`) | The monitor can invoke the ISP with any file, independent of the strap name. | UART console only; the UART route is parked/opening. The monitor's other persistent commands are equally gated. |
| **R5** (APP menu) | The APP's own Card ISP copy can write flash from a menu-selected file. | User action + the APP's install verification (F122); X115 live refused a modified image. The first-stage ISP has no such gate. |

---

## 3. Negative scope and blind spots

* **Direct-reference censuses** (UPD and APP) cover aligned A32 `B`/`BL`/`BLX(imm)` words,
  aligned literal words, MOVW/MOVT pairs (same `Rd`, within 8 instructions, low/high halves),
  and `ADD`/`SUB Rn=PC` ADR-shaped words. They cannot see computed targets, `LDR pc`/`MOV pc`,
  register-indirect `BX`/`BLX`, function-pointer tables, relative tables built at runtime,
  other instruction modes, other cores, DMA/bus masters, or code outside the two slices. The
  "no caller" claims are scoped to these sweeps. The branch candidates are validated with
  Capstone as an instruction-boundary cross-check; the cited sites are raw-word assertions.
* **Strap writer census:** the forward tracker is a local linear propagation (no CFG) and
  under-approximates computed/indexed bases, `LDM`/`STM`, and DMA; the back-scan covers
  stores with displacement `0xB4..0xC3` and a nearest definition within 64 instructions. The
  positive control (`0x4006B1BC` at `0x10004054`) is found; the negative is corroborated by
  T-299's independent two-resolver census (177 UPD / 246 APP block sites, zero in the
  strap range) and by the absence of any APP strap literal. The held 64 KB boot page negative
  is Finding F112/F114's validated result, not re-derived here.
* **Host-reachability:** the APP contains no read/store of the strap block; no PTP/IP command
  path in the held APP can reach it. A full PTP command-table census (every handler and every
  callee) is outside this task; the statement rests on the APP's zero access to the block
  (T-299 §2.4, re-checked here for stores and literals) plus the absence of any computed
  MMIO-write primitive in the held APP. The monitor's UART commands are the only known
  candidate arbitrary-memory writer (if `fill` accepts an MMIO address), and they require
  opening.
* **Bit-7 semantics:** the held set has the reader, the writer and the live value; the
  write→read translation is outside the held bytes (T-312 (iii)). The live fact is a second
  `LDRH` in a different boot state or a register-semantics test.
* **R4 caller:** no held direct caller; the caller is a computed/IPC target or outside the
  slice. A full function-pointer/IPC-table scan is the next static step; the live fact is a
  runtime caller trace.
* **ISP device-side targets:** the rawC target overlap with the first stage, the DRAM op-7
  persistence, the reset semantics and the physical medium behind `[fd+0x60]` are UNKNOWN
  (T-302 §3, T-119 §9). The held slices cannot decide them.
* **APP gate:** the install verifier mapping is T-404–T-406/F121/F122 evidence; this task did
  not re-derive the RSA/cross-core flow. The X115 live refusal is the control, not a new
  measurement here.

---

## 4. Reproduction and self-check

```sh
shasum -a 256 firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin \
              firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
              firmware/original/2.00/FPUPDATE.DAT
python3 -I scripts/disassembly/t412_isp_reachability.py            # 259 checks, 0 failed, rc 0
python3 -I scripts/disassembly/t412_isp_reachability.py --summary  # deterministic listing
```

Script SHA-256 `e030da3c2c88b886b31e460c1099222b9a596e3e6b4074e0b76a0f1c0b15b0e1`; run
output SHA-256 `e408f8e216313d353f3fa0d8ba2732b792dcb5b697457ac064ef460e17ef4f10` (two runs
identical). The script opens the slices `O_RDONLY` through `xhalf`, streams the container
`O_RDONLY`, and writes nothing.

**Self-check.** (1) Bytes/ranges: the card-path words are pinned at every instruction from
`0x40000D0C` to `0x400010C4`; the engine/monitor anchors and the bit-7 reader/writer are
raw-word equality checks; the strap reader list is T-299 §2.4's independent census.
(2) Branch targets: `0x40001048 → 0x4000FC70`, `0x40001084 → 0x4000F270`, the monitor tails,
the checksum/storage/DRAMPAR branches and the retry edge are recomputed. (3) Source-to-
destination flow: the card path's name buffer is modelled from the default copy and the
strap loop; the ISP write order is anchored by source addresses; the rawC/RSV/DRAM device-side
gaps are named. (4) Alternatives: the best alternative to F107 is that the test reads the
fixed `buffer+11` (the old T-297 validation wording); the base/index mutant shows that would
make the blank case pass, which the bytes do not do. The best alternative to the bit-7 gap is
that the register is plain storage and an unheld actor clears it; T-312 §8 (iii) states both.
(5) PASS/UNKNOWN labels: the census is complete; the unheld writer, the bit-7 semantics, R4's
caller and the device-side ISP effects are explicitly UNKNOWN with the live fact that would
decide each.

---

## 5. Handoff

* **Result/grade:** **PASS** for the reachability census (every route named, conditioned and
  graded) and the risk map. The automatic `.brn` ISP is **not reachable on this unit as-is**;
  the one state that would enable it (a non-blank strap name) has no held/host/APP writer and
  its writer is outside the held bytes (**UNKNOWN**). The bit-7 force is a card-path force,
  not an ISP entry, and is not active. The only strap-independent held entry is the UART
  monitor `isp` command (opening). The APP's own copy is menu-driven and signature-gated.
* **New evidence:** the F107 compare is re-derived as a strap-length-relative
  `buffer+3+i` test with a base/index mutant and a test-base mutant; the UPD/APP strap-store
  negatives are re-checked with a positive control; the bit-7 reader/writer is pinned with
  four mutants; the ISP reference census is exact (two branches to `0x4000FC70`, one to
  `0x400172AC`, zero to `0x4000FCAC`, zero in the APP); the APP copy's menu callers are
  enumerated; the engine stage order and the F108 reject class are anchored.
* **Proposed canonical-grade changes:** none from this task (no Linear write). The map supports
  keeping Failure F107/F108 and Finding F105/H13 as they stand. It suggests a wording
  refinement to the standing bit-7 note: **bit 7 forces the card path, not the ISP**.
* **Remaining uncertainty:** the unheld strap-name writer (the state that would enable R1);
  the bit-7 write→read semantics; the R4 in-memory caller; the rawC/RSV/DRAM device-side
  effects. Each has the live fact named above.
* **Single best next experiment (static, no card, no live round):** trace the caller of the
  first-stage in-memory/IPC engine entry `0x4000FCAC` (and the APP memory wrapper
  `0x405ADE98`) through the held function-pointer and IPC tables — the only held engine
  entries with no direct caller. If that is negative, the remaining decision is the unheld
  strap-name writer, which needs a boot-ROM image past the held 64 KB page (or a read-only
  strap read in a different boot state; owner-gated). The owner reads this map before
  anything further; no design, no build, no card file.
