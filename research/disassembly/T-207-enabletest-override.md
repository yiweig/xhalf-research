# T-207 — DisableTest / `D:\EnableTest.txt` override on the 2.00 APP power-on path

**Task:** T-207 (Linear XHF-368). **Scope:** offline read-only static analysis of the 2.00 APP slice only.
No device/USB work, no trigger file created, no Linear writes.
**Script:** `scripts/disassembly/t207_enabletest_override.py` — run result **64 PASS, 0 FAIL, exit 0**
(`python3 -I scripts/disassembly/t207_enabletest_override.py`; exits 2 on any slice/hash/artifact error, 1 on any FAIL).

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (starts 80350bd2, ends 62f1d923; re-verified by `xhalf.load_slice` + explicit prefix/suffix check on every run) |
| Address convention | `VA = 0x40000000 + file offset` (PROVISIONAL, `xhalf.VA_BASE`); physical load address UNKNOWN. All ranges `[start,end)` |
| Tools | `scripts/analysis/locate.py`, `xhalf.py` (`load_slice`, `branch_target`, `FunctionIndex`), Capstone 5.0.7 for display; every cited word is re-asserted by the script. Index covers 38.5% of bytes, direct BL only |
| Not used | `research/calibration/`, the old playground repo, Ghidra/REA (word-level claims did not need a decompiler) |

## 1. Verdicts

| Q | Verdict | One line |
|---|---|---|
| (a) | **PASS** | `DisableTest` = `CalibData+0x0A` of the reloaded `A:\RO_RES\COLDDATA.BIN`; when it is nonzero, `0x40521984` returns `size(D:\EnableTest.txt) != 0`, and a nonzero result routes to the Clbt/test-mode arm. Polarity detail in §2.1 |
| (b) | **PASS (static; runtime medium state UNKNOWN)** | `D:` -> device id 2 -> the disk record registered with key 2 whose op slot is `sdVfsMount` = **the SD card**, not the libnand NAND (that is ids 0/1/7 = `A:`,`C:`,`B:`) |
| (c) | **PASS (static, conditional)** | Yes: Clbt arm -> post `0xF2000012` -> case 0x12 -> `calibration_entry 0x405DD4F0` -> `sp5kUsbModeSet(4)` + USB start at `0x405DD6CC`/`0x405DD6D4`. Gate = power-on **button mask**, details §4. Two runtime edges stay UNKNOWN |
| (d) | **INCONCLUSIVE (bounded negative)** | The gated path itself only *loads* COLDDATA; no COLDDATA/VFS write found by direct-BL scan or index-edge BFS (depth 4). Blind spots in §6 prevent a stronger claim |

## 2. (a) DisableTest read and the EnableTest override

### 2.1 Evidence

| ID | Claim | Grade | Evidence (VA; `[start,end)`) |
|---|---|---|---|
| T207-A1 | `0x40521984` `[0x40521984,0x4052199C)` is `push{r3,lr}; ldr r0,="D:\EnableTest.txt"; bl 0x4015C52C; adds r0,r0,#0; movne r0,#1; pop{r3,pc}` — a "file has nonzero size" predicate. Path string `0x40BC87DC` `D:\EnableTest.txt`; the only pool word pointing at it is `0x40521988` | PASS | words `E92D4008 E59F000C EBF0EAE6 E2900000 13A00001 E8BD8008` |
| T207-A2 | Helper `0x4015C52C` `[0x4015C52C,0x4015C560)` = open(path,mode `0x10`) via `0x4013F4AC` -> if handle 0 return 0, else size via `0x4013F500` -> close via `0x4013F604` -> return the size. (Your neutral lead "open -> size -> close" is **confirmed**) | PASS | `0x4015C534 bl 0x4013F4AC`; `0x4015C538 subs r5,r0,#0`, `0x4015C540 beq`; `0x4015C544 bl 0x4013F500`; `0x4015C550 bl 0x4013F604` |
| T207-A3 | The wrappers are `vfsOpen 0x4001019C` (error path logs `vfsOpen` and returns 0 at `0x40010268 mov r4,#0`), `vfsFileSizeGet 0x40011380` (returns the stat size field `[sp+0x18]`, `-1` on error), `vfsClose 0x40010294`. So absent file -> 0, empty file -> 0, size>0 -> nonzero | PASS | words in script A3a–e |
| T207-A4 | The wrapper's special-name pre-check `0x40080534` only matches the prefix `A:\RO_RES\` (strncmp 10 bytes at `0x40080554`), so a `D:\` path takes the ordinary vfsOpen route | PASS | `0x40080554 ldr r1,="A:\RO_RES\"`, `0x40080558 mov r2,#0xA` |
| T207-A5 | DisableTest getter `0x405219A0` `[0x405219A0,0x405219C4)`: loads `A:\RO_RES\COLDDATA.BIN` (offset 0, len `0x400`) into `CalibData = 0x40E4DF02` through `0x40125D94` (veneer `b 0x4015BA48`, a file loader: open/size/read/close, **size check then read**), then `ldrb r0,[r4,#0xA]` (`0x405219BC`) and returns it | PASS | words in A5a–d, A6a |
| T207-A7 | `CalibData+0x0A` is **DisableTest**: the struct dump at `0x4051BCC0` does `ldrh r1,[r4,#0xA]` then prints `DisableTest: %x` (`0x40BC6445`); the shell `distest` arm stores a halfword there (`strh r6,[r4,#0xA]` at `0x40522EF4`; `strh r3,[r4,#0xA]` with r3=1 at `0x40522F80`, then COLDDATA save `0x40125E4C` at `0x40522F94`). Offset `0x0A` lead **confirmed** | PASS | A7a–d |
| T207-A8 | Raw whole-slice BL census: getter `0x405219A0` called only from `0x4051755C` and `0x405175E4` (both in ProcessPowerOnEvent); predicate `0x40521984` from `0x405175CC`, `0x405175D8` (ProcessPowerOnEvent) and `0x40522F0C` (the `distest` shell command's "DisTest_CheckFile" print); ProcessPowerOnEvent `0x40517454` has the single raw BL caller `0x40401264` (host-task-init message `0x10`, T-173 §4.1 chain, boot-byte `==0` arm) | PASS | A8a–d |
| T207-P1..P8 | Control flow inside ProcessPowerOnEvent `[0x40517454,0x40517998)` (all arms below sit **after** the button gate, §4): `0x4051755C bl 0x405219A0; cmp r0,#0; bne 0x405175CC; else b 0x40517590`. `0x40517590` is the Clbt arm. `0x405175CC bl 0x40521984; cmp; bne 0x40517590` (override). Fall-through second pass `0x405175D8..0x40517608` re-tests EnableTest, DisableTest, then COLDDATA flag getters `0x4012526C` (`CalibData+0x68`, 1 iff bit3 clear) and `0x40125284` (`CalibData+0x6A`, 1 unless `(v&0xF)==8`): Clbt arm iff +0x68 bit3 **set** and `(+0x6A&0xF)!=8`; otherwise normal startup `0x40517618` | PASS | P1–P8 |

### 2.2 Net semantics (read from the words, not the names)

Inside the gated block of ProcessPowerOnEvent:

* `DisableTest == 0` -> Clbt/test arm immediately (no file consulted).
* `DisableTest != 0` -> Clbt arm **iff** `size(D:\EnableTest.txt) != 0` (the override). A 1-byte file satisfies it; a missing or empty file does not.
* `DisableTest != 0`, no file -> a **second** independent override: COLDDATA `+0x68` bit3 set and `(+0x6A & 0xF) != 8` also selects the Clbt arm (`0x405175F0..0x40517608`).
* Note both file predicate and getter are *re-evaluated* in the fall-through pass (the file is opened again).

The loader `0x4015BA48` does not clear the destination on open failure (`0x4015BA80 beq 0x4015BB08` -> log `ui open err`), so a missing/short COLDDATA.BIN leaves the previous RAM `CalibData` (including +0x0A) in place — value at that moment UNKNOWN.

## 3. (b) Which volume is `D:`

| ID | Claim | Grade | Evidence |
|---|---|---|---|
| T207-B1 | APP letter -> device-id table `0x40D6418C` (8-byte rows `{name*, id}`): `A:`->0, `B:`->7, `C:`->1, **`D:`->2**, `E:`->3 ... (re-decoded; matches T-154 §4, T-156) | PASS | script B1 |
| T207-B2 | Letter -> ops table `0x40D64130` (12-byte rows) binds `A:,B:,C:,D:,G:` to one ops vector `0x40D641F4`; `D:` flags `0x00100020`, `A:`/`B:` flags 0 (T-154 §4) | PASS | script B2 |
| T207-B3 | Two disk-record builders feed the same registration (`diskDevOpen 0x4004AF08` passes `[record+0]` as key to `0x40021BD0`). **Key 1** record `0x400BD608` has op slot `0x400C8918` (libnand device path, T-048). **Key 2** record `0x400BC5D8` (`0x400BC5EC mov r3,#2`; `0x400BC5F8 str r3,[sp,#4]`) has op slot `[sp+0x40] = 0x4004B9DC`, which logs `sdVfsMount` on failure (`0x4004BA00`) and calls the VFS mount `0x4000FFA4` at `0x4004BA18` -> **SD VFS mount** | PASS | B3a–d |
| T207-B4 | Key-2 builder has one BL caller (`0x4001C804`) inside `devDiskEnumMedia 0x4001C7B8` (string `devDiskEnumMedia`), itself reached from `devDiskEnumBoot` at `0x4001C978` only when the boot byte `[0x40E4AE5D]==0` (`0x4001C96C..0x4001C978`); media callback `0x4001C5A4` prints `CB SD Info`, `0x4001C5E8` is `devDiskSdPowerRecycle` | PASS | B4–B6 |

Result: `D:` is **device id 2 = the SD card driver**; `A:` (id 0) and `B:` (id 7) are libnand volumes and `C:` (id 1) is the libnand device itself. This extends T-154 §4 point 6 (which left `C:/D:/G:` as "further letters on the same ops vector"): the shared *name->ops* row is the same, but the **device id behind `D:` has a different disk record and driver**. Caveats (all named, none contradicting): (i) the id-namespace identity between the `0x40D6418C` ids and disk-record keys is asserted by T-048 L1 (same 0..15 namespace) and by key 1 = libnand, not re-proved here; (ii) whether a card is present and a FAT mounts at runtime is UNKNOWN; (iii) a runtime-registered `fif`/RAM entry named `D:` in `0x4006AB48` could shadow the lookup (not excluded, no code seen that does it).

## 4. (c) Gate and USB path

### 4.1 Gate (button mask)

`App_PreBootProc` (`0x400DF618`) runs `0x400DF6A0 bl 0x400DF12C`, then `0x400DF6A4 str r0,[r6,#8]` with `r6 = [0x40D6D014]`, and logs `* psFBtInfo->ulPwrOnButton: 0x%X`. `0x400DF12C` builds a **BootKey** mask from the raw key scan `0x40122EF4` (GPIO bits at `0x1000A000`): scan bit -> mask {0->`0x40`, 12->`0x80`, 2->`0x8`, 5->`0x10`, 14->`0x2`, 4->`0x100000`, 7->`0x200000`} (`0x400DF3FC..0x400DF438`, script G4); the S2-key path ORs `0x40` into the same word (`0x400DED94`, `0x400DF884`). Another route sets exactly `0x300002` from a state-flag byte (`0x400DF2B4`, `cmp r4,#0x60; moveq r4,r3`).

ProcessPowerOnEvent then tests, at `0x405174E0..0x405174FC`: `([[0x40D6D014]+8] & 0x300002) == 0x300002` -> block `0x40517500`; else (`0x4051756C`) `bit1 set && 0x4012526C()!=0 && 0x40125284()!=0` -> the same block; otherwise `0x4051760C` normal startup. So the gate is satisfied by

* **mask `0x300002`** = raw scan bits {14, 4, 7} held at power-on (or the state-flag route), **or**
* **BootKey bit1** = raw scan bit **14** alone, provided CalibData `+0x68` bit3 is clear and `(+0x6A & 0xF) != 8`.

Which physical buttons scan bits 14/4/7 are: **UNKNOWN** (not mapped here). The "which button combination" answer therefore stops at raw scan-bit identity; the CalibData default values are also not established (COLDDATA content not examined).

### 4.2 Path to mode 4

```
App_PreBootProc 0x400DF618 -> ulPwrOnButton [[0x40D6D014]+8]
ProcessPowerOnEvent 0x40517454 (BL from 0x40401264, T-173 chain)
  gate 0x405174E0..          (§4.1)
  0x4051755C DisableTest (0x405219A0) ; 0x405175CC EnableTest (0x40521984) ; flags
  -> Clbt arm 0x40517590: post 0xF200000F, post 0xF2000012 (0x4006F330, queue 1); log "Start Clbt mode"
UI dispatcher 0x40517B18 (msg-0xF2000000 -> index)   jump table [0x40517B2C,0x40517BBC)
  [0x12] = 0x405183FC "--> START ENTER TEST Mode ..." ; tail-branch 0x40518424 b 0x405DD4F0
calibration_entry 0x405DD4F0 [0x405DD4F0,0x405DDA00)
  0x405DD660 bl 0x4029A364 ; r4 != 0 -> post 0xF2000083, return   (guard)
  0x405DD6A4 bl 0x40613DA8 = [0x413E6030+4] ; != 0 -> "[Clbt] UVC interface start" arm
  == 0 -> 0x405DD6C0: r0=1;bl 0x405CBB84 ("USBSTR.TXT" helper)
          0x405DD6C8 mov r0,#4 ; 0x405DD6CC bl 0x4038D6D0   (sp5kUsbModeSet / usb_mode_setter) <- API mode 4
          0x405DD6D0 mov r0,#1 ; 0x405DD6D4 bl 0x4038D764   (USB start)
          log "[Clbt] API Test mode interface start..."
```

| ID | Claim | Grade |
|---|---|---|
| T207-C1–C3 | Dispatcher entry `0x40517B18` and jump-table slots `[0]=0x405180F0`, `[0xF]=0x40517FC8`, `[0x12]=0x405183FC`; case 0x12 tail-branches to `calibration_entry` | PASS |
| T207-C4–C5 | `0x405DD6C8..0x405DD6D4` calls `usb_mode_setter(4)` then USB start; arm label `[Clbt] API Test mode interface start...` | PASS |
| T207-C6–C7 | Arm select `[0x413E6030+4]==0` (setter `0x40613DB8` not traced) and guard `0x4029A364()==0` are **runtime conditions UNKNOWN** | PASS (as code facts); value UNKNOWN |
| T207-C9–C11 | Context: case 0 (message `0xF2000000`, posted on the *normal* arm) holds a second `ModeSet(4)` site (T-173); case 0xF (`ChkMount`, posted on both arms) has no direct USB BL | PASS |

So there are two distinct ways ProcessPowerOnEvent reaches mode 4 at startup: the **normal** arm (message `0xF2000000` -> case 0, T-173; gates: ctx bit0 and derived byte `+0x101D==0`) and the **Clbt** arm found here (message `0xF2000012` -> `calibration_entry`). The Clbt arm does not post `0xF2000000` (`0x405175C8` tail-branches after the log).

Not traced (stop condition): everything after `0x4038D6D0`/`0x4038D764`. The identification of "API mode 4" with the `{dst,len,bootAddr}` loader personality rests on the task context (decision item A3) and T-159/T-173, not on new evidence here.

UNKNOWN edges: (1) **delivery** of `0xF2000012` into `0x40517B18`: it inherits the T-173 default-arm route (state word `[0x40E65950+0x1008]` nibble 0 / `==1`, set at `0x40517488`), but this task did not re-trace the central dispatcher's compare tree for this message; a literal scan finds `0xF2000012` only at pool `0x405179C8` and in a debug message-name table `0x40E0E5B4` (no compare literal), and `movw/movt` forms were **not** scanned; (2) the runtime values noted above.

## 5. (d) Persistent writes

| ID | Claim | Grade |
|---|---|---|
| T207-W1 | No direct `BL`/`B` from `ProcessPowerOnEvent [0x40517454,0x40517998)`, case 0xF `[0x40517FC8,0x405180A8)`, case 0x12 `[0x405183FC,0x40518428)` or `calibration_entry [0x405DD4F0,0x405DDA00)` to the COLDDATA save `0x40125E4C`, `colddata_open_write 0x4015B840` or `vfs_write_like 0x40010330` | PASS (scoped) |
| T207-W2 | Index-edge BFS (582 functions, depth 4) from those extents reaches none of the three writers | PASS (scoped) |
| T207-W3 | The COLDDATA save has 71 raw BL sites; none lies inside the four extents | PASS (scoped) |
| T207-W4 | The only COLDDATA access in ProcessPowerOnEvent is the **load** (`0x405219B8` -> `0x40125D94` -> `0x4015BA48`: open mode `0x10`, size, read, close). It is unconditional on the gated block's entry for the DisableTest read (and re-run in the fall-through pass), conditional on the gate | PASS |

Conclusion: **no persistent write is demonstrated on this path.** The `COLDDATA.BIN` save you asked about is *not* on the gated startup path as far as direct BL + index edges go; the writers found are shell commands (`distest` at `0x40522F94`, `sys 37`, `clbt usbmode|boottype`, `DPC`; T-173 §5.2). Each of those is operator-issued, hence unconditional only on its own command. Calibration entry's remaining work (OSD/preview/CC-logic init, `USBSTR.TXT` helper `0x405CBB84` which looks like a string-descriptor file *read*, untraced) is not shown to write.

## 6. Scoped negatives and blind spots

| Negative | Scope | Blind spots |
|---|---|---|
| No other reference to `D:\EnableTest.txt` | whole slice: pool-word scan (`literal_refs`) + raw 4-byte pattern scan, 1 hit each | strings built at runtime, other images (UPD slice not opened) |
| Only two callers of the DisableTest getter, three of the EnableTest predicate | raw A32 `BL` scan of all aligned words | `blx` register calls, `bx`, tail `b` (not scanned for these two targets), Thumb |
| No write on the path (§5) | direct branches in four extents + index edges depth 4 | indirect calls/callbacks (e.g. messages posted and handled by threads), functions not in the index (38.5% coverage), ISRs, `0x4029A364`-guarded work, everything after USB start |
| D: is not libnand | disk-record keys 1 and 2 and their op slots | runtime re-registration; the id-namespace identity is asserted by T-048, not re-derived |
| Message `0xF2000012` has no compare-tree consumer | 4-byte literal scan | `movw/movt` immediates, `sub`-then-compare forms |
| Button combination | gate arithmetic decoded | physical button identity for scan bits 14/4/7; CalibData defaults |

## 7. Alternative interpretations considered

1. **"`D:` is the internal volume"** — refuted statically: id 2's record op is `sdVfsMount`; the libnand records are keys 0/1/7. Remaining doubt is runtime (card absent -> mount never succeeds -> file absent).
2. **"DisableTest != 0 means test mode off, and the file turns it on"** — matches (§2.2) but is incomplete: `DisableTest == 0` enters the arm with no file, and a COLDDATA-flag override exists too. All of it is inside the button gate (§4.1) and the boot-byte `==0` arm.
3. **"The override only changes behavior; mode 4 is T-173's case 0"** — rejected: the Clbt arm reaches mode 4 through `calibration_entry`, separately from case 0; the two have different gates.
4. **Decompiler-free:** no decompilation was used, so function names beyond the index labels (`calibration_entry`, `usb_mode_setter`, `mountDevice`) are only role labels; `distest`, `BootKey`, `ulPwrOnButton`, `sdVfsMount`, `devDiskEnumMedia` come from in-binary strings.

## 8. Proposed canonical-grade input for the lead (not applied)

* New candidate finding: *a second, button-gated route from ProcessPowerOnEvent to `sp5kUsbModeSet(4)` exists via message `0xF2000012` -> `calibration_entry`; its DisableTest check is overridable by a nonempty `D:\EnableTest.txt`, and `D:` is the SD card (id 2, `sdVfsMount`).* Grade candidate: static PASS, **not** runtime-confirmed (UNKNOWN: button identity, delivery of `0xF2000012`, `[0x413E6030+4]`, `0x4029A364()`).
* Refines T-154 §4 point 6 for `D:` and T-173 (second mode-4 entry arm).

## 9. Single best next experiment

Static, one step, no device: resolve the **button identity and the delivery edge** together — (i) map raw scan bits 14, 4 and 7 of `0x40122EF4` (GPIO `0x1000A000` bytes `+0x10E`, `+0x10D`, and the `0x40043454(4,0xE)` call) to named front-panel keys via the key-driver tables (and the `ulPwrOnButton` consumers `0x400DF784`, `0x405174E0`), and (ii) trace `0xF2000012` through `0x40400D50` -> `0x404DB31C` -> `0x404D51B0` (state word `+0x1008` must equal 1 at delivery) and the `[0x413E6030+4]` / `0x4029A364` writers. Only after that does an owner test (1-byte `D:\EnableTest.txt` plus the identified combination, with UART capture of `Start Clbt mode` / `API Test mode interface start`) become well-posed.
