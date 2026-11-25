# T-222 — Are the F79-window function-pointer slots reachable and armed? (vulnerability triage)

**Task:** T-222 (`disassembly-analyst`). Static, read-only, offline, under the owner's offline-analysis permission. No device, no firmware writes, no network. **This is a triage finding. It constructs and emits no payload.**

> **Correction notice (2026-11-25).** Two items below are superseded; the original text is kept, marked inline.
> 1. **VFS lane:** T-223 (`research/disassembly/T-223-vfs-hook-reach.md`) pins the missing V4 edge. The VFS-hook verdict is now **PASS (static, scoped)**, with device-state gates listed there. The INCONCLUSIVE verdicts in §1 and §6 are historical.
> 2. **B8 was wrong** (§3). `0x40535E80 bne` goes to `0x40535EA0` (the `0x10002` remove literal) when bit 5 is *set*, i.e. no card. With a card present, whether the card is re-initialised on op 0x1025 is UNKNOWN (runtime), not DIRECT. The SD-slot conclusion is unchanged, because MountMedia's re-arm precedes any init.

**Script:** `python3 -I scripts/disassembly/t222_call_path.py` gives **98 PASS, 0 FAIL**, exit 0 (96 at the original commit `de57fb8`; two checks added for the B8 correction). Exit 1 means a self-check failed; exit 2 means a slice hash/size mismatch or a missing dependency. Two runs produce byte-identical output. `--check` prints only the checks. The script SHA-256 is `0d64a9684c46090484e6742eb7f544a1000ba67043a5f3b3a86640f27b2f756a` (was `d0b9ccd662dcdac274099ead459efa6b7f24c813823a4277a36bf12e18df74af`).
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`. `xhalf.load_slice("app")` verifies it on every run, and the script re-pins it. `VA = 0x40000000 + file offset` (**PROVISIONAL**).
**Inputs:** T-214/T-215 (F79 activation and ops), T-216/T-217 (window map), T-221 (consumer acceptance), T-213 and T-166 (the HCE router is shell-only).

**Link grades:**
* **DIRECT:** raw words or a whole-slice direct B/BL/BLX(imm) census.
* **DATA FLOW:** a value is traced through registers or memory.
* **INDIRECT TARGET RESOLVED:** a `blx`/`ldr pc` whose target set is pinned through a table or a registered struct.
* **UNKNOWN:** not decidable from the held bytes.

## 1. Finding

| Slot | (a) armed in USB-PTP | (b) consumer reached post-attach | (c) re-installed between write and use | Exposure |
|---|---|---|---|---|
| SD/MMC callback `0x40E4E3F4` | **YES**: PASS, DIRECT (one link INDIRECT TARGET RESOLVED) | **Only by SD card (re)initialisation**: physical card-out → card-in. Ordinary PTP object I/O does not reach it (scoped). | **YES**: every USB-PTP-reachable path into card init goes through `MountMedia`, which re-arms the slot straight-line first | **FAIL / not exposed (scoped)**, with one runtime residual (§5) |
| VFS hook `0x40E4F12C (+0x20·k)` | **YES**: once per boot, PASS, DIRECT | Consumer = node allocation inside the FAT/exFAT ops (INDIRECT TARGET RESOLVED). ~~The edge from a USB-PTP file op into the FS op vector is **UNKNOWN**.~~ **T-223: PASS** — op 0x1025 → MountMedia → `0x4004B9DC` unmount+mount → `[desc+0x68]`/`[desc+0x5C]` → AllocNode. | **NO**: never re-installed after boot (scoped) | ~~**INCONCLUSIVE**~~ → **PASS (static, scoped)** per T-223. This is the exposure. |

**Overall: ~~INCONCLUSIVE~~ → see T-223.** *(Original §1 verdict kept; superseded 2026-11-25.)*
* The SD lane is closed as **not exposed** in the USB-PTP personality, within the stated scope.
* The VFS lane is armed and never re-installed. Its consumer is reached by ordinary file-system work. ~~It lacks one pinned edge: the vfs → FS-descriptor dispatch site.~~ **T-223 pins that edge: the VFS lane is PASS (static, scoped), and is the real F79 exposure.** The SD slot is not.

## 2. (a) Is the SD slot armed? — PASS

The links run from the write to the slot back to its triggers. Words are pinned in the script.

| # | Link | Raw words | Grade |
|---|---|---|---|
| L1 | Installer `0x4004B8E0`: `[0x40E4E3E0+0x14] = r0` | `E59F3004 E5830014 E12FFF1E`, pool `0x40E4E3E0` | DIRECT |
| L2 | Sole caller `0x400BC518` (whole-slice BL scan; the installer address appears nowhere as data) | `E59D3004 E5930000 EBFE3CF0` | DIRECT |
| L3 | `0x400BC518` is case 3 of the SD driver's misc op `0x400BC4A4`: `code-8` (`E2433008`), `cmp #0xD` (`E353000D`), `ldrls pc,[pc,r3,lsl#2]` (`979FF103`), `table[3] = 0x400BC510`. So misc(0xB, fn) installs fn. In the same switch, `table[0]` → `bl 0x4004E9DC`, so misc(8, x) re-initialises the card. | as listed | DIRECT |
| L4 | Registrar `0x400BC5D8` builds the SD driver struct (`diskDrvId = 2`). It sets `+0x38 pdiskIns = 0x400BC48C`, `+0x3C = 0x4004B9DC`, `+0x60 pdiskMisc = 0x400BC4A4`, then registers the struct with `bl 0x4004AF08`. The dump routine `0x4004B148` supplies the field names. | `E3A03002/E58D3004`, `E58D203C`, `E58D2064`; pools `0x400BC680/0x400BC68C`. These pool words are the only data copies of those addresses. | DIRECT |
| L5 | Dispatcher `0x400BC690(code, drive, arg)`, case 3: `e = devEntry(drive)`, then `ldr r3,[e,#0x60]` (`E5903060`), `movne r0,#0xB` (`13A0000B`), `mov r1,r5`, `blx r3` | `0x400BC774..0x400BCC38` | **INDIRECT TARGET RESOLVED.** The target is the registered pdiskMisc. The drive→device map `[0x40E4AF18]` is runtime BSS (UNKNOWN). "Drive 2 = SD" is DATA FLOW. |
| L6 | Census of all **48** BL sites of `0x400BC690`. Exactly two pass code 3, both with drive 2 and a code address. One site has an unresolved code: `0x4001C868`, a loop over a boot-time config table inside `devDiskEnumMedia`. | — | DIRECT |
| L7 | Both install sites are reached **straight-line** from their function entry: only unconditional BLs come before the install BL. | see below | DIRECT |
| L8 | Whole slice: 132 words of the form `mov{cc} r0,#0xB`. Only `0x400BC78C` feeds a `blx` through `[e+0x60]`. | — | DIRECT (heuristic 8-word window) |

**The two arming sites:**

| Site | Function | Value written | When |
|---|---|---|---|
| `0x4001C814` | `devDiskEnumMedia 0x4001C7B8`, right after it registers the SD driver (`0x4001C804`) | `0x4001C5A4` | boot |
| `0x40536040` | `MountMedia 0x40535FBC` (`E3A01002 E59F21B8 E3A00003 EBEE1992`, pool `0x405361F8 = 0x40535C4C`) | `0x40535C4C` | **every** MountMedia call, before its own mount at `0x40536058` |

USB attach into the PTP group re-mounts the card. The path is: `EnterUIDpsGroup 0x405C8F64` → `bl 0x404E8A6C` (`0x405C9010`) → `bl MountStoreMemory` (`0x404E8AA4`) → `MountMedia`. So when the F79 ops go live, the slot holds `0x40535C4C`, which is not null. T-216's constant-address census shows one store to `0x40E4E3F4` (`0x4004B8E4`). No install of 0 was found.

## 3. (b) Who reaches C1–C3? — only SD card (re)initialisation

**B1 (DIRECT): all three consumers are in the card-init routine.**
* C1 `0x4004EFC0`, C2 `0x4004F948` and C3 `0x4004FE54` all lie in `0x4004E9DC`. There is no `push{…,lr}` between its entry and C3.
* **`0x4004FC2C` is a basic block, not a function.** Its only predecessor is `0x4004FC20 beq`, and it has no BL callers. So the brief's "callers of 0x4004FC2C" are the callers of `0x4004E9DC`.
* `0x4004E9DC` is SD card **initialisation**: it contains the strings `CMD20 support`, `CMD23 support` and `DSR supported`.
* The callback receives the 16-byte card register block. The installed `0x40535C4C` copies it to `0x40F129A0+0x18` and compares its bytes 3..6 as a card ID.

**B2 (DIRECT): direct callers of `0x4004E9DC`.** A whole-slice scan finds 9 BL sites. The project index lists only 2, so the index alone would mislead here.

| Site | r0 | Context |
|---|---|---|
| `0x400221E4` | 2 | FW upgrade from SD (`Prepare upgrade...`) |
| `0x4008B40C` | 1 | mode 1 (`r4 = 0x40E4E4A0`, internal eSD). Its function `0x4008B3EC` has 0 direct callers and 0 data refs, so its caller is UNKNOWN (indirect). |
| `0x4008B8B0` | var | eSD reserve-area format (`libsd/sd_rsv.c`) |
| `0x400BC494` | 2 | **SD `pdiskIns` `0x400BC48C`** (indirect via struct +0x38) |
| `0x400BC508` | var | SD `pdiskMisc` code 8 (indirect via +0x60) |
| `0x40301160`, `0x40305144`, `0x4030561C`, `0x403076F0` | 2/2/1/2 | debug console (`Detect SD error`, `sdClkSet`, `Sunplus sd loader II`, `Run SD Test`) |

**B3 (INDIRECT TARGET RESOLVED): disk-activate `0x40021CA4(dev)`.**
* If `state[0x40E4AF18+4·dev+0x20] == 1` (disk already active), it returns: `E5963020 E3530001 0A000005`.
* Otherwise it runs `ldr r5,[e,#0x38] ; blx r5` (`E5945038 E12FFF35`). For the SD device, this calls `pdiskIns` → `0x4004E9DC(2)`.
* **So card init runs only when the SD disk is not already active.**
* Callers: `0x400C67B0` (`sp5kDiskMountDirect 0x400C671C`, gated by `0x40021DBC(dev) == 0`) and `0x400C6424` (`diskMountTask`, cmd 1).

**B4 (DIRECT): callers of `sp5kDiskMountDirect` (`0x400BD1F8 = b 0x400C671C`).** There are 7 sites:
* debug console ×2
* device enumeration
* `View_RamDiskCreate` (RAM disk)
* `Setup_FwUpgradeProcess`
* `0x405AEDE4` (drive 6)
* `0x40536058`, inside MountMedia, **after the re-arm**

**B5 (DIRECT): `diskMountTask 0x400C63BC` runs card init without a re-arm, but nothing in USB-PTP drives it.**
* Its entry is stored only in its creator's pool (`0x400C65D8`).
* There are two constant-queue-0xE senders. `0x400BD394` (diskScan) sends cmd 4, a wake-up the task ignores. `0x400C6704` (async mount) sends cmd 1 only if the disk is inactive.
* Async-mount callers: `0x4001C8E4` (boot, `0xFFFF` = scan) and 5 sites in `Ui/Clbt/ui_ClbtHceLib.c`.
* Those 5 sites belong to the factory self-test `0x405F6D4C`. It is reached in two ways:
  * From the HCE router: `0x405E2AF4` branches to the table at `0x405E41AC`, whose entry 6 is `0x405E42F8`. The router is shell-only: message `0xF100000F`, produced by the console `dm` command (T-213 H9/H10, T-166 N1).
  * From the Clbt test executor `0x405DB9CC`.

**B6 (DIRECT): callers of `MountMedia`.** There are 8 sites, and each one re-arms the slot first:
* USB MSDC personality: `0x40523580`, `0x405235A0`
* `MountStoreMemory`: `0x40536684`, `0x40536698` (26 BL sites)
* F79 handler, op 0x1025: `0x405CABBC`, `0x405CABE4`
* HCE router: `0x405E2D54`, `0x405E2D74`

**B7 (DIRECT): card re-insert in USB mode.** This is the **only USB-PTP trigger found that reaches C1–C3.**
* The Card-IN arm (`gsUI.uwMode 0x8000`, T-214 §4.5) calls `MountStoreMemory` at `0x404D6A68` and `0x404D6ACC`.
* The path from there is: `MountMedia` re-arm (`0x40536040`) → mount (`0x40536058`) → `0x400C671C` → `0x40021CA4` (the disk is inactive after card-out) → `pdiskIns` → `0x4004E9DC` → C1..C3.

**B8 — op 0x1025 P1=1 (save path). CORRECTED 2026-11-25 (see T-223).**
* After the COLDDATA save it calls DisMount(1) `0x405CABB4`, then MountMedia(1) and MountMedia(2). These calls run when `[0x1000904C]` bit 5 is 0, which is the card-present state (`IS_SD_CARD_EXIST = !bit5` in DisMount's log).
* ~~With the card present, DisMount calls `0x400BD1FC(2)` **without** flag `0x10000` (`0x40535E80 bne → 0x40535E98 mov r0,#2`), so the remove step is skipped and the disk stays active; the card is not re-initialised.~~ **This was wrong.** `0x40535E80 bne` targets `0x40535EA0`, which loads the `0x10002` (remove) literal, and it is taken when bit 5 is **set** (no card). With a card present, DisMount is flagless (disk stays active) only if `r5 = 0x405E915C(2, 0xA, …) != 0` or `[0x40F129A2] != 0` (`0x40535E84..0x40535E94`); otherwise it takes the `0x10002` remove path and the next mount re-initialises the card.
* So whether card init runs on this path is **UNKNOWN (runtime)**, not DIRECT. Deciding it needs `0x405E915C` and the writers of `[0x40F129A2]` (T-222 §9 / T-223 next step).
* Either way, MountMedia's re-arm (`0x40536040`) precedes any init, so finding (c) and the SD-slot verdict are unchanged.

**B9 (scoped negative): ordinary PTP object I/O does not reach `0x4004E9DC`.** This covers GetObject, GetPartialObject, SendObject and DCF.
* No direct edge into `0x4004E9DC` exists besides the B2 sites.
* Its indirect entries are `pdiskIns` (reached only via `0x40021CA4`) and misc code 8.
* No issuer of misc code 8 was found. The dispatcher cases resolve to misc codes 0xB, 0x11, 0x13, 0x15, 0xE and 0xC. The two other `mov r0,#8 ; blx [x+0x60]` sites load `x` from `0x40FD0FBC` and `0x413E4684`, not from the device table.
* Block read/write go through other driver fields; these were not traced, which is a blind spot.

**Grade (b):** a USB-PTP-attached trigger exists (B7). It is DIRECT, plus one INDIRECT TARGET RESOLVED link in B3. The gates inside `0x4004E9DC` are card-dependent and UNKNOWN at runtime:
* C1: `[r4+0x84] < 0`
* C2: the low byte of `[desc+0x18]` and its bit `0x2000`
* C3: the `r8 > 0x31` path

## 4. (c) Re-install between a host write and the consumer — YES (SD)

Every consumer-reaching path found in the USB-PTP personality enters through `MountMedia`. These are the card re-insert path (B7) and op 0x1025 (B8). `MountMedia` writes `0x40535C4C` into the slot straight-line before it mounts (L7). So in sequence, a host write → any of these triggers → consumer, the consumer sees the firmware callback, not the host value.

The paths that reach C1–C3 *without* a re-arm are:
* B2's direct callers: FW upgrade, eSD reserve/format, debug console
* B4's debug, RAM-disk, upgrade and drive-6 mounts
* B5's async remount, owned by the shell-only HCE router and the Clbt executor

None of these is a USB-PTP-attached trigger, within the scope above. **Grade (c): YES, re-installed, so the SD slot is not exposed (FAIL, scoped).**

## 5. Residual on the SD slot (RUNTIME, not decidable statically)

On B7 the re-arm (`0x40536040`) and the slot loads in C1–C3 run in the same mount, separated by card power-up and the identification command sequence. A host write that lands **inside that interval**, from the PTP task running at the same time, is not excluded by the bytes. Closing this needs the task/priority and locking behaviour of the PTP thread against the mount thread. That is runtime-only, so the residual is recorded and not graded.

## 6. (d) VFS `+0x88C` slot

| # | Link | Grade |
|---|---|---|
| V1 | Installer `0x4005BE34 ldr r3,=0x4005B8E4 ; 0x4005BE3C str r3,[r4,#0x88C]` is in `FUN_4005BC7C`. Its sole caller is `posix_initialization 0x4002FE88` (`0x4002FEE4`), with 0 data refs. That function is **once-guarded**: `ldr [0x40E4CB38+0xA4] ; cmp #1 ; beq out`, then `str #1` at `0x4002FEA8`. The only store to that flag found (each literal load plus 32 words, whole slice) writes 1. **Armed once per boot; never re-installed (scoped).** The installed hook `0x4005B8E4` memsets the node and sets `[node+0x70] = 1`. | DIRECT |
| V2 | Consumer C4 `0x4005C6EC` (`blx [rec_k+0x88C]`) runs after a node is popped from record k's free list. It is skipped if the slot is null or the list is empty. There are 6 direct callers, each with a constant k ∈ {0,1}: `CreateNodeIntoTree`, `GetOrAddDentry`, `FsMountFileSystem_S`, `FindChildInDentryDir`, `ExFAT_MountFileSystem_S` (k=0) and `FileDentry2FileID` (k=1). | DIRECT |
| V3 | The AllocNode ancestors at reverse depth 4 are 19 functions. All are entries of the **`FAT` (`0x40D64F9C`) and `exFAT` (`0x40D65040`) file-system op descriptors**, for example `+0x38 = 0x4005A428 / 0x4005ECD0`. `0x4002CF74` registers both descriptors during `posix_initialization` (`0x4005B60C`, `0x4005FD1C`). So FS lookup, create and mount operations allocate nodes and reach C4. | INDIRECT TARGET RESOLVED (table membership) |
| V4 | The edge **from a USB-PTP file operation into those op vectors** is not pinned. A forward direct-BL closure from the op-0x1025 file roots (`0x40125E4C`, `0x40125D94`, `0x4015B928`, `0x4015C52C`) covers depth 10 and 89 functions. It does not reach AllocNode; it stops at the vfs `blx` through the mounted FS's op vector. | **UNKNOWN** |

**Grade (d):**
* Armed: PASS.
* Re-installed: NO, so this slot differs from the SD slot.
* Consumer reached from a USB-PTP trigger: ~~**INCONCLUSIVE.** The missing edge is V4.~~ **Superseded by T-223: PASS (static, scoped).** The V4 edge is pinned there (op 0x1025 → MountMedia → `0x4004B9DC` unmount+mount → FS `[desc+0x68]`/`[desc+0x5C]` → AllocNode → C4); device-state gates G1–G7 are listed in T-223.
* Runtime also matters. Free-list occupancy and dentry-cache hits decide whether a given PTP op allocates a node at all.

## 7. Negatives and blind spots (scoped)

* **N1.** The installer `0x4004B8E0` has one direct caller and no data copy. Scope: every aligned word, B/BL/BLX(imm). Blind spots: computed addresses and Thumb.
* **N2.** There is no misc(0xB) issuer other than the dispatcher case 3. Scope: `mov{cc} r0,#0xB` within 8 words of a `[e+0x60]` call. Blind spot: a code value built any other way.
* **N3.** One of the 48 dispatcher codes is unresolved: `0x4001C868`. It runs in boot-time `devDiskEnumMedia`, before any attach.
* **N4.** No USB-PTP-reachable caller of `0x4004E9DC` skips the re-arm. Scope: B2 + B4 + B5 + B6, direct edges plus the resolved driver struct. Blind spots: other indirect tables that hold `0x400BC48C`. None was found: its only data copy is the registrar pool. A second device struct whose `+0x38` reaches `0x4004E9DC(1)` (eSD) would not be seen. The caller of `0x4008B3EC` is UNKNOWN.
* **N5.** The SD block read/write fields of the driver were not traced. They are not the consumer function (B1), so they matter only if they call `0x4004E9DC` indirectly. No such edge was found.
* **N6.** The drive→device map `[0x40E4AF18]` is runtime BSS. "Drive 2 is the SD device" is DATA FLOW, not DIRECT.
* The project index has 38.5% coverage and was used only for names and extents. Every "callers" list above comes from the script's own whole-slice scan. A zero direct-caller result is still not proof of "never called": indirect calls are a stated blind spot.

## 8. Corrections and notes for other reports

| Report | Statement | T-222 |
|---|---|---|
| T-216 §4.1, brief | "callers of 0x4004FC2C" | `0x4004FC2C` is a block inside `0x4004E9DC` (T-221's extent), not a function. |
| T-216 §4.1 | `0x4004E9DC` direct callers `0x40022184`, `0x400BC48C` | Those 2 come from the index. A whole-slice scan finds 9 sites (B2). |
| T-216 §5.3 alt. reading | "slot may never be non-null in PTP" | Refuted. It is non-null from boot and re-armed at attach (§2). Exposure is decided by re-install, not by arming. |
| T-214 §4.5 | Card-IN arm calls `Ptp_Init` | It also re-mounts through `MountStoreMemory` (`0x404D6A68`, `0x404D6ACC`), which re-arms the SD slot. |

## 9. Single best next step

**Static:** pin the vfs → FS-descriptor dispatch (V4). Start from the FS list head `[0x40E4B3C4+0x5C8]` (link `+0xA0`, written by `0x4002CF74`). Find where a mount record stores the selected descriptor, then find the `blx` that loads `[fs+0x38]`, `[fs+0x3C]` or `[fs+0x14]` (the AllocNode-reaching entries `0x4005A428`, `0x40059D34`, `0x4005ACB8`). Show that the op-0x1025 save/load path (`0x4015B928 → 0x4013F4AC → 0x4006AB48 …`) or a PTP GetObject open reaches it.
* If it does, the VFS slot becomes **PASS: armed, reached, never re-installed**, and it is the F79 exposure to report.
* If it does not, the lane closes as FAIL.

## 10. Reproduction

```
python3 -I scripts/disassembly/t222_call_path.py           # full report (deterministic)
python3 -I scripts/disassembly/t222_call_path.py --check   # 96 self-checks, exit 0
```

Self-check classes:
* pinned instruction/pool words for every link
* whole-slice caller censuses with exact expected sets: installer, dispatcher (48), `0x4004E9DC` (9), `0x40021CA4` (2), mount-direct (7), async mount (6), MountMedia (8), MountStoreMemory (26), AllocNode (6), VFS init (1)
* straight-line proofs for both install sites
* the once-guard store census
* context-string matches
* Capstone class cross-checks on every `bl`/`blx` the argument relies on
