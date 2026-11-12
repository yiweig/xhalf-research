# T-032 — Early boot, source selection, removable-storage loading and recovery entry (updater + main-app slices)

Analyst B, independent rediscovery. Static, offline, read-only. No original-firmware reads beyond the two assigned slices; no execution/emulation of target bytes; no network; no historical reports/scripts used.

## 1. Inputs and identity (verified in this task)

| Label (artifact label only) | File | Size | SHA-256 | Original range (end-exclusive) |
|---|---|---|---|---|
| updater | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 0xA2A00 (666,112) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | `[0x000200, 0x0A2C00)` |
| main-app | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 0xE38400 (14,910,464) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | `[0x8FE3D20, 0x9E1C120)` |

Source firmware 2.00 SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (label only). Offset convention below: `f` = slice offset; `VA = 0x40000000 + f` is a working hypothesis, not an assumed physical address. All ranges in original bytes are derived as `orig = slice_base + f`.

## 2. Method, tools, settings

- Hashing: `shasum -a 256`; sizes: `wc -c`.
- Capstone 5.0.7, Python 3: A32 little-endian linear/recursive decoding; Thumb/A64/x86/MIPS32 cross-decoding of the first 0x40 for falsification.
- Xref method: decode every 4-byte-aligned word as A32, collect `ldr [pc,#imm]` effective addresses and `movw/movt` constants; a literal pool word that equals a string VA is reached only if code loads the pool slot address. This exposed the string-bearing boot function.
- REA MCP (Ghidra 12.1.4) used only as a second opinion for one string xref: `open_binary` fresh ephemeral `format=raw-binary`, `architecture=arm`, `entry_point=0x40000000`, no snapshot, no saved DB, updater only; confirmed the `Boot from bootinfo%d` xref at `0x4000E0CC`. Target closed before any other artifact (no firmware snapshot written).
- Scripts (task-owned): `scripts/disassembly/t032_explore.py`, `t032_pass2.py`, `t032_xref.py`, `t032_bootflow.py`; raw evidence: `research/disassembly/t032-evidence.json`.
- Limits: static only; no mask ROM, no boot-strap/partition table, no hardware. Ghidra reports 1,832 procedures for the updater and does not emulate reset vectors.

## 3. Architecture evidence

**Positive (CONFIRMED, observed bytes).** Both slices begin with a coherent 8-entry ARM exception vector table at `f=0x0`:

updater: `ce0000ea` b `0x40000340`; `8f0000ea` b `0x40000248`; `920000ea` b `0x40000258`; `990000ea` b `0x40000278`; `9c0000ea` b `0x40000288`; `a00000ea` b `0x4000029C`; `b90000ea` b `0x40000304`; `f=0x1C` `04e04ee2` sub lr,lr,#4 / `09408de8` stm sp,{r0,r3,lr} / `0700a0e3` mov r0,#7 / `9c0000ea` b `0x400002A0`.

main: `ae0300ea` b `0x40000EC0`; `890000ea` b `0x40000230`; `900000ea` b `0x40000250`; `9b0000ea` b `0x40000280`; `a60000ea` b `0x400002B0`; `b20000ea` b `0x400002E4`; `200600ea` b `0x400018A0`; same 0x1C FIQ stub.

Both reset paths execute ARMv7-A-class instructions: `mrc p15,0,r1,c0,c0,5` (`b01f10ee`, MIDR), `movw/movt` (`00d000e3`/`01df43e3`), `dmb/dsb/isb` (`5ff07ff5`,`4ff07ff5`,`6ff07ff5`), `clrex` (`1ff07ff5`), `cps` (`130002f1`), `sdiv` (main), `mcr p15,...,c12,c0,0` (VBAR).

**Negative (falsification within tested set).** For the first 16 words: A32 decodes 16/16 as branches; Thumb yields 23 halfwords with implausible `and.w` forms and no vector pattern; A64 stops after 7 instructions across 16 words and shows no branch table; x86 produces `into`/far jumps/`scasb`; MIPS32LE decodes all words uniformly as `swc2 $0,imm($s0)` (no control-flow table). This supports A32 LE and rejects those alternatives as *entry encodings*; it does not exclude data islands or a later Thumb transition elsewhere.

## 4. Load address (strong, but see coda)

Both images write VBAR (`mcr p15,0,r3,c12,c0,0`) with `r3=0x40000000`:
- updater `f=0x3B0`: `003000e3` movw r3,#0; `003044e3` movt r3,#0x4000; `103f0cee` mcr → `0x400003B0..0x400003BC` (orig `[0x5B0,0x5BC)`).
- main `f=0xF2C`: same three words at `0x40000F2C..0x40000F38` (orig `[0x8FE4C4C,0x8FE4C58)`).

That is primary evidence that each image is linked/expected to execute with its vector table at `0x40000000`; combined with `sp=0x3F010000` stack setup (`movw sp,#0`/`movt sp,#0x3F01`) it is consistent with a `0x40000000` code / `0x3F000000` RAM layout. Physical addresses remain UNKNOWN. The two images therefore **cannot be resident at the same address simultaneously**; each is independently bootable.

Coda: the updater references `0x400A3A6C` (e.g. `f=0x1C9B8`), which is beyond the slice end `0x400A2A00`; the slice is not a complete memory image (BSS/global tail outside the slice). Do not treat slice size as the loadable size.

## 5. Stage chain (observed code, with uncertain links marked)

```
[UNKNOWN: mask ROM / first-stage selector / boot strap]
        |  (no bytes for this stage in the two inputs)
        v
UPDATER image (standalone vector table at 0x40000000)
  f=0x340 reset -> SVC/IRQ/FIQ/ABT/UND stacks, MIDR, sp=0x3F010000
  f=0x3B0 VBAR = 0x40000000
  f=0x125C startup task  (entry pointer at f=0x1400 -> tail-call 0x82210)
     -> DRAM-param restore, Serial 115200 ("sysAppInit %d")
     -> f=0x1390 bl f=0x9C4           <-- boot decision
  f=0x9C4 boot decision (one 0x728-byte function)
     - reads 0x10001000+0x300 (persistent/boot flag?)  -> zero: f=0x10C0
     - reads MIDR-related status via 0x6B194, bit 0x80 -> f=0xD0C (card path)
     - media strap 0x10000058 & 0xE0 selects one of five media-init branches
       (0x2BDE8 / 0x1BE6C / 0x1BAA8 / 0x1D7F0 / 0x1DBE8; identities UNKNOWN)
     - MMIO bytes 0x100040B4..0xB8 -> timing; f=0xC1C "Button pressed" ...
       f=0xC5C/f=0xC60: if guard==0 -> "skip load FW" -> f=0xD08
     - f=0xD04 "no FW", f=0xD0C copy "D:\firmware.brn"
     - f=0xF80 builds path, f=0xFC70 cardISP, f=0x1094 reboot/reset tail
  f=0x888 rawC token builder (6 slots) -> f=0xF270 raw boot loader:
        :RAWCBOOT0..5 -> 0x10000000, 0x20000000, 0x30000000,
                         0x40000000, 0x50000000 ; default 0x40000000
  f=0xFB00 manual "boot <file>" handler (header read, checksum, bootSem)
  f=0x1C78C get / f=0x1C958 set-clear BootInfo (indices 0..5)
        |
        |  [NO EVIDENCE HERE of the jump/return into main-app]
        v
MAIN-APP image (its own vector table at 0x40000000)
  f=0xEC0 reset -> stacks, VBAR=0x40000000, bl 0x1180/0x147C/0x17C0
  f=0xF4C secondary-core mailbox: word at 0x40000060 = 0x4000148C,
        secondary cores bx to it; primary core continues at 0xF7C
  f=0x380..0x640 early checksum/recovery block ("@cksum", "reboot",
        "can't recovery", "backdoor image", "load failed") -- no BL or
        pointer reference from the rest of this image was found (UNKNOWN role)
```

## 6. Function index (tentative roles; evidence is static)

| # | Artifact | f / VA | Orig `[start,end)` | Tentative role | Evidence | Conf. |
|---|---|---|---|---|---|---|
| F1 | updater | f=0x340 / 0x40000340 | `[0x540,0x58C)` | reset handler | vector 0 word `ce0000ea`; MIDR, stack banks, `cps` | CONFIRMED |
| F2 | updater | f=0x125C / 0x4000125C | `[0x145C,0x1598)` | startup task → boot | literal at f=0x1400 = 0x4000125C, loaded by stub f=0x13F0 and tail-called to 0x40082210; `sysAppInit %d`; serial 0x1C200; `bl 0x9C4` at 0x1390 | CONFIRMED static path; scheduler UNKNOWN |
| F3 | updater | f=0x9C4 / 0x400009C4 | `[0xBC4,0x12EC)` | boot decision / media+card fallback | prologue `e92d4ff0`; MMIO reads; strings at 0xC1C/0xC60/0xD04/0xD14/0xFE0/0x1070/0x108C | PROVISIONAL role |
| F4 | updater | f=0x888 / 0x40000888 | `[0xA88,0xBA4)` | rawC token/slot builder | `:NO_BOOT`, `A:`..`D:`, `:RAWCBOOT0`, `:DEF_FW2`; `0xE5A4` | PROVISIONAL |
| F5 | updater | f=0xF270 / 0x4000F270 | entry only, extent not bounded | raw boot loader / image map | `:RAWCBOOT0..5` → `0x10000000..0x50000000`; default arg `0x40000000` | PROVISIONAL |
| F6 | updater | f=0xFC70 / 0x4000FC70 | `[0xFE70,0xFEAC)` | cardISP file entry | `e92d4070`; marker byte `0x5A`; path copy; tail `0x172AC`; caller `f=0x1048` | PROVISIONAL |
| F7 | updater | f=0xFB00 / 0x4000FB00 | `[0xFD00,0xFDE8)` | manual `boot <file>` | `"boot"`, `"Header read error"`, `bootSem`, `"FW%d checksum error"` pool | PROVISIONAL |
| F8 | updater | f=0x1C78C / 0x4001C78C | `[0x1C98C,...)`, extent not bounded | BootInfo get (index≤5) | `cmp r0,#5`; driver obj fnptr `[r0,#0x60]` | CONFIRMED getter |
| F9 | updater | f=0x1C958 / 0x4001C958 | `[0x1CB58,...)`, extent not bounded | BootInfo set/clear | `cmp r8,#-1`; `"BootInfo clear"`; `"Boot cfg%d set"` | CONFIRMED writer |
| F10 | updater | f=0xE098 / 0x4000E098 | `[0xE298,0xE4B8)` | BootInfo dump/iterate | loop 0..5, `"Boot cfg%d get"`, `"no boot info"`, `"Boot from bootinfo%d"` | PROVISIONAL |
| F11 | main | f=0xEC0 / 0x40000EC0 | `[0x8FE4BE0,0x8FE4C80)` | reset / primary-core init | vector 0 word `ae0300ea`; VBAR=0x40000000; bl 0x1180/0x147C/0x17C0 | CONFIRMED |
| F12 | main | f=0x380 / 0x40000380 | `[0x8FE40A0,0x8FE4360)` | embedded checksum/recovery block | `"@cksum"`, `"reboot"`, `"can't recovery"`, `"backdoor image"`; **no BL/pointer refs found in whole slice** | UNKNOWN role |

## 7. Claims and adjudication

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| C1 | Both supplied slices are executable A32 little-endian images beginning with coherent ARM exception vectors. | PASS | CONFIRMED (bytes) |
| C2 | Each image installs VBAR=0x40000000, so both are linked for the same 0x40000000 code window and are mutually exclusive residents. | PASS | CONFIRMED (instruction words); physical layout UNKNOWN |
| C3 | The updater's boot decision function at f=0x9C4 is reached by a direct BL from its startup task at f=0x1390. | PASS | CONFIRMED (static CFG); no runtime observation |
| C4 | The updater contains a removable-storage path that names `D:\firmware.brn`, stats it, and calls a card-ISP routine with a progress callback. | PASS | CONFIRMED code+strings; hardware behavior PROVISIONAL |
| C5 | A guard involving measured button/strap state can print "skip load FW" and route away from embedded-FW load toward the card path. | PASS (branch exists) | PROVISIONAL role; physical trigger UNKNOWN |
| C6 | Card-ISP recovery (`f=0xFC70`) uses only updater-local code and does not call the main-app image. | PASS | CONFIRMED (no external call found); medium being written UNKNOWN |
| C7 | The updater is the first code executed by the SoC before the main application. | INCONCLUSIVE | UNKNOWN — no ROM/strap/partition bytes in inputs |
| C8 | Recovery therefore survives a corrupted main application. | INCONCLUSIVE | UNKNOWN — code independence is necessary, not sufficient; entry path and boot priority unproven |
| C9 | BootInfo records (6 slots) are persisted and checksum-verified across boots. | PASS (API/strings) | PROVISIONAL — backing store (SPI/NAND/eMMC) not proven in slice |
| C10 | The main app embeds the same boot-monitor API (rsvfwr/sdboot/spiBootCmd) as the updater. | PASS (string/code duplication) | CONFIRMED duplication; runtime linkage FAIL/UNKNOWN |
| C11 | The main app's early self-check block (F12) is part of its own reset/boot flow. | FAIL (no reference found) | method-bounded negative; role UNKNOWN |
| C12 | A ROM/independent recovery path can be asserted from these two artifacts. | FAIL | No primary evidence; call labels "update"/"SD" do not establish ROM |
| C13 | `0x40000000` is the verified link/execution address for both images. | PASS for VA expectation | CONFIRMED by VBAR; physical address UNKNOWN |
| C14 | Main app's `sdboot`/`rsvfwr` path can rescue a corrupted main application. | INCONCLUSIVE | UNKNOWN — in-app debug CLI cannot run if main is not functional |

## 8. Dependencies and the independence question

- **Pre-main dependencies of the updater recovery path:** updater image entry (F1), startup task/scheduler (F2), MMIO register block at `0x10001000`/`0x10004000`/`0x10000058`, SD controller/FAT/VFS stack inside the updater, and `D:\firmware.brn` on removable media. Any of those failing stops the path. None is in the main-app slice.
- **Installed-main dependencies:** none demonstrated for F3/F4/F5/F6/F9. The updater references its own `0x400A3A6C` global (outside the slice), not main-app code.
- **Why independence is still UNKNOWN:** the invocation of the updater itself (F1) is not evidenced. VBAR=0x40000000 proves it is a bootable image, not that the SoC selects it when the main application is invalid. A mask-ROM/first-stage selector, a persistent boot flag at `0x10001000+0x300`, or an external programmer could each explain selection; the inputs cannot discriminate.
- **Persistent writes:** `f=0x1C958` (set/clear, `"BootInfo clear"`) and `f=0x1C78C` (get, 0..5) implement a boot-info record API; `"Boot cfg%d set"`, `"RawCBootGet%x error"`, `"FW%d checksum error, expect %xh, real %xh"` show configuration/checksum semantics. The driver object is obtained from `0x1A874` and invoked through `[obj+0x60]`; the backing medium is **not established** by these bytes (could be SPI NOR/eMMC/NAND), so "writes survive power loss" is UNKNOWN.

## 9. Competing interpretations

1. **Updater = first-stage boot monitor (favoured structurally).** It has vectors, boot decision, media dispatch, raw-image map, card ISP, BootInfo API, and a UART shell. It would be the recovery stage.
2. **Updater = service/diagnostic firmware selected only by service mode or a strap; normal boot goes ROM → main.** Equally consistent with the bytes; the main image is independently bootable. This would make card recovery reachable only via service entry.
3. **Updater = an "update" application launched by main when healthy.** Possible, but then its own vector table/VBAR and early boot decision would be redundant; still not excluded.
4. **The two slices are two alternative firmware builds of the same monitor**, with main-app being the full application; product naming is not evidence of order.
5. **The main app's F12 block is a piggybacked burn/recovery stub executed at a different base by a previous stage**, not dead code. Its absolute `blx 0x2700` calls and lack of in-image references support this, but the invocation is UNKNOWN.

Discriminator between 1/2/3: the first-stage/ROM code, boot strap values, or a partition/header record with priority and checksum; none is in the assigned inputs. Do **not** infer from file labels.

## 10. Method-bounded negatives

- No direct BL or pointer reference from the main app's reset tree to its F12 checksum block was found in the whole 14.9 MB slice (`BL` targets into `[0x400,0x640)`: 0; pointer words: only four mid-function/data false positives at `f=0x9915F8`, `0x991614`, `0x99A878`, `0x99A894`).
- The updater's `"FW%d checksum error"` reference at `f=0xFB00` belongs to the manual `boot <file>` handler, not to the automatic boot decision (F3). Do not merge the two paths.
- `MAIN-00.00.13` is embedded in the updater's own version-print routine (`f=0x8E00`: format `0x40091B70`, arg `0x4008F251`); no `MAIN-00.00.13` string exists in the main-app slice. It is not evidence of a cross-image version check.
- No `"FFSD_BRN"`, `"firmware.brn"`, `"cardISP"`, `"RawCBoot"` or `"Boot from bootinfo"` strings were found in the main-app slice. The main app has `sdboot`/`rsvfwr` strings only (debug CLI).
- Byte-identical code between the two artifacts was not established; only shared API/string names. A textual match is not proof of a runtime call.

## 11. Smallest next experiment (offline, safe)

**Decode the card-ISP file parser at updater `f=0x172AC` (entry tail-called from `f=0xFC70`) and extract the header magic/checksum/length fields it enforces.** Then test the falsifiable hypothesis: *the updater's card recovery accepts a `.brn` image whose header format is the one visible at main-app `f=0x984` ("FFSD_BRN:KC36D10 v2.0x00.0x06...") and at main-app `f=0xA13` ("@cksum: %04x != %04x").*

- PASS: the parser reads a magic/version string at a fixed offset and verifies a checksum/length field that matches the main-app header block.
- FAIL: the parser uses a different container (e.g., bare `0x5A` marker only, no version/cksum), so the updater cannot validate the main-app image and recovery independence is weaker.
- Either result is bounded to the updater and is reproducible with `scripts/disassembly/t032_*`; no extraction or execution.

## 12. Future physical experiment (NOT performed; approval prerequisites)

If offline evidence remains ambiguous, a UART boot-log capture with the main application deliberately invalidated would discriminate option 1 vs 2. Prerequisites: owner approval for device access and modified-image testing, a verified recovery path back (external programmer or known-good image), a documented risk of bricking, and an approved read-only UART hookup. PASS = updater banner/boot-decision prints appear before any main-app output; FAIL = no updater output and no card fallback; INCONCLUSIVE = no usable console or entry never reached. Do not perform without explicit approval.

## 13. Return summary

- **Strong architecture evidence:** both slices are A32 LE ARMv7-A-class images with coherent vectors; VBAR=0x40000000 in both is direct evidence of a shared 0x40000000 link/execution window.
- **Strongest supported route:** updater startup task → boot decision (`f=0x9C4`) → media load, with a guarded "skip load FW" branch and a `D:\firmware.brn` card-ISP fallback; cardISP (`f=0xFC70`) and raw boot (`f=0xF270`, `:RAWCBOOT0..5` → `0x10000000..0x50000000`) are updater-local.
- **Unresolved / decisive gap:** who invokes the updater (mask ROM/first stage/strap) and the persistent boot-order policy. Without that, "independent recovery survives corrupted main" remains UNKNOWN, not disproven.
- **Main app:** independently bootable, carries an in-app boot/debug CLI and an unreferenced early checksum/recovery block; neither demonstrates rescue of a corrupted main image.
- **Next smallest experiment:** decode `f=0x172AC` card-ISP header parser and test it against the main-app `FFSD_BRN`/`@cksum` header fields (offline, falsifiable).
