# T-212 — Routes to read or restore `A:\RO_RES\COLDDATA.BIN` without the Clbt write

**Task:** T-212 (Linear XHF-377). **Analyst:** disassembly-analyst. Offline, read-only static analysis. Investigative, not validated.
**Command:** `python3 -I scripts/disassembly/t212_colddata_read_route.py` -> **46 PASS, 0 FAIL**, exit 0 (exit 2 on slice-hash mismatch).

## 0. Provenance

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, sha256 `80350bd2bc37b4ce...62f1d923` (verified by `xhalf.load_slice`) |
| Address map | `va = 0x40000000 + file offset`, PROVISIONAL. A32 little-endian inherited. Ranges end-exclusive. |
| Tools | `xhalf.py`, `locate.py`, Capstone (scratch disassembly), a whole-slice scan of B/BL (all conditions), literal-pool words, and MOVW/MOVT pairs (the T-210 lesson: tail-B included). |
| Not used | `research/calibration/`, the legacy repo, web, Linux rootfs/AbilityWiFi binaries, Linear writes, any device work. Wi-Fi/Linux rows are from existing reports only. |

## 1. Bottom line

1. **There is no VIABLE read route the owner can start today.** The best read primitive is a firmware shell command, and the shell has no transport the owner can reach: UART has no pad, and the EUC USB lane is serviced only in a personality that itself needs a shell command (or the Clbt path) to enter.
2. **`cold`, `vqlsc` and `t` do NOT touch COLDDATA.BIN.** `cold` copies a fixed list of 12 files, and the list holds `COLD.BIN`, not `COLDDATA.BIN`. `vqlsc` and `t` copy only LSCIQ files. T-159's labels ("COLDDATA path", "cold-boot file copy") over-read these.
3. **The shell is much richer than the 136-row app table.** A second, SDK-level command table (registered by `0x40295888` into the same console list) holds `copy`, `dir`, `read`, `write`, `del`, `dump`, `dkcpy`, `dkimg`, `dkrd`, `nandpr`. So once any shell line source exists, `copy A:\RO_RES\COLDDATA.BIN D:\COLDDATA.BIN` (or `dkcpy`, or `sys 36` + `dump`) is the read route. Handler semantics of `copy`/`dkcpy` are **not decoded** (PROVISIONAL).
4. **An exact read primitive exists in the image but is unreferenced.** `0x4051B6B8` copies the named `A:\RO_RES` file to `D:\<name>`, and `COLDDATA.BIN` is one of its nine names. It has no direct B/BL, literal, pointer or MOVW/MOVT reference in the slice. Both it and its direction are one-way (A: to SD). It is a dead or computed-entry function, so NOT VIABLE as found.
5. **No SD-file trigger runs shell text.** The only file-fed shell runner is `Audio_ReadCmdFromFile` (`D:\CMD_LIST.TXT`, `0x40475D8C`), and it is unreferenced. Every other D: trigger name is an existence flag or a test-data file.
6. **Restore: nothing demonstrated.** Every copier found goes A: to D:. The reverse direction exists only in the SDK shell `copy` (undecoded) and the whole-record save (which stamps +4/+6/+8 and re-sums +0x3FE, so it cannot restore arbitrary bytes).
7. **Context for the risk decision (new, from the scan):** `0x40125E4C` (the whole-file save) has **71 direct B/BL call sites**, and the getter `0x40125F00` writes the file when its +0xF0..+0xF5 field is all zero. The firmware therefore rewrites COLDDATA.BIN in many normal-looking settings paths. The Clbt-path write is not unique in kind, but I did not classify which of those 71 sites run in normal use.

## 2. Candidate table

| # | Route | Dir | Grade | Live prerequisites | Internal-storage writes | Key evidence |
|---|---|---|---|---|---|---|
| R1 | SDK shell `copy`/`dkcpy`/`read`+`dump` of COLDDATA | read | **NOT VIABLE today** (transport missing); would be VIABLE-PROVISIONAL with a shell | a shell line source; SD card | none expected (reads A:, writes D:); `copy` handler undecoded | base table records `0x40DF8CCC` etc.; registrar `0x402FFC04` |
| R2 | `dkimg A: D:\X <size>` raw disk image | read | NOT VIABLE today (same transport); semantics PROVISIONAL | shell | none expected | `0x4033B84C`, drive-letter lookup `0x40011478` |
| R3 | `0x4051B6B8` A:\RO_RES\* to D:\* (incl. COLDDATA) | read | **NOT VIABLE** (unreferenced) | needs a computed or unknown entry; gate byte `[0x40E65950+0x101F]` | none (opens source mode 0x10) | §5 |
| R4 | `cold` / `cold restore` | both | **NOT VIABLE** for this file | shell | `restore` writes 12 other A:/B: files | table has no COLDDATA |
| R5 | `vqlsc`, `t` | read | NOT VIABLE | shell | none | LSCIQ only |
| R6 | Clbt BACKUP/RESTORE UI (`D:\CheckBP.txt`) | both | NOT VIABLE | Clbt path (the write we avoid) | RESTORE writes A:\RO_RES | 17+4 names, no COLDDATA |
| R7 | SD trigger files (EnablePTPAP, EnableTest_PSAM, EnableIrisTest, CARD_WRT, LT_BOOT, USBSTR) | read | NOT VIABLE | SD file | n/a | existence/config flags only |
| R8 | `D:\CMD_LIST.TXT` shell runner | read+restore | **NOT VIABLE** (reader unreferenced) | none reachable | n/a | `0x40475D8C` |
| R9 | USB PTP: store list / vendor ops | read | NOT VIABLE for A: (scoped); vendor op handlers **INCONCLUSIVE** | cable | none | attach fn exposes disk 1\|2 only |
| R10 | EUC `SET_CUR` lane | shell transport | **NOT VIABLE today** | personality idx 3 (PCCAM) or 4 | none | §3 |
| R11 | Wi-Fi / Linux AMPFS | read | NOT VIABLE on existing reports | Wi-Fi | none | T-125, T-136 |
| R12 | Restore via RAM record (`w` fill + `sys 37`) | restore | **INCONCLUSIVE** | shell | whole-file write, stamps +4/+6/+8, re-sums +0x3FE | T-211 S3 |

## 3. Transport analysis (the deciding question)

**Line sources into the shell** (scan of all B/BL and pool words): parser `0x401EFACC` has exactly seven callers: console loop `0x401EFB2C`, executor `0x401EFD68`, four fixed `snap`/`pvraw` strings `0x4031A9B4/C8/E4/0x4031AA24`, and the EUC handler `0x40645970`. The executor `0x401EFD50` (strcpy then parse) is called from internal fixed-string sites: media-merge test strings, `copy A:\RO_RES\IQ\LSCIQ.BIN D:\...` in `vqlsc` (`0x405DEE18/28`), `frpsz`, `clocktree`, `wifi init`/`wifi cmd "%s"`, the `dm 0xC2 0x10E6/10EA` recipes, and `0x405E4C78` ("[DBG ]execute cmd: %s"), which runs an operator-supplied buffer from the `dm` debug-message path. All of these either have fixed text or are themselves fed from the shell (`dm`). There is no autoexec, no script file reader that is reachable.

**UART** (T-143): the console task reads UART0 registers directly. No pad is identified, so it is unavailable.

**EUC lane** (T-148, T-150): serviced by the UVC class handler `0x401BC540`. Per T-081, that handler is registered at USBTARGET slot 3 (PCCAM, `sp5kUsbModeSet(1)`) and behind slot 4 (`0x402E0EC4`, mode 6, no setter exists). The owner's cable-in personality is SIDC (PTP, idx 2), which matches the live log: request queued, unserviced. Ways into mode 1 found in the slice:
- `clbt usb 1 1` and `dm 0xC2 0x10E7 0` (both shell commands; T-163, T-166).
- A "Connect mode" menu does exist (`CommConnectModeMenuCb_VK_WebCam` `0x404DE9E4`, `...CardReader` `0x404DEBB0`), but the WebCam callback is only a log plus `b 0x4044B668` (`b 0x401FD800`, OSD refresh). **It makes no USB call.** I did not trace `0x401FD800` below its first words; the CardReader callback posts message `0xF1000036` (not followed). So a normal-menu path to PCCAM is **not found** (scoped to these two callbacks and the T-166 census; MSDC/other post consumers not traced).
- Result: the EUC lane needs a shell to enable the personality that services it. Circular. The Clbt path (`EnableTest.txt` + 3-key) does start a USB personality (mode 4, loader state machine), but its protocol is the vendor `0x4F1..0x4F7` family, not the shell, and it is the path whose COLDDATA write we are trying to avoid.

## 4. Per-candidate detail

### 4.1 `cold` (row 51, handler `0x406777EC`)
`argv[1]=="restore"` (literal `0x40CE1BC4`) selects restore; any other `argv[1]` is a destination sub-folder. For each of 12 table entries (`0x40C20E34`, loop `cmp r6,#0x30`): basename via strrchr `\` (`0x4008088C`), destination `D:\<sub>\<base>` or `D:\<base>`. Direction by `r5`: backup passes `r0=table path (A:/B:)`, `r1=D:` path to `0x401316B8` (= `b 0x40011838`); restore swaps them (`0x406778A0..0x406778C8`). Names: CLBTAF50.BIN, **COLD.BIN**, DEFTPXL0/1, DEFPIX1, BPCAP, BPSDP, BPVIEW, LT_DPC, IQ\BOOTLSC, IQ\LSCIQ, `B:\USER_RES\UIDATA.BIN`. **No COLDDATA.BIN.** Whether `COLD.BIN` is a legacy copy of the calibration data is UNKNOWN (it is a separate path string, `0x40CE5752`, and nothing derives COLDDATA from it).

### 4.2 `vqlsc`, `t`
`vqlsc` `do_cmd` hands fixed strings `copy A:\RO_RES\IQ\LSCIQ.BIN D:\LSCIQ.BIN` and `...C:\...` to the executor (`0x405DEE18/28`). `t` (`0x40673030`) copies `A:\RO_RES\IQ\LSCIQN%d.BIN` to `D:\LSCIQN%d.BIN` (strings `0x40CDFA15/38`). Neither names COLDDATA.

### 4.3 SDK shell commands (the real read primitives)
Records `{name, handler, help, next}` stride 0x10, registered by `0x402FFC04` (loads `0x40DF8EF4`, `b 0x401EFC18`) from `0x40295888` (the same function T-143 names as the shell enable path). Present: `dir/ls 0x402FAB1C`, `copy 0x402FA95C`, `read 0x402FAA08` (file to DRAM), `write`, `del`, `ren`, `dump 0x402F9E20`, `chksum`, `dkcpy 0x4033BD84` (help "copy file between two disk"; spawns a "Dkcpy0" task printing `src0 %s` / `dst0 %s`; also has `del %s` branches, so it is **not** assumed read-only), `dkimg 0x4033B84C` (help: copy a disk image to a file; takes a drive letter, `rawc`, `fw1`, `fw2` or a path), `dkrd`, `nandpr`. The firmware itself uses the shell `copy` form (`vqlsc`). Best read form once a shell exists: `copy A:\RO_RES\COLDDATA.BIN D:\COLDDATA.BIN`, or `sys 36` then `dump <0x40E4DF02> <0x40E4E302>` (RAM only, no file write at all, but `sys 36` and the loaders reload from the file).

### 4.4 `0x4051B6B8` (new)
Takes a path in `r0`; `strcmp` chain against nine `A:\RO_RES\...` literals (`0x4051B6F0..0x4051B7D0`), including `A:\RO_RES\COLDDATA.BIN` (`0x4051B910`) mapped to `D:\COLDDATA.BIN` (`0x40BC62B9`, pool `0x4051B914`). Opens the source with mode `0x10` (`0x4051B804`), the destination with `0x25` (`0x4051B840`), copies in 0x800-byte chunks (`0x4051B88C`..), prints a "No Card !! Bye-Bye!" message when `[0x40E65950+0x101F]==0`. Whole-slice scan: no B/BL, no pool or pointer word, no MOVW/MOVT builds `0x4051B6B8`. The next function (`0x4051B93C`) is an unrelated `C:\LT_MTBF.TXT` logger.

### 4.5 SD trigger census (D: names and readers)
`D:\EnableTest.txt` (T-207, Clbt gate). `D:\EnablePTPAP.txt` (`0x405219CC`, existence flag stored to `[0x40E139D8]` by the USB attach function `0x405C8FF0`, one caller). `D:\EnableTest_PSAM.txt` (`0x4029D598`, existence-check wrapper). `D:\EnableIrisTest.txt` (`0x40248AA0`, iris test). `D:\CARD_WRT.TXT` (`0x405F4AA8`, write test, one caller). `D:\LT_BOOT.TXT` (`0x4052E45C`, reads config text). `D:\CheckBP.txt` (Clbt BACKUP/RESTORE gate). `USBSTR.TXT`/`USBTEST.TXT` are resources under `A:\RO_RES`, not SD files. Purely output files (`DUMP%d`, `LSC_%d.BIN`, `DMA\...`) are written only by test code under Clbt or debug functions; none mirrors A:\RO_RES\COLDDATA. I did not trace every reader of `LT_BOOT.TXT`/`CARD_WRT.TXT` beyond callers and strings; none of them calls the shell executor (executor caller list, script C4).

### 4.6 Clbt BACKUP/RESTORE UI
`0x405F60A0` (BACKUP) copies 17 + 2 + 2 files `A:\RO_RES\...` to `D:\...` if `D:\CheckBP.txt` exists and the SD strap `[0x10009000+0x4C]&0x20` is clear. `0x405F63D4` (RESTORE) is the reverse after "disable write protect". Selected by `[0x40E13DEC+0x738]` in `0x405F68C0`, entered from the Clbt case table (`0x405DB9D4`). The name tables hold COLD.BIN, BADPIX, BPVIDEO*, LSC, LDC, GYRODATA*, CLBTAF... and **not** COLDDATA.BIN.

### 4.7 USB PTP
The normal attach function `0x405C8FF0` configures the PTP store with `0x405E6868(0x206, idx, "External Memory")` and the MSDC LUN map with `0x4038DDB0(0x300, disk, lun)` where `idx` and `disk` are 1 or 2 chosen by the SD strap bit; nothing there adds disk 0 (A:). A different caller (`0x404D6A90`) has the same 1/2 choice. Vendor-op handlers for `0x9601, 0x9602, 0x9614, 0x9801..0x9805` sit near `0x402E79B8..0x402E7A64` (MOVW sites); **I did not decode them**, so whether any returns a file by path is INCONCLUSIVE. `0x9812` and `0x9040` have no code reference (only 0x9803-0x9805 appear in T-206's network dispatch).

### 4.8 Wi-Fi / Linux (existing reports only)
T-125: AMPFS mounts at boot are `/media/disk{c,b,h}`; `/tmp/diska` is configured but not mounted at boot; `ampmount` sends `letter-'A'+1` and the letter-to-medium map is server-side and UNKNOWN. T-136/T-141: the reachable write/read lanes land under `/media/diskh` and `/tmp/diskX`. No network op returns A:. Not excluded: a Linux-side mount of A (needs a Linux shell); out of scope.

## 5. Scoped negatives and blind spots

- "Unreferenced" (`0x4051B6B8`, `0x40475D8C`) means: no A32 B/BL of any condition, no 32-bit word (any alignment) equal to the entry or entry+1, no MOVW/MOVT pair, in this slice. Blind spots: Thumb callers, computed entries (`add pc`, tables built at runtime), other images, runtime-registered callbacks.
- "No shell transport" is scoped to the line-source callers listed in §3 and to the T-081 mode census. I did not trace consumers of message `0xF1000036` (CardReader) or the PCCAM-related `0x10E7` poster set beyond T-166.
- `copy`, `dkcpy`, `dkimg`, `dump` handler behavior (paths verbatim, read-only vs delete branches, drive letter A mapping to vfs id 0) is **not decoded**. The A:/B: letters resolve via `vfsDevIdGetByName` (T-154).
- Vendor PTP op handlers undecoded (§4.7). The `0x9040` AMPFS write op is network-side only (live log §3).
- Whether `0x40125E4C`'s 71 callers include normal-use paths is not classified.
- The enable chain for the shell (`cmdTaskInit`, `[0x40FD1210+0x2AC]`) is runtime and unproven for the owner's unit (T-143).

## 6. Ranked recommendation

**Read route (best, none viable today):** the shell `copy A:\RO_RES\COLDDATA.BIN D:\COLDDATA.BIN` (fallback: `sys 36` + `dump` of RAM `0x40E4DF02` length 0x400, which writes nothing). **Smallest missing link: any shell line source.** Cheapest candidates, in order: (a) a decoded proof that `dm`/`clbt usb 1 1`-free entry to PCCAM exists in a menu path (WebCam item looks like a stub); (b) locating a UART pad; (c) finding a caller of `0x4051B6B8` (it is the exact A:-to-SD copy of this file). The next experiment is static: decode `copy 0x402FA95C` and `0x40295948`, so that the instant a transport appears the command line is known and read-only.

**Restore route:** none demonstrated. Treat the COLDDATA write as one-way until a read copy exists. If a shell appears, candidates are `copy D:\COLDDATA.BIN A:\RO_RES\COLDDATA.BIN` (undecoded, would write NAND) and a RAM fill plus `sys 37` (writes, but forces +4/+6/+8 = 2/0/6, re-sums +0x3FE, and sets +0x6A, so byte-exact restore is not possible for a file that differs in those fields).

**Alternative physical path (outside this task's tooling):** the file lives on NAND; the existing `dkimg`/`nandpr` evidence and the T-126 acquisition spec cover offline NAND acquisition, which this report does not extend.

## 7. Reproduction
```
python3 -I scripts/disassembly/t212_colddata_read_route.py   # 46 PASS, 0 FAIL
python3 -I scripts/analysis/locate.py locate 'D:\' --limit 300
python3 -I scripts/analysis/locate.py refs 0x40BC62B9         # D:\COLDDATA.BIN -> 0x4051B914 pool
```
