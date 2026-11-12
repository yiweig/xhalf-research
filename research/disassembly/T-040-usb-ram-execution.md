# T-040 — Main-application USB/service architecture and volatile-execution feasibility

**Target:** Fujifilm X half (X-HF1), main application, firmware 2.00.
**Analyst:** T-040 (fresh investigator; no prior session context).
**Mode:** static, offline, read-only. No extraction, no execution/emulation, no device/USB/SD interaction, no modified payloads. `FPUPDATE.DAT` was never imported as code.

## 0. Inputs and provenance (hash-verified before analysis)

| Item | Value |
|---|---|
| Primary slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Size | 14,910,464 B = `0xE38400` |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (recomputed, matches assignment) |
| Original | `firmware/original/2.00/FPUPDATE.DAT`, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (recomputed) |
| Original range | `[0x8FE3D20, 0x9E1C120)` |
| Address convention | `VA = 0x40000000 + f`; `orig = 0x8FE3D20 + f` — **PROVISIONAL (strong) link mapping, confirmed item 13, not a physical map** |

All ranges are `[start, end)` hexadecimal. `f` = slice-relative offset. The physical load address remains UNKNOWN.

Tooling: REA MCP (Ghidra 12.1.4, ephemeral raw-binary import, base `0x40000000`, entry `0x40000000`, auto-analysis completed) plus local Python 3.14.6 / Capstone 5.0.7. **Tooling deviation:** REA's raw-binary importer accepted `architecture: "arm"` only and selected `ARM:LE:32:v7:default`, not the requested `ARM:LE:32:v8`. This does not affect any instruction used below (all are v7-legal); the known banked-MSR decode gap (confirmed item 16) was not re-investigated. The session was closed after analysis; no shared database was created.

## 1. Bounded discovery method

1. **String census (DETECTED only).** Full-slice scan for printable runs matching USB/PTP/service terms (`scripts/disassembly/t040_discover.py`, exit 0). This surfaced `hal_usb/hal_usb.c`, `usb_app_if.c`, `usb_target.c`, `usb_control.c`, `vndr/usb_vndr_frm.c`, `vndr/usb_vndr_0x76.c`, `vndr/usb_vndr_0xb0.c`, `vndr/usb_vndr_apitest.c`, `vndr/usb_uvc.c`, `Hce/PTPIP_PTP_Interface.c`, and function/trace names such as `halusbBulkDataRx`, `usbDclBulkDataRx`, `halusbUsbToDram`, `Hce_PTP_RecvPacket_Process`, `PTPIP_FujiFilm_DataProcess`. A filename string is **not** proof of function ownership; each was used only as a search seed.
2. **Literal-pool xrefs.** For each seed string, found 4-aligned words equal to the string VA, then the `LDR Rt,[pc,#imm]` sites that consume them (`t040_trace.py xref`). The xref decoder was validated against Ghidra: 5/5 agreement on the `usb_dev_app.c` string, 0 hits for a non-referenced control string (see §6).
3. **Function dossiers.** REA `resolve_containing_procedure` / `procedure_pseudo_code` / `procedure_callers` / `procedure_callees` / `resolve_native_call_targets` for 12 bounded functions. Decompilation was read before assigning any role.
4. **Instruction-level verification.** Every consequential word cited below was re-decoded with Capstone and is machine-checked by `scripts/disassembly/t040_evidence.py` (93/93 checks, exit 0). Branch targets and PC-relative pool addresses are recomputed mechanically, never copied from the decompiler.
5. **Indirect-transfer audit.** Per-word A32 decode over the relevant function bodies (`t040_indirect.py`) plus a decompiler text scan for calls through parameters (`(*param_N)(...)`, `(*(code *)...`). Representative computed sites were resolved with REA (`resolved-indirect` to static code addresses).

## 2. Architecture and decoding controls

**POSITIVE:** the reset window `[0x40000000,0x40000020)` decodes as seven 4-byte-aligned `B` words (vector table) plus the `sub lr,lr,#4` return trampoline. Words: `0xEA0003AE, 0xEA000089, 0xEA000090, 0xEA00009B, 0xEA0000A6, 0xEA0000B2, 0xEA000620, 0xE24EE004`, targets `0x40000EC0, 0x40000230, 0x40000250, 0x40000280, 0x400002B0, 0x400002E4, 0x400018A0`. The disassembly of `0x40000EC0` reproduces the confirmed item-16 structure (`BL 0x40001180`, `BL 0x4000147C`, `VBAR` write) exactly.

**NEGATIVE (same bytes):** Thumb-LE yields arithmetic at offset 0 and only one stray `B` at `0x4000001E` (target `0x400004BE`), i.e. no vector table; A32-BE yields no unconditional `B` at all. This is consistent with confirmed item 13 (A32-LE; v7VE vs v8-A still open) and is not a new core-version claim.

## 3. Discovered USB/service architecture (function-role labels are analyst labels, not symbols)

Two families exist. Only family A is USB-specific; family B is a protocol layer that is likely transport-agnostic.

**A. USB device stack (USB-specific).**

| Layer (string evidence) | Inspected representative | Role (tentative) | Confidence |
|---|---|---|---|
| `hal_usb/hal_usb.c` | `FUN_40056798` (`halusbBulkDataRx` trace string) | bulk OUT receive: FIFO byte loop or DMA into caller buffer | primitive CONFIRMED; name PROVISIONAL |
| `usb_app_if.c` | `FUN_401E0F98` | endpoint-indexed RX dispatch (EP 2/3) through static routine pointers | PROVISIONAL |
| vendor control dispatch (unmodeled by Ghidra) | `[0x401E1280,0x401E2000)` | control-request subcommand dispatcher; registered into the `usb_target` handler table | PROVISIONAL |
| `vndr/usb_vndr_0x76.c` | `FUN_401EADF0` | vendor request `0x76` subcommand handler (0x73/0x75/0x77/0x78/0x79/0x80/0x82/0x84) | PROVISIONAL |
| `vndr/usb_vndr_frm.c` | `FUN_401EC1C4`, `FUN_401EC5A8`, `FUN_401EC5F4`, `FUN_401EC98C` | framing + disk-image/path sink: open device by name, stream chunks, raw write | PROVISIONAL (flow CONFIRMED) |
| `vndr/usb_vndr_apitest.c` | `FUN_401C0A88`, `FUN_401C1060` | `0xEDxx` upload/download completion events; payload → file writer | PROVISIONAL |
| `vndr/usb_vndr_0xb0.c` | `FUN_4018EF18` | vendor class `0xB0` control requests (state machine, responses) | PROVISIONAL |
| `usb_target.c` / `usb_control.c` | `FUN_401BA15C`; registration `FUN_401BA258` | USB signal dispatch through runtime handler tables | PROVISIONAL |
| mass-storage-shaped state machine | `FUN_402E08F0` region | 512-byte sector transport (`<<9`) with SCSI-like CDB handling | PROVISIONAL |

**B. PTP/PTPIP protocol layer (USB- and Wi-Fi-capable).**

| Layer | Inspected representative | Role | Confidence |
|---|---|---|---|
| PTP packet engine | `FUN_405802A0` | packet header/parameter processing, response construction; registered as handler `type 4` | PROVISIONAL |
| PTP property handler | `FUN_4057EEA0` | opcode/property switch, field copies into response buffers | PROVISIONAL |
| PTPIP → IPC tunnel | `FUN_40619024` | copies 12/24-byte message fields into a 0x3000-byte region obtained from a PTPIP handle; tunnel role from DETECTED strings | PROVISIONAL |

The PTP engine has **no direct callers** in Ghidra and is installed as a handler (`[r4+8] = 0x405802A0`, `[r4+4] = 4` at `0x405B9338/0x405B933C`). Its transport (USB vs Wi-Fi PTPIP) is not proven; `PTPIP_TunnelMsgToLinux` and `HceWiFi_PTPIP_*` strings show a Wi-Fi path exists. Therefore PTP results are reported separately from USB-specific results.

### 3.1 Inspected function index

Caller counts are REA/Ghidra `procedure_callers` observations at the time of analysis; "0" does not mean unreachable (handler tables, queues and the unmodeled dispatcher are blind spots).

| VA range (f range; orig range) | Tentative role | Callers | Confidence |
|---|---|---|---|
| `[0x40056798,0x40056AA8)` (`0x56798–0x56AA8`; `0x903A4B8–0x903A7C8`) | `halusbBulkDataRx` USB bulk OUT → caller RAM buffer | 5 (plus 1 literal site inside the unmodeled dispatcher) | primitive CONFIRMED; name PROVISIONAL |
| `[0x401E0F98,0x401E0FE8)` (`0x1E0F98–0x1E0FE8`; `0x91C4CB8–0x91C4D08`) | endpoint 2/3 RX wrapper (`usb_app_if.c` string) | 4 | PROVISIONAL |
| `[0x401E1280,0x401E2000)` (`0x1E1280–0x1E2000`; `0x91C4FA0–0x91C5D20`) | vendor control subcommand dispatcher (Ghidra: no function entry) | registered via `0x401BA258` | PROVISIONAL |
| `[0x401EADF0,0x401EB19C)` (`0x1EADF0–0x1EB19C`; `0x91CEB10–0x91CEEBC`) | vendor request `0x76` handler | 0 direct; 2 literal refs | PROVISIONAL |
| `[0x401EC1C4,0x401EC448)` (`0x1EC1C4–0x1EC448`; `0x91CFEE4–0x91D0168`) | image/path mode gate + raw image writer | 3 (`0x401EC5A8`, `0x401EC5F4`, `0x401EC98C`) | flow CONFIRMED; medium PROVISIONAL |
| `[0x401EC5F4,0x401EC674)` (`0x1EC5F4–0x1EC674`; `0x91D0314–0x91D0394`) | RX chunk + storage write | 1 (`0x401EADF0`) | flow CONFIRMED |
| `[0x401EC5A8,0x401EC5F4)` (`0x1EC5A8–0x1EC5F4`; `0x91D02C8–0x91D0314`) | magic-or-path open | 1 (`0x401EADF0`) | flow CONFIRMED |
| `[0x401C0A88,0x401C0DF8)` (`0x1C0A88–0x1C0DF8`; `0x91A47A8–0x91A4B18`) | `0xEDxx` upload/download completion → file writer | 1 (`0x401C0E8C`) | PROVISIONAL |
| `[0x401317E4,0x40131890)` (`0x1317E4–0x131890`; `0x9115504–0x91155B0`) | open/write/close buffer to VFS file | 90 (generic utility; USB is one caller) | flow CONFIRMED |
| `[0x405802A0,0x405811D3)` ∪ `[0x40581388,0x40582BDB)` (`0x5802A0–0x582BDB`; `0x9563FC0–0x95668FB`) | PTP packet engine | 0 direct; registered type 4 | PROVISIONAL |
| `[0x4057EEA0,0x4057FA20)` (`0x57EEA0–0x57FA20`; `0x9562BC0–0x9563740`) | PTP property/opcode handler | 1 (`0x405802A0`) | PROVISIONAL |
| `[0x40619024,0x40619194)` (`0x619024–0x619194`; `0x95FCD44–0x95FCEB4`) | PTPIP message → IPC buffer copy | 2 (`0x4061931C`, `0x40619440`) | PROVISIONAL |

## 4. Claim table

`f`/`orig` ranges are `[start,end)`. Instruction words are little-endian u32 at the cited VA; the checker recomputes every target.

| ID | Claim | Grade | Evidence (VA, f, orig, word) |
|---|---|---|---|
| **T040-1** | The reset window is A32-LE and the decode toolchain reproduces confirmed structure; Thumb/BE fail structurally. | **CONFIRMED** | `[0x40000000,0x40000020)`; words above; `t040_evidence.py` 4 arch checks; `t040_trace.py dis 0x40000EC0 0x40000F10` |
| **T040-2** | `FUN_40056798` copies USB endpoint bytes into a **caller-supplied RAM buffer**: FIFO byte loop (`ldrb`/`strb`), or DMA programmed with the translated buffer address and `len-1`. | **CONFIRMED** (primitive) | `0x400568A0` f`0x568A0` orig`0x903A5C0` `0xE5D31208` `ldrb r1,[r3,#0x208]`; `0x400568A4` `0xE7C61002` `strb r1,[r6,r2]`; `0x400568EC` `0xEBFF4FB2` `BL 0x4002A7BC`; `0x400568F8` `0xE5840394` `str r0,[r4,#0x394]`; `0x400568FC` `0xE5841398` `str r1,[r4,#0x398]`; `0x400569B4` `0xEBFEB001` `BL 0x400029C0`. Function body `[0x40056798,0x40056AA8)` f`[0x56798,0x56AA8)` orig`[0x903A4B8,0x903A7C8)` |
| **T040-3** | The RX buffer address is translated by clearing bit 30 after a bounds/alignment check; the returned value is used as the DMA address. This is consistent with a linear `0x40000000`-based alias to low physical addresses, but does not establish the MMU/DRAM map. | **CONFIRMED** for the arithmetic; **PROVISIONAL** for the mapping implication | `FUN_4002A7BC` body `[0x4002A7BC, …)`: returns `param_1 & 0xFFFF_FFFF_BFFF_FFFF`, requires `param_1 ≥ 0x40000000`, 64-byte alignment, and `param_1+len` inside a computed limit; call site `0x400568EC`. Example: `0x40056800 → 0x00056800` |
| **T040-4** | Endpoint RX dispatch chooses between two **static** routines by endpoint index 2/3; the call target is a literal-pool code address, not data. | **CONFIRMED** | `0x401E0FC4` f`0x1E0FC4` orig`0x91C4CE4` `0xE59F3020`; `0x401E0FC8` `0xE12FFF33` `blx r3`; pool `0x401E0FEC` = `0x40056798`; pool `0x401E0FE8` = `0x40056AC0`. Body `[0x401E0F98,0x401E0FE8)` orig`[0x91C4CB8,0x91C4D08)` |
| **T040-5** | `FUN_401EC5F4` performs **RX into the same buffer and then a storage write of that buffer**. A mode gate first calls `FUN_401EC1C4(1,buf,len)`: if a disk-image session is open, that routine performs the raw device write; if it returns 0 (no image session), the same buffer is written to the VFS fd. | **CONFIRMED** (data flow and gate) | `0x401EC630` f`0x1EC630` orig`0x91D0350` `0xE59F3048` (pool `0x401EC680` = `0x40056798`); `0x401EC638` `0xE12FFF33`; `0x401EC648` `0xEBFFEEDD` `BL 0x401EC1C4`; `0x401EC660` `0xE59F301C` (pool `0x401EC684` = `0x40010330`); `0x401EC664` `0xE12FFF33`. Args: `r0=fd` (r6), `r1=buf` (r5), `r2=len` (r4). Body `[0x401EC5F4,0x401EC674)` orig`[0x91D0314,0x91D0394)` |
| **T040-6** | `0x40010330` is the VFS **write** wrapper and `0x4001019C`/`0x40010294` are open/close, reached from the USB file writer via tail branches. | **CONFIRMED** (wrappers per confirmed item 21) | `0x4013F4F4` `0xEAFB4328` tail→`0x4001019C`; `0x40140934` `0xEAFB3E7D` tail→`0x40010330`; `0x4013F63C` `0xEBFB4314` `BL 0x40010294`. Wrapper bodies `[0x4013F4AC,0x4013F4FC)`, `[0x401408E8,0x40140940)`, `[0x4013F604,0x4013F640)` |
| **T040-7** | Vendor request `0x76` implements a **disk-image download to VFS device `A:` or `B:`**: compares the host string against `060916:build<sign>a?` / `b?`, builds `A:\`/`B:\`, looks up the device, then streams 512-byte sectors to a raw write routine. | **CONFIRMED** (strings, compares, calls, logs); **PROVISIONAL** (device identity, persistence medium) | `0x401EC20C` `0xE59F1204` + `0x401EC214` `0xE12FFF34` vs magic A `0x40B1820B`; `0x401EC234` `0xE12FFF34` vs magic B `0x40B18220`; `0x401EC21C` `0x03A03041` (`'A'`), `0x401EC240` `0xE3A03042` (`'B'`); `0x401EC258` `0xE3A0303A` (`':'`), `0x401EC260` `0xE3A0305C` (`'\\'`); `0x401EC274` `0xE59F31AC` (pool `0x401EC428` = `0x40011478` `vfsDevIdGetByName`); `0x401EC27C` `0xE12FFF33`; `0x401EC338` `0xE59FC0FC` (pool `0x401EC43C` = `0x40035DDC`); `0x401EC33C` `0xE12FFF3C` with `(devid, offset, sectors, buf)`. Log strings `Download Disk Image:%s(0x%x)` @`0x40B1824B`, `%cIMG wr 0x%x` @`0x40B18269`, `Trim image %d KB` @`0x40B18278`. Body `[0x401EC1C4,0x401EC448)` orig`[0x91CFEE4,0x91D0168)` |
| **T040-8** | The `0x76` handler streams host chunks through the same RX+write primitive: case `0x84` loads the open handle from `0x40FD1004`, calls `FUN_401EC5F4`, which RXes into the request buffer and writes it. | **CONFIRMED** (call flow) | `0x401EB0A0` `0xE59F8134` (pool `0x401EB1DC` = `0x401EC5F4`); `0x401EB0C4` `0xE12FFF38` `blx r8`; `r0=[0x40FD1004]`, `r1=r5` (payload), `r2=chunk ≤0x80000`. Body `[0x401EADF0,0x401EB19C)` orig`[0x91CEB10,0x91CEEBC)` |
| **T040-9** | Host-supplied path open (subcommand `0x78`) first calls the **magic-or-path classifier** `FUN_401EC1C4(0,path,len)`. If the string matches an image magic, it opens the `A:`/`B:` image session and returns 1; otherwise it returns 0 and the caller performs `open(path, 4)` through `0x4001019C`. | **CONFIRMED** (call/return flow); magic branch is T040-7 | `0x401EC5C4` `0xEBFFFEFE` `BL 0x401EC1C4`; `0x401EC5CC` `0x1A000004` `bne` (success → return 1); `0x401EC5D4` `0xE3A01004` `mov r1,#4`; `0x401EC5D8` `0xE59F3010` (pool `0x401EC5F0` = `0x4001019C`); `0x401EC5DC` `0xE12FFF33`. Body `[0x401EC5A8,0x401EC5F4)` |
| **T040-10** | The vendor-request dispatcher `[0x401E1280,0x401E2000)` calls the `0x76` handler and is itself registered into the `usb_target` handler table via `FUN_401BA258`. Ghidra did **not** create a function entry for this body; it was decoded per-word with Capstone. | **PROVISIONAL** (boundary/role); calls CONFIRMED | `0x401E18D4` `0xE59FC7AC` (pool `0x401E2088` = `0x401EADF0`); `0x401E18D8` `0xE12FFF3C`; entry `0x401E1280` `0xE92D4FF0`, exit `0x401E1FFC` `0xE8BD8FF0`; registration `0x401E2108` `0xE59F2028` (pool `0x401E2138` = `0x401E1280`), `0x401E212C` `0xE12FFF3C` with `ip` = pool `0x401E2140` = `0x401BA258`; `FUN_401BA258` stores `param_2/3/4…` into a table based at `DAT_401ba290` |
| **T040-11** | The PTP packet engine is registered as handler `type 4` and processes header/parameter fields into response buffers; its path does not call `halusbBulkDataRx` directly. | **CONFIRMED** (registration/literal; absence scope below) | `0x405B9330` `0xE59F20A4`; pool `0x405B93DC` = `0x405802A0`; `0x405B9338` `0xE3A03004` `str r3,[r4,#4]`; `0x405B933C` `0xE5842008` `str r2,[r4,#8]`. Engine bodies `[0x405802A0,0x405811D3)` ∪ `[0x40581388,0x40582BDB)`. Property handler `[0x4057EEA0,0x4057FA20)`; e.g. `0x4057F880` `0xE59F01F8` (pool `0x4057FA80` = `IS_LAUNCH_AP_FW_UPDATE` format string) |
| **T040-12** | In the inspected USB/vendor/PTP handler functions, **no indirect call target is derived from received packet bytes**. All `(*pcVar)` targets are literal-pool code addresses or fixed globals. | **CONFIRMED for the named functions** | Decompiler scan of `FUN_40056798`, `FUN_4018EF18`, `FUN_401C0A88`, `FUN_401EADF0`, `FUN_401EC5F4`, `FUN_4057EEA0`, `FUN_405802A0`: zero `(*param_N)(...)` / `(*(code *)…)` through a data pointer. `FUN_4018EF18` sites resolve to code (`0x401BD2C8`, `0x401BD2EC`, `0x401BD2D8`, `0x401BD314`); `FUN_401EADF0` to `0x401ECAE0` / `0x401EC688` / `0x401EC5F4` / `0x401ECDBC`. REA `resolve_native_call_targets` agrees on sampled sites |
| **T040-13** | The PTP service functions contain **no direct `BL` to `halusbBulkDataRx`**, and the card-update orchestrator `FUN_405EF18C` is not called from the PTP service ranges. | **CONFIRMED (bounded negative)** | `t040_evidence.py`: 0 hits in `[0x40500000,0x40630000)` for `BL 0x40056798`; 0 hits for `BL 0x405EF18C` from `[0x4057EEA0,0x40582BDB)` ∪ `[0x4061898C,0x40619194)`. Two whole-window hits at `0x405F03E4`/`0x405F0434` are inside `FUN_405EFDDC` (card-update orchestrator), not USB code |
| **T040-14** | No execution-oriented preparation (I-cache invalidate, `VBAR`/`SCTLR`/`TTBR` change, core/ABI switch) is associated with received USB buffers. The only preparation observed is data-coherency (DMA address translation + a range cache-maintenance call). | **UNKNOWN** (absence not established); the observed data-coherency step is CONFIRMED | `BL 0x4002A7BC` and `BL 0x400029C0` at `0x400568EC/0x400569B4`. `FUN_400029C0` dispatches to RAM-patched helpers at `0x400028EC`/`0x40002914`; exact cache op not resolved |
| **T040-15** | Whether the disk-image written by T040-7 is ever executed, or only stored, is outside this slice. | **UNKNOWN** | Boot ROM / bootloader / partition table are not in `[0x8FE3D20,0x9E1C120)`. The A:/B: device identity (firmware partition vs FAT resource volume) is also UNKNOWN |

## 5. Link-by-link execution-chain ledger

Question: externally supplied bytes → (a) RAM destination → (b) preparation → (c) control transfer into those bytes, without a required persistent change.

| Link | Result | Evidence / gap |
|---|---|---|
| **E1. Ingress** external USB bytes → RAM buffer | **DIRECT** | T040-2: FIFO `ldrb`/`strb` loop or DMA to the caller buffer; base `0x10005000` (`0x40056AB0` = `0x10005000`) |
| **E2. Destination and length** | **DATA FLOW** | Destination is a function argument. In `FUN_401EC5F4`, `r0/r1` = caller buffer/len; in `FUN_401C0A88`, payload pointer = packet-relative and destination = `u32[0x40FC80C0 + idx*4 + 0x108]`, length `u32[…+8]` (T040 table row 7 path); in `0x76` case `0x84`, buffer = host data stage, chunk ≤ `0x80000` |
| **E3. Preparation for execution** (cache/MMU/core/ABI) | **UNKNOWN / not satisfied** | Only `VA→DMA` translation (`0x4002A7BC`) and a range cache-maintenance call (`0x400029C0`) are applied, consistent with making DMA-written data visible to the CPU. No I-cache invalidate, no `VBAR`/`SCTLR`/`TTBR` write, no core/ABI transition tied to the buffer (T040-14) |
| **E4. Control transfer into those same bytes** | **UNKNOWN — no site found** | T040-12/T040-13. In the traced vendor chain the control transfer is to a *device write* (`0x40035DDC`) or a VFS write (`0x40010330`), with the payload in a data register. The `[obj+0x60]` device method at `0x401EC2AC` is an unresolved runtime target, but it receives `(op=4, size)`, **not** the payload bytes |
| **E5. Persistence effect** | **DIRECT write for the named payload classes; medium UNKNOWN** | Vendor `0x76` → `A:`/`B:` disk-image write (T040-7); vendor frame/`0xEDxx` → VFS file write (T040-5/6). `A:`/`B:` are VFS device names (`vfsDevIdGetByName`); the container's FAT volumes are named `A:\RO_RES`/`B:\USER_RES` (confirmed item 9), making the two FAT volumes a plausible but **unproven** identity |

**End-to-end verdict: INCONCLUSIVE for RAM execution.** The chain is established through E2; E3/E4 are not established. For the **named vendor-`0x76` disk-image payload class**, the designed terminal action is a storage-device write, so the *volatile-only* variant of that class is **FAIL (scoped contradiction)**: that path necessarily changes a VFS device before any (non-existent) handoff. No execution-from-supplied-bytes or RAM-only claim is made.

## 6. Scoped negative results and blind spots

**N1 — no buffer-derived indirect transfer in the inspected handler functions.** Functions: `FUN_40056798`, `FUN_4018EF18`, `FUN_401C0A88`, `FUN_401EADF0`, `FUN_401EC5F4`, `FUN_4057EEA0`, `FUN_405802A0`. Method: decompiler text scan for call-through-parameter patterns + per-word Capstone audit + REA call-target resolution on sampled computed sites. Blind spots: callees outside these bodies; runtime-initialized handler tables (e.g. `FUN_401BA15C` indexes `DAT_401b9f44`/`DAT_401ba248` slots written by `FUN_401BA258` and others); memory corruption; other cores.

**N2 — no direct `BL` from the PTP service ranges to `halusbBulkDataRx`.** Scope: `[0x40500000,0x40630000)`, mask-verified `BL` words. Blind spots: indirect calls, literal-loaded `BLX`, other transports/cores. This does not show PTP is USB- or Wi-Fi-only; it shows the HAL primitive is not called directly from that window.

**N3 — no direct `BL` from the PTP service functions to the card-update orchestrator `0x405EF18C`.** Scope as above; the two whole-window hits belong to `FUN_405EFDDC` (card-update). Blind spots: flag/queue-driven indirect triggering; PTP may set state polled elsewhere.

**N4 — xref decoder control.** `LDR`-literal scan finds exactly 5 references to `usb_dev_app.c` (`0x40B13803`), matching Ghidra's 5; a non-referenced string yields 0. BL target arithmetic is checked against known reset-path targets (`0x40001180`, `0x4000147C`). All checks run in `t040_evidence.py` (93/93, exit 0).

**N5 — Ghidra coverage gap.** The vendor-request dispatcher `[0x401E1280,0x401E2000)` has **no Ghidra FunctionManager entry** (its callers/targets are therefore absent from `procedure_callers` and string xrefs in that body may be incomplete). It decodes cleanly from its `push {r4-r11,lr}` to `pop {r4-r11,pc}` and is cited only from Capstone/word evidence. This is a tool limitation, not a code-validity claim.

**N6 — string evidence is DETECTED only.** File-name strings (`vndr/usb_vndr_0x76.c`, etc.) are used for search and naming hints; no function's role rests on a string alone.

## 7. Proposed changes to shared findings (text only — lead applies)

1. Proposed new **CONFIRMED** entry: **USB device bulk RX primitive writes external bytes to a caller-supplied RAM buffer** (`FUN_40056798` = `halusbBulkDataRx` trace string; FIFO loop + DMA, `0x10005000` register base). This is a genuine ingress primitive but not an execution route.
2. Proposed new **CONFIRMED** entry (with scope limits): **USB vendor request `0x76` implements an `A:`/`B:` disk-image download** with magic strings `060916:build<sign>a?`/`b?`, `vfsDevIdGetByName`, and a raw write call `0x40035DDC`; the terminal action is a storage write, not a branch into the payload. Device identity/persistence medium remain open.
3. Extend confirmed item 13's load-address discussion: the HAL DMA translation clears bit 30 (e.g. `0x40056800 → 0x00056800`) after a bounds/alignment check. This is **corroborative** only; it does not establish the physical DRAM map.
4. Record the PTP engine's handler registration (`0x405802A0` installed with type 4 at `0x405B9338/0x405B933C`) and that its transport is not proven USB-specific.
5. Record the Ghidra non-modeled dispatcher `[0x401E1280,0x401E2000)` so future xref work does not treat its interior as unreferenced data.

## 8. Single best next experiment

**Trace the four remaining `halusbBulkDataRx` call sites and their buffer consumers, with a taint rule: flag any `BX/BLX` whose target register is loaded from the receive buffer.** Sites: `0x401C0980`, `0x401C10B4`, `0x401DF9E0`, `0x401E1C10` (inside the unmodeled dispatcher). Stop at the first buffer-derived branch target; if none, state the result as a bounded negative for the USB device stack (blind spots: indirect callbacks, other cores). This directly resolves the only missing link (E4) for the USB-specific route and requires no new extraction or hardware.

Secondary (if E4 stays negative): trace the standard PTP `SendObject` data-phase from `FUN_405802A0` to its terminal consumer; if it also ends in VFS/NAND, the USB service family is storage-oriented and the volatile route reduces to the updater/bootloader problem.

## 9. Reproduction

All scripts are read-only, deterministic, and were run successfully:

| Command | Exit | Purpose |
|---|---|---|
| `python3 scripts/disassembly/t040_discover.py` | 0 | string census + literal-pointer seeds |
| `python3 scripts/disassembly/t040_trace.py dis/fn/xref/refs …` | 0 | instruction/pool/xref dumps |
| `python3 scripts/disassembly/t040_findbl.py <target> <lo> <hi>` | 0 | mask-verified direct-`BL` census |
| `python3 scripts/disassembly/t040_indirect.py <lo> <hi> --ctx N` | 0 | per-word indirect-branch context audit |
| `python3 scripts/disassembly/t040_evidence.py` | 0 | **93/93 machine checks** of every consequential word/target/range and the scoped negatives |

REA session: opened `raw-binary`, `architecture=arm`, `entry_point=0x40000000`, base `0x40000000`; upstream Ghidra profile digest `110a282fd367f8a438843a1c2da247081cb2c534baf5a4386d5899de1c88a842` (language `ARM:LE:32:v7`); closed after analysis (no database saved, no shared state).
