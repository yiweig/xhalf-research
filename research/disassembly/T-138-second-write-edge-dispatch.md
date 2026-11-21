# T-138 — Is the `0x1C6D71` gate settable through a *reachable* dispatch of `0x52E30`?

**Task:** T-138 (disassembly-analyst). Question supplied by the research lead: is the byte gate
`0x1C6D71` — which enables the `0x50A78` → `SaveFile` write of request data to the fixed
literal `"/media/diskc/DCIM/test.txt"` — ever settable through a *reachable dispatch* of the
table-registered function `0x52E30`? Sub-questions (a) key/table slot, (b) reachability from
the T-137 network seeds, (c) provenance of the setter's `[fp,#-0x14]` argument, (d) the composed
host → dispatch → gate → `0x50A78` → `SaveFile` chain.

**Status: PASS-refute (scoped).** The gate is *settable* — `0x52E30` is live, keyed as `"json"` in a
21-entry `{char *name; fn}` table at `0x14FA30`, and its case `0x100` writes the second parsed hex
field into `0x1C6D71`. But that dispatch is **not reachable from any network-handler seed in
`AbilityWiFi`**: it is fed exclusively by two dual-OS IPC receive callbacks (`Linux WiFiMonitor IPC
channel` via DualosIpc, and the `groupA` LnxIpc tunnel). Both callbacks are registered at startup
from `main`, have zero in-image callers, and their addresses are materialised nowhere except in the
registration data. The host → dispatch link is therefore **UNKNOWN/absent at the Linux-image level**;
the residual is a cross-image (ThreadX) data-flow question that is out of scope (T-056 STOP).

Consequently the F60 "PROVISIONAL second edge" should **not** be upgraded. At the `AbilityWiFi`
layer it becomes a scoped negative: the gate is a debug-dump flag settable only by an RTOS-issued
command line, not by an HTTP/JSON request field. Two mechanical corrections to T-137's N-1 are
included (§1.1 key pairing, §6.3 reader address).

No APP/UPD bytes were opened. No device, USB, network or emulation interaction. The extracted
rootfs lives only in the approved task temp directory and is not committed. No Linear/Notion writes;
nothing promoted.

---

## 0. Provenance and reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT` (untouched) |
| SquashFS slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` |
| Slice range / size | `[0x86C3D20, 0x8FD2820)` — 9,497,344 B |
| Slice SHA-256 | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` (**recomputed**) |
| Extracted rootfs | `/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/abilitywifi-t138/rootfs` |
| `AbilityWiFi` | `usr/sbin/AbilityWiFi` — **1,718,936 B** |
| `AbilityWiFi` SHA-256 | `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` (**recomputed**) |
| ELF identity | ELF32 LSB, `ET_EXEC` (2), `EM_ARM` (40), EABI5, interpreter `/lib/ld-uClibc.so.0`, stripped |
| Address model | first `PT_LOAD` vaddr `0x10000` @ file offset 0 ⇒ `.text`/`.rodata` **file offset = VA − 0x10000**; `.data` diff `0x20000`; `0x1C6D71` is `.bss` (no file backing) |
| `.text` | `[0x163C8, 0x14B344)` |
| `.rodata` | `[0x14B358, 0x19C6BF)` |

Unpack (approved input only):

```sh
unsquashfs -no-xattrs -no-progress \
  -d /private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/abilitywifi-t138/rootfs \
  firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin
```

Tools: `unsquashfs 4.7.5`; Python 3.14.6; Capstone 5.0.7 used **for disassembly display only**.
Every assertion in `scripts/disassembly/t138_dispatch.py` is made on raw little-endian words with
the script's own A32 bit-field decoders (BL, B, MOVW/MOVT, LDR-literal, LDR/STR/LDRB/STRB,
BLX(reg)); Capstone is not imported by the script. REA not used (Ghidra provider unconfigured; not
needed for this bounded question).

```sh
python3 scripts/disassembly/t138_dispatch.py    # 68 checks, exit 0
```

The script fails closed on the slice SHA-256, the extracted binary SHA-256 and its size, and
accepts `T138_ROOTFS=<dir>` only as a path override (hash still enforced).

---

## 1. (a) The table slot and its key — **T138-C1 PASS**

### 1.1 Layout

`0x14FA30` is the base of a **21-entry array of 8-byte `{char *name; void (*fn)(char *) }`
records**, terminated by a NULL name at `0x14FAD8`; the sentinel's second word is `0x21C30`
(the unknown-command printer). Full table, read at the true VAs (`.rodata` file offsets =
VA − 0x10000):

| Slot VA | Name (`.rodata`) | Fn |
|---|---|---|
| `0x14FA30` | `wl` `0x14F994` | `0x1F108` |
| `0x14FA38` | `linux` `0x14F998` | `0x1F0BC` |
| `0x14FA40` | `cmd` `0x14F9A0` | `0x1F0BC` |
| `0x14FA48` | `init` `0x14F9A4` | `0x1E4AC` |
| `0x14FA50` | `info` `0x14F9AC` | `0x1D02C` |
| `0x14FA58` | `wfd` `0x14F9B4` | `0x1D6B8` |
| `0x14FA60` | `dbg` `0x14F9B8` | `0x1CF6C` |
| `0x14FA68` | `emi` `0x14F9BC` | `0x1CDA4` |
| `0x14FA70` | `linuxipctest` `0x14F9C0` | `0x708CC` |
| `0x14FA78` | `test` `0x14F9D0` | `0x1C86C` |
| `0x14FA80` | `service` `0x14F9D8` | `0x3CDE8` |
| `0x14FA88` | `usbeth` `0x14F9E0` | `0x1F338` |
| **`0x14FA90`** | **`json` `0x14F9E8`** | **`0x52E30`** |
| `0x14FA98` | `btinit` `0x14F9F0` | `0x20244` |
| `0x14FAA0` | `bthci` `0x14F9F8` | `0x1FCB8` |
| `0x14FAA8` | `btlb` `0x14FA00` | `0x1F908` |
| `0x14FAB0` | `bttp` `0x14FA08` | `0x1FA38` |
| `0x14FAB8` | `btemi` `0x14FA10` | `0x2142C` |
| `0x14FAC0` | `btdbg` `0x14FA18` | `0x21738` |
| `0x14FAC8` | `btremote` `0x14FA20` | `0x217FC` |
| `0x14FAD0` | `ver` `0x14FA2C` | `0x21C00` |
| `0x14FAD8` | `NULL` | `0x21C30` (sentinel) |

Ranges (end-exclusive): table `[0x14FA30, 0x14FAE0)` = file `[0x13FA30, 0x13FAE0)`;
the `0x52E30` slot is `[0x14FA90, 0x14FA98)` = file `[0x13FA90, 0x13FA98)`; the key string is
`[0x14F9E8, 0x14F9ED)` = file `[0x13F9E8, 0x13F9ED)`.

**The key is `"json"`, not `"btinit"`.** The `0x52E30` word is at `0x14FA94`, i.e. the *fn* half of
the record whose *name* half is at `0x14FA90`. Reading the pair as `(fn, str)` (name at `+4`) would
mislabel `0x52E30` as `"btinit"` — that reading is contradicted by the dispatcher code (§1.2,
control `CTL.6`/`C1.7`).

Confidence: **CONFIRMED** (raw words + code use). Alternative considered: a `(fn, str)` table with
the dispatcher taking a name from `+4`; refuted because the comparator consumes the word at `+0`
(`ldr r2,[r3,r2,lsl #3]` @ `0x21CD0`, `strcmp` @ `0x21CE0`) and the call target comes from `+4`
(`add r3,r3,#4` @ `0x21D2C`, `blx r3` @ `0x21D38`).

### 1.2 Dispatch mechanism — runtime linear scan, not JSON handler lookup

`0x21C5C` (`[0x21C5C, 0x21D78)`, file `[0x11C5C, 0x11D78)`), log tag `WiFiMonitor_Main`
(`0x14F978` = `"[WiFiMonitor_Main] [%s]\n"`), on the command-line string in `r0`:

| VA | Raw word | Meaning |
|---|---|---|
| `0x21C5C` | `0xE92D4800` | `push {fp, lr}` |
| `0x21C6C`–`0x21CA8` | — | zero 16-byte token buffer at `fp-0x20`; `i = 0` |
| `0x21CB0/0x21CB4` | `0xE30F1AE0` / `0xE3401014` | `r1 = 0x14FAE0` = `"%15s"` |
| `0x21CBC` | `0xEBFFD170` | `BL 0x16284` = `sscanf(line, "%15s", tokenbuf)` (PLT) |
| `0x21CC4/0x21CC8` | `0xE30F3A30` / `0xE3403014` | `r3 = 0x14FA30` (table base) |
| `0x21CD0` | `0xE7932182` | `ldr r2,[r3, i, lsl #3]` → **name** at slot+0 |
| `0x21CE0` | `0xEBFFD1B2` | `BL 0x163B0` = `strcmp(name, token)` |
| `0x21CEC` | `0x1A000013` | `bne 0x21D40` (next entry, `i++` @ `0x21D44`) |
| `0x21CF8` | `0xEBFFD167` | on match: `BL 0x1629C` = `strlen(token)` |
| `0x21D0C` | `0xE0823003` | `arg = line + strlen(token) + 1` (remainder) |
| `0x21D20` | `0xE3A02004` | `r2 = 4` |
| `0x21D2C/0x21D30` | `0xE0833002` / `0xE5933000` | `fn = slot+4` → **fn** at slot+4 |
| `0x21D38` | `0xE12FFF33` | `blx r3` → `fn(remainder)` |
| `0x21D4C`–`0x21D60` | — | loop while `table[i].name != NULL` |
| `0x21D68` | `0xEBFFFFB0` | no match: `BL 0x21C30` (prints `WiFiMonitor_Main [line]`) |

So a command line `json 100 1` parses token `json`, matches slot `0x14FA90`, and calls
`0x52E30("100 1")`.

Only three `.text` sites materialise the table base (`0x21CC4`, `0x21D14`, `0x21D4C`); only one
data word anywhere in the image equals `0x52E30` (`0x14FA94`). The table has **zero** data
pointers to itself. The key set and the unknown-command logging indicate a CLI/debug command table
(`wl`, `linux`, `cmd`, `init`, `info`, `wfd`,
`dbg`, `emi`, `linuxipctest`, `test`, `service`, `usbeth`, `json`, `bt*`, `ver`), separate
from the HTTP JSON dispatcher at `0x48A20` / handler object `0x1BB748` (§6).

**T138-C2 PASS** (`C2.1`–`C2.9`).

---

## 2. (c) Provenance of the setter argument — **T138-C3 PASS**

`0x52E30` (`[0x52E30, 0x53228)`, file `[0x42E30, 0x43228)`), log tag
`WiFiMonitor_HTTPJSONProcess` (`0x1598D8`), starts by parsing its single argument string:

| VA | Raw word | Meaning |
|---|---|---|
| `0x52E70` | `0xE51B0038` | `r0 = [fp,#-0x38]` (the command-line remainder) |
| `0x52E74/0x52E78` | `0xE3081E80` / `0xE3401015` | `r1 = 0x158E80` = `"%x %x %x %x"` |
| `0x52E58/0x52E5C/0x52E60/0x52E64` | — | `r2=&[fp,#-0x10]`, `r3=&[fp,#-0x14]`, `[sp]=&[fp,#-0x18]`, `[sp+4]=&[fp,#-0x1c]` |
| `0x52E7C` | `0xEBFF0D00` | `BL 0x16284` = `sscanf(arg, "%x %x %x %x", &mode, &value, &v2, &v3)` |
| `0x158E8C` | — | log string `"Input user_mode:0x%x user_value:0x%x user_value2:0x%x user_value3:0x%x\n\n"` corroborates the four fields |
| `0x52E40/0x52E44` | `0xE3A03000` / `0xE50B3014` | `[fp,#-0x14] = 0` **before** sscanf (failure ⇒ 0) |
| `0x52EE0/0x52EE4` | `0xE3530C01` / `0x0A000096` | `cmp mode,#0x100; beq 0x53144` (case `0x100`) |
| `0x53144/0x53148` | `0xE3063D71` / `0xE340301C` | `r3 = 0x1C6D71` (for the log line) |
| `0x5314C` | `0xE5D33000` | `ldrb r3,[r3]` (old value) |
| `0x5317C` | `0xE51B3014` | `ldr r3,[fp,#-0x14]` (**the value**) |
| `0x53180` | `0xE6EF2073` | `uxtb r2,r3` |
| `0x53184/0x53188` | `0xE3063D71` / `0xE340301C` | `r3 = 0x1C6D71` |
| `0x5318C` | `0xE5C32000` | `strb r2,[r3]` — **the only writer** |
| `0x52F50`–`0x53064` | — | log `"Switch debug flag to %d\n"` (`0x158FC0`) plus value |

`0x5318C` decodes as `STRB r2,[r3]` (P=1, U=1, B=1, W=0, L=0, Rn=3, Rd=2, imm=0). The only store
to `[fp,#-0x14]` anywhere in `[0x52E30, 0x53228)` is the zero-init at `0x52E44`; the value reaching
the `strb` is therefore the second `%x` field of the command string, zero-extended to a byte.

Whole-image address-materialisation scan for `0x1C6D71` (`movw/movt` pairs and LDR-literal pool
words): exactly three sites — `0x50CAC`/`0x50CB0` (read, consumer), `0x53144`/`0x53148` (read, log),
`0x53184`/`0x53188` (write). No `.rodata`/`.data`/`.data.rel.ro`/`.got` word equals `0x1C6D71`, and
no LDR-literal pool holds it. The enclosing `.bss` neighbours are materialised separately
(`0x1C6D70`, `0x1C6D78`, `0x1C6D7C`, `0x1C6D80`, `0x1C6D88`, `0x1C6D9C`) and none is used as a
base to reach `0x1C6D71` by offset; `0x1C6D70` is touched only with byte loads/stores
(`0x51210`, `0x51250`, `0x51264` (`strb`), `0x512AC`).

**Answer to (c):** the byte is neither an HTTP request field nor internal state — it is the second
hex token of a **text command line** handed to `0x52E30` by the dispatcher (`DATA FLOW` from the
command string). The command string itself comes from an IPC message (§3).

**T138-C3 PASS** (`C3.1`–`C3.7`).

---

## 3. (b) How that dispatch is actually fed — **T138-C5 PASS**, input peer is the RTOS

### 3.1 `main` starts both IPC endpoints

`0x1640C` is the uClibc `_start` argument load: `ldr r0,[pc,#0xC]` → pool word at `0x16420` =
**`0x16538`**, then `b 0x16200` (`__uClibc_main`). So `0x16538` is `main`. It runs, in order,
the WiFi subsystem init and (at the end) the tunnel init:

| VA | Raw | Meaning |
|---|---|---|
| `0x16554/0x16558` | `0xE30B0358` / `0xE3400014` | `r0 = 0x14B358` (a `/dev` or log path) |
| `0x165E0` | `0xEB011C20` | `BL 0x5D668` — monitor-channel init |
| `0x165E4`…`0x16708` | — | EMI channel, PTP-IP IPC init (`0x713D0`), etc. |
| `0x1670C` | `0xEB0169AB` | `BL 0x70DC0` — LnxIpc `groupA` tunnel init |

### 3.2 Route A — DualosIpc `Linux WiFiMonitor IPC channel` → `0x5D480` → dispatcher

| VA | Raw | Meaning |
|---|---|---|
| `0x5D668` | `0xE92D4800` | monitor-channel init (`0x5D6AC` → `0x5E6A0`) |
| `0x5D68C/0x5D690` | `0xE30D3480` / `0xE3403005` | `r3 = 0x5D480`, stored at `[fp,#-8]` = config+0xC |
| `0x5D6A4/0x5D6A8` | `0xE30F2660` / `0xE3402015` | `r2 = 0x15F660` = `"Linux WiFiMonitor IPC channel"` |
| `0x5D6AC` | `0xEB0003FB` | `BL 0x5E6A0(type=1, id=5, name, &config)` |
| `0x5E7E8/0x5E7EC` | `0xE592200C` / `0xE5832028` | channel record `+0x28` ← `config+0xC` = **`0x5D480`** |
| `0x5E810/0x5E814` | `0xE30E31EC` / `0xE3403005` | generic receive cb `0x5E1EC` registered with `DualosIpc_ChannelInit` (`0x15B94`) @ `0x5E844` |
| `0x5E26C` | `0xE593C028` | `ldr ip,[record,#0x28]` |
| `0x5E270`–`0x5E27C` | `0xE51B0014`… | `r0..r3 = (msg, len, …)` from the IPC receive arguments |
| `0x5E280` | `0xE12FFF3C` | `blx ip` → **`0x5D480(msg, …)`** |
| `0x5D4A4/0x5D4A8` | `0xE30A0474` / `0xE340001C` | `0x5D480`: `snprintf(0x1CA474, 0x80, "%s", msg)` |
| `0x5D4E0` | `0xEBFF11DD` | `BL 0x21C5C` — dispatch the raw IPC string |

`0x5E1EC` is `IPCService_RecieveCallback` (`0x15FD24`); the per-channel user callback at
record `+0x28` is invoked by that generic receive path with the received buffer. `0x5D480` has
**zero direct-BL callers**; its address appears in exactly one `.text` location (`0x5D68C`) and in
no data word.

### 3.3 Route B — LnxIpc `groupA` tunnel → `0x70C7C` → `0x70B88` → `0x70B14` → dispatcher

| VA | Raw | Meaning |
|---|---|---|
| `0x70DC0` | `0xE92D4800` | tunnel init |
| `0x70E08/0x70E0C` | `0xE3A01064` / `0xE3A02032` | args `0x64`, `0x32` |
| `0x70E10/0x70E14` | `0xE3003C7C` / `0xE3403007` | `r3 = 0x70C7C` |
| `0x70E18` | `0xEBFE9501` | `BL 0x16224` = `LnxIpc_TunnelInit(0x164F0C, 0x64, 0x32, 0x70C7C)`; `0x164F0C` = `"groupA"` |
| `0x70DB4` | `0xEBFFFF73` | `0x70C7C` → `BL 0x70B88` |
| `0x70BB0/0x70BB4` | `0xE30E3484` / `0xE340301B` | `0x70B88` scans table `0x1BE484`, stride 8 |
| `0x70BD0` | `0xEBFE95F6` | `strcmp(entry.name, msg_name)` |
| `0x70C24` | `0xE12FFF3C` | `blx ip` → the matched handler |
| `0x1BE484` / `0x1BE488` | `0x00164EDC` / `0x00070B14` | single entry `{"net", 0x70B14}`; terminator `0` @ `0x1BE48C` |
| `0x70B38` | `0xEBFFFFC3` | `0x70B14`: `BL 0x70A4C(fmt, va_args)` |
| `0x70A70`–`0x70AD0` | — | `snprintf(0x1CD468, 0x80, fmt, va)` → command line |
| `0x70B44` | `0xEBFEC444` | `BL 0x21C5C` — dispatch the composed string |

`0x70C7C` (`[0x70C7C, 0x70DC0)`) is registered only at `0x70E10`; `0x70B14` is materialised only as
the `0x1BE488` table word. Neither has direct-BL callers.

### 3.4 There is no in-image sender that could feed either route from the network

* The `Linux WiFiMonitor IPC channel` handle global (`0x1CD44C`) is referenced only at `0x70528`
  (send), `0x7060C`, `0x70618` (error check). The only sender function `0x7050C` is called only by
  `0x70660`, which is called only by `0x708CC` — the **`linuxipctest`** table command
  (slot `0x14FA70`), i.e. it is itself behind the `0x21C5C` dispatcher.
* The `groupA` tunnel handle (`0x1CD4EC`) is referenced only at `0x70E20` (store from
  `LnxIpc_TunnelInit`) and `0x70E40` (`LnxIpc_TunnelDeinit`). There is **no** send on this tunnel
  in the image; it is receive-only.
* The channel names/types indicate an RTOS peer (DualosIpc = dual-OS channel; the sibling
  LnxIpc tunnel is used for ThreadX↔Linux messaging, e.g. `NetworkLinux_IPC_PTPTunnelToThreadX`
  referenced from `0x710D0`'s function at `0x7112C`). The RTOS bytes are out of scope
  (T-056 STOP).

**T138-C5 PASS** (`C5.1`–`C5.13`).

---

## 4. (b) Network reachability of the dispatch — **T138-C4 PASS (scoped negative)**

Method: (i) an address-materialisation census (all MOVW/MOVT pairs, all LDR-literal pool words, all
words in `.rodata`/`.data.rel.ro`/`.data`/`.got`) for each chain address; (ii) backward BL
closure; (iii) forward BFS over direct `BL`/`BLX(imm)` edges, with function starts from BL targets
and `push {...,lr}` prologues (5,171 starts, 15,259 edges — heuristic; false prologues possible).

Results:

| Test | Result |
|---|---|
| `0x21C5C` BL call sites | exactly `0x5D4E0` (in `0x5D480`) and `0x70B44` (in `0x70B14`) — nothing else |
| Backward BL closure of `0x21C5C` | `{0x21C5C, 0x5D480, 0x70B14}` — no further callers |
| `0x5D480` materialisations | only `0x5D68C` (channel config), no data word; zero BL callers |
| `0x70B14` materialisations | only data word `0x1BE488` (the `net` table); zero BL callers |
| `0x70C7C` materialisations | only `0x70E10` (tunnel init); zero BL callers |
| Forward BFS from the T-137 seeds `{0x72218,0x729DC,0x73C64,0x740C8,0x50A78,0x52138,0x519D4,0x5C0D0}` | 89 functions; **does not contain** `0x21C5C`, `0x52E30`, `0x5D480`, `0x70B14`, `0x70C7C` |
| Positive control on that BFS | reaches `0x50A78`, `0x2EDB0`, `0x59958` (and `0x2E7D4`, `0x5BA38`, `0x5BBE0`), i.e. the write-side chains |
| Forward BFS from a broader HTTP/PTP-IP entry set (`0x5B664`, `0x384D4`, `0x48A20`, `0x73E04`, `0x85D78`, `0x854F0`, `0x84DC0`, `0x84AFC` + seeds) | 124 functions; still **no** dispatcher |

The negative is strongest at the *materialisation* level, which does not depend on function
boundaries: the two dispatcher callers are reachable only as IPC callbacks, and nothing in the
image holds their addresses outside the callback registrations. The BFS corroborates but is
reported with its heuristic-boundary caveat.

**Scoped negative:** *within `AbilityWiFi`'s `.text`, no path from the validated network-handler
seeds (nor from the broader HTTP/PTP-IP entry set) reaches the `0x21C5C` dispatcher by any direct
`BL`/`BLX(imm)` edge; the only static entries to it are the two dual-OS IPC receive callbacks.*

**T138-C4 PASS (as the refutation).** The claim "the dispatch is reachable from the validated
network-handler seeds" is **FAIL** on this evidence.

---

## 5. (d) The composed chain — **T138-C7**

| Link | Grade | Evidence |
|---|---|---|
| host HTTP/JSON request → network handler | **DIRECT** (runtime enablement UNKNOWN) | T-136/T-137 L1; re-used, not re-derived |
| network handler → `0x50A78` | **DIRECT** | `BL 0x50A78` @ `0x51A80` inside `0x519D4`; `0x1BB758` = `0x519D4` in the JSON handler object `0x1BB748` |
| **`0x50A78` / network layer → dispatcher `0x21C5C`** | **UNKNOWN — no static edge; refuted as an in-image path** | §4 |
| **host request text → IPC command line** | **UNKNOWN — cross-image (ThreadX), out of scope (T-056 STOP)** | §3 |
| IPC command line → dispatcher `0x21C5C` | **DIRECT** | `blx`/`BL` sites `0x5D4E0`, `0x70B44`; registration chain §3 |
| dispatcher → `0x52E30` (key `"json"`) | **DIRECT** | §1.2: strcmp over the `0x14FA30` table, `blx r3` @ `0x21D38` |
| `0x52E30` → `0x1C6D71 = value` | **DIRECT** | §2: case `0x100`, `strb` @ `0x5318C` |
| `0x1C6D71 == 1` → `0x50A78` → `SaveFile` write | **DIRECT (conditional on the gate)** | §6: `ldrb` @ `0x50CB4`, `bne` @ `0x50CBC`, `BL 0x59958` @ `0x50CD8` |
| `SaveFile` → fixed AMPFS-root path | **DIRECT** | path literal `0x1585A0` = `"/media/diskc/DCIM/test.txt"` @ `0x50CCC/0x50CD0`; SaveFile opens `"ab+"`/`"wb+"`, `fwrite` |
| request data `+0xA8` → `SaveFile` | **DATA FLOW (host influence not re-derived here)** | `r1 = *(request+0xA8)` @ `0x50CC0`, set at `0x50C0C/0x50C10`; see §6.2 caveat |

**The composed chain does not hold at code level**, because the host → dispatcher link is missing.
The chain from an *IPC command line* onward does hold.

---

## 6. The write-side consumer — **T138-C6 PASS**, with two corrections

### 6.1 Re-verified shape

`0x50A78` (`[0x50A78, 0x50D80)`, file `[0x40A78, 0x40D80)`), log tag
`HceAbility_JSONChunkedSendObject` (`0x15967C`):

* `0x50AD4/0x50AD8`: `movw r3,#0x2D84; ldr r3,[r2,r3]` → `[fp,#-8]` = request custom-data object;
  NULL ⇒ error `"ERROR!! no customized data"` (`0x158500`).
* `0x50BE0`–`0x50C10`: if `[obj+0x80] == 0`, copy `byte[obj+0xB8]`, `word[obj+0xB4]` and
  **`word[obj+0xA8]`** to `[fp,#-0x18]`, `[fp,#-0x1C]`, `[fp,#-0xC4]` respectively.
* `0x50C24`: `BL 0x2EDB0` — the `/media/diskb` / `/media/diskc/DCIM` path mapper (T-136 §6).
* `0x50CAC/0x50CB0`: `movw/movt r3,#0x1C6D71`; **`0x50CB4` `ldrb r3,[r3]`**;
  `0x50CB8` `cmp r3,#1`; `0x50CBC` `bne 0x50CDC` (skip the dump).
* `0x50CC0`: `r1 = [fp,#-0xC4]` (the `obj+0xA8` pointer); `0x50CCC/0x50CD0`:
  `r0 = 0x1585A0` = `"/media/diskc/DCIM/test.txt"`; `0x50CD8`: `BL 0x59958`.
* `0x50CDC` onward: still stores `[fp,#-0xC4]` and the mapper length to the caller's out-pointers,
  i.e. the gate only controls the **extra file dump**.

`SaveFile` `0x59958` (`[0x59958, 0x59A30)`): `0x59984` `fopen(path,"ab+")` (`0x15C270`),
else `0x599A8` `fopen(path,"wb+")` (`0x15C274`), `0x599E4` `fwrite`, `0x59A1C` `fclose`,
`0x59A24` `fsync`.

### 6.2 Adjacent nuance (observation only, not needed for the verdict)

`[fp,#-0xC4]` is assigned only inside the `[obj+0x80] == 0` branch (`0x50BE0`), and `[fp,#-0xC4]`
lies **below** the function's `memset(fp-0xBC, 0, 0xA8)` region, so on the other branch it is
uninitialised stack. Any second-edge claim that uses the `+0xA8` pointer should carry a field
`+0x80 == 0` precondition. This is a lead for a future bounded check, not a conclusion here.

### 6.3 Correction to T-137 N-1 (mechanical)

T-137 (and the task prompt) place the gate reader at `0x50CAC`. The bytes are:

```
0x50CAC  E3063D71  movw r3,#0x6D71
0x50CB0  E340301C  movt r3,#0x1C
0x50CB4  E5D33000  ldrb r3,[r3]      <-- the reader
0x50CB8  E3530001  cmp  r3,#1
0x50CBC  1A000006  bne  0x50CDC
```

The semantic claim (read `0x1C6D71`, require `1`) is correct; only the instruction address was
off by two words. `0x50CAC` is the `movw` that materialises the address.

**T138-C6 PASS** (`C6.1`–`C6.9`), with §6.3 as a correction and §6.2 as a caveat. `C6.8` fixes the whole-image census: `0x1C6D71` is materialised at exactly three `.text` sites (`0x50CAC` read, `0x53144` read, `0x53184` write), in no LDR-literal pool and in no data word; `C6.9` fixes the `groupA` tunnel handle to init/deinit only.

---

## 7. Scoped negatives and blind spots

**Negatives (scope stated):**

1. *No static network → `0x21C5C` path in `AbilityWiFi`.* Inspected: whole `.text` BL/BLX(imm)
   graph, all MOVW/MOVT immediates, all LDR-literal pool words, all words in
   `.rodata`/`.data.rel.ro`/`.data`/`.got`. Pattern: reachability of `0x21C5C`, `0x52E30`,
   `0x5D480`, `0x70B14`, `0x70C7C` from the T-137 seeds and a broader HTTP/PTP-IP entry set.
   Blind spots: register-indirect `blx` targets other than the two resolved here; function
   boundaries (heuristic — 5,171 starts includes false prologues); runtime-computed addresses
   (none materialise these symbols, but a computed target built from a table index is not
   exhaustively ruled out); the IPC library's own thread/entry code (in `libwlssut.so`, not
   decoded); other boot stages.
2. *No in-image sender can drive either IPC route from network data.* Monitor channel: only
   `0x7050C`, reachable only through the `linuxipctest` command (`0x708CC`), itself behind the
   dispatcher. `groupA` tunnel: no sender at all (handle only used for init/deinit). Blind spot:
   the DualosIpc/LnxIpc libraries could expose send paths not visible as `DualosIpc_ChannelSend`
   PLT calls; only the AbilityWiFi-side callers were enumerated.
3. *`0x1C6D71` has exactly one writer.* Whole-image immediate census over
   `[0x1C6C00, 0x1C6F00)` plus literal-pool scan; the only store is `strb` @ `0x5318C`. Blind
   spot: a bulk `memset`/`memcpy` with a base computed far from the immediate range is not
   excluded by construction, but no such base materialisation exists in the neighbourhood and
   a bulk zeroing could not set the value to `1` in any case.
4. *The `"json"` key is unique.* Only `0x14F9E8` holds the exact C string `json`; only
   `0x14FA94` holds `0x52E30`.

**Blind spots carried forward:** the RTOS (ThreadX) producer of the DualosIpc `Linux WiFiMonitor
IPC channel` and the LnxIpc `groupA` tunnel messages is not inspected (T-056 STOP). Whether a host
HTTP/JSON/PTP request can cause the RTOS to emit a `"json 100 1"` command line is therefore
**UNKNOWN**, not refuted. Service runtime enablement (WiFi up, pairing, port-80 reachability) is
unchanged from T-136/T-137.

---

## 8. Verdict

* **T138-C1 PASS** — table base `0x14FA30`, key `"json"` @ `0x14F9E8`, fn `0x52E30` @ `0x14FA94`
  (slot `[0x14FA90,0x14FA98)`), terminator `0x14FAD8`.
* **T138-C2 PASS** — runtime linear scan `sscanf("%15s")` + `strcmp` + `blx` remainder-argument
  dispatch (`0x21C5C`); not a JSON handler lookup.
* **T138-C3 PASS** — the gate value is the second `%x` token of the command line
  (`sscanf("%x %x %x %x")`), written by `strb` @ `0x5318C`.
* **T138-C4 PASS (scoped negative)** — the dispatch is **not** reachable from the validated
  network-handler seeds or the broader HTTP/PTP-IP entry set. Its only static entries are two
  dual-OS IPC receive callbacks.
* **T138-C5 PASS** — both IPC routes are reproduced instruction-by-instruction and are initialised
  from `main` at startup; no in-image network-driven sender exists.
* **T138-C6 PASS** — the write-side consumer chain is as described, with the reader at `0x50CB4`
  (correction to `0x50CAC`).
* **T138-C7 → the composed chain fails at host → dispatch.** Grade `F60`'s second edge as a
  **scoped negative at the `AbilityWiFi` layer**: the gate is a debug-dump flag settable only by an
  RTOS-issued command line; the residual host → RTOS link is **UNKNOWN** and cross-image.

**Proposed canonical change for the lead (not performed here):** in `Finding F60` (XHF-260),
replace the "PROVISIONAL second edge" with: *"scoped negative — the `/media/diskc/DCIM/test.txt`
dump is gated by `0x1C6D71`, whose only writer is the `"json"` WiFiMonitor CLI command over
DualosIpc/LnxIpc; no network → dispatch edge exists in `AbilityWiFi`; the RTOS producer is an open
cross-image question."* Retain T-137's N-1 as the record of how the site was found, with the §6.3
address correction.

---

## 9. Single best next experiment

**Two-stage, in order:**

1. **Independent validation of this refutation** (validator task, no new inputs): re-derive the
   `{name,fn}` pairing, the `0x21C5C` scan, the two callback registrations and the reachability
   negative from the raw words. This is cheap and decisive; it retires the PROVISIONAL.
2. **Only if the lead wants to preserve the second edge:** a narrowly scoped, owner-approved
   exception to the T-056 STOP to search the **ThreadX/APP slice** for the producer of the
   DualosIpc `"Linux WiFiMonitor IPC channel"` (type 1, id 5) and the LnxIpc `"groupA"` tunnel
   messages — specifically, whether any host-request handler can emit a text command beginning
   `"json "`. Bounded question, read-only, no execution. Without that, the second edge stays
   `UNKNOWN` forever by construction.

---

## 10. Artifacts

* `scripts/disassembly/t138_dispatch.py` — 68 deterministic checks (C0–C7 + controls), fail-closed
  on the slice and `AbilityWiFi` hashes/sizes. Exit 0 reproduces every PASS above.
* `research/disassembly/T-138-second-write-edge-dispatch.md` — this report.
* Rootfs stays in `/private/var/folders/.../T/opencode/abilitywifi-t138/rootfs` (outside the repo,
  never committed); no firmware bytes are committed.
* Nothing else written; no Linear/Notion writes; no promotion.
