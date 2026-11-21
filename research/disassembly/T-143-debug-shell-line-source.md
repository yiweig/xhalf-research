# T-143 — ThreadX debug-shell line source: console UART0 vs. host-facing EUC `FWD_CMD`

**Task:** T-143 (`disassembly-analyst`), under the owner-approved **fourth narrow T-056
exception (2026-11-21, covering T-143 and T-144)**. Scope is exactly the dispatcher/line-source
question below; the T-056 STOP otherwise stands. No UPD bytes were opened, no device/USB/network/
emulation interaction, no new extraction, no Linear/Notion writes, nothing promoted. T-144's
files were not read or modified.

**Status:** investigative, **pending independent validation**.

**Question.** Where does the ThreadX command dispatcher at `0x4067880C` (registered through the
global at `0x412C702C`) read its command lines from — a local console, USB, an internal harness,
or IPC — and is the `wifi json 100 1` operator path **operator-only** or **externally settable
from host data**?

---

## 0. Bottom line

1. **The dispatcher has exactly one static invocation site:** `0x40296810`, inside the
   background-command executor `FUN_40295948` (`customization/command.c`). It loads
   `[0x412C702C]` and `blx`es it (**T143-C1**).
2. That executor is reached from the console parser `FUN_401EFACC` through its **default
   handler** `appBkCmd` (`0x40296A60`); the default is enabled by the word at
   `[0x40FD1210+0x2AC]`, whose only static writer is `0x401EFC74`, reached as the tail of
   `FUN_40295888` from the `Cmd` task body `0x401EFC38` (**T143-C2**).
3. **Line source A — local console, UART0:** the `"DEAD>"` shell task `0x401EFB48` installs
   `0x40296BB8` as the console getc override; that function polls **status `0x10000911` bit 1**
   and reads **RX data `0x1000091C`** directly. The line reader `0x401EF994` fills
   `[0x40FD1210+0x210]` and hands it to `FUN_401EFACC` (**T143-C4/C5**, DIRECT).
4. **Line source B — host-facing EUC request:** EUC handler `0x40645900` (registered as EUC
   post-out id 1; in the `0x40645xxx` EUC block whose neighbouring functions reference
   `Hce/openpv/app_uvc_req_share.c`; registration reached from the **USBUVC** module) executes the string at `pSR+4` through the **same** `FUN_401EFACC` for
   service No `0x20` (`EUC_SERVNO_FWD_CMD`) and `0xFF` (**T143-C6/C7**, DIRECT to the
   dispatcher; PROVISIONAL to the PC transport).
5. **Precondition G:** `cmdTaskInit` — and therefore both the console task and the default
   handler — is created only if the boot-mode byte at `0x40E38074` is non-zero at `sysAppInit`
   (`0x40003600`); the byte is written early at `0x400039BC` from bit 0 of `0x4001D0DC`. The
   gate's runtime value and meaning are outside this slice (**T143-C3**, UNKNOWN).

### Answer to the decisive question

* **Operator-only: FAIL.** The console is demonstrably *not* the only line source; an in-image
  host-request subsystem (USBUVC/EUC) forwards an arbitrary string to the same dispatcher.
* **Externally settable: PASS (static) / PROVISIONAL end-to-end.** The ThreadX-side path from a
  PC-request service number to `wifi json 100 1` exists instruction-by-instruction. Two links
  remain UNKNOWN: the Linux-side `PcProc` producer of the shared EUC request, and the
  boot-mode precondition G. The second edge is **not** retired as operator-only, but it is not
  yet demonstrated to be host-drivable on a retail unit either.

---

## 1. Provenance, reproduction, address model

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (context) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = container `[0x8FE3D20, 0x9E1C120)` |
| APP size / SHA-256 | **14,910,464 B** (`0xE38400`) / `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed**, matches the charter) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed**) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice verification, `branch_target`, `_ldr_literal_fields`); Capstone 5.0.7 for **interactive** disassembly only (no assertion depends on it); REA not used (Ghidra provider unconfigured) |
| Reproduction | `python3 scripts/disassembly/t143_shell_line_source.py` → **137 PASS, 0 FAIL, exit 0** (~2 s, two runs byte-identical) |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL-strong**; physical load address
UNKNOWN). Every range is **end-exclusive**. The console context `0x40FD1210`, the dispatcher
global `0x412C702C` and the EUC handler tables `0x40FC84C0` lie **beyond the extracted slice**
(`> 0x40E38400`); only their addresses and the image-local code that touches them are used.
The `"[start,end)"` ranges below are image-local VAs under this model.

**Decoder controls (`T143-C0.4` in the script, not prose).** `0xE1A00000` is rejected as a
branch; `BL 0x40296A18→0x40295948`, `B 0x40296B9C→0x40295948` and
`LDR 0x40296810→0x402969F8` are reproduced with the raw word/`xhalf` decoders used for every
assertion below; the word at each cited address is asserted exactly (e.g. `0xE59F31E0`,
`0xE1A00006`, `0xE12FFF33`).

---

## 2. The dispatcher and its one static caller

`0x4067880C` (`[0x4067880C, 0x40679210)`, Ghidra body split) does
`strcmp(argv[0], table[i].name)` over a 136-entry (`0x88`) table whose record base is
`0x40E17AC0` (name at `+4`), and `blx`es `[record+0xC]`. The `wifi` record is entry 115:
name `0x40CE5600` `"wifi"`, help `0x40CE5605` `"Deb_WiFiTest"`, handler `0x4067D380`
(validated in T-141/T-142 and re-asserted here, T143-C7).

**Static reference census (whole 14,910,464 B):**

* No aligned `B`/`BL`/`BLX(imm)` targets `0x4067880C`.
* Exactly two literal-pool words equal `0x412C702C`: the **writer** at `0x4067D3DC` and one
  **reader** at `0x40296810`. No `MOVW/MOVT` pair forms either address.
* The writer helper `0x4067D3D8` (`[0x4067D3D8, 0x4067D3E8)`) does `ldr r2,=0x4067880C;
  ldr r3,=0x412C702C; str r2,[r3]`; it is called from `0x4001CDC8` and `0x40158DB8`, but its
  effect is the same constant either way.

The reader block (**T143-C1**):

| VA | Word | Meaning |
|---|---|---|
| `0x40296794` | `1A00001D` | `bne 0x40296810` — the executor's "not `customize`/`pwrw`" path |
| `0x40296810` | `E59F31E0` | `ldr r3,[pc,#0x1e0]` → pool `0x402969F8` = `0x412C702C` |
| `0x40296814` | `E1A00006` | `mov r0,r6` (argc) |
| `0x40296818` | `E5933000` | `ldr r3,[r3]` (the dispatcher pointer) |
| `0x4029681C` | `E1A01004` | `mov r1,r4` (argv) |
| `0x40296820` | `E28D20B8` | `add r2,sp,#0xB8` (the converted-integer array) |
| `0x40296824` | `E12FFF33` | `blx r3` |

`FUN_40295948` is the "customize" executor: it compares `argv[0]` against `"pwrw"`
(`0x40B310A9`) and `"customize"` (`0x40B310C1`) and forwards every other command verbatim
(**T143-C2**). Its own callers are the `bk cmd` task entry `0x402969FC` (`BL` at `0x40296A18`)
and the synchronous submitter `appBkCmd` (`B` at `0x40296B9C`).

**Link grades so far:** `0x40295948 → 0x40296810 → [0x412C702C] → 0x4067880C` is
**INDIRECT-RESOLVED** (one literal reader, one writer, pointer value constant).

---

## 3. How a line reaches the executor: `FUN_401EFACC` and `appBkCmd`

`FUN_401EFACC` (`[0x401EFACC, 0x401EFB14)`) takes a NUL-terminated line string in `r0`,
tokenises it with `FUN_401EF388` (quotes, whitespace, a 24-token cap — `"cmd argc too many"`,
`"tailing >%c< expected"`), and calls `FUN_401EFA00(argc, argv, list, default)`
(**T143-C2**):

| VA | Word | Meaning |
|---|---|---|
| `0x401EFAF4` | `E592C2AC` | `ldr ip,[r2,#0x2AC]` — reads the enable word from `0x40FD1210` |
| `0x401EFAF0` | `E59F3020` | `ldr r3,[pc,#0x20]` → `0x40296A60` (the default handler) |
| `0x401EFAFC` | `E35C0000` | `cmp ip,#0` — the zero test on the enable word |
| `0x401EFB00` | `E5922004` | `ldr r2,[r2,#4]` — the console command list head |
| `0x401EFB04` | `03A03000` | `moveq r3,#0` — default becomes NULL if the enable word is 0 |
| `0x401EFB08` | `EBFFFFBC` | `bl 0x401EFA00` |

`FUN_401EFA00` walks a linked list (`{name, fn, help, next}`) and, on no match, calls the
default handler with the original `(argc, argv)`; if the default is NULL it prints
`"available sub command(s):"`. So **`appBkCmd` is only reachable when `[0x40FD1210+0x2AC] != 0`**.

**Who sets the enable word.** The only static writer is `0x401EFC74`
(`str r0,[r3,#0x2AC]`, `E58302AC`) inside `0x401EFC70`. The only caller of `0x401EFC70` is the
three-instruction tail of `FUN_40295888` (`0x402958F0` `mov r0,#1`; `0x402958F4`
`pop {r3,lr}`; `0x402958F8` `b 0x401EFC70`). `FUN_40295888` is called at `0x401EFC44` from the
`Cmd` task body `0x401EFC38` — immediately before that body enters the console loop. No other
branch, literal word or `MOVW/MOVT` pair reaches `0x401EFC70`/`0x402958F0` (**T143-C2**,
DIRECT; one scoped blind spot: a computed/register target).

`appBkCmd` (`0x40296A60`, **T143-C2**) copies the argv strings, strips a trailing `&`
(0x26) and either queues a command block for the `bk cmd` task `0x402969FC`
(`0x40296B5C`–`0x40296B6C`, descriptor triple written by `0x40001D9C` to `0x40E37C00`) or
tail-branches to the executor at `0x40296B9C`. Either way the same `FUN_40295948` runs.

---

## 4. Line source A — the `"DEAD>"` console on UART0 (operator lane)

### 4.1 The shell task installs a direct UART getc

`0x401EFB48` (`[0x401EFB48, 0x401EFB80)`) is the console task entry (**T143-C4**):

| VA | Word | Meaning |
|---|---|---|
| `0x401EFB4C` | `E59F002C` | `ldr r0,[pc,#0x2C]` → `0x40296BB8` |
| `0x401EFB50` | `EBF87AB2` | `bl 0x4000E620` — swap `[0x40E490A4+0x80]` with `0x40296BB8` |
| `0x401EFB54` | `E59F3028` | `ldr r3,[pc,#0x28]` → `0x40FD1210` (console ctx) |
| `0x401EFB5C/60` | `E5C32290` / `E5C32291` | `strb 0,[ctx+0x290]`, `strb 0,[ctx+0x291]` |
| `0x401EFB64/68` | `E59F101C` / `E59F301C` | `r1 = 0x40D7ABA8` (shell descriptor), `r3 = 0x40B18810` (`"DEAD>"`) |
| `0x401EFB6C/70` | `E1C320D0` / `E1C120F8` | `ldrd r2,r3,[r3]` / `strd r2,r3,[r1,#8]` — copies `"DEAD>\0\0\0"` over the `"cmd>"` prompt buffer at `0x40D7ABB0` |
| `0x401EFB74` | `EB029C1A` | `bl 0x40296BE4` — drain UART RX before prompting |
| `0x401EFB78/7C` | `EBFFFFE7` / `EAFFFFFD` | `bl 0x401EFB1C`; loop |

`0x4000E620` (`[0x4000E620, 0x4000E634)`) is
`ldr r3,=0x40E490A4; ldr r2,[r3,#0x80]; str r0,[r3,#0x80]; mov r0,r2; bx lr` — it installs the
override in the **per-channel UART record** `0x40E490A4` (0x24 bytes per channel, the struct
used by the generic driver at `0x4000E55C`).

### 4.2 The installed getc is the raw UART0 register, not a queue

`0x40296BB8` (`[0x40296BB8, 0x40296BE4)`, **T143-C5**) is:

```
40296BB8  mov  r2,#0x10000000
40296BBC  ldrb r3,[r2,#0x911]      ; status
40296BC0  and  r3,r3,#2            ; RX-ready bit 1
40296BC8  cmp  r3,#0
40296BCC  beq  0x40296BBC          ; spin until a byte is ready
40296BD0  mov  r3,#0x10000000
40296BD4  ldrb r0,[r3,#0x91C]      ; RX data
40296BD8  cmp  r0,#0xD             ; CR -> LF
40296BDC  moveq r0,#0xA
40296BE0  bx   lr
```

The drain helper `0x40296BE4` polls the same status/data pair until empty. Register block
`0x100009xx` is the console UART identified by T-087 (channel 0, configured by
`uartInit(0, 0x1C200, 0, 0)` from `sysAppInit`; the register-level identity, not the physical
pads/baud, is what this slice proves). The generic hook record `0x40E4B3B4` is a separate
indirection: `0x4002A650` reads `[0x40E4B3B4+4]` and, if set, calls it; `uartInit` installs
`0x4000E5C8` there (queued getc `0x4000E55C`) **only for channel 0** (`cmp r4,#0` /
`bne` at `0x4000E418`/`0x4000E41C`). The `"DEAD>"` shell overrides the per-channel getc with
the direct register reader above, so **the operator lane is UART0 register-level I/O**.

### 4.3 The line reader and buffer

`0x401EF994` (**T143-C5**): `bl 0x4002A650` (getc) → `bl 0x401EF4D8` (line editor: append,
backspace `0x08/0x7F`, tab, history) → on LF, if `[ctx+0x291] == 0` returns `ctx+0x2A8`,
else clears `+0x290/+0x291` and returns `ctx+0x210` (`add r0,r0,#0x210`, `E2800E21`).
The editor addresses the line buffer at `ctx+0x210` (e.g. `add r5,r3,#0x210` at `0x401EF540`,
`E2835E21`). `0x401EFB1C` passes that pointer to `FUN_401EFACC`
(`BL` at `0x401EFB20`/`0x401EFB2C`). So the **console buffer → parser → dispatcher** chain is
DIRECT.

**Console lane grades:** UART0 RX → `0x40296BB8` **DIRECT**; install `0x401EFB50` **DIRECT**;
`0x4002A650` override load **DIRECT**; buffer fill **DIRECT**; parser/dispatcher **DIRECT**.

---

## 5. Line source B — the EUC `FromPcProc` `FWD_CMD` lane (host-facing)

### 5.1 The handler executes an arbitrary string

`0x40645900` (`[0x40645900, 0x40645988)`, EUC block of `Hce/openpv/app_uvc_req_share.c`
— the `__FILE__` literal is referenced by the neighbouring functions `0x40645630` and
`0x406456B8`; **T143-C6**)
takes a request pointer `pSR` and switches on `pSR[1]` (the EUC service number):

| No | Behaviour |
|---|---|
| `0x13` | logs `EUC_SERVNO_SET_SENRMODELIST` |
| `0x14` | logs `EUC_SERVNO_SWITCH_SENRMODE` |
| **`0x20`** | logs `EUC_SERVNO_FWD_CMD `%s``, then `add r0,r4,#4` (`E2840004`) and `bl 0x401EFACC` |
| **`0xFF`** | logs `FromPcProc_Rca>>> pSR->No=0x%X`, then `mov r0,r4` (with `r4 = pSR+4`) and `bl 0x401EFACC` |
| other | logs `EUC_SERVNO_TRIG_SNAP` |

The string handed to the shell parser is **`pSR+4`**, and the call at `0x40645970` targets
`0x401EFACC` — the *same* parse/dispatch entry as the console, and therefore the same
`appBkCmd → executor → 0x40296810 → [0x412C702C]` route.

### 5.2 Registration and dispatch inside ThreadX

* The handler is registered as EUC post-out id 1: `0x4061B0C0` `mov r1,#1`;
  `0x4061B0C4` `ldr r2,=0x4061B004`; `0x4061B0C8` `movw r0,#0x501`; `0x4061B0CC`
  `bl 0x4038DDB0`. The `0x501` case at `0x4038DECC`–`0x4038DED4` reaches `0x4038E1A4`,
  which loads `r0 = byte`, `r1 = [r3+4]` and calls `0x401C16B8`. That stores the pointer at
  `[0x40FC84C0 + 0x3FC + 4*id]` — the **post-out table**, id 1 → `0x40FC88C0`.
* The EUC dispatcher `0x401C16CC` loads the same table base and, for direction 1, calls
  `table[0x100+id]` (`ldrne ip,[r1,#0x3FC]`, `blx ip`). A post-out call site is `0x401E1EB0`
  (`ldr ip,=0x401C16CC; mov r0,#1; blx`), and the command/data pointers are the same
  `(r0=argc-like, r1=cmd, r2=data, r3=len)` register set the handler reads.
* The dispatch is entered from the EUC request-processing code (`0x401BC540` etc.), which
  parses a UVC/EUC request (strings in the module: `Hce/openpv/app_uvc_req_share.c`,
  `EUC ToPcProc_Share`, `EUC FromPcProc_Share`, `UvcReq_ToPcProc_Rca`).
* The registration function `0x4061B0BC` is reached from `0x405E67B8`, which is called from
  `0x405E2E28` inside the **USBUVC** module function `0x405E2A44`
  (strings `A:\RO_RES\USBUVC.BIN`, `Disconnect UVC..Start MSDC..`,
  `***S*** HCEDebugMsg = ...`). That function is invoked from a USB request handler at
  `0x404024A4`.

**What is and is not demonstrated:** the ThreadX-side table registration, dispatch, handler
selection and string execution are DIRECT. The step "a *host* USB/UVC request becomes this
`pSR` with `pSR[1] == 0x20`" is NOT in this image — it lives in the Linux-side `PcProc` code
that owns the shared request (`app_uvc_req_share.c`'s peer). The names (`FromPcProc`,
`ToPcProc`, `USBUVC`) and the service numbers (trigger-snap, switch sensor mode) are strong
context, not proof.

**EUC lane grades:** table → `0x401C16CC` **DIRECT**; dispatcher → `0x4061B004` **DIRECT**;
`0x4061B004` → `0x40645900` **DIRECT**; `0x40645900` → `pSR+4 → FUN_401EFACC` **DIRECT**;
`0x401EFACC → appBkCmd → executor → [0x412C702C]` **DIRECT / INDIRECT-RESOLVED**;
host/USB → `PcProc` → shared request **UNKNOWN**.

---

## 6. Line sources C/D and the remaining surface

* `FUN_401EFD50` (`[0x401EFD50, 0x401EFD74)`) is a public **"execute this command line"** API:
  it copies the caller's string into a 0x84-byte stack buffer (copy helper `0x40008D10`) and
  calls `FUN_401EFACC`. It has **41 direct call sites** in the slice, including the Deb
  `"linux"` handler `0x4061802C` (which builds a *canned* `"wifi init 1 %31s %d open 0 0"`
  at `0x406184A4` and calls `do_cmd` at `0x40618388`). The full provenance of every call site
  was not traced (outside this task's 5–8-function budget); any caller that passes host data
  would be a third external surface (**T143-C10: existence PASS, sources UNKNOWN**).
* `0x4031A820` builds fixed command strings with `snprintf` and calls `FUN_401EFACC`
  (e.g. at `0x4031A9B4/A9C8/A9E4/AA24`); the formats are static — an internal test/harness
  lane, not a host lane (**T143-C10, PROVISIONAL**).

---

## 7. Precondition G — the `Cmd` task and the default handler are boot-gated

`sysAppInit` (`0x40003498`) initialises the console UART unconditionally (`uartInit(0,0x1C200,
0,0)` at `0x400034D0`) and logs `"sysAppInit: %x"` with the byte at `0x40E38074`
(`0x400034B0`–`0x400034BC`). Later in the same function (**T143-C3**):

| VA | Word | Meaning |
|---|---|---|
| `0x400035FC` | `E59F3148` | `ldr r3,[pc,#0x148]` → pool `0x4000374C` = `0x40E38074` |
| `0x40003600` | `E5D34000` | `ldrb r4,[r3]` |
| `0x40003604` | `E3540000` | `cmp r4,#0` |
| `0x40003608` | `0A000003` | `beq 0x4000361C` — skip the shell entirely |
| `0x4000360C` | `EB07B19F` | `bl 0x401EFC90` — `cmdTaskInit` |

The byte is written early by the boot reconfiguration routine `0x400037E8` (entered from
`0x40001034` via `b`): `0x400039B4` `and r0,r0,#1`; `0x400039BC` `strb r0,[r3]` with
`r3 = 0x40E38074`. `r0` comes from `0x4001D0DC`, which reads a stored boot-parameter block
(via `0x40041CA4`/`0x4001D880`) and returns 0 or 1 from a set of bit tests (bit 24,
`[0x40E4AE50+0x14] & 3`, `[0x40E4AE50+0x15] & 8`, `[0x1000517A] & 1`,
`0x100003A3` bit 0). The image byte at `0x40E38074` is `0x09` (non-zero), but the early
writer is expected to overwrite it before `sysAppInit`; the ordering is **PROVISIONAL**
(the boot flow around `0x40001034`/`0x400037E8` was not fully traced).

**Consequence.** If the byte is 0 at `0x40003600`, `cmdTaskInit` does not run; `0x40295888`
never executes; `[0x40FD1210+0x2AC]` stays 0; `FUN_401EFACC` dispatches unknown commands to
the help printer, and **neither** the console `wifi` command **nor** the EUC `FWD_CMD` string
reaches `0x4067880C`. A second `cmdTaskInit` call at `0x400F8758` (resume path) is
unconditional and may restore the subsystem after a resume. What sets the boot bit on a retail
X half is a **runtime** fact and is not decided by this slice.

---

## 8. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T143-C0** | Provenance: slice size/hash, index hash, `VA = 0x40000000+off`, decoder controls | **PASS** |
| **T143-C1** | The only static invocation of `0x4067880C` is `0x40296810` reading `[0x412C702C]`; no direct branch, no second reader | **PASS** (scoped) |
| **T143-C2** | `FUN_401EFACC` defaults to `appBkCmd` (`0x40296A60`) iff `[0x40FD1210+0x2AC] != 0`; the only writer is `0x401EFC74` via `FUN_40295888`'s tail, called from the `Cmd` task body `0x401EFC38` | **PASS** (DIRECT; computed-target blind spot) |
| **T143-C3** | `cmdTaskInit` is conditional on the boot byte `0x40E38074` at `sysAppInit`; written at `0x400039BC` from `0x4001D0DC` bit 0 | **PASS** (conditionality); value/ordering **UNKNOWN** |
| **T143-C4** | The `"DEAD>"` console task `0x401EFB48` installs `0x40296BB8` as the per-channel getc and drains UART RX | **PASS** |
| **T143-C5** | `0x40296BB8` reads UART0 status `0x10000911` bit 1 and data `0x1000091C`; line reader `0x401EF994` fills `ctx+0x210` and passes it to `FUN_401EFACC` | **PASS** |
| **T143-C6** | EUC handler `0x40645900` executes `pSR+4` through `FUN_401EFACC` for No `0x20`/`0xFF` | **PASS** (DIRECT) |
| **T143-C7** | The handler is registered as EUC post-out id 1 (`0x501/1 → 0x401C16B8 → 0x40FC88C0`), dispatched by `0x401C16CC`, registration called from the USBUVC module | **PASS** (ThreadX side) |
| **T143-C8** | The `wifi json 100 1` path is **operator-only** | **FAIL** (a second, host-facing line source exists) |
| **T143-C9** | The path is **externally settable from host data** | **PASS-static / PROVISIONAL** (L1/L2 + gate UNKNOWN) |
| **T143-C10** | `FUN_401EFD50` (`do_cmd`) is a public command-line execution API with 41 static callers; `0x4031A820` injects canned commands | **PASS** (existence); caller provenance **UNKNOWN** |
| **T143-C11** | The console and EUC lanes converge on the same dispatcher and the same `wifi` table entry 115 | **PASS** |

---

## 9. Scoped negatives, alternatives, blind spots

**Negatives (with scope):**

1. *No direct control transfer to `0x4067880C`.* Searched every aligned 4-byte word in the
   slice for `B`/`BL`/`BLX(imm)` (all conditions, target recomputed) and for `MOVW/MOVT`
   pairs. The only static reference to the dispatcher is the writer's pool `0x4067D3E8`.
   Blind spots: computed targets (`add pc`, register `blx`), runtime-registered pointers,
   other images.
2. *One reader of `0x412C702C`.* Every aligned literal-pool word and every `MOVW/MOVT` pair
   was searched; only `0x40296810` (read) and `0x4067D3DC` (write) occur.
3. *One writer of `[0x40FD1210+0x2AC]`.* Within the scope of the single literal base
   `0x40FD1210`, only `0x401EFC74` stores to `+0x2AC`; a computed alias of the base is not
   excluded.
4. *`json` occurs 0 times* (case-insensitive, contiguous ASCII) in the 14,910,464 bytes; no
   ThreadX producer emits a `json` line. A runtime-assembled string is not covered.
5. *A second `cmdTaskInit` path is unconditional*: `0x400F8758` calls `0x401EFC90`
   without the `0x40E38074` test.

**Alternatives considered.**

* *"`PcProc` is the camera's own Linux process, so `FWD_CMD` is an internal channel."* —
  Possible; the shared request is owned by `app_uvc_req_share.c`, whose name and the
  `EUC_TO/FromPcProc` strings indicate a PC-side process, but the host hop is not in this
  slice. This is why C9 is PROVISIONAL, not CONFIRMED.
* *"The console is the only line source because the EUC handler is not wired to the shell."* —
  Excluded by the direct `bl 0x401EFACC` at `0x40645970` and the shared default-handler
  enable.
* *"The `wifi` command needs a `customize`/`pwrw` prefix."* — Excluded: the executor forwards
  any other `argv[0]` (including `wifi`) to `[0x412C702C]` at `0x40296810`.
* *"`[0x40FD1210+0x2AC]` is the alternate line buffer, so it is never a flag."* — It is used
  only as a zero/non-zero enable in `FUN_401EFACC`; the only writer sets 1. Whether it is
  reused elsewhere is not established (the field is beyond the extracted slice).

**Blind spots (global).** Computed/indirect calls, function pointers registered at runtime,
addresses formed outside the four scanned forms (`B/BL/BLX(imm)`, `LDR` literal,
`MOVW/MOVT`), the BSS/loader region beyond `0x40E38400`, the Linux rootfs, the updater, and
runtime mode/boot flags. "Zero static references in this slice" is the strongest statement
made here, and it is scoped accordingly.

---

## 10. Reproduction

```sh
python3 scripts/disassembly/t143_shell_line_source.py
# 137 PASS, 0 FAIL, exit 0; two consecutive runs byte-identical
```

The script fails closed (exit 2) on a slice size/SHA-256 mismatch before decoding a word,
exits 1 on any FAIL, writes nothing, and reads only the approved slice and index. It asserts
the exact instruction word at every cited address (so a shifted or mis-decoded range fails),
the branch/literal arithmetic for the links, the console buffer addresses, the EUC table
base/offsets, the table entry 115, and the negative controls (`json` absent, one reader, one
writer, no direct branch).

---

## 11. Single best next experiment

**Trace the Linux-side `PcProc` producer of the EUC shared request.** In the already-extracted
Linux rootfs, find the writer of the request struct whose byte +1 is the EUC service number
and whose +4 is the command string, and check whether bytes arriving from a **USB UVC/pc**
request (or the PTP-IP path) can set `No = 0x20` (`FWD_CMD`) and the payload. This is the
smallest experiment that upgrades L1/L2 from PROVISIONAL to DIRECT and decides whether the
second edge revives as a **host** path. Use the offsets established here (`+1` service,
`+4` string) as the join key.

Secondary (if the lead prioritises the operator lane): resolve the boot gate at `0x4001D0DC`
— which stored boot parameter sets bit 0, and whether a retail boot runs `cmdTaskInit`.
That decides whether the console/EUC lanes exist at all on a given unit.

---

## 12. Handoff

* **Result and grade:** operator-only **FAIL**; externally-settable **PASS-static /
  PROVISIONAL**; the dispatcher's only static caller and both line sources are located with
  instruction-level evidence.
* **New evidence:** the `0x40296810` reader; the `appBkCmd`/`[ctx+0x2AC]` enable path; the
  `"DEAD>"` UART0 register getc `0x40296BB8`; the EUC `FWD_CMD` handler `0x40645900` and its
  registration/dispatch; the `cmdTaskInit` boot gate.
* **Remaining uncertainty:** the Linux `PcProc` producer (host hop), the boot gate, the
  untraced `do_cmd` callers, computed/runtime pointers.
* **Artifacts:** this report and
  `scripts/disassembly/t143_shell_line_source.py` (137 PASS).
* **Single best next experiment:** Linux-side EUC/PcProc producer trace (above).
* Nothing is promoted; promotion remains with the lead after independent validation
  (combined with T-144 in a separately chartered task).
