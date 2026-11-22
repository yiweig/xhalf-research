# T-163 — The "USB connection state machine" is the `clbt usb` debug command

**Task:** T-163 (`disassembly-analyst`), 2.00 APP slice. **Charter:** owner blanket
offline-analysis permission (2026-11-22, Linear XHF-13). Static, read-only, offline.
**The UPD slice was not opened.** **Date:** 2026-11-22. **Status:** investigative,
**pending independent validation**; nothing is promoted. The lead owns canonical grades.

**Inputs (re-verified on every script run; hard failure on mismatch)**

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (read only) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)`, 14,910,464 B (`0xE38400`) |
| APP SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed, matches**) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (recomputed, matches) |
| Tools | Python 3.14; `scripts/analysis/xhalf.py` (slice pin, A32 field helpers). Capstone 5.0.7 was used interactively **for exploration only**; **no assertion in either script depends on a disassembler**. REA/Ghidra not used (Ghidra provider unconfigured). |
| Cited contracts | T-160 @ `1d934af` (P semantics, mode census, `usbModeSet` guard), T-157 @ `5b6a9e8` (boot gate) |

**Address model.** `VA = 0x40000000 + file_offset` (**PROVISIONAL**; physical load address
UNKNOWN). Slice file offset = `VA − 0x40000000`; container absolute offset =
`0x8FE3D20 + slice offset`. Every range is **end-exclusive** `[start, end)`.

**Reproduction**

```sh
python3 scripts/disassembly/t163_connection_source.py   # 35 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t163_trigger_chain.py       # 22 PASS, 0 FAIL, exit 0
```

Both scripts call `xhalf.load_slice("app")` first (size + SHA-256), exit 2 on any
artifact/hash failure and 1 on any failed assertion, and write nothing.

---

## 0. Result in one paragraph

**The region T-160 named as the "USB connection state machine" is the `clbt usb`
diagnostic command, not an attach-driven runtime state machine.** In the debug-command
registry at `0x40E17AC4`, entry #124 is `{"clbt", "ClbtCommand", 0x40522BA8}`; the
sub-command token `"usb"` selects the block at `0x405234B8`, whose help line is
`"clbt usb [USBMode] [EnConnect]"`. The two `%d` operands of
`"Input: usb mode: %d, connection: %d"` are `[ctx+8]` and `[ctx+0xc]`, and `ctx` is
built by `0x40295948` as **`ctx[i] = strtol(argv[i])`** over the parsed console
command tokens. So **`connection` is the operator-supplied `EnConnect` argument
(argv[3])** — **not** `0x1000517A.0 (P)**; this site gives P **no second corroboration**.
The trigger is a **serial-console operator command**: `uartInit` installs the UART
getchar hook, the `Cmd` task runs a `cmd>` loop, and an unknown command falls through
to the registered registry walker `0x4067880C` → `clbt` → `usb`. The named path's
`usbModeSet(1)` (`0x40523698`) therefore fires only after a further **operator action**
(`clbt usb 1 1` for PCCAM+connect); a cable at power-on does not drive it.
**Fork: PASS-operator-gated** for the named region. The T-160 §7 "self-consistent
without operator action" story is **refuted for this path**; whether some *other*
message-driven `usbModeSet(1)` site is attach-driven remains **INCONCLUSIVE** and is
scoped in §7.

---

## 1. Claim table

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T163-C0** | Provenance: slice size/SHA-256 re-verified on every run; scripts fail closed; no assertion depends on a disassembler | **PASS** | DIRECT |
| **T163-C1** | `0x40BC9163` = `"Input: usb mode: %d, connection: %d\n"`, `0x40BC9188` = `"SP5K_USB_MODE_PCCAM!!\n"`, `0x40BC7536` = `"clbt usb [USBMode] [EnConnect]\n"` | **PASS** | DIRECT |
| **T163-C2** | The log string has exactly two literal refs (`0x405234C0`, `0x4052369C`), both through pool slot `0x40523BDC` | **PASS** | DIRECT |
| **T163-C3** | `[0x40522BA8,0x40523AF4)` is the handler registered as `"clbt"` / `"ClbtCommand"` at registry entry `0x40E18094` (index 124 of the 12-byte table at `0x40E17AC4`) | **PASS** | DIRECT |
| **T163-C4** | The log's operands are `r1 = [r5+8]`, `r2 = [r5+0xc]`, where `r5` is the handler's third argument (context pointer), called at `0x405234C4` | **PASS** | DIRECT |
| **T163-C5** | `r5` points at `sp+0xb8` in `0x40295948`, a 0x90-byte word array filled by `ctx[i] = strtol(argv[i])` (`0x4004B428`) before the registered handler is called at `0x40296810` | **PASS** | DIRECT + DATA FLOW |
| **T163-C6** | Therefore `mode = ctx[2] = atoi(argv[2])` (`= [USBMode]`) and `connection = ctx[3] = atoi(argv[3])` (`= [EnConnect]`) | **PASS** | DIRECT |
| **T163-C7** | `connection` does **not** derive from `0x1000517A.0`; there is no `[.,#0x17a]` access and no `0x1000517A` literal anywhere in the handler | **PASS** | scoped negative |
| **T163-C8** | **Second-P corroboration: NOT established.** This site neither reads nor encodes P; P's naming rests on T-160's getter/`halusbPlugInDetect` evidence alone | **FAIL (hypothesis refuted)** | DIRECT negative |
| **T163-C9** | The block is entered only when `argv[1]` matches `"usb"` (strlen + `strcasecmp` against `0x40BC915F`); `argv[0] == "clbt"` is the registry key matched by `0x4067880C` | **PASS** | DIRECT |
| **T163-C10** | The registered dispatcher `0x4067880C` is installed into BSS `0x412C702C` by `0x4067D3D8`, which has exactly two `BL` callers: `0x4001CDC8` (`devInitPrimary`'s byte==1 branch) and `0x40158DB8` (`CustomerCmdInit`) | **PASS** | DIRECT |
| **T163-C11** | The only reader of `0x412C702C` is `0x40296810`, which calls it with `(argc, argv, ctx=sp+0xb8)`; no other code path supplies a different context | **PASS** | scoped negative + INDIRECT-RESOLVED |
| **T163-C12** | The console character source is the UART module's getchar hook: `uartInit 0x4000E2E8` installs `0x4000E5C8` at `[0x40E4B3B4+4]` (`0x4000E42C`), and `0x4002A650` loads/calls that hook; `0x4000E42C` is its **only** `BL` caller | **PASS** | DIRECT / scoped negative |
| **T163-C13** | The `Cmd` task body `0x401EFC38` runs the `cmd>` console loop `0x401EFB1C` (read `0x401EF994` → execute `0x401EFACC` → `0x401EFA00`); the loop is the trigger path | **PASS** | DIRECT |
| **T163-C14** | The unknown-group fallback `0x40296A60` is enabled by the Cmd service init `0x40295888` setting `[0x40FD1210+0x2ac] = 1` (tail call `0x401EFC70` at `0x402958F8`) | **PASS** | DATA FLOW |
| **T163-C15** | `usbModeSet 0x4038D764` has **59** direct `B`/`BL` sites in the slice; **five** are inside the `clbt` handler, and only `0x40523698` can pass a non-zero argument (`r0 = (argv[3] != 0)`) | **PASS** | DIRECT + lexical census |
| **T163-C16** | In the `usb` handler, mode `1` (= `SP5K_USB_MODE_PCCAM`) does `usbModeSet(0)` → target-3 (UVC/EUC) registration thunk `0x40234A84` → `0x4038D6D0(1)` → `sp5kUsbModeSet(0x201,0)` → **`usbModeSet(connection)` at `0x40523698`** | **PASS** | DIRECT |
| **T163-C17** | The one P-gated `usbModeSet` site (`0x4038E308`) is a **disable-on-unplug** (`P == 0` ⇒ `usbModeSet(0)`), not an enable | **PASS** | DIRECT |
| **T163-C18** | **Operational sequence verdict (named region):** a USB attach at power-on does **not** lead through this path to a live USB stack; a further operator action is required | **PASS-operator-gated** | DIRECT for the named path |
| **T163-C19** | Whether a *different*, message-driven `usbModeSet(1)` site closes the loop automatically (`0x405E2A44`'s `0x405E2D94`/`0x405E2E3C`; `0x405C8918` `UIMode_UsbMassCreate`) | **not claimed** | INCONCLUSIVE (out of bounded scope) |
| **T163-C20** | Any runtime claim (is a cable actually attached at boot; is a UART console physically usable) | **not claimed** | INCONCLUSIVE by design |

**Fork grades**

| Fork | Grade |
|---|---|
| (i) connection provenance | **PASS** — `connection = strtol(argv[3])` (`EnConnect`), not P |
| (ii) trigger | **PASS** — operator UART-console command `clbt usb …`, not the attach event, not a UI message |
| (iii) operational verdict | **PASS-operator-gated** — a further action is needed; the action is named |
| **Overall** | **PASS-operator-gated for the named region.** T-160's "the USB stack becomes live without operator action in the byte==1 arm *through this state machine*" is **refuted**. The broader "cable alone may still suffice via another message path" remains **INCONCLUSIVE** (§7). |

---

## 2. Part (i): where `connection` comes from

### 2.1 The call site, decoded word by word

The string `"Input: usb mode: %d, connection: %d\n"` has exactly two literal references,
`0x405234C0` and `0x4052369C`, both loading the same pool slot `0x40523BDC`. Both are
inside one function.

```
0x405234B8  E5951008  ldr  r1,[r5,#8]        ; operand 1 = "mode"
0x405234BC  E595200C  ldr  r2,[r5,#0xc]      ; operand 2 = "connection"
0x405234C0  E59F0714  ldr  r0,=0x40BC9163    ; pool 0x40523BDC
0x405234C4  EBEB82E6  bl   0x40004064        ; shared log wrapper
0x405234C8  E3A00C01  mov  r0,#0x100
0x405234CC  E1A01000  mov  r1,r0
0x405234D0  EBF9AA36  bl   0x4038DDB0        ; sp5kUsbModeSet(0x100,0x100)
0x405234D4  E5953008  ldr  r3,[r5,#8]        ; mode
0x405234D8  E2433001  sub  r3,r3,#1
0x405234DC  E3530005  cmp  r3,#5
0x405234E0  979FF103  ldrls pc,[pc,r3,lsl #2]  ; table at 0x405234E8
```

The mode table is six entries:

| index | arm | block | log/action |
|---:|---|---|---|
| 1 | `0x40523500` | PCCAM | `"SP5K_USB_MODE_PCCAM!!"`; `usbModeSet(0)`, target-3 registration, `0x4038D6D0(1)`, `sp5kUsbModeSet(0x201,0)` |
| 2 | `0x40523540` | MSDC | `"SP5K_USB_MODE_MSDC!!"`; `usbModeSet(0)`, `0x4038D6D0(2)` |
| 3 | `0x405235C4` | SIDC | `"SP5K_USB_MODE_SIDC!!"`; `sp5kUsbModeSet(0x206,…)`, `0x405E6868(0x206,…)` |
| 4 | `0x4052363C` | APITEST | `"SP5K_USB_MODE_APITEST!!"`; `0x4038D6D0(4)` |
| 5, 6 | `0x40523668` | fallback | `"SP5K_USB_MODE_MULTI!!"`; result `r4 = 0xFF` |

After the switch:

```
0x40523674  E595500C  ldr  r5,[r5,#0xc]      ; connection
0x40523678  E2955000  adds r5,r5,#0
0x4052367C  13A05001  movne r5,#1            ; bool(connection)
0x40523680  E2253001  eor  r3,r5,#1
0x40523684  E35400FF  cmp  r4,#0xff          ; valid mode?
0x40523688  13833001  orrne r3,r3,#1
0x4052368C  E3530000  cmp  r3,#0
0x40523690  0A000001  beq  0x4052369C
0x40523694  E1A00005  mov  r0,r5
0x40523698  EBF9A831  bl   0x4038D764        ; usbModeSet(connection?1:0)
```

So for a valid mode the handler ends by calling `usbModeSet(bool(connection))`; mode 1
plus `connection != 0` is exactly the stack-enabling case T-160 was looking for — but
`connection` is an input argument, not hardware state.

### 2.2 What `r5` is (the handler's third argument)

The function at `0x40522BA8` is registered as the `"clbt"` command handler. The registry
is a 136-entry table of 12-byte records `{key, display, handler}` at `0x40E17AC4`; entry
124 is:

```
0x40E18094  0x40CE569B  "clbt"
0x40E18098  0x40CE56A0  "ClbtCommand"
0x40E1809C  0x40522BA8  handler
```

The walker `0x4067880C` calls the handler as `handler(argc, argv, ctx)`:

```
0x40678828  E59FAE0C  ldr  sl,=0x40E17AC4      ; pool 0x4067963C
0x40678838  E5970000  ldr  r0,[r7]             ; argv[0]
0x4067883C  E59A1000  ldr  r1,[sl]             ; table[i].key
0x40678840  EBE6A3C8  bl   0x40021768          ; strcmp
0x4067884C  E59A3008  ldr  r3,[sl,#8]          ; table[i].handler
0x40678870  E598300C  ldr  r3,[r8,#0xc]        ; handler via 12-byte stride
0x40678874-84         r0=argc, r1=argv, r2=ctx; blx r3
0x4067888C  E3580088  cmp  r8,#0x88            ; 136 entries
```

The context is built by `0x40295948` (the 5K-mode command parser) before delegating
unknown command groups to the registered handler:

```
0x40295968  E28D00B8  add  r0,sp,#0xb8
0x40295970  E3A02090  mov  r2,#0x90
0x40295974  EBF5DD1D  bl   0x4000CDF0          ; memset(&sp[0xb8],0,0x90)
0x40295980-0x402959A0 loop i = 0..argc-1:
              r0 = argv[i]
              bl 0x4004B428                 ; strtol-like token parser
              [sp+0xb8 + 4*i] = r0
...
0x40296810  E59F31E0  ldr  r3,=0x412C702C      ; registered handler pointer
0x40296814  E1A00006  mov  r0,r6              ; argc
0x40296818  E5933000  ldr  r3,[r3]
0x4029681C  E1A01004  mov  r1,r4              ; argv
0x40296820  E28D20B8  add  r2,sp,#0xb8        ; ctx
0x40296824  E12FFF33  blx  r3
```

`0x4004B428` is a `strtol`-style parser (skips ctype whitespace, handles a leading `-`
at `0x4004B4A0`). Therefore, with `argv[0]="clbt"` filtered by the registry and
`argv[1]="usb"` selected by the handler:

| token | array slot | meaning |
|---|---|---|
| `argv[0]` | `ctx[0]` | `"clbt"` → 0 |
| `argv[1]` | `ctx[1]` | `"usb"` → 0 |
| `argv[2]` | **`ctx[2]` = `[r5+8]`** | **`[USBMode]`** |
| `argv[3]` | **`ctx[3]` = `[r5+0xc]`** | **`[EnConnect]` = "connection"** |

The help string confirms the operand order: `"clbt usb [USBMode] [EnConnect]"`.
Both the log and the final `usbModeSet` read the same `ctx[3]`.

### 2.3 The P question

* `0x1000517A` is the validated USB attach byte (T-160).
* The handler `[0x40522BA8,0x40523AF4)` contains **no** `ldrb/strb [.,#0x17a]` and **no**
  literal `0x1000517A` (script assertion T163-C7).
* `connection` is therefore a command token, not a sampled attach state.

> **P is not corroborated a second time by this site.** The T-160 naming of
> `0x1000517A.0` remains supported only by the T-160 evidence (the getter
> `0x40056F1C` and the `halusbPlugInDetect` naming). This negative is itself useful:
> it removes a plausible but wrong path from the "who reads P" map.

**Why the name collision happens.** The author of the command chose to call the
`EnConnect` argument "connection" and log it next to the USB mode; a reader seeing
`"Input: usb mode: %d, connection: %d"` naturally assumes an attach poller. The help
line, the registry entry, the `strtol` array and the `cmd>` loop together disambiguate.

---

## 3. Part (ii): who triggers the path

### 3.1 The link chain (with grades)

| # | Link | Evidence | Grade |
|---:|---|---|---|
| 1 | UART input source | `uartInit 0x4000E2E8`: `0x4000E42C bl 0x4002A688` with `r0 = 0x4000E5C8` (getchar), `0x4000E434 bl 0x4002A6D4` with `r0 = 0x4000E240` (putchar). `0x4002A688` stores `r0` at `[0x40E4B3B4+4]`; `0x4002A650` loads and `blx`es that pointer. `0x4000E42C` has **no other** `BL` caller. `uartInit` is called from the common pre-block at `0x400034D0`. | DIRECT |
| 2 | Console loop | `Cmd` task body `0x401EFC38` → `0x401EFC44 bl 0x40295888` (service init) → `0x401EFC58 bl 0x401EFB1C`. `0x401EFB1C` reads a line (`0x401EF994`), executes it (`0x401EFACC`), sleeps, prints `"cmd>"` (`0x40D7ABB0`) and loops. | DIRECT |
| 3 | Tokenize + dispatch | `0x401EFACC` tokenizes (`0x401EF388`) and calls `0x401EFA00` (linked-list command dispatch). `0x401EFA00` walks its own command list; on no match it tail-calls `r7 = 0x40296A60`. | DIRECT |
| 4 | Backdoor executor | `0x40296A60` copies `argv`, allocates a context and starts a worker (`0x40041138` with entry `0x402969FC`, name `"appBkCmd"`). The worker calls `0x40295948(argc, argv)`. | DIRECT |
| 5 | 5K-mode parser → registered handler | `0x40295948` builds `ctx` and calls the pointer at `[0x412C702C]` = `0x4067880C` (`0x40296810`). | INDIRECT-RESOLVED |
| 6 | Registry walker → `clbt` | `0x4067880C` matches `argv[0]` against table key `"clbt"` (entry #124) and `blx`es `0x40522BA8`. | INDIRECT-RESOLVED |
| 7 | `clbt` → `usb` → `usbModeSet` | `0x405234A4 strcasecmp(argv[1],"usb")` selects `0x405234B8`; mode 1 + `argv[3] != 0` ⇒ `0x40523698 bl 0x4038D764`. | DIRECT |
| gate | Backdoor enabled | Cmd service init `0x402958F0 mov r0,#1` → `0x402958F8 b 0x401EFC70` stores it at `[0x40FD1210+0x2ac]`; `0x401EFAF4` tests that slot before using `0x40296A60`. | DATA FLOW |

**Who installs the registry walker?** `0x4067D3D8` writes `0x4067880C` into BSS
`0x412C702C`. Its two `BL` callers are:

* `0x4001CDC8` — in `devInitPrimary`, immediately after `__devDiskEnumBoot 0x4001C918`
  (i.e. on the **byte==1** mount arm; the branch is `0x4001CDA4 beq 0x4001CDFC`);
* `0x40158DB8` — `CustomerCmdInit` (`0x40158D94`), a second installer reached from a
  mode handler at `0x4002ACC8`.

So the console command table is registered in the same arm that mounts `A:`/`B:` — but
registration is not activation: it only makes `clbt …` resolvable.

### 3.2 What triggers it, stated plainly

**A human/host typing a line at the serial console.** The `Cmd` task (queued on both
arms, T-160 C16/C17) drives a `cmd>` prompt over UART channel 0 (115200 8N1, installed
by the common pre-block's `uartInit`). Nothing in the slice calls the `usb` handler, or
feeds the console input ring, from a USB attach event, a UI message, or an interrupt.

**Scoped negative.** The getchar hook installer `0x4002A688` has exactly one `BL`
caller (`uartInit`). All literal references to the hook block `0x40E4B3B4` are the
trampolines `0x4002A650…0x4002A718`. Blind spots: a computed `str` to
`[0x40E4B3B4+4]`, DMA, other images, and any code that synthesises console lines into
the UART receive FIFO.

---

## 4. Part (iii): the operational verdict

### 4.1 Cable at power-on does not close the loop through this path

The byte==1 arm (T-160) installs the registry and mounts the volumes, but the USB stack
is only enabled when the `clbt usb` handler executes and reaches `0x40523698` with a
non-zero `EnConnect`. At code level, **within this path**:

```
cable at power-on
  ⇒ (T-157's gate, P necessary not sufficient)  byte==1 arm
  ⇒ mounts + registry registration + console task        [CONFIRMED, T-160/T-163]
  ⇒ USB device stack live?                               [NO — needs `clbt usb`, T-163]
```

`usbModeSet(1)` is not called by any boot-stage or attach path inside the named region.

### 4.2 But `usbModeSet(1)` is reachable from many other places (census)

`usbModeSet 0x4038D764` has **59** direct `B`/`BL` sites in the slice. Five are inside
the `clbt` handler; only the last can pass non-zero:

| site | argument |
|---|---|
| `0x4052350C` | `0` (mode 1 pre-clear) |
| `0x4052354C` | `0` (mode 2 pre-clear) |
| `0x405235D0` | `0` (mode 3 pre-clear) |
| `0x40523640` | `0` (mode 4 pre-clear) |
| `0x40523698` | `bool(argv[3])` — the `EnConnect` argument |

The remaining 54 sites live in the USB API/UI layers (`0x4031Dxxx`, `0x4038Exxx`,
`0x404xxxxx`, `0x404D6xxx`, `0x4051Dxxx`, `0x405C8xxx`, `0x405E2xxx`, `0x4067xxxx`,
`0x4068xxxx`). A lexical backward window shows 24 set `r0` to immediate `1`, 22 to
immediate `0`, and 13 compute it (this is a heuristic census, printed by the script;
no consequential claim rests on the counts). `T-160`'s statement that
"`usbModeSet(1)` is issued by the USB mode state machines" is true of this population,
but **none of those sites is the `0x405233xx–0x405236xx` block**.

### 4.3 The one P-gated site is a disable

`0x4038E308` is the only `usbModeSet` call adjacent to a P read:

```
0x4038E308  EBF32303  bl   0x40056F1C    ; P = byte[0x1000517A] & 1
0x4038E30C  E3500000  cmp  r0,#0
0x4038E310  1A000001  bne  0x4038E31C   ; P != 0 -> skip
0x4038E314  EBFFFD12  bl   0x4038D764   ; P == 0 -> usbModeSet(0)  (r0 is the 0 result)
```

This is the "unplug ⇒ disable" transition T-160 already noted, not an attach-driven
enable. P is used here as a *negative* predicate.

### 4.4 What a `clbt usb 1 1` actually does

Mode 1 (`SP5K_USB_MODE_PCCAM`):

```
0x40523500  log "SP5K_USB_MODE_PCCAM!!"
0x40523508  mov r0,#0; 0x4052350C bl usbModeSet(0)      ; clear
0x40523510  bl 0x40234A84                               ; register USBTARGET id 3
                                                         ;   (UVC/EUC handler 0x401BC540)
0x40523514  mov r0,#1; 0x40523518 bl 0x4038D6D0         ; usb_mode_setter(1)
0x4052351C  r1 = "A:\RO_RES\USBUVC.BIN"; r0=0x51; bl 0x4015CA94
0x40523528  bl 0x405E67B8
0x40523534  sp5kUsbModeSet(0x201, 0)
0x40523698  usbModeSet(connection)                      ; connection = argv[3] != 0
```

So the operator command **is** the documented way to bring up PCCAM + the EUC target and
enable the stack — which is consistent with it being a factory/calibration command. It
is not an automatic attach transition.

**Verdict (iii):** **PASS-operator-gated.** The action is precise: at the `cmd>` UART
console, issue `clbt usb <USBMode 1..6> <EnConnect != 0>`; for the UVC/EUC/PCCAM path,
`clbt usb 1 1`.

---

## 5. Function index (this task's chain; roles tentative unless a string names them)

| VA | extent (end-exclusive) | role | evidence | confidence |
|---|---|---|---|---|
| `0x40522BA8` | `[0x40522BA8,0x40523AF4)` | `ClbtCommand` — the `clbt` command handler (24 sub-commands) | registry entry, help strings, epilogue | HIGH |
| `0x405234B8` | `[0x405234B8,0x405236AC)` | `clbt usb [USBMode] [EnConnect]` sub-handler | help string + string dispatch | HIGH |
| `0x405234E8` | `[0x405234E8,0x40523500)` | USB-mode arm table (6 entries) | `ldrls pc` + slot words | HIGH |
| `0x4067880C` | `[0x4067880C,0x40678898)` | debug-command registry walker | table stride + `blx` | HIGH |
| `0x40E17AC4` | `[0x40E17AC4,0x40E18124)` | 136-entry `{key,display,handler}` registry | stride, count word | HIGH |
| `0x4067D3D8` | `[0x4067D3D8,0x4067D3E8)` | installs `0x4067880C` at `0x412C702C` | two stores, `bx lr` | HIGH |
| `0x40158D94` | `[0x40158D94,≈0x40158E04)` | `CustomerCmdInit` (second installer) | `"CustomerCmdInit"` strings | HIGH |
| `0x40295948` | `[0x40295948,0x40296830)` | 5K-mode command parser; builds the `strtol` ctx array | `"5K mode …"`, `"v[1]=…"` strings | HIGH |
| `0x402969FC` | `[0x402969FC,0x40296A5C)` | `appBkCmd` worker (calls `0x40295948`) | `"appBkCmd"`, thread entry | HIGH |
| `0x40296A60` | `[0x40296A60,0x40296BA8)` | `appBkCmd` spawner / argv copier | `"appBkCmd"`, `"customization/command.c"` | HIGH |
| `0x401EFB1C` | `[0x401EFB1C,0x401EFB44)` | `cmd>` console loop | `"cmd>"` prompt + calls | HIGH |
| `0x401EFACC` | `[0x401EFACC,0x401EFB10)` | read/tokenize/execute one line | calls + dispatch | HIGH |
| `0x401EFA00` | `[0x401EFA00,0x401EFA80)` | command linked-list dispatcher | `blx r7` fallback | HIGH |
| `0x401EFC38` | `[0x401EFC38,0x401EFC60)` | `Cmd` task body | task entry, service init, loop | HIGH |
| `0x40295888` | `[0x40295888,0x402958FC)` | Cmd service init (enables backdoor) | tail call `0x401EFC70` | HIGH |
| `0x4000E2E8` | `[0x4000E2E8,0x4000E444)` | `uartInit` (installs getchar/putchar hooks) | pool words + installer calls | HIGH |
| `0x4000E5C8` | `[0x4000E5C8,0x4000E5F4)` | console getc (CR→LF) | UART read call | HIGH |
| `0x4002A650` | `[0x4002A650,0x4002A684)` | getchar trampoline (`[0x40E4B3B4+4]`) | pointer load + `blx` | HIGH |
| `0x4038D764` | `[0x4038D764,0x4038D980)` | `usbModeSet(mode)` (T-160) | one-shot guard, `USB_DATA_TRX` | HIGH (cited) |
| `0x4038D6D0` | tail of `usb_mode_setter` (`0x4038D650…`) | `usb_mode_setter` tail | index name, `SP5K_ERR_USB_PARAM_ERR` | MEDIUM-HIGH |

---

## 6. Alternatives considered

1. **"`connection` is a sample of the USB attach bit `P`."** Refuted. The handler never
   touches `0x1000517A`, and the value is `ctx[3] = strtol(argv[3])`; the help string
   names the argument `EnConnect`. The word "connection" here is a command argument
   name, not a hardware status name.
2. **"The `0x405233xx–0x405236xx` region is an automatic attach state machine."**
   Refuted by the registry entry (`clbt`), the help string, the `cmd>` loop, and the
   `strtol` context. It is a debug command.
3. **"The command runs from a UI message queue (`DPC_ClbtCmd`)."** Not supported.
   `"DPC_ClbtCmd"` is the `__func__` string used in the handler's own log calls
   (`0x40522EFC`, `0x40522F10`, …), not a queue name. The dispatcher is reached only
   through the console chain; no other reader of `0x412C702C` or of the registry entry
   exists in the slice (scoped to direct/literal references).
4. **"`CustomerCmdInit` on the byte==0 arm also registers it, so the command is not
   mode-selective."** It is registered on the byte==1 arm directly and by
   `CustomerCmdInit` from a mode handler (`0x4002ACC8`, ids `0x1C`/`0x1D`). Either way,
   registration is not activation: the stack still needs the operator command.
5. **"Because `usbModeSet` has 59 callers, some of them must be the attach event."**
   Possible, but not established here. The named block is not one of them; the two most
   plausible message-driven candidates (`0x405E2A44` and `UIMode_UsbMassCreate`) are
   outside this task's bounded scope and their message sources are unresolved (§7).

---

## 7. Scoped negatives, blind spots, and the residual

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No `[.,#0x17a]` / `0x1000517A` access inside `[0x40522BA8,0x40523AF4)` | every aligned word in the range; `ldrb/strb imm12=0x17a`; literal equality | register-computed base, wider stores, DMA, other images (T-160's 16-read/0-write census covers the whole slice) |
| N2 | The `clbt` handler has no reference other than registry entry `0x40E1809C` | every aligned word equal to `0x40522BA8` | computed targets, runtime-populated tables, other images |
| N3 | `0x4067880C` has no reference other than the installer's pool `0x4067D3E8`; the installer has exactly two `BL` callers | every aligned word equal to `0x4067880C`; every `B/BL/BLX(imm)` target equal to `0x4067D3D8` | indirect calls, computed addresses |
| N4 | `0x412C702C` is read only at `0x40296810` | every aligned word equal to `0x412C702C`; the loaded pointer is `blx`ed at `0x40296824` | computed/MOVW-MOVT addresses (none found), other images |
| N5 | `0x4002A688` (getchar installer) has exactly one `BL` caller (`uartInit`) | every `B/BL/BLX(imm)` target | computed stores to the hook slot, other images |
| N6 | The `usb` handler's `usbModeSet` at `0x40523698` is the only one of the five in-handler sites that can receive a non-zero value | raw-word data flow from `[r5+0xc]` | indirect calls out of the handler (none in the block) |
| N7 | The P-gated `usbModeSet` site is a disable | `0x4038E2F8–0x4038E318` raw words | other P consumers outside this window |
| N8 | Reachability of the whole chain is **static** | — | whether a UART console is physically usable, whether an operator exists, and the retail state of `P` are runtime/hardware facts |

**Residual (not claimed, INCONCLUSIVE).** The slice also contains message-driven
`usbModeSet(1)` sites outside the named region:

* `0x405E2A44` (`FUN_405e2a44`) — a message dispatcher (`movw #0x10E6`, `0x1008`,
  `0x1004`, …) that at `0x405E2D94` and `0x405E2E3C` registers target 3 and calls
  `usbModeSet(1)`; reached from the message router `0x404024A4`.
* `0x405C8918` — the function that logs `"UIMode_UsbMassCreate"` and calls
  `usbModeSet(1)` twice (`0x405C89B8`, `0x405C89F0`).

Whether either is driven by the actual USB attach (and in which boot arm) is **not
resolved here**. This is the missing fact behind T163-C19: **the attach-to-stack edge,
if it exists, is in the UI/message machine, not in the `clbt` command.**

---

## 8. Correction to T-160 §7/§8

T-160 §7 said the open question was "when `usbModeSet(1)` runs — whether the USB-mode
state machine transitions on its own at boot when the cable is present". §8 named
`0x405233xx–0x405236xx` as that state machine. **That identification is wrong.** The
region is the `clbt usb` calibration command; it is registered in the byte==1 arm but is
invoked only by an operator console command. The `usbModeSet(1)`/target-3 work *inside*
it is real, but it is a one-shot calibration action, not a boot transition.

Consequences for the composed route:

* The byte==1 arm provides **mounts + EUC registration + console**, but **not the USB
  stack**.
* "Cable at power-on ⇒ ThreadX side live" is **not** supported through this path.
* If the composed route needs the stack without a console operator, the next place to
  look is the UI/message machine (`UIMode_UsbMassCreate`, `0x405E2A44`), not this block.

One more reading clarification: the "only `BL` caller `0x4038D7CC`" in T-160 refers to
`usb_platform_init 0x401E024C` inside the `usbModeSet` mode==1 branch. `usbModeSet`
itself has 59 direct call sites.

---

## 9. Single best next experiment

**Resolve the attach→`usbModeSet(1)` edge in the UI/message machine, starting at
`UIMode_UsbMassCreate 0x405C8918`.** Bounded scope: (a) identify the message id it
receives (`0xFB000001` and `0xF000000F` comparisons) and which queue supplies it;
(b) find the writer of that message and check whether it is the USB attach/enumeration
event or a UI key action; (c) if it is the attach event, check whether the byte==1 arm
reaches the same UI mode (else the stack is off in that arm even with a cable). This
needs no hardware and no new permission; it decides whether T-160's "cable alone"
story survives through a different path, and it supersedes the (now refuted) `clbt`
hypothesis.

*Cheaper alternative:* if the UI path proves operand-gated, the same conclusion
("a further action is needed") is strengthened, and the operational answer for H12
becomes "the stack requires either a console command or a UI mode transition".

---

## 10. Artifacts and provenance

```sh
python3 scripts/disassembly/t163_connection_source.py   # 35 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t163_trigger_chain.py       # 22 PASS, 0 FAIL, exit 0
```

Both scripts re-hash the slice on every run, write nothing, and fail closed.

| VA range | container range | content |
|---|---|---|
| `[0x40522BA8,0x40523AF4)` | `[0x95068C8,0x9507814)` | `clbt` handler |
| `[0x405234B8,0x405236AC)` | `[0x95071D8,0x95073CC)` | `clbt usb` sub-handler |
| `[0x405234E8,0x40523500)` | `[0x9507208,0x9507220)` | mode table |
| `[0x4067880C,0x40678898)` | `[0x965C52C,0x965C5B8)` | registry walker |
| `[0x40E17AC4,0x40E18124)` | `[0x9DFB7E4,0x9DFBE44)` | 136-entry registry |
| `[0x40E18094,0x40E180A0)` | `[0x9DFBDB4,0x9DFBDC0)` | `clbt` entry |
| `[0x4067D3D8,0x4067D3E8)` | `[0x96610F8,0x9661108)` | installer |
| `[0x40295948,0x402959A4)` | `[0x9279668,0x92796C4)` | ctx prologue |
| `[0x40296810,0x40296828)` | `[0x927A530,0x927A548)` | indirect handler call |
| `[0x40296A60,0x40296BA8)` | `[0x927A780,0x927A8C8)` | `appBkCmd` spawner |
| `[0x402969FC,0x40296A5C)` | `[0x927A71C,0x927A77C)` | `appBkCmd` worker |
| `[0x401EFB1C,0x401EFB44)` | `[0x91D383C,0x91D3864)` | console loop |
| `[0x401EFACC,0x401EFB10)` | `[0x91D37EC,0x91D3830)` | line execute |
| `[0x401EFA00,0x401EFA80)` | `[0x91D3720,0x91D37A0)` | command dispatch |
| `[0x401EFC38,0x401EFC60)` | `[0x91D3958,0x91D3980)` | `Cmd` task body |
| `[0x4000E2E8,0x4000E444)` | `[0x8FF2008,0x8FF2164)` | `uartInit` |
| `[0x4000E5C8,0x4000E5F4)` | `[0x8FF22E8,0x8FF2314)` | console getc |
| `[0x4002A650,0x4002A6E4)` | `[0x900E370,0x900E404)` | char-hook trampolines |
| `[0x4001CD9C,0x4001CE00)` | `[0x9000ABC,0x9000B20)` | `devInitPrimary` byte==1 branch |
| `[0x4038E2F8,0x4038E318)` | `[0x9372018,0x9372038)` | P-gated disable |

To decode a word independently: `word = u32le(FPUPDATE[0x8FE3D20 + (VA − 0x40000000)])`.

**Explicit non-claims.** This report does not establish: that any retail device reaches
the `cmd>` prompt; that a UART console is physically accessible; that any `clbt` command
was ever issued; that `usbModeSet(1)` succeeds; that the USB stack or EUC handler are
live on a device; or that any other (UI/message) path enables the stack. The UPD slice
was not opened. No runtime or hardware claim is made.

**Validator focus.** (1) Re-derive the `ctx = strtol(argv)` array and the
`[r5+8]`/`[r5+0xc]` mapping — it carries the "connection is not P" negative.
(2) Re-check the registry entry (`0x40E18094`) and the walker's 12-byte stride/handler
load at `0x40678870`/`0x40678880`. (3) Re-check the two installer callers of
`0x4067D3D8` and the single reader of `0x412C702C`. (4) Re-check that
`0x4000E42C` is the only `BL` caller of `0x4002A688` (the UART-only input claim).
