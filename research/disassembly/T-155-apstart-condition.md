# T-155 — the AP-start creation condition

**Task:** T-155 (`disassembly-analyst`), Linear XHF-288, under the owner's blanket
offline-analysis permission (2026-11-22, recorded on XHF-13). Offline, read-only static
analysis only: no device, hardware, network, emulation, extraction or firmware execution;
no UPD bytes opened; no Linear/Notion writes; nothing promoted. The legacy
`fujifilm-firmware-playground` repository was not read. T-154's files were not touched.

**Question.** What creates the WiFi-AP start thread — the `bl 0x40583C74` at `0x404DD7A0`
inside the `0xFC0000xx` message switch at `0x404DB500`? Is that branch reached
unconditionally at (retail) cold boot, or only on a mode-selection/runtime message? If
conditional: which message, from which sender, on what trigger?

**Answer in one line.**

**PASS-mode-conditional.** `0x404DD7A0` is reached only when the UI message pump delivers
**`0xFC000090` = `MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP`** with argument (`FunctionLaunchRequest`)
**3 or 5**, and only if a chain of camera-state gates allows the launch. There is **no
boot/init producer** of that message. Six external producers exist: one gate-free BLE
handler (opcode `0xE60F` → `BTInterface_SetFromAPP_FunctionLaunchRequest`) and five UI
handlers gated on the RAM byte `0x413CB569` (writer **UNKNOWN**, scoped negative); a
seventh, internal producer re-posts the same message as a deferral. L5d therefore becomes
**DIRECT conditional on a named runtime message**, not unconditional-for-retail.

**Status:** investigative, pending independent validation. Reproduction:
`python3 scripts/disassembly/t155_apstart_condition.py` → **167 PASS, 0 FAIL**, exit 0,
no writes, deterministic.

---

## 0. Provenance, tools, address model

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (inherited from T-144/T-145; the slice below is the analysed object) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = container `[0x8FE3D20, 0x9E1C120)` |
| Slice size / SHA-256 | **14,910,464 B** (`0xE38400`) / **`80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`** (recomputed by the script; fail-closed) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (inherited; used only to locate function entries, never as proof of absence) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice hashing, address translation, `decode_word`, `literal_refs`); Capstone 5.0.7 ARM/LE for linear decoding. Every claimed word is also checked against its raw little-endian value and, for branches, against independent target arithmetic. REA **not used** (Ghidra provider unconfigured; not needed) |
| Command | `python3 scripts/disassembly/t155_apstart_condition.py [-v]` |
| Exit codes | 0 all assertions pass; 1 assertion failure; 2 artifact/hash/provenance failure |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL**, inherited from F13 and
prior reports; physical load address UNKNOWN). Every range below is **end-exclusive**.
`container_offset = 0x8FE3D20 + (VA − 0x40000000)`. RAM globals (`0x413A…`, `0x413C…`,
`0x413D…`, `0x413E…`) are outside the file image (`slice end = 0x40E38400`); they are
reached as literal-pool values, never read from the slice.

**Contracts built on (re-verified where used; not re-derived).**

* T-144 @ `9654215`, validated by T-145 @ `ed9e19a` (Finding F60): the `0xF802` installer
  `0x404CA3E8` is sent from `TurnOn WifiAp` `0x40583B40`, which the thread
  `NetLib_WifiAp_TurnOn_Thrd` `0x40583E9C` calls; the thread is created by `0x40583C74`.
* T-144's named residual: whether that creation is cold-boot or mode-entry conditional.
  This report answers exactly that.

### 0.1 Key ranges (absolute, end-exclusive)

| VA range | Slice offsets | Container offsets | Contents |
|---|---|---|---|
| `[0x404DB500, 0x404DB71C)` | `[0x4DB500, 0x4DB71C)` | `[0x94BF220, 0x94BF43C)` | dispatcher entry + `0xFC0000xx` compare chain |
| `[0x404DB5FC, 0x404DB600)` | `[0x4DB5FC, 0x4DB600)` | `[0x94BF31C, 0x94BF320)` | `b 0x404DD1A8` — the `0xFC000090` case edge |
| `[0x404DD1A8, 0x404DD1C4)` | `[0x4DD1A8, 0x4DD1C4)` | `[0x94C0EC8, 0x94C0EE4)` | case entry log + argument test |
| `[0x404DD1C4, 0x404DD340)` | `[0x4DD1C4, 0x4DD340)` | `[0x94C0EE4, 0x94C1060)` | state-gate group 1 (DSC capture/store/playback/error) |
| `[0x404DD340, 0x404DD34C)` | `[0x4DD340, 0x4DD34C)` | `[0x94C1060, 0x94C106C)` | invalid-argument / gate-abort status tail |
| `[0x404DD34C, 0x404DD3EC)` | `[0x4DD34C, 0x4DD3EC)` | `[0x94C106C, 0x94C110C)` | state-gate group 2 (state machine + AP-state helpers) |
| `[0x404DD3EC, 0x404DD3F4)` | `[0x4DD3EC, 0x4DD3F4)` | `[0x94C110C, 0x94C1114)` | `cmp r4,#0xff; bne main` |
| `[0x404DD3F4, 0x404DD4C4)` | `[0x4DD3F4, 0x4DD4C4)` | `[0x94C1114, 0x94C11E4)` | `0xff` sub-path (firmware/DPS mode; no thread create) |
| `[0x404DD4C8, 0x404DD5CC)` | `[0x4DD4C8, 0x4DD5CC)` | `[0x94C11E8, 0x94C12EC)` | main path state checks (DPS / 0x1010 / 0x2000 / other) |
| `[0x404DD5CC, 0x404DD7A8)` | `[0x4DD5CC, 0x4DD7A8)` | `[0x94C12EC, 0x94C14C8)` | final block; includes the thread create |
| `[0x404DD794, 0x404DD7A8)` | `[0x4DD794, 0x4DD7A8)` | `[0x94C14B4, 0x94C14C8)` | call block: `mov r0,r4; bl 0x40583C74; b epilogue` |
| `[0x404DD7A0, 0x404DD7A4)` | `[0x4DD7A0, 0x4DD7A4)` | `[0x94C14C0, 0x94C14C4)` | **the `bl 0x40583C74` word `0xEB029933`** |
| `[0x40583C74, 0x40583CD0)` | `[0x583C74, 0x583CD0)` | `[0x9567994, 0x95679F0)` | `0x40583C74`: `tx_thread_create` wrapper |
| `[0x40583E9C, 0x40583EFC)` | `[0x583E9C, 0x583EFC)` | `[0x9567BBC, 0x9567C1C)` | `NetLib_WifiAp_TurnOn_Thrd` |
| `[0x40583B40, 0x40583C00)` | `[0x583B40, 0x583C00)` | `[0x9567860, 0x9567920)` | `TurnOn WifiAp` (calls the installer at `0x40583B94`) |
| `[0x404CA3E8, 0x404CA468)` | `[0x4CA3E8, 0x4CA468)` | `[0x94AE108, 0x94AE188)` | PTP/IP bring-up helper (installer) |
| `[0x40402574, 0x4040260C)` | `[0x402574, 0x40260C)` | `[0x93E6294, 0x93E632C)` | UI pump: dequeue + dispatch one message |
| `[0x404024AC, 0x404024E4)` | `[0x4024AC, 0x4024E4)` | `[0x93E61CC, 0x93E6204)` | `0xFC00xxxx` → `0x404DB500` |
| `[0x400DEC84, 0x400DEFD8)` | `[0xDEC84, 0xDEFD8)` | `[0x90C29A4, 0x90C2CF8)` | `App_Main` body ending in the pump loop |
| `[0x400DEFD0, 0x400DEFD8)` | `[0xDEFD0, 0xDEFD8)` | `[0x90C2CF0, 0x90C2CF8)` | `bl 0x40402574; b 0x400DEFD0` |

The dispatcher `FUN_404db500` is recorded in the index only by its entry range
(`0x404DB500..0x404DC4CC`); Ghidra reports “3 address ranges”, and the case bodies used
here lie outside the recorded extent. `locate.py callers` therefore reports 0 callers for it
and for `0x40583C74`; that is an index-coverage artifact, not a negative (AGENTS.md trust
order). All caller claims below come from a whole-slice branch-target and literal/raw-word
census in the script.

---

## 1. What the script checks (and what it does not)

`t155_apstart_condition.py` is organised in sections C0–C8; each assertion prints PASS/FAIL
and the run fails closed (exit 2) on a slice hash/size mismatch before decoding a word.

* **C0** — provenance, tool versions, decoder controls: `0x404DD7A0` = `0xEB029933` decodes
  as `bl` to `0x40583C74` under both `xhalf.decode_word` and independent target arithmetic
  (`0x404DD7A8 + 0xA64CC`); negative control: `mov r0,r0` is rejected as a branch; the case
  body `[0x404DD1A8, 0x404DD7A8)` decodes as 384 contiguous A32 words with zero invalid
  words.
* **C1** — creator identity: `0x40583C74` calls `tx_thread_create` `0x40041138` with name
  `"ThrdWifiApPwrOn"` (`0x40BDBA3C`) and entry `0x40583E9C`; the thread entry calls
  `TurnOn WifiAp` after `uxtb` of its mode argument; `TurnOn WifiAp` calls the installer.
* **C2** — whole-image direct-edge/pointer census for the creator, thread entry,
  `TurnOn WifiAp` and installer.
* **C3** — generic symbolic evaluation of the `r2/r0` compare chain at `0x404DB500`
  (ldr-literal, movw/movt, add/sub of `r2`, `cmp r0`, `beq`/`bhi`/`blo`/`bne`/`b`) →
  35 `message id → case target` entries; default `0x404DE990`.
* **C4** — the case body's argument test, the `0xff` split, and the fact that `r4` (the
  message argument) is not written on the path to the call.
* **C5** — whole-image branch-target census into the case body; code-vs-data
  classification of external sources (code = source inside
  `[0x404DB500,0x404DC4CC)` or `[0x404DC800,0x404DE9E4)`); a basic-block CFG over the case
  body (82 blocks) and a dominator computation for the call block.
* **C6** — producer census for `0xFC000090`: raw dword count/sites, absence of movw/movt
  construction, and classification of every literal site as an external post or the
  internal self-repost.
* **C7** — sender classification: gate-free BLE sender vs five flag-gated UI senders; the
  BLE opcode `0xE60F` dispatch; scoped negatives for the unknown flag writer.
* **C8** — the boot path from the created `"host"` thread through `App_Main`'s pump loop to
  the dispatcher, and the absence of any launch-message producer in that path.

The script does **not** prove runtime behavior: that a retail camera posts the message, that
the queue ordering holds, or that the physical AP comes up. It proves the static creation
condition and the producer census.

---

## 2. The dispatcher and the `0xFC0000xx` switch

`FUN_404db500` starts at `0x404DB500` (`0xE92D4FF0` = `push {r4-r8,sb,sl,fp,lr}`,
`0xE24DDE4A` = `sub sp,sp,#0x4A0`, `0xE24DD00C` = `sub sp,sp,#0xC`). Its first real
instruction loads `r2 = 0xFC0000A2` from pool `0x404DC4CC` and enters a binary-search
compare chain on `r0` (the message id). Every node is a pair `ldr/movw/movt r2,=imm` (+
optional `sub`/`add r2,r2,#k`) followed by `cmp r0,r2` and `beq` (equality leaf) /
`bhi`+`blo` (subtree) / `bne` + `b` (equality leaf). The 35 leaves:

| message id | case target | message id | case target |
|---|---|---|---|
| `0xFC000001` | `0x404DB71C` | `0xFC0000A2` | `0x404DDA30` |
| `0xFC000002` | `0x404DB788` | `0xFC0000A4` | `0x404DDAE0` |
| `0xFC000003` | `0x404DB7FC` | `0xFC0000D0` | `0x404DB8B0` |
| `0xFC000010` | `0x404DB8C0` | `0xFC000100` | `0x404DD7A8` |
| `0xFC000011` | `0x404DB8FC` | `0xFC000101` | `0x404DD7B8` |
| `0xFC000013` | `0x404DCC08` | `0xFC000103` | `0x404DDB80` |
| `0xFC000014` | `0x404DBBF8` | `0xFC000104` | `0x404DDB88` |
| `0xFC000015` | `0x404DBC08` | `0xFC000105` | `0x404DD804` |
| `0xFC000020` | `0x404DCD5C` | `0xFC000106` | `0x404DD85C` |
| `0xFC000022` | `0x404DCE14` | `0xFC000110` | `0x404DDF30` |
| `0xFC000030` | `0x404DE564` | `0xFC000111` | `0x404DE064` |
| `0xFC000031` | `0x404DE82C` | `0xFC000112` | `0x404DE0A0` |
| `0xFC000032` | `0x404DE574` | `0xFC000114` | `0x404DE0E8` |
| **`0xFC000090`** | **`0x404DD1A8`** | `0xFC000115` | `0x404DE174` |
| `0xFC000091` | `0x404DD8C4` | `0xFC000116` | `0x404DE15C` |
| `0xFC0000A0` | `0x404DD944` | `0xFC000130` | `0x404DE1A0` |
| `0xFC0000A1` | `0x404DD9D8` | `0xFC000131` | `0x404DE330` |
| | | `0xFC000132` | `0x404DE3E8` |

Default (`no match`) is `0x404DE990`. The mapping is injective (35 distinct targets); every
target lies in the two decoded body ranges used by this task,
`[0x404DB500, 0x404DC4CC)` or `[0x404DC800, 0x404DE9E4)`. The case strings identify the
family: `MSG_UI_WIFI_APCMD_*` and `MSG_UI_WIFI_BLE_*`; the `0xFC000090` entry logs
`MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP [%d]` (`0x40BBAF20`).

**The `0xFC000090` edge.** At `0x404DB5F0` the switch computes `r2 = 0xFC000090`, `cmp
r0,r2` (`0x404DB5F8` `bne default`), and `0x404DB5FC` `b 0x404DD1A8` (`0xEA0006E9`). This
is the only branch into the case entry (`C3.8`/`C5.1`).

---

## 3. The `0xFC000090` case body

### 3.1 Entry and argument test (`[0x404DD1A8, 0x404DD1C4)`)

| VA | Word | Meaning |
|---|---|---|
| `0x404DD1A8` | `E51F0B74` | `ldr r0,[pc,#-0xB74]` → `0x40BBAF20` `"MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP [%d]"` |
| `0x404DD1AC` | `EBEC9BAC` | `bl 0x40004064` (log) |
| `0x404DD1B0` | `E3540005` | `cmp r4,#5` |
| `0x404DD1B4` | `13540003` | `cmpne r4,#3` |
| `0x404DD1B8` | `0A000001` | `beq 0x404DD1C4` (r4 ∈ {3,5}) |
| `0x404DD1BC` | `E35400FF` | `cmp r4,#0xFF` |
| `0x404DD1C0` | `1A00005E` | `bne 0x404DD340` (invalid argument → status tail) |

`r4` is the message's **second word** (`mov r4,r1` at `0x404DB518`); the branch to
`0x404DD1C4` is taken for `r4 = 3`, `r4 = 5`, and also for `r4 = 0xFF` (via fall-through).
Everything else is rejected at `0x404DD340` (`mov r0,#0x4000; bl 0x404CED80; b epilogue`;
`0x404CED80` stores an AP status and sends `0xED01`).

### 3.2 The two gate groups and the `0xff`/main split

`[0x404DD1C4, 0x404DD3EC)` checks, in order (all must be in the “not busy / not
special-mode” state; each failing path jumps to the status tail at `0x404DD334`):

| Test site | Reads | Failing log |
|---|---|---|
| `0x404DD1C4` | byte `0x413ACC27`; halfword `0x40E65950+0x1008` against `0x2050`/`0x2051`; `[0x40D65424]→+0x74`; `(halfword & 0xF0F0) == 0x2060` | `"== DSC capturing break !!"` (`0x40BBAF4D`) |
| `0x404DD228` | bytes `0x413B60F8`, `0x413B6EB5`, `0x413B5D1D`, `0x413ACB70`, `0x413ACF7A` | `"== DSC storing break !!"` (`0x40BBAF73`) |
| `0x404DD2BC` | byte `0x413ACB90`; halfword `∈ {0x1040,0x10A2,0x1041,0x10A1,0x1060}` | `"== DSC PB video busy break !!"` (`0x40BBAFDB`) |
| `0x404DD30C` | `bl 0x40583B30` (AP-state helper); result must not be 1 | `"== DSC PB DirectPrint break !!"` (`0x40BBB005`) |
| `0x404DD320` | `bl 0x404B3898`; result must not be 1 | `"== DSC Film Cam Complete break !!"` (`0x40BBB030`) |

Then `0x404DD34C` reads the same halfword `0x40E65950+0x1008`:

* `== 0x2000` → log `"== UI_MODE_VIEW_CREATE break !!"` (`0x40BBB05E`); `r0=2;
  bl 0x404CD764`; store `1` at `0x413CA9F8+0xB71`, store `r4` at `+0xB74`; ends
  `b 0x404DE9D8` — **AP-state path, no thread create**.
* `!= 0x2000` and `[0x40E06590+0xA0] != 0` → log `"== IsEnTimer_FilmCameraError break !!"`
  (`0x40BBB08A`) + the same AP-state tail — **no create**.
* `!= 0x2000`, `[0x40E06590+0xA0] == 0`, and halfword `== 0x1010` → `"== UI_MODE_PLAYBACK_RESTORE
  break !!"` (`0x40BBB0BC`) + `KillCounter_RestoreQVGAImage`, ends `b 0x404DE5B8` — **no create**.
* otherwise → `0x404DD3EC` `cmp r4,#0xFF`.
  * `r4 == 0xFF` → `0x404DD3F4` `bl 0x40583D10`; if it returns 0 → `bl 0x404C9D98`; if 0 →
    `0x404DE0E0` (`MSG_UI_WIFI_APCMD_ENTER_FIRMWARE_MODE` log tail). Otherwise falls to
    `0x404DD418`…`0x404DD4C4` → `b 0x404DDBB0`. **No thread create.**
  * `r4 ∈ {3,5}` → `0x404DD4C8` (**main path**).

### 3.3 The main path and the create (`[0x404DD4C8, 0x404DD7A8)`)

`0x404DD4C8` checks bit 0x20 of `[0x40DF22B4]` (optionally emits a status call), seeds
several UI flags, then reads the same halfword again at `0x404DD548`:

* `& 0xF000 == 0x8000` → logs `"== !! leave DPS first !! =="` (`0x40BBB139`), sends
  `0xF1000002` via `0x404D665C`, then **re-posts `0xFC000090` with the same argument**
  (`0x404DD5B8`–`0x404DD5C8` → `b 0x404DE5C0` → `bl 0x4006F330`) and returns.
* `== 0x2000` or `== 0x1000` → clears some `0x40E06590` fields, calls `0x4049F690`, and
  `b 0x404DD5CC`.
* anything else → fall-through to `0x404DD5CC`.

`0x404DD5CC` runs the final preparation (checks `0x40E65950+0x1008` against `0x1012`, then
calls several UI/prep helpers — `0x404AB454`, `0x40231658`, `0x4023058C`, `0x4021E054`,
`0x40534268`, `0x4043B2CC`, `0x404E7EA4`, `0x401FD800` — and `0x404C9D98`), and ends:

| VA | Word | Meaning |
|---|---|---|
| `0x404DD788` | `EBFFB182` | `bl 0x404C9D98` (read AP state) |
| `0x404DD78C` | `E3500000` | `cmp r0,#0` |
| `0x404DD790` | `1A000001` | `bne 0x404DD79C` (already on → skip status) |
| `0x404DD794` | `E3040002` | `movw r0,#0x4002` |
| `0x404DD798` | `EBFFC578` | `bl 0x404CED80` (status/notify) |
| `0x404DD79C` | `E1A00004` | `mov r0,r4` (**the message argument is the mode**) |
| `0x404DD7A0` | `EB029933` | **`bl 0x40583C74`** |
| `0x404DD7A4` | `EA000485` | `b 0x404DE9C0` (epilogue) |

`r4` is not written anywhere in `[0x404DD4C8, 0x404DD7A8)` (`C4.10`), so the creator
receives the original message argument.

### 3.4 Reachability proof (C5)

* Branch-target census over all 14,910,464 B: five **code** external branches target the
  case-body range — `0x404DB5FC → 0x404DD1A8` (the case edge), and
  `0x404DBC04 → 0x404DD5BC`, `0x404DCBF0 → 0x404DD5C0`, `0x404DCD58 → 0x404DD5C0`,
  `0x404DCDEC → 0x404DD5C4` (four other cases sharing the tail block at
  `[0x404DD5A4, 0x404DD5CC)`, which ends `b 0x404DE5C0` and **cannot** reach the call).
  One further candidate, `0x40AAA1AC → 0x404DD4E4`, lies in a high-entropy data region
  (neighbours are random words; the source is outside every function extent) and is a
  decode coincidence, not code.
* No raw dword in the image equals any block head (`0x404DD1A8`, `0x404DD1C4`,
  `0x404DD4C8`, `0x404DD5CC`, `0x404DD794`, `0x404DD7A0`); no indirect `ldr pc`/`ldm …pc`/
  `bx`/`blx reg` in the decoded body ranges `[0x404DB500, 0x404DC4CC)` and
  `[0x404DC800, 0x404DE9E4)` (linear A32 scan).
* Basic-block CFG over `[0x404DD1A8, 0x404DD7A8)` (82 blocks, 132 edges); every path from
  the case entry to the call block is forced through the argument test and every state gate
  — each of the following **dominates** the call block: `0x404DD1A8`, `0x404DD1C4`,
  `0x404DD228`, `0x404DD2BC`, `0x404DD30C`, `0x404DD320`, `0x404DD34C`, `0x404DD364`,
  `0x404DD398`, `0x404DD3EC`, `0x404DD4C8`, `0x404DD5CC`.

Therefore: **the create is reachable iff the `0xFC000090` case is dispatched with `r4 ∈
{3,5}` and the gate chain passes.** The switch edge is the only code entry into that graph.

---

## 4. What the creator is — and the rest of the chain

`0x40583C74` (`[0x40583C74, 0x40583CD0)`, `C1`):

| VA | Word | Meaning |
|---|---|---|
| `0x40583C74` | `E92D4030` | `push {r4,r5,lr}` |
| `0x40583C78` | `E59F5050` | `ldr r5,=0x413DC9D8` (thread-control global) |
| `0x40583C80` | `E5953044` | `ldr r3,[r5,#0x44]` (`ghWifiAPPowerOnThrd`) |
| `0x40583C8C` | `E1A02000` | `mov r2,r0` (mode → create argument) |
| `0x40583C98` | `E59F0034` | `ldr r0,=0x40BDBA17` `"***** ghWifiAPPowerOnThrd NOT NULL"` (duplicate guard) |
| `0x40583CB4` | `E59F001C` | `ldr r0,=0x40BDBA3C` `"ThrdWifiApPwrOn"` |
| `0x40583CB8` | `E59F101C` | `ldr r1,=0x40583E9C` (thread entry) |
| `0x40583CBC` | `EBEAF51D` | `bl 0x40041138` (`tx_thread_create`) |
| `0x40583CC0` | `E5850044` | `str r0,[r5,#0x44]` (store handle) |

The thread entry `0x40583E9C` logs `"[%s] Start [%d]"`, does `uxtb r0,r4`, and
`bl 0x40583B40` (`TurnOn WifiAp`, `0x40583EBC`). `TurnOn WifiAp` calls the installer
`0x404CA3E8` at `0x40583B94` on its “AP not already started” path; the installer sends the
`0xF802` message that installs the `0x405802A0` PTP/IP callback (T-144/T-145, re-verified
edges only).

**Sole-caller census (whole image, C2):**

| Target | Direct branches | Literal refs | Raw dwords |
|---|---|---|---|
| `0x40583C74` (creator) | **only `0x404DD7A0`** | none | none |
| `0x40583E9C` (thread entry) | none (literal only) | only `0x40583CB8` (inside the creator) | — |
| `0x40583B40` (`TurnOn WifiAp`) | `0x40583EBC` (thread entry), `0x40671F34` (`Deb_NetTest` debug path) | none | none |
| `0x404CA3E8` (installer) | **only `0x40583B94`** (inside `TurnOn WifiAp`) | none | none |

Scoped negative: this is a direct-branch + literal + raw-word census. It cannot see a
computed branch target, a table built at runtime, another instruction mode, or another
core/image.

---

## 5. Who posts `0xFC000090` — the producer census (C6/C7)

**Raw-word census: exactly 7 dwords equal `0xFC000090` in the whole 14.9 MB image**, at
pool slots `0x4021AC18`, `0x4041DD64`, `0x40424070`, `0x404BC60C`, `0x404CE814`,
`0x404DC6B8`, `0x40566000`. No `movw`/`movt` pair builds `0xFC000090` or its base
`0xFC000000` anywhere. Each of the 7 pool slots is loaded into `r0` by exactly one
`ldr r0,=0xFC000090` instruction; six of those flows reach `bl 0x4006F330` (the event-post
wrapper: `push {r0-r3,r4,lr}; stm sp,{r0-r3}; r0=1; bl 0x4006993C`), and one is the internal
deferral (below).

| # | Load site | Following post | Enclosing role (evidence) | Guard before the post | Argument |
|---|---|---|---|---|---|
| 1 | `0x4021AA04` | `0x4021AA14` `bl 0x4006F330` | `ViewMenuHandlerPairing` (`__func__` at `0x4021A8C4`) | `ldrb r3,[0x413CB569]; cmp r3,r5(#0); beq skip` | `r1=[0x413CB56C]` |
| 2 | `0x4041DF28` | `0x4041DF30` | UI mode handler logging `"UIMode_ViewMain"` (`0x40B900CE`) | same flag test (`0x4041DF00`) | `r1=[0x413CB56C]` |
| 3 | `0x40424FD8` | `0x40424FE0` | view-create handler, log `"*** Need launch WIFI AP after view create"` (`0x40B93F55`) | same flag test (`0x40424FB0`) | `r1=[0x413CB56C]` |
| 4 | `0x404BC514` | `0x404BC524` | `FUN_404bb734` `FilmCamMain` (`"UIMode_FilmCamMain"`) | same flag test (`0x404BC4E8`) | `r1=[0x413CB56C]` |
| 5 | `0x404CE7EC` | `0x404CE7F4` | `BTInterface_SetFromAPP_FunctionLaunchRequest` (`__func__`) | **none**; posts when the 16-bit request ∈ {3,5,0xff} | `r1=[r4]` (payload halfword) |
| 6 | `0x40565F84` | `0x40565F8C` | `FUN_40565d4c`, image-restore flow (`"End Restore"`, `"KillCounter_RestoreImage"`) | same flag test (`0x40565F60`) | `r1=[0x413CB56C]` |
| 7 | `0x404DD5B8` | `0x404DE5C0` `bl 0x4006F330` | **inside the `0xFC000090` case body itself** (DPS `0x8000` path) | the state gate at `0x404DD548` | `r1=r4` (same argument) |

Sites 1–6 are the only *external* producers. Site 7 is a **deferred re-post** of the same
message: it can only run after the message was already delivered, so it does not make the
branch boot-unconditional.

### 5.1 The gate-free BLE sender (site 5) — the primary trigger

`0x404CE7B4` (`BTInterface_SetFromAPP_FunctionLaunchRequest`):

| VA | Word | Meaning |
|---|---|---|
| `0x404CE7B4` | `E1D410B0` | `ldrh r1,[r4]` (16-bit request from the payload pointer) |
| `0x404CE7C0` | `…` | log `"pFunctionLaunch->FunctionLaunchRequest=0x%04x"` |
| `0x404CE7CC` | `E3510003` | `cmp r1,#3` |
| `0x404CE7D0` | `13510005` | `cmpne r1,#5` |
| `0x404CE7E0` | `E35100FF` | `cmp r1,#0xFF` |
| `0x404CE7E8..F4` | — | `r0=0xFC000090; r2=r3=0; bl 0x4006F330` |

Its only direct caller is `0x405B7CC4`, inside the BLE message dispatcher: at `0x405B78AC`
`movw r3,#0xE60F; cmp r4,r3; bne default; b 0x405B7CC0`, and `0x405B7CC0` does
`ldr r0,[r7,#8]; bl 0x404CE7B4`. So **inbound BLE opcode `0xE60F` carries a
`FunctionLaunchRequest` payload; value 3 or 5 (also 0xff) posts the launch message.**

Grade: the call edge and the value test are **DIRECT**. That the `[r7+8]` payload is
host-supplied by the paired app is **PROVISIONAL** (function name and message-structure
call site; the BLE pairing/authentication state is not examined here).

### 5.2 The five flag-gated UI senders

Each of sites 1–4 and 6 reads the RAM byte `0x413CB569` and skips the post when it is zero;
the argument is the 32-bit word `0x413CB56C` (`FunctionLaunchRequest`). The strings in the
case body's gate chain (`"== DSC capturing break !!"`, `"== DSC storing break !!"`,
`"== DSC Film Cam Complete break !!"`, `"== !! leave DPS first !! =="`, …) show a
**deferred-launch** design: the request is posted when the camera’s UI mode is free.

The **writer of `0x413CB569` was not located** (T155-C8, UNKNOWN; scoped negatives in §8).
The five UI senders therefore cannot be fully characterized, but they are all *runtime UI
handlers*, not boot code.

### 5.3 The struct

`0x413CB569` and `0x413CB56C` are `+0x11` and `+0x14` of a RAM struct at `0x413CB558`
(outside the file image, so not file-backed). Literal references to the base occur at eight
sites; seven literal references target the flag byte and five target the request word. No
byte/word store to `+0x10`, `+0x11` or `+0x14` through any of those eight base references was
found in the 0x100 bytes after each reference (C7.16–C7.19).

---

## 6. The boot path (C8)

The dispatcher is live from app start, but nothing in that path posts the launch message.

1. A thread named `"host"` is created with entry `0x400DFD78`: at `0x400DFE58`
   `ldr r2,=0x400DFD78` (pool `0x400DFE80`), `0x400DFE60` `ldr r0,=0x40B11533 "host"`,
   `0x400DFE64` `bl 0x4000C420`; the handle is stored at `[0x40E6BCA4+4]`.
   *(The create call is DIRECT; that this is a cold-boot init site is PROVISIONAL — the
   enclosing function is unindexed and its callers were not enumerated.)*
2. `0x400DFD78` calls `0x40207B60` (`0x400DFDAC`); `0x40207B60` is
   `mov r0,#0; mov r1,r0; b 0x400DEC84`. Ghidra records `0x400DEC84` as a body range of
   `FUN_40207b60`.
3. `0x400DEC84` is the `App_Main` body (module log `"App_Main"` at `0x40AF6CD9`);
   `[0x400DEC84, 0x400DEFD8)` ends in the never-returning pump loop
   `0x400DEFD0: bl 0x40402574; b 0x400DEFD0`.
4. `0x40402574` dequeues one event (`bl 0x4006F34C`) and calls `0x40400D50`
   (`0x404025F8`) with the dequeued `(r0..r3)`.
5. `0x40400D50` is the `MSG_UI_*` dispatcher. Its generic tail at `0x404024AC` computes
   `r6 = (msg >> 16) << 16`, `cmp r6,#0xFC000000` (`0x404024B4`), and for the `0xFC00xxxx`
   class calls `0x404DB500` (`0x404024C4`). The other direct calls to `0x40400D50`
   (`0x404020C4`, `0x4040CEEC`, `0x40410764`, `0x40420B3C`, `0x40423338`) pass `0xF2000080`
   or `0xF100000B`, never the launch id.

The `App_Main` body contains **zero** occurrences of the dword `0xFC000090` and zero
literal references to `0x413CB569`/`0x413CB56C`; no sender site lies in the boot ranges.
Combined with the producer census (only the six runtime senders and the self-repost), there
is **no static boot/init producer** of the launch message.

---

## 7. Claims

| ID | Claim | Result | Grade |
|---|---|---|---|
| **T155-C1** | The word at `0x404DD7A0` is `bl 0x40583C74` (`0xEB029933`; target arithmetic re-derived) | **PASS** | CONFIRMED (bytes + two decoders) |
| **T155-C2** | `0x40583C74` creates thread `"ThrdWifiApPwrOn"` with entry `0x40583E9C`; the entry calls `TurnOn WifiAp`; `TurnOn WifiAp` calls installer `0x404CA3E8` | **PASS** | CONFIRMED (words + string literals; installer edge re-verified) |
| **T155-C3** | `0x40583C74` has exactly one direct caller (`0x404DD7A0`), no literal pointer and no raw-word pointer; `0x40583B40` has only the thread-entry and `Deb_NetTest` callers; `0x404CA3E8` has only the `TurnOn WifiAp` caller | **PASS** (scoped direct/literal/raw census) | CONFIRMED within the stated scan; indirect/computed paths UNKNOWN |
| **T155-C4** | The dispatcher `0x404DB500` maps `0xFC000090 → 0x404DD1A8`; the case entry is reached only by `0x404DB5FC`; the entry log names `MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP` | **PASS** | CONFIRMED (35-entry map; whole-image branch census) |
| **T155-C5** | The only code entry into the graph that reaches the call is the switch edge; four other cases enter a shared tail that exits to `0x404DE5C0`; the call block is dominated by the arg test and every state gate; no indirect transfer in the decoded ranges | **PASS** | CONFIRMED for the decoded image/ranges; computed branches outside the scan UNKNOWN |
| **T155-C6** | The create is reached only for argument `r4 ∈ {3,5}`; `r4 = 0xff` takes the firmware-mode sub-path; other values abort; `r4` is forwarded unmodified | **PASS** | CONFIRMED |
| **T155-C7** | Exactly seven `0xFC000090` dwords exist; six are external posts, one is the internal deferral; no `movw`/`movt` construction | **PASS** | CONFIRMED (whole-image word census) |
| **T155-C8** | Six external senders: one gate-free BLE `0xE60F` handler (request ∈ {3,5,0xff}); five UI handlers gated on `0x413CB569` with argument `0x413CB56C`; the flag’s writer is not in any located reference | **PASS** (structure) / **INCONCLUSIVE** (flag writer) / payload provenance **PROVISIONAL** | mixed, as stated |
| **T155-C9** | The branch is **not** reached unconditionally at cold boot; it requires the runtime `MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP` message; no boot/init producer exists | **PASS-mode-conditional** | CONFIRMED for static code; runtime posting not observed |
| **T155-C10** | L5d (the installer is on the AP-start path) is **DIRECT conditional on `0xFC000090` with argument 3/5**; it is not unconditional-for-retail | **PASS-mode-conditional** | as above |

### Link grades for the creation path

| Link | Evidence | Grade |
|---|---|---|
| Sender → event queue | `bl 0x4006F330` (push r0–r3, enqueue type 1) | DIRECT |
| Queue → pump | `bl 0x4006F34C` dequeue, four words → `0x40402574` | DIRECT |
| Pump → UI dispatcher | `0x404025F8 bl 0x40400D50`; `0x40400D50` tail dispatches on `(msg>>16)<<16` | DIRECT |
| UI dispatcher → sub-dispatcher | `0x404024C4 bl 0x404DB500` for `msg & 0xFFFF0000 == 0xFC000000` | DIRECT |
| Sub-dispatcher → case | compare chain, `0x404DB5FC b 0x404DD1A8` | DIRECT |
| Case → creator | `0x404DD7A0 bl 0x40583C74` | DIRECT |
| Creator → thread | `tx_thread_create(0x40041138)`, entry `0x40583E9C` | DIRECT |
| Thread → `TurnOn WifiAp` | `0x40583EBC bl 0x40583B40` | DIRECT |
| `TurnOn WifiAp` → installer | `0x40583B94 bl 0x404CA3E8` | DIRECT (T-144/T-145; re-verified) |
| Boot/init → any producer | none found | **UNKNOWN-negative** (scoped) |
| Flag writer `0x413CB569` | not located | **UNKNOWN** |
| BLE payload provenance | `[r7+8]` pointer into the BLE message struct | **PROVISIONAL** |

---

## 8. Scoped negatives and blind spots

1. **Sole caller of the creator.** Whole-slice B/BL/BLX(imm) census + `literal_refs` + raw
   dword scan. Blind spots: computed branch targets, runtime-built tables, other instruction
   modes, other cores/images.
2. **Only switch edge enters the case graph.** Whole-slice branch census, raw-dword census
   of block heads, and a no-indirect-transfer scan of the decoded ranges. The census found
   four genuine cross-case tail branches and one data coincidence; none of the four reaches
   the call. Blind spots: computed branches, table-driven dispatch outside the decoded
   ranges, and any code that writes a return address into the queue.
3. **No boot producer.** `App_Main`/pump ranges contain no `0xFC000090` dword and no flag
   reference; the seven producers are all outside those ranges. Blind spot: a computed
   message id (none found by raw/movw/movt census) or a producer in another component.
4. **Flag writer.** Not found. The seven literal references to `0x413CB569` are loads; the
   eight literal references to the struct base `0x413CB558` contain no store covering
   `+0x10/+0x11/+0x14` in the 0x100 bytes after each reference; no struct-base-derived
   `strb [r,#0x11]` exists. Blind spots: a different alias/base, register-offset or
   table-copy stores, writes from another core/component, or an instruction pattern outside
   these classes.
5. **Runtime.** No claim that a retail camera posts the message, that the queue ordering
   holds, or that the physical AP comes up. The physical load address remains inherited
   (`0x40000000`), not proven here.

**Alternative interpretation considered.** “The AP-start thread might be started by a boot
path independent of this switch.” Excluded for the in-image code because (i) the creator has
exactly one caller, (ii) that caller is inside the `0xFC000090` case, (iii) the only code
entry into the case graph is the `0xFC000090` switch edge, and (iv) the launch message has
no boot producer. A path in another image/core is not excluded but would be outside this
task’s input.

---

## 9. What this does to L5d

T-144/T-145 validated: `NetLib_WifiAp_TurnOn_Thrd` → `TurnOn WifiAp` → `0x404CA3E8` →
`HCE_RemoteDevice_SendMsg(0xF802)` → callback slot `0x413E9C34`. The missing hop was
“**who creates `NetLib_WifiAp_TurnOn_Thrd`, and when**”.

Answer: `MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP` (`0xFC000090`) with argument 3 or 5, delivered
through the app’s UI message pump, subject to the DSC/playback/DPS state gates. The
practical routes are (a) an inbound BLE `0xE60F` `FunctionLaunchRequest` (PROVISIONAL host
provenance) and (b) five UI handlers gated by a pending-launch flag (writer UNKNOWN).

So **L5d is DIRECT conditional on a named runtime message**, not unconditional at retail
cold boot. The runtime-gate list for the filename chain gains exactly one item:
`MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP (0xFC000090), arg ∈ {3,5}, gate chain in §3.2–3.3`.

There is a *separate*, weaker operational statement worth keeping distinct: if the only way
the product brings the AP up is `TurnOn WifiAp` (this path or the `Deb_NetTest` debug path,
both of which call the installer), then any host that can reach the camera’s PTP-IP surface
implies the installer ran. That conditional-on-AP-provenance statement is **not proven
here** (the Linux-side AP bring-up was not examined) and is the next experiment.

---

## 10. Single best next experiment

**Census the AP bring-up outside this path.** In the same slice and the Linux-side
components, enumerate every caller/writer that can start the WiFi AP or initialise the
PTP/IP service without passing through `TurnOn WifiAp` `0x40583B40`/`0x404CA3E8`:
callers of `0x404C9CC8`/`0x405E5E1C`/`0x40582D24` around the AP path, the `NetLib` AP-enable
surface, and any other writer of the callback slot `0x413E9C34` or the PTP/IP init flag
`0x413E7C08`. PASS (no such path) upgrades L5d to *operationally* unconditional with respect
to any host that can reach PTP-IP; FAIL/INCONCLUSIVE keeps the runtime message as the named
condition. Bounded, offline, ~3–5 functions.

Secondary (smaller): trace the writer of `0x413CB569` by following the BLE request handler’s
writes to the `0x413CB558` struct (aliases/register-offset stores), which would name the UI
retry trigger precisely.

---

## 11. Notes for the lead

* No correction to T-144/T-145 claims is needed. T-144’s `0x40583C74`/`0x404DD7A0` pointer is
  confirmed; T-144’s named residual is now answered.
* `locate.py callers 0` for `0x40583C74` and `0x404DB500` is an index-coverage artifact
  (multi-range bodies), not evidence of no callers. The index’s 38.5 % coverage caveat
  applies.
* The dispatcher’s switch is a pure compare chain: no jump table, no indirect transfer in
  the decoded ranges, which makes the reachability argument stronger than a typical
  table-driven switch.
* The internal re-post (`0x404DD5B8`) is a deferral channel; it should not be counted as an
  independent producer when revising canonical records.

---

## 12. Artifacts

* `scripts/disassembly/t155_apstart_condition.py` — 167 assertions; sections C0–C8;
  `python3 scripts/disassembly/t155_apstart_condition.py` → 167 PASS / 0 FAIL, exit 0.
* This report: `research/disassembly/T-155-apstart-condition.md`.
* Commit and push per the task handoff; T-154’s files were not read or written.
