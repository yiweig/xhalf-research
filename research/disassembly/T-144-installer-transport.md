# T-144 — the installer message that carries `0x405802A0` into `[0x413E9C34]`

**Task:** T-144 (`disassembly-analyst`), under the owner-approved **fourth narrow T-056
exception (2026-11-21, covering T-143 and T-144)**. Scope is exactly the installer
transport for the callback constant `0x405802A0`; the T-056 STOP otherwise stands. No
UPD bytes were opened, no device/USB/network/emulation interaction, no new extraction, no
Linear/Notion writes, nothing promoted. The legacy `fujifilm-firmware-playground`
repository was not read.

**Status:** investigative, pending independent validation (T-143 is a disjoint question on
the same slice; combined validation is a separately chartered task).

**Answer in one line each**

* **(a) PASS — the writer is `HCE_RemoteDevice_SendMsg` (0x405B860C), case message id
  `0xF802`, called from a PTP/IP service bring-up helper at `0x404CA3E8` via
  `movw r0,#0xF802; bl 0x405B860C` at `0x404CA44C`/`0x404CA450`.** The payload is the
  literal pool word `0x405802A0` (`ldr r2,[pc,#0xA4]` → `0x405B93DC`) stored at
  `[msg+8]` (`str r2,[r4,#8]`, `0x405B933C`).
* **(b) PASS — the message rides the in-image ThreadX `HceWiFiMsgQueue`** (RAM control
  block `0x413E2338`; 8-byte ring-buffer entries; consumer thread `WiFiMsgQueue_ThreadEntry`
  `0x405B6B9C`). The writer maps `0xF802` → `0x5001` (`HceWiFi_TransferHceRemote2WiFiDeviceMsg`,
  `0x405FE800`); the send router `0x405E5BF0` classifies key `0x5001 & 0x0F00F000 = 0x5000`
  onto the **urgent** queue; the consumer dispatches the `0x5000` class to
  `HceWiFi_PTPIP_WiFiCore` (`0x405FB430`), whose `0x5001` case reads `msg[8]` and calls
  `HceWiFi_PTPIPResponder_SetSysPTPCallback` (`0x406192C0`). **No DualosIpc, USB, or host
  bytes are on this leg.**
* **(c) PASS — it is sent when the device starts its own WiFi access point:**
  `NetLib_WifiAp_TurnOn_Thrd` (`0x40583E9C`) → `TurnOn WifiAp` (`0x40583B40`) →
  `0x404CA3E8` → `0xF802`. The queue transport itself is created earlier, at **Linux
  power-on** (`NetLib_Linux_PowerOn_Thrd` → `PowerOn Linux` → `HceWiFiMsgQueue_Init`).
  The installer is **not** triggered by an inbound host PTP/IP packet.
* **(d) PASS-boot-internal — the callback constant is a compile-time word in the image and
  the producer is local code; the host cannot supply it.** One re-scope the sealed chain
  did not grade: `[0x413E9C34]` is a **first-writer-wins** slot (flag `0x413E7C08`, set by
  `HceWiFi_PTPIP_Init`, cleared by `HceWiFi_PTPIP_DeInit`), and a **second, in-image**
  installer exists on the debug-shell `linux` path (`0x4061802C` sends `0x5001` with payload
  `0x40617F50`). Both pointers are in-image; neither is host-supplied. On the normal AP
  path the first writer is the `0xF802` installer, so L5 converts to **DIRECT conditional
  on execution order**, not PROVISIONAL.

---

## 0. Provenance, reproduction, address model

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = container `[0x8FE3D20, 0x9E1C120)` |
| APP slice size / SHA-256 | **14,910,464 B** (`0xE38400`) / `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed this task**, matches the charter pin) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (inherited; **not** used for any assertion here) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice verification, `branch_target`, `decode_word`) for every assertion; Capstone 5.0.7 ARM/LE **interactive exploration only — no assertion depends on it**; REA **not used** (Ghidra provider unconfigured, not needed) |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL-strong**; physical load
address UNKNOWN). Every range is **end-exclusive**. Slice offset = `VA − 0x40000000`;
absolute container offset = `0x8FE3D20 + slice_offset`. The RAM globals named below
(`0x413D…`, `0x413E…`) are **outside** the file image (`slice end = 0x40E38400`); they are
reached as literal-pool *values*, never read from the slice.

```sh
python3 scripts/disassembly/t144_installer_transport.py        # 138 PASS, 0 FAIL, exit 0 (~1.3 s)
python3 scripts/disassembly/t144_installer_transport.py -v     # per-check detail
```

The script fails closed (exit 2) on a slice hash/size mismatch before decoding a word,
exits 1 on any FAIL, writes nothing, and is deterministic (two runs byte-identical).

### 0.1 Decoder controls (what the script checks first)

`T144-C0.1…C0.6` are assertions, not prose:

* branch control: `0x405B916C` decodes as `beq` → `0x405B9318`, and the whole-slice branch
  census finds exactly that one site for `0x405B9318`;
* LDR-literal control: `0x405B9330` → pool `0x405B93DC` = `0x405802A0`;
* MOVW control: `0x404CA44C` → `movw r0,#0xF802`;
* single-data-transfer control: `0xE5842008` → `str r2,[r4,#8]` (P=1,U=1,B=0,W=0,L=0,Rn=r4,Rd=r2,imm=8);
* negative control: `0xE1A00000` (`mov r0,r0`) is rejected as a data transfer.

### 0.2 Key source ranges (absolute, end-exclusive)

| VA range | Slice offset range | Container offset range | Contents |
|---|---|---|---|
| `[0x404CA3E8, 0x404CA468)` | `[0x4CA3E8, 0x4CA468)` | `[0x94AE108, 0x94AE188)` | PTP/IP bring-up helper (installer call) |
| `[0x405B860C, 0x405B93CC)` | `[0x5B860C, 0x5B93CC)` | `[0x959C32C, 0x959D0EC)` | `HCE_RemoteDevice_SendMsg` |
| `[0x405B9164, 0x405B9348)` | `[0x5B9164, 0x5B9348)` | `[0x959CE84, 0x959D068)` | `0xF802` case (constant + store) |
| `[0x405E5BF0, 0x405E5CA8)` | `[0x5E5BF0, 0x5E5CA8)` | `[0x95C9910, 0x95C99C8)` | queue send router |
| `[0x405B6B9C, 0x405B6DE0)` | `[0x5B6B9C, 0x5B6DE0)` | `[0x959A8BC, 0x959AB00)` | `WiFiMsgQueue_ThreadEntry` |
| `[0x405FE800, 0x406013D0)` | `[0x5FE800, 0x6013D0)` | `[0x95E2520, 0x95E50F0)` | `HceWiFi_TransferHceRemote2WiFiDeviceMsg` (**report-derived extent; the index extent `0x405FF7F4` is truncated — see §2.3**) |
| `[0x405FB430, 0x405FB53C)` | `[0x5FB430, 0x5FB53C)` | `[0x95DF150, 0x95DF25C)` | `HceWiFi_PTPIP_WiFiCore` (`0x5001` handler) |
| `[0x406192C0, 0x406192E4)` | `[0x6192C0, 0x6192E4)` | `[0x95FCFE0, 0x95FD004)` | `HceWiFi_PTPIPResponder_SetSysPTPCallback` |
| `[0x40618B84, 0x40618BA0)` | `[0x618B84, 0x618BA0)` | `[0x95FC8A4, 0x95FC8C0)` | slot invocation (`blx [state+0x34]`) |
| `[0x40583B40, 0x40583C00)` | `[0x583B40, 0x583C00)` | `[0x9567860, 0x9567920)` | `TurnOn WifiAp` |
| `[0x40583E9C, 0x40583EFC)` | `[0x583E9C, 0x583EFC)` | `[0x9567BBC, 0x9567C1C)` | `NetLib_WifiAp_TurnOn_Thrd` |
| `[0x40582D68, 0x40582DC4)` | `[0x582D68, 0x582DC4)` | `[0x9566A88, 0x9566AE4)` | `PowerOn Linux` (queue init) |
| `[0x405B7074, 0x405B72C0)` | `[0x5B7074, 0x5B72C0)` | `[0x959AD94, 0x959AFE0)` | `HceWiFiMsgQueue_Init` |
| `[0x40618268, 0x40618298)` | `[0x618268, 0x618298)` | `[0x95FBF88, 0x95FBFB8)` | second (`linux` debug) installer send |

---

## 1. (a) The writer: `HCE_RemoteDevice_SendMsg`, case `0xF802`

### 1.1 The call — **PASS**

`0x404CA3E8` is a **PTP/IP service bring-up/reset helper** (role PROVISIONAL, from its
callees; it has no own `__func__` log): it creates a ramdisk (`bl 0x404721AC` =
`View_RamDiskCreate`), clears a flag at `0x413DA6A0`, frees/allocates the PTP/IP interface
buffer at `0x413DA594`, initialises the object/log lists
(`PTPIPInterface_ObjectHandleListInit` `0x40578C38`, `PTPIPInterface_LogFileListInit`
`0x4057916C`), and — at `0x404CA44C` — does:

| VA | Word | Meaning |
|---|---|---|
| `0x404CA44C` | `E30F0802` | `movw r0,#0xF802` |
| `0x404CA450` | `EB03B86D` | `bl 0x405B860C` (`HCE_RemoteDevice_SendMsg`) |

The `0xF802` literal is the **only** `movw r0,#0xF802` in the 14,910,464-byte image
(T144-C18). `0x405B7324` and `0x405B9164` are `movw r3,#0xF802` *comparisons*; `0x405FE190`
is an unreferenced `movw r0,#0xF802; pop` return stub in the adjacent mapping code;
`0x40DDB368` is a data-region coincidence (see §8).

### 1.2 The writer function — **PASS**

`0x405B860C` (`[0x405B860C, 0x405B93CC)`) is a large switch over the message id (r5), with
the self-name `HCE_RemoteDevice_SendMsg` at `0x40BE2344` and the entry/mapping logs
`" === Remote_Send === 0x%X"` (`0x40BE2814`) and
`"[%s] HceMsg:0x%X RemoteMsg:0x%X"` (`0x40BE2894`). It allocates a 12-byte message
descriptor (`r4 = malloc(0xC)`) and a 24-byte state descriptor (`r6 = malloc(0x18)`).

**The `0xF802` case** (T144-C4), reached from the switch tree at `0x405B9164`
(`movw r3,#0xF802; cmp r5,r3; beq 0x405B9318`):

| VA | Word | Meaning |
|---|---|---|
| `0x405B9330` | `E59F20A4` | `ldr r2,[pc,#0xA4]` → pool `0x405B93DC` |
| `0x405B93DC` | `405802A0` | **the callback constant** (`Hce_PTP_RecvPacket_Process`) |
| `0x405B9334` | `E3A03004` | `mov r3,#4` |
| `0x405B9338` | `E5843004` | `str r3,[r4,#4]` (message length = 4) |
| `0x405B933C` | `E5842008` | `str r2,[r4,#8]` (**the callback**) |
| `0x405B9340` | `E5863008` | `str r3,[r6,#8]` (state length = 4) |
| `0x405B9344` | `E5867010` | `str r7,[r6,#0x10]` (state buffer) |

So the message is `{id=mapped, len=4, value=0x405802A0}` and its state is
`{…, len=4, buffer}`. The `0x405B860C` function is the **writer**; the value is a
compile-time pool word, not a host field.

### 1.3 Tail: map the id, store it, route — **PASS**

| VA | Word | Meaning |
|---|---|---|
| `0x405B939C` | `E1A00005` | `mov r0,r5` (the original HCE id `0xF802`) |
| `0x405B93A0` | `EB011516` | `bl 0x405FE800` (`HceWiFi_TransferHceRemote2WiFiDeviceMsg`) |
| `0x405B93AC` | `E5840000` | `str r0,[r4]` (mapped id → `msg[0]`) |
| `0x405B93C8` | `EA00B208` | tail branch to `0x405E5BF0` (queue router) |

---

## 2. The mapping `0xF802 → 0x5001` — **PASS**

### 2.1 The mapper and its guard

`0x405FE800` self-identifies as `HceWiFi_TransferHceRemote2WiFiDeviceMsg` (`0x40C09AED`).
The `0xF8xx` sub-tree is a two-comparison guard:

| VA | Word | Meaning |
|---|---|---|
| `0x406000D4` | `E30F3803` | `movw r3,#0xF803` |
| `0x406000DC` | `0A00032B` | `beq 0x40600D90` (returns `0x5010`) |
| `0x406000E0` | `8A000007` | `bhi 0x40600104` (values > `0xF803` leave the group) |
| `0x406000E4` | `E30F3801` | `movw r3,#0xF801` |
| `0x406000EC` | `0A000323` | `beq 0x40600D80` (returns `0x5000`) |
| `0x406000F0` | `8A000324` | `bhi 0x40600D88` (values > `0xF801`) |

Given the upper guard (`> 0xF803` leaves) and the equality at `0xF803`, the only value
satisfying `> 0xF801` at `0x406000F0` is **`0xF802`**. The three return stubs are:

| VA | Word | Return |
|---|---|---|
| `0x40600D80` | `E3A00A05` | `0x5000` (for `0xF801`) |
| `0x40600D88` | `E3050001` | **`0x5001`** (for `0xF802`) |
| `0x40600D90` | `E3050010` | `0x5010` (for `0xF803`) |

The whole-slice branch census finds **exactly one** branch to `0x40600D88` in the mapper
body, at `0x406000F0` (T144-C7.1). So the `0x405802A0`-carrying message is mapped to
`0x5001`.

### 2.2 The message struct is consistent end to end

Writer: `[msg+0] = id`, `[msg+4] = 4`, `[msg+8] = 0x405802A0`.
Receiver: `ldr r5,[pair]` → msg; `ldr r3,[r5]` → id; `ldr r0,[r5,#8]` → callback.
The same offsets are used on both sides (T144-C4.6/C4.7, C13.3/C13.7).

### 2.3 Correction: the function-index extent is truncated

`locate.py func 0x405FE800` reports `[0x405FE800, 0x405FF7F4)` (0xFF4 B), but the switch
continues past that address: the `0xF8xx` group is at `0x406000D4`, and the function's
"unsupported" tail returns at `0x406013D0`. The report therefore uses the report-derived
body `[0x405FE800, 0x406013D0)` and cites only the exact basic blocks it relies on. This is
a `limitation` on the index record, not a new finding about the code.

---

## 3. (b) The transport: the in-image `HceWiFiMsgQueue`

### 3.1 The router chooses the urgent queue — **PASS**

`0x405E5BF0` (`[0x405E5BF0, 0x405E5CA8)`) is a pure send router:

| VA | Word | Meaning |
|---|---|---|
| `0x405E5BF0` | `E92D4007` | `push {r0,r1,r2,lr}` |
| `0x405E5C00` | `E5902000` | `ldr r2,[r0]` (mapped id) |
| `0x405E5C0C` | `E0023003` | `and r3,r2,r3` (mask) |
| `0x405E5CA8` (pool) | `0F00F000` | mask (bits 12–15 and 24–27) |
| `0x405E5C9C`/`0x405E5CA0` | `E1A0000D`/`EBFF4480` | urgent path → `bl 0x405B6EA8` |
| `0x405E5C90`/`0x405E5C94` | `E1A0000D`/`EBFF44B0` | normal path → `bl 0x405B6F5C` |

Key = `0x5001 & 0x0F00F000 = 0x5000`. The router's "normal" class constants are
`0x01006000, 0x01002000, 0x01000000, 0x01003000, 0x01009000, 0x01007000, 0x0100D000,
0x0100E000, 0x0100A000` (all with bit 24 set); `0x5000` is not among them, so the message
takes the **urgent** path → `HceWiFiMsgQueue_SendUrgentMessage` (`0x405B6EA8`, self-named
at `0x40BE1F35`).

### 3.2 The queue is a RAM ring buffer — **PASS**

The queue module is `HceWiFiMsgQueue_Init` (`0x405B7074`, self-named at `0x40BE1F90`); its
control block is `0x413E2338` (pool `0x405B72C0`). It creates semaphores named
`Ability WiFi Normal Queue Semaphore`, `Ability WiFi Queue Process Semaphore`,
`Ability WiFi Urgent Queue Semaphore`, `Ability WiFi Normal Queue Process Semaphore`, and
creates **two instances of `WiFiMsgQueue_ThreadEntry` (`0x405B6B9C`)** (thread name
`Ability WiFi Message Queue Thread`, entry pool `0x405B72EC`).

The primitives are in-memory only:

* enqueue `0x405B6E18`: `memcpy(ring + tail*8, pair, 8)` (`bl 0x40008B8C`), then advance
  the ring index; the queue-initialized getter `0x405B6E9C` is `ldrb r0,[ctrl+0x48]`;
* dequeue `0x405B6958`: ring-buffer head/tail arithmetic with **no BL at all** in
  `[0x405B6958, 0x405B69CC)` (T144-C10.3).

This is an **in-image software queue**; it is not the DualosIpc channel to Linux. (The
DualosIpc send wrapper `0x4061A9C8`, identified in T-141, is *not* called anywhere in the
`0xF802` install path; T144-C22.)

### 3.3 Queue creation is a boot stage — **PASS**

`HceWiFiMsgQueue_Init` is called from `PowerOn Linux` (`0x40582D68`, self-named at
`0x40BDB5C9`) at `0x40582DA4`, and `PowerOn Linux` is called from
`NetLib_Linux_PowerOn_Thrd` (`0x40582DD4`, self-named) at `0x40582DE8`. Two further
callers (`0x4052241C`, `0x4061802C`) are idempotent re-init paths (the function guards on
`[ctrl+0x48]` and logs `"WiFi message queue initialization already done"`). So the
transport exists from **Linux power-on**, before the AP is started.

### 3.4 The consumer dispatches the `0x5000` class to the PTPIP core — **PASS**

`WiFiMsgQueue_ThreadEntry` (`0x405B6B9C`) receives `{msg, state}` pairs from the ring
buffer (`bl 0x405B6958`), masks the mapped id with `0x0F00F000` (`0x405B6C74` pool
`0x405B6E00`), and dispatches. For key `0x5000`:

| VA | Word | Meaning |
|---|---|---|
| `0x405B6CB8` | `E3530A05` | `cmp r3,#0x5000` |
| `0x405B6CC0` | `EA000034` | `b 0x405B6D98` |
| `0x405B6D9C` | `EB0111A3` | `bl 0x405FB430` |

`0x405FB430` self-identifies as `HceWiFi_PTPIP_WiFiCore` (`0x40C099B8`).

### 3.5 The `0x5001` handler installs `msg[8]` — **PASS**

| VA | Word | Meaning |
|---|---|---|
| `0x405FB44C` | `E5945000` | `ldr r5,[r4]` (message pointer) |
| `0x405FB450` | `E3052001` | `movw r2,#0x5001` |
| `0x405FB45C` | `E1530002` | `cmp r3,r2` |
| `0x405FB460` | `0A000013` | `beq 0x405FB4B4` |
| `0x405FB4B4` | `EB00777D` | `bl 0x406192B0` (check `0x413E7C08`) |
| `0x405FB4D0` | `E5950008` | `ldr r0,[r5,#8]` → **`0x405802A0`** |
| `0x405FB4D4` | `EB007779` | `bl 0x406192C0` (`SetSysPTPCallback`) |

### 3.6 The setter writes `0x413E9C34` — **PASS**

`0x406192C0` (`HceWiFi_PTPIPResponder_SetSysPTPCallback`, self-named):

| VA | Word | Meaning |
|---|---|---|
| `0x406192C0` | `E3500000` | `cmp r0,#0` |
| `0x406192C4` | `159F3018` | `ldrne r3,[pc,#0x18]` → pool `0x406192E4` = `0x413E9C00` |
| `0x406192C8` | `15830034` | `strne r0,[r3,#0x34]` → **`0x413E9C34`** |

The invocation site is unchanged from T-141: `0x40618B84` `ldr r1,=0x413E9C00`;
`0x40618B88` `ldr r3,[r1,#0x34]`; `0x40618B9C` `blx r3` (T144-C15).

---

## 4. (c) Placement in the initialization sequence

| Stage | Function | Evidence |
|---|---|---|
| Linux power-on (boot) | `NetLib_Linux_PowerOn_Thrd` (`0x40582DD4`) → `PowerOn Linux` (`0x40582D68`) → `HceWiFiMsgQueue_Init` (`0x405B7074`) | `bl` at `0x40582DE8`, `0x40582DA4` |
| WiFi AP start | `NetLib_WifiAp_TurnOn_Thrd` (`0x40583E9C`) → `TurnOn WifiAp` (`0x40583B40`) → `0x404CA3E8` → `HCE_RemoteDevice_SendMsg(0xF802)` | `bl` at `0x40583EBC`, `0x40583B94`, `0x404CA450` |
| Callback installed | `HceWiFi_PTPIP_WiFiCore` `0x5001` → `SetSysPTPCallback(0x405802A0)` | `0x405FB4D0`/`0x405FB4D4`, `0x406192C8` |
| Host packet | `PTPIP_FujiFilm_DataProcess` (`0x4061898C`) → `blx [0x413E9C34]` | `0x40618B9C` (reused, T-141/T-142) |

The AP-start thread is created by `0x40583C74` (thread entry literal `0x40583E9C`) at
`0x404DD7A0`, inside the WiFi-interface task (`0x404DB500…`), a handler switching on
`0xFC0000xx` messages. The exact message/state that triggers that branch was **not
enumerated** in this task (scoped; it does not affect the installer's content or
transport). The debug-command caller `0x40671E20` is a `Deb_NetTest` handler; it is a
test path, not the boot path.

**Ordering caveat.** No static evidence proves thread ordering; the sender-side guard
(`0x405B6EA8`/`0x405B6F5C` refuse when `[ctrl+0x48] != 1`) and the installer's
`WifiInterface_MsgSend` bracketing (`0x404C9A78`/`0x404C9A94`, whose log is
`"Error! WIFI_MSGQUEUE is not init, break wait waiting"`) are the runtime ordering
mechanism. The queue exists from Linux power-on, and the AP start necessarily precedes the
host's association to that AP.

---

## 5. (d) Boot-internal vs host-influenced — **PASS-boot-internal, with a re-scope**

### 5.1 The producer census — **PASS**

* **Writer call sites:** 60 direct B/BL/BLX(imm) sites reach `0x405B860C`; the only one
  preceded by a write of `0xF802` to `r0` is `0x404CA450` (T144-C18.5/C18.6).
* **`0xF802` immediates:** the whole-slice census finds four code sites
  (`0x404CA44C` r0, `0x405B7324` r3, `0x405B9164` r3, `0x405FE190` r0) plus one
  data-region coincidence (`0x40DDB368` r8, inside non-code bytes); only
  `0x404CA44C` is a live argument producer. No literal-pool word equals `0x0000F802`
  (T144-C18.1…C18.4).
* **Router sites:** exactly three branches reach `0x405E5BF0` — `0x405B93C8` (the
  `HCE_RemoteDevice_SendMsg` tail), `0x40618298` and `0x406182F4` (both in the
  `linux` handler `0x4061802C`) (T144-C19.1).
* **Slot writers:** among the six literal-pool references to `0x413E9C00`, only three
  instructions write `+0x34`: `0x406192C8` (live setter), `0x40619388` (DeInit clears to
  0), and `0x4061951C` (an **unreferenced duplicate** setter body at `0x40619514`; no
  direct branch caller and no literal pointer) (T144-C21).
* **No host path on this leg:** the `.text` of the install path
  (`[0x405FB430, 0x405FB53C)`) contains no `bl 0x4061A9C8` (the DualosIpc send wrapper);
  the local queue is fed only by the router sites listed above (the `0xF802` tail and the
  `linux` handler) (T144-C22). The host-facing DualosIpc type-4 path feeds
  `0x40618928`/`0x4061898C`, not the queue.

**Conclusion:** the callback constant `0x405802A0` is an in-image compile-time word,
written by a local helper on the AP-start path. **The host does not supply it.**

### 5.2 The second installer (re-scope the sealed chain did not grade) — **PASS, scoped**

The debug-shell `linux` handler `0x4061802C` (dispatch table entry `0x40C0DE48` =
`{"linux", 0x4061802C}`, reached via the T-141-validated WiFiMonitor dispatcher) sends a
**second `0x5001`** message on the same router:

| VA | Word | Meaning |
|---|---|---|
| `0x40618268` | `E3053001` | `movw r3,#0x5001` |
| `0x4061826C` | `E58D3014` | `str r3,[sp,#0x14]` (msg id) |
| `0x40618278` | `E59F3208` | `ldr r3,[pc,#0x208]` → pool `0x40618488` = **`0x40617F50`** |
| `0x40618280` | `E58D301C` | `str r3,[sp,#0x1c]` (payload = `msg[8]`) |
| `0x40618298` | `EBFF3654` | `bl 0x405E5BF0` |

`0x40617F50` is another in-image PTP receive processor (it logs `OpCode/ID/LEN/TYPE` and
writes a few bytes through its second argument). The `0x5001` handler installs it **only
if** the first-writer flag `0x413E7C08` is clear:

* `HceWiFi_PTPIP_Init` (`0x40619440`) sets the flag byte to 1 (`0x40619494`), called by the
  `0x5001` handler *after* a successful install;
* `HceWiFi_PTPIP_DeInit` (`0x4061931C`) clears it (`0x40619384`);
* the handler's check `0x406192B0` reads it, and on "already initialized" logs
  `"PTPIP has already been initailized"` and does not store.

So `[0x413E9C34]` is **first-writer-wins** between two in-image candidates:

| Producer | Payload | Route | Reachability |
|---|---|---|---|
| `0xF802` (this task) | `0x405802A0` | AP start → PTP/IP bring-up `0x404CA3E8` | normal AP path |
| `0x5001` direct | `0x40617F50` | debug-shell `wifi linux …` → `0x4061802C` | operator/local debug only (T-143 question) |

Neither is host-supplied. The host→filename chain remains DIRECT on the normal AP path;
the slot's *identity* is execution-order dependent. This is the one nuance the sealed
chain (L5 "the specific installer message instance") did not grade.

---

## 6. Chain with link grades (refinement of T-141 §2.6)

| # | Link | Grade now | Evidence |
|---|---|---|---|
| L1 | host PTP/IP client → `AbilityWiFi` receive path | DIRECT (reused, T-136/T-138) | not re-derived |
| L2 | `AbilityWiFi` → ThreadX raw-packet forward (cmd 1 / channel 1) | DIRECT (reused, T-139) | not re-derived |
| L3 | ThreadX channel-1 handler `0x4061898C` parses the forwarded container | DIRECT (reused) | T-141 |
| L4 | `0x4061898C` → PTP callback `[0x413E9C34]` | DIRECT (reused) | `0x40618B84`–`0x40618B9C` |
| **L4b** | **AP start `TurnOn WifiAp` → `0x404CA3E8` → `HCE_RemoteDevice_SendMsg(0xF802)`** | **DIRECT** | `0x40583B94`, `0x404CA450` |
| **L5a** | **`0xF802` → mapped `0x5001`** | **DIRECT** | `0x406000D4`–`0x40600D90` |
| **L5b** | **`0x5001` → urgent queue → consumer → `HceWiFi_PTPIP_WiFiCore`** | **DIRECT** | `0x405E5BF0`, `0x405B6CB8`/`0x405B6D9C` |
| **L5c** | **`0x5001` handler → `SetSysPTPCallback(msg[8])` → `[0x413E9C34]`** | **DIRECT** | `0x405FB4D0`/`0x405FB4D4`, `0x406192C8` |
| **L5d** | **`msg[8]` = `0x405802A0`** | **DIRECT**, conditional on first-writer-wins | `0x405B93DC`, `0x405FB4D0` |
| L6 | `0x405802A0` → `Customer_Opration_Handle` | DIRECT (reused) | `BL 0x40582A04` |
| L7 | opcode `0x9040` → handler block | DIRECT (reused) | `0x4057AE88`–`0x4057AEA0` |
| L8 | request string → `"H:\%s"` → `0x413DA534` | DIRECT (reused) | `0x4057EB48`–`0x4057ED04` |
| L9 | Linux `0x5152` → `0xF80E` → `0x40579D00` → `0x413DA537` → `reply+4` | DIRECT (reused) | `0x4057...` |
| L10 | `reply+4` → `snprintf("/media/diskh/%s")` | DIRECT (reused, T-139) | not re-derived |
| L11 | the `0x5152` request's own payload influences the name | ABSENT (reused) | proved in T-141 |
| L5-alt | debug-shell `linux` → `0x5001` with `0x40617F50` | DIRECT (in-image), operator-only | `0x40618268`/`0x40618298` |

**Effect:** the last PROVISIONAL link of T-141 is decoded. The `0x405802A0` installer is
in-image and boot-internal (AP start), so **L5 converts from PROVISIONAL to DIRECT** for
the AP-start execution path. The `0x5001` slot is a first-writer-wins slot with one
alternative, operator-only in-image installer; the host cannot influence either pointer.

---

## 7. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T144-C1** | Provenance: slice hash/size, container range, `VA = 0x40000000 + off` | **PASS** |
| **T144-C2** | `0x404CA3E8` does `movw r0,#0xF802; bl 0x405B860C` | **PASS** |
| **T144-C3** | The writer is `HCE_RemoteDevice_SendMsg` (`0x405B860C`) | **PASS** |
| **T144-C4** | The `0xF802` case stores the pool word `0x405802A0` at `msg[8]` with `len=4` | **PASS** |
| **T144-C5** | The writer maps the id and tail-branches to the queue router | **PASS** |
| **T144-C6** | `HceWiFi_TransferHceRemote2WiFiDeviceMsg` maps `0xF802 → 0x5001` | **PASS** |
| **T144-C7** | The `0x5001` stub has exactly one branch and the guard leaves only `0xF802` | **PASS** |
| **T144-C8** | The router masks with `0x0F00F000`; key `0x5000` goes to the urgent queue | **PASS** |
| **T144-C9** | The queue is `HceWiFiMsgQueue` with control block `0x413E2338` and thread entry `0x405B6B9C` | **PASS** |
| **T144-C10** | Enqueue/dequeue are pure RAM ring-buffer operations (no I/O) | **PASS** |
| **T144-C11** | The queue is created at Linux power-on (`PowerOn Linux`) | **PASS** |
| **T144-C12** | The consumer dispatches the `0x5000` class to `0x405FB430` | **PASS** |
| **T144-C13** | `HceWiFi_PTPIP_WiFiCore`'s `0x5001` case calls the setter with `msg[8]` | **PASS** |
| **T144-C14** | `SetSysPTPCallback` writes `[0x413E9C00+0x34] = 0x413E9C34` | **PASS** |
| **T144-C15** | The raw-packet handler invokes `[0x413E9C34]` via `blx` | **PASS** (reused) |
| **T144-C16** | The installer is sent on the `TurnOn WifiAp` path (`NetLib_WifiAp_TurnOn_Thrd` and a debug command) | **PASS** |
| **T144-C17** | `0x404CA3E8` is PTP/IP bring-up (ramdisk + PTPIPInterface list init) | **PASS** (role PROVISIONAL) |
| **T144-C18** | The only live `0xF802` argument producer is `0x404CA44C` | **PASS** (scoped) |
| **T144-C19** | The only `0x5001` producers on the router are the `0xF802` path and the debug `linux` handler | **PASS** (scoped) |
| **T144-C20** | The slot is first-writer-wins via flag `0x413E7C08` | **PASS** |
| **T144-C21** | The live setter has one direct caller; an unreferenced duplicate exists | **PASS** (scoped) |
| **T144-C22** | The install path contains no DualosIpc send | **PASS** (scoped) |
| **T144-C23** | Overall: in-image, boot-internal, host-independent; L5 DIRECT for the AP path with a first-writer-wins caveat | **PASS-boot-internal (re-scope noted)** |

---

## 8. Scoped negatives, alternatives, blind spots

**Negatives (with their exact scope):**

1. *Only one live `0xF802` producer.* Searched: every B/BL/BLX(imm) word in the slice, every
   aligned MOVW immediate, every aligned 32-bit word equal to `0x0000F802`. Blind spots:
   computed ids (`add`/`orr`/register), register `blx`, runtime-filled argument slots,
   other instruction modes, earlier/later stages.
2. *Only two `0x5001` producers on the queue router.* Searched: every branch to
   `0x405E5BF0` (three sites) and the argument construction at each. Blind spots: computed
   router calls, indirect dispatch, a second router.
3. *Only three writers of `[0x413E9C00+0x34]`.* Searched: the six literal-pool references
   to `0x413E9C00` and the stores that use them. One writer is the live setter, one is
   DeInit's clear, one is an unreferenced duplicate. Blind spots: a computed base
   (`add rX, #0x34`), a different base alias, and the runtime path that would need to be
   observed.
4. *No DualosIpc send in the install path.* Searched: `[0x405FB430, 0x405FB53C)` for a BL
   to `0x4061A9C8`. A different queue service handler at `0x405FA5D4` **does** tunnel to
   Linux; it is not on the `0xF802` path.

**Alternatives considered.**

* *"The `0x5001` message is sent by `HceWiFi_PTPIP_Init` to the local WiFi core."* —
  Excluded: `HceWiFi_PTPIP_Init` (`0x40619440`) sends `0x5001` with a **zero** payload via
  `PTPIP_TunnelMsgToLinux` (`0x40619024`, DualosIpc), not via the local queue, and the
  local `0x5001` handler installs only a non-zero `msg[8]` (`cmp r0,#0; strne`).
* *"The installer is host-triggered."* — Excluded for this leg: the payload and the
  producer are local; the host path (`0x40618928`/`0x4061898C`) is downstream of the
  installed callback. The AP start can be influenced by the camera's mode/UI, but not by a
  host packet.
* *"The callback constant is copied from the host PTP packet."* — Excluded: it is a literal
  pool word at `0x405B93DC`; the `0xF802` message does not read any receiver buffer.
* *"The second installer makes the slot host-influenced."* — Excluded: `0x40617F50` is an
  in-image function, and the `linux` handler is reachable only through the debug-shell
  WiFiMonitor dispatcher (operator/local), not through the host PTP/IP path.

**Blind spots of this task.**

* The exact WiFi-interface message/state that creates `NetLib_WifiAp_TurnOn_Thrd` was not
  enumerated (the AP-start trigger may be a cold-boot init message or a mode-selection
  message). This does not change the installer's identity or payload.
* The debug shell's line source (UART? USB? internal harness?) is T-143's question. Until
  it is answered, the *reachability* of the alternative installer is open; its *existence*
  and in-image identity are not.
* The physical load address remains UNKNOWN; `VA = 0x40000000 + off` is inherited.
* No runtime claim: nothing here shows the AP start, the queue, or the callback are
  reached on a retail device, only that the static code path exists and is in-image.

---

## 9. Function index (tentative; this task's additions)

Roles come from each function's own `__func__` string plus behaviour; extents are
end-exclusive and report-derived (not index-validated).

| VA | range | tentative role | evidence | confidence |
|---|---|---|---|---|
| `0x404CA3E8` | `[0x404CA3E8, 0x404CA468)` | PTP/IP service bring-up/reset (AP start) | ramdisk + list init; sends `0xF802` | PROVISIONAL (role) |
| `0x405B860C` | `[0x405B860C, 0x405B93CC)` | `HCE_RemoteDevice_SendMsg` | `__func__`; 60 direct callers | DIRECT (name) |
| `0x405B72F8` | `[0x405B72F8, 0x405B73EC)` | `0xF8xx` reply stub (compares `0xF802`/`0xF80E`) | `movw r3,#0xF802` at `0x405B7324` | DIRECT (map) |
| `0x405FE800` | `[0x405FE800, 0x406013D0)` | `HceWiFi_TransferHceRemote2WiFiDeviceMsg` | `__func__`; `0xF802→0x5001` | DIRECT (map) / PROVISIONAL (extent) |
| `0x405E5BF0` | `[0x405E5BF0, 0x405E5CA8)` | HceWiFiMsgQueue send router | mask + normal/urgent split | DIRECT |
| `0x405B6EA8` | `[0x405B6EA8, 0x405B6F48)` | `HceWiFiMsgQueue_SendUrgentMessage` | `__func__` | DIRECT |
| `0x405B6F5C` | `[0x405B6F5C, 0x405B7018)` | `HceWiFiMsgQueue_SendNormalMessage` | `__func__` | DIRECT |
| `0x405B7074` | `[0x405B7074, 0x405B72C0)` | `HceWiFiMsgQueue_Init` | `__func__`; control block `0x413E2338` | DIRECT |
| `0x405B6B9C` | `[0x405B6B9C, 0x405B6DE0)` | `WiFiMsgQueue_ThreadEntry` | thread name/entry; dispatch | DIRECT |
| `0x405B6E18` | `[0x405B6E18, 0x405B6EA8)` | ring-buffer enqueue | `memcpy` of 8 bytes | DIRECT |
| `0x405B6958` | `[0x405B6958, 0x405B69CC)` | ring-buffer dequeue | head/tail arithmetic | DIRECT |
| `0x405FB430` | `[0x405FB430, 0x405FB53C)` | `HceWiFi_PTPIP_WiFiCore` | `__func__`; `0x5001` case | DIRECT |
| `0x406192C0` | `[0x406192C0, 0x406192E4)` | `HceWiFi_PTPIPResponder_SetSysPTPCallback` | `__func__`; store | DIRECT |
| `0x4061931C` | `[0x4061931C, 0x4061941C)` | `HceWiFi_PTPIP_DeInit` | `__func__`; clears flag/slot | DIRECT |
| `0x40619440` | `[0x40619440, 0x406194FC)` | `HceWiFi_PTPIP_Init` | `__func__`; sets flag | DIRECT |
| `0x40619024` | `[0x40619024, 0x40619194)` | `PTPIP_TunnelMsgToLinux` | `__func__`; DualosIpc send | DIRECT |
| `0x40583B40` | `[0x40583B40, 0x40583C00)` | `TurnOn WifiAp` | logs; calls `0x404CA3E8` | DIRECT |
| `0x40583E9C` | `[0x40583E9C, 0x40583EFC)` | `NetLib_WifiAp_TurnOn_Thrd` | `__func__`; thread entry | DIRECT |
| `0x40583C74` | `[0x40583C74, 0x40583CCC)` | WiFi-AP turn-on thread creator | `tx_thread_create` with entry `0x40583E9C` | DIRECT |
| `0x40582D68` | `[0x40582D68, 0x40582DC4)` | `PowerOn Linux` | `__func__`; calls queue init | DIRECT |
| `0x40582DD4` | `[0x40582DD4, 0x40582E10)` | `NetLib_Linux_PowerOn_Thrd` | `__func__` | DIRECT |
| `0x4061802C` | `[0x4061802C, 0x40618454)` | debug `linux` command handler (second installer) | dispatch table slot; `0x5001`+`0x40617F50` | PROVISIONAL (reachability) |
| `0x40617F50` | `[0x40617F50, 0x4061802C)` | WiFiMonitor PTP receive processor | PTP header parse; second payload | DIRECT (code) / PROVISIONAL (role) |
| `0x40619514` | `[0x40619514, 0x40619524)` | unreferenced duplicate setter body | same store; no callers/pointers | DIRECT (code) / UNKNOWN (reachability) |

---

## 10. Corrections / refinements for the lead (not applied to other agents' files)

1. **T-141 §2.5's PROVISIONAL transport is decoded.** The path is
   `0xF802 → 0x5001` via `HceWiFi_TransferHceRemote2WiFiDeviceMsg`, then the in-image
   `HceWiFiMsgQueue` (urgent path) to `HceWiFi_PTPIP_WiFiCore`, then
   `SetSysPTPCallback(msg[8])`. L5 becomes DIRECT for the AP path.
2. **`[0x413E9C34]` is first-writer-wins, not a single unconditional write.** The flag
   `0x413E7C08` gates it; a debug-shell `linux` command can install `0x40617F50` instead.
   The sealed chain did not grade this.
3. **The function-index extent for `0x405FE800` is truncated** at `0x405FF7F4`; the real
   switch continues to `0x406013D0`. Use the report-derived extent for any further work.
4. **The `.text` at `0x40619514` is an unreferenced duplicate setter.** It writes the same
   slot but has no caller or literal pointer; do not count it as a live writer.
5. **The queue is not DualosIpc.** `HceWiFiMsgQueue` is an in-image RAM ring buffer
   (`0x413E2338`); the DualosIpc type-4 wrapper `0x4061A9C8` is used by
   `PTPIP_TunnelMsgToLinux` on a different path.

---

## 11. Single best next experiment

**Trace the WiFi-interface message that creates `NetLib_WifiAp_TurnOn_Thrd`** — the
`bl 0x40583C74` at `0x404DD7A0` inside the `0xFC0000xx` switch at `0x404DB500`, and
determine whether that branch is reached at cold boot or only on a mode-selection message.
That single hop decides whether the AP-start installer is guaranteed before the host can
associate (strengthening L5d to unconditional for retail) or is mode-entry-conditional.
Bounded: one task function, one call site, same slice, no hardware. T-143's debug-shell
line-source result is the natural companion (it decides the reachability of the
alternative installer).

Secondary (only if the lead wants it): name the `0x5000` class's other handlers
(`0x405FA7C0`, `0x405FA8EC`, `0x405FA984`, `0x405FA798`, `0x405FB644`) to confirm the
`0x5000`/`0x5001` split is service-control, not data.

---

## 12. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-144-installer-transport.md` |
| Assertions (138 checks, exit 0) | `scripts/disassembly/t144_installer_transport.py` |

```sh
python3 scripts/disassembly/t144_installer_transport.py       # 138 PASS, 0 FAIL
```

Nothing was written under `firmware/`; no file was executed; no Linear/Notion record was
modified; the legacy `fujifilm-firmware-playground` repository was not read; the UPD slice
was not opened.
