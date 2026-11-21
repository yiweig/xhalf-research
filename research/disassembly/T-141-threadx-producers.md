# T-141 — ThreadX-side producers: the WiFiMonitor channel, the `groupA` tunnel, and the `0x5152` reply name

**Task:** T-141 (`disassembly-analyst`), under the owner-approved **narrow T-056 exception
(third, 2026-11-21)**. Scope is exactly the two named questions; the T-056 STOP otherwise
stands. No UPD bytes were opened, no device/USB/network/emulation interaction, no new
extraction, no Linear/Notion writes, nothing promoted.

**Status:** investigative, **pending independent validation (T-142)**.

**Answers in one line each**

* **(a) PASS — no ThreadX-side sender emits a `"json "`-prefixed command line, and no
  ThreadX producer of that channel is reachable from the forwarded PTP-IP packets.** The
  byte string `json` does not occur anywhere in the 14,910,464-byte image. The channel
  (`DualosIpc type=1, id=5`, ThreadX label `"ThreadX WiFiMonitor IPC channel"`) has exactly
  two senders, and the only *generic relay* of an arbitrary command line (dispatcher
  `0x406185F0`, sentinel `0x406184B0`) is fed by (i) the ThreadX **debug shell** command
  `wifi <args>` — operator-typed text — and (ii) one fixed literal `"linuxipctest 0 "`.
  The retired second edge therefore does **not** revive as a host-network path; it survives
  only as a *local debug-shell* path, whose own line source was not traced.
* **(b) PASS-host-influenced — the `0x5152` reply name is the filename carried in the
  0x9040 request's string parameter, stored by ThreadX and echoed back to Linux.** The
  reply is not counter- or template-generated, and the `0x5152` request's own payload is
  not used. `"Linux WiFiMonitor IPC channel"`/`groupA` are absent from the ThreadX image by
  name, and the `groupA` tunnel is **not** a ThreadX-side transport in this image.

---

## 0. Provenance, reproduction, address model

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = container `[0x8FE3D20, 0x9E1C120)` |
| APP slice size / SHA-256 | **14,910,464 B** (`0xE38400`) / `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed this task**, matches the charter pin) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed**) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice verification, `branch_target`, `decode_word`); Capstone 5.0.7 ARM/LE **interactive exploration only — no assertion depends on it**; REA **not used** (Ghidra provider unconfigured, not needed) |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL-strong**; physical load
address UNKNOWN). Every range is **end-exclusive**. Slice offset = `VA − 0x40000000`;
absolute container offset = `0x8FE3D20 + slice_offset`.

```sh
python3 scripts/disassembly/t141_threadx_producers.py     # 282 PASS, 0 FAIL, exit 0 (~2.5 s)
```

The script fails closed (exit 2) on a slice hash/size mismatch before decoding a word,
exits 1 on any FAIL, writes nothing, and is deterministic (two runs byte-identical output).

### 0.1 Decoder controls (what the scans actually test)

`T141-C0.1…C0.6` in the script, not prose:

* `0xE1A00000` (`mov r0,r0`) is rejected by the inline branch mask (`cond≠0xF ∧ bits27:25=101`)
  and by the MOVW/MOVT mask.
* Three known branch sites are cross-checked against `xhalf.branch_target`
  (`BL 0x4061893C→0x4002A890`, `B 0x406187B0→0x406185F0`, `B 0x405B7338→0x405B73BC`), and
  the inline scan must record the same `(site, kind)` for each.
* One **real** adjacent `MOVW/MOVT` pair is located with `xhalf.decode_word`, its value is
  fed into the scan as a target, and the inline pair rule must reproduce value **and** site.
  (This is the same rule T-082/T-084 warn about: `imm16 = imm4[19:16]:imm12[11:0]`.)

---

## 1. Question (a) — the monitor-channel / `groupA` producers

### 1.1 The channel, its name and its registered callback — **PASS**

`0x406188A8` (`[0x406188A8, 0x40618914)`, `__func__` `"HceWiFiMonitor_IPC_Init"` at
`0x40C0DE88`) is the id-5 initialiser (claim **T141-C2**):

| VA | Word | Meaning |
|---|---|---|
| `0x406188AC`–`0x406188B8` | `E3A0101B`,`E3A02C01`,`E3A03040`,`E88D000E` | `config = {0x1B, 0x100, 0x40, …}` via `stm sp,{r1,r2,r3}` |
| `0x406188BC/0x406188C4` | `E59F3050` / `E58D300C` | `config[3] = 0x40617F48` |
| `0x406188C0` / `0x406188C8` | `E3A00001` / `E3A01005` | **type = 1, id = 5** |
| `0x406188D0` | `E59F2040` → `0x40C0E1CD` | name `"ThreadX WiFiMonitor IPC channel"` |
| `0x406188D4` | `EB000906` → `0x4061ACF4` | generic channel-init wrapper |
| `0x406188E4` | `E5830064` | record stored at `[0x413E7B20 + 0x64]` = `0x413E7B84` |

`type=1, id=5` is exactly the pair Linux registers (`0x5E6A0(type=1, id=5, "Linux
WiFiMonitor IPC channel", …)`, validated in T-138). Names differ by design; the pairing key
is `(type, id)`.

**The receive callback is a cache-sync stub, not a command handler** (**T141-C3**):
`0x4061ABF0` (`ldr r1,[r6,#0xC]`) → `0x4061AC18` (`str r1,[r0,#0x20]`) records
`config[3]` in `record+0x20`; `IPCService_RecieveCallback` (`0x4061A7D0`) loads it
(`0x4061A858` `ldr ip,[r3,#0x20]`… `0x4061A874` `blx ip`) with four arguments
`(msg, len, reply, &len)`; and `0x40617F48` is `mov r1,#0x40; b 0x4002A890` — the cache
wrapper that self-identifies as `wrapper/os_wrap_cache.c`. It discards `len`, `reply` and
`&len` and invalidates a fixed `0x40` bytes (the channel's own buffer size, `config[2]`).

**Consequence:** within the ipc-channel API, receipt on id 5 is delivered only through
`record+0x20`, and that path performs no dispatch. ThreadX does **not** execute text
commands arriving on this channel. (Blind spot: a separate poller of the channel buffer
would not be visible here; none is referenced from the record.)

### 1.2 The two senders — **PASS**

Only four 4-byte words in the whole image equal `0x413E7B20` (`0x4061801C`, `0x4061854C`,
`0x406187A4`, `0x4061891C`) and no `MOVW/MOVT` pair forms `0x413E7B84`. Of the four code
sites those words feed, three touch `[…, #0x64]` — the init **store** (`0x406188E4`) and two
**loads** (`0x406184F4`, `0x40618740`), i.e. the two senders — while the fourth
(`0x40617F98`) only uses the base as a `0x63`-byte scratch string buffer for a log
(`0x40617FB4`/`0x40617FBC`). So there is no third sender and no second writer
(**T141-C4**).

**Sender 1 — `0x406184B0`, `__func__` `"WiFiMonitor_PassToLinux"`**
(`[0x406184B0, 0x40618540)`):
`0x406184F4` `ldr r5,[r3,#0x64]` (the id-5 record) → `0x406184F8` `strlen(cmd)` →
`0x40618510` `bl 0x4061A9C8` — a bare command **string**, length = `strlen`, no framing.

**Sender 2 — `0x406186DC`, `__func__` `"WiFiMonitor_PassToLinuxAndPassRawData"`**
(`[0x406186DC, 0x40618798)`):
`r0 = data`, `r1 = length` (`0x406186E4/E8`), `0x40618740` `ldr r0,[r3,#0x64]`, then
`0x4061874C` `bl 0x4061A9C8` with `(record, length, data, &out_len, &out_ptr)`; on return it
copies the reply into the caller's buffer. Its only callers are the Bluetooth-EMI helpers
`0x40617428` / `0x40617544`, whose text commands are the fixed formats `"btemi 0x%X "`,
`"btemi 0x1901 "`, `"btemi 0x1960 "`.

The shared send wrapper `0x4061A9C8` `memset`s the channel buffer to zero (`0x4061AA7C`–
`0x4061AA84`) before `memcpy`ing the caller's bytes (`0x4061AA94`), so a `strlen`-length
send is still NUL-terminated in shared memory (relevant to Linux's `snprintf("%s")`).

### 1.3 The generic relay: dispatcher `0x406185F0` and its table — **PASS**

`0x406185F0` (`[0x406185F0, 0x406186D4)`) is the ThreadX mirror of the Linux `WiFiMonitor_Main`
dispatcher (`0x21C5C`): `sscanf(line,"%15s ",token)` (`0x40618624/2C`), `strcmp` against a
`{name, fn}` table (`0x4061863C`), remainder argument copied and `blx fn` (`0x406186B8/C8`),
and — on **no match** — the **whole** command line is copied (`0x406186A0`–`0x406186B4`) and
handed to the table's NULL-name sentinel.

Table `0x40C0DE48` (**T141-C5**):

| slot | name | fn |
|---|---|---|
| `0x40C0DE48` | `"linux"` (`0x40C0E227`) | `0x4061802C` |
| `0x40C0DE50` | `"ipctest"` (`0x40C0E22D`) | `0x406452E8` |
| `0x40C0DE58` | `"btgp"` (`0x40C0E235`) | `0x40618554` |
| `0x40C0DE60` | `NULL` | **`0x406184B0`** (the relay) |

So **any** command line whose first token is not `linux`/`ipctest`/`btgp` — including
`json 100 1` — reaches the sentinel as the dispatcher received it and is sent to the id-5
channel, i.e. to Linux's WiFiMonitor CLI (`0x5D480`). (The shell path joins `argv` with
single spaces, so the wire text is `"json 100 1 "`; Linux's `sscanf("%15s")` + `%x` parse is
insensitive to the trailing space.)

### 1.4 Who feeds the relay — the decisive result (**T141-C6**)

One pass over the image (all B/BL/BLX(imm) targets, all aligned words, all MOVW/MOVT pairs)
gives exactly three callers of the table thunk `0x406187AC`:

| site | kind | context |
|---|---|---|
| `0x4061888C` | `BL` | `0x406187B8` `WiFiMonitor_SwitchCommandFormat` |
| `0x40645408` | `BL` | the `ipctest` handler, argument = the **fixed literal** `0x40C144B1` = `"linuxipctest 0 "` |
| `0x4067D38C` | `B` | `0x4067D380` — handler of the debug-shell command **`wifi`** |

and no branch to `0x406184B0`, `0x406185F0` or `0x406187B8` anywhere:
`scan_branch_targets({relay addresses}) == [(0x406187B0, "B", 0x406185F0)]`, and the only
data words are the dispatcher sentinel slot `0x40C0DE64` and the shell table slot
`0x40E18030`.

What the third entry is (`0x4067D380`, `[0x4067D380, 0x4067D390)`): a **debug-shell command
handler**. The `{name, help, handler}` record at `0x40E18028` is
`{"wifi", "Deb_WiFiTest", 0x4067D380}`; the shell dispatcher `0x4067880C`
(`[0x4067880C, 0x40679210)`) does `strcmp(name, argv[0])` (`0x40678840`) over `0x88`
records of stride `0xC` (`0x4067888C/0x40678890`) and `blx handler` (`0x40678880`). The
handler joins `argv[1..]` with `"%s "` / `"%s%s "` at `0x4067D30C` and tail-branches into
the dispatcher thunk (`0x4067D384` → `0x4067D38C` → `0x406187AC`). The shell dispatcher's
own pointer is written into the global at `0x412C702C` (`0x4067D3D8`–`0x4067D3E0`).

**Therefore:** the only way firmware code can put an arbitrary text line (e.g.
`json 100 1`) on the Linux WiFiMonitor CLI is an operator typing `wifi json 100 1` into the
ThreadX debug shell. That is *local-console* influence, not host-packet influence. **The
second edge is not revived as a network path.**

Also relevant to "does any sender emit `json`" (**T141-C7**): the case-insensitive byte
string `json` occurs **0** times in the slice; `groupa`, `lnxipc` and `net\0` also occur 0
times; the only composed text commands present are the three `btemi 0x…` literals
(positive control: `"wifi init 1 %31s %d open 0 0"` *is* present, so composed templates are
visible to this scan when they exist).

### 1.5 The `groupA` tunnel — **PASS (scoped negative)**

`LnxIpc`, `groupA`, `lnx` and the message name `net` are all absent from the ThreadX image.
The ThreadX side has no `LnxIpc_*` API strings at all; its tunnel vocabulary is the
`ampIpc` registry (`tul0_T`…`tul5_L`) plus the DualosIpc channels
(`WiFiMain` id 1, `BTMain` id 3, `PTPIP` type 4 ids 0/1, `WiFiMonitor` id 5, `WiFiEMI`,
`IPC TEST`). So **the `groupA` producer is not in this image**; either the tunnel is a
Linux-only mechanism whose peer is another Linux-side module, or its ThreadX label differs
beyond a name match. This question is not answerable from the ThreadX image as posed, and
should be re-scoped to the Linux libraries if it still matters (see §6).

---

## 2. Question (b) — the `0x5152` reply name

### 2.1 Which ThreadX channel answers `0x5152` — **PASS**

Linux sends `{cmd 0x5152, len 4, ptr→0}` on **PTPIP channel index 0** (validated, T-139).
ThreadX initialises that pair at `0x406191A8` (`__func__` `"HceWiFi_PTPIP_OSIPC_Init"`), **T141-C8**:

| VA | Word | Meaning |
|---|---|---|
| `0x406191B0`–`0x406191D0` | `E3A03A03`, `E58D3010`, `E58D300C`, `E3A0301B` | `config = {0x1B, 0x3000, 0x3000, cb}` |
| `0x406191D8/DC` | `E59F70B0` / `E59F80B0` | `0x4061898C` (i=1), `0x40618928` (i=0) |
| `0x406191E4`–`0x406191FC` | `E3540001`, `01A03007`, `11A03008`, `E58D3014` | per-index callback into `config[3]` |
| `0x40619204`–`0x40619218` | `"%s_%d"` (`0x40B8F639`) + `"RTOS PTPIP IPC channel"` (`0x40C0E576`) | channel name |
| `0x40619220`–`0x4061922C` | `E3A00004`, `E1A01004`, `E1A02005`, `EB0006B0` | `type = 4`, `id = i`, init |
| `0x40619230`–`0x4061923C` | `0x413ECC44`, `E7830104` | `table[i] = record` |

So **channel index 0's handler is `0x40618928`** (`[0x40618928, 0x4061898C)`), and index 1's
is `0x4061898C` (`PTPIP_FujiFilm_DataProcess`, the raw-packet processor).

### 2.2 The forward and the opcode mapping — **PASS**

`0x40618928` copies the 24-byte reply descriptor out of `msg+0x10`, copies the 12-byte
request descriptor to a local, sets `repdesc[4] = repdesc+0x18`, puts `msg+0x28` (inline
payload) in local word 3, and calls `0x405E5CE0` (**T141-C9**).
`0x405E5CE0` loads `r0 = [local]` — the **command word** — and calls
`0x405FB7EC` (cmd → internal opcode) then `0x405B7404` (internal dispatcher).

`0x405FB7EC` compares against `movw r3,#0x5152` at `0x405FBDB4` and returns via
`0x405FE1F0` `movw r0,#0xF80E` — i.e. **`0x5152` maps to internal opcode `0xF80E`**
(**T141-C10**; the `movw` has **no** `movt`: the constant is 16-bit, not a pointer).

`0x405B7404` routes opcode class `0xF` to `0x405B7E8C`, class `0xF8` to `0x405B72F8`
(`0x405B7FFC`), and inside `0x405B72F8` `0xF802 + 0xC = 0xF80E` reaches **`0x405B73BC`**
(**T141-C11**). That block:

* logs via `0x40BE23F3` = **`"REMOTE_WIFI_PTPIP_SEND_OBJECT_INIT"`**;
* `0x405B73C4` `ldr r0,[r6,#8]` = request descriptor word 2 (payload pointer);
* `0x405B73C8` `ldr r1,[r5,#0x10]` = `repdesc[4]` = `repdesc+0x18` (the reply payload area);
* `0x405B73CC` `bl 0x40579D00` — the reply-name builder.

Note the payload pointer is *passed*, not dereferenced, on this command: `0x405B73C4` loads
the descriptor field into `r0` and `0x40579D00` never reads `r0`. (That matters because for
the Linux `0x5152` request the field holds a Linux stack address, meaningless on ThreadX.)

### 2.3 The reply name is a stored field, not the request payload — **PASS**

`0x40579D00` (`[0x40579D00, 0x40579D30)`, **T141-C12**):

```
40579D00  push {r3,r4,r5,lr}
40579D04  mov r5,#0
40579D08  ldr r4,=0x413DA514          ; PTPIP interface state
40579D0C  str r5,[r1],#4              ; reply word 0 = 0;  r1 = reply+4
40579D14  mov r2,#0x25
40579D18  add r1,r4,#0x23             ; src = state + 0x23   (= 0x413DA537)
40579D1C  bl memcpy                   ; memcpy(reply+4, 0x413DA537, 0x25)
40579D20  str r5,[r4,#0x48]           ; transfer counter reset
40579D24  strb r5,[r4,#0x4C] / [r4,#0x4D]
```

The payload argument (`r0`) is **never read** in the function (asserted by membership
census). So the reply is: 4 zero bytes (= Linux's skipped `reply[0x18..0x1C)`) followed by a
**fixed 0x25-byte slice of the ThreadX state block**. Linux reads `%s` at `reply+0x1C`,
which is exactly `0x413DA537` — **the ThreadX chain and the validated Linux chain interlock
byte for byte**.

### 2.4 Who writes `0x413DA537` — the vendor opcode `0x9040` handler — **PASS**

A register-constant scan over the PTPIP module finds the writer: `memcpy(r0 = 0x413DA534,
…)` at `0x4057ED04` inside the **vendor opcode 0x9040** block (`0x4057E9E0`…`0x4057ED08`) of
`Customer_Opration_Handle` (**T141-C13**):

| VA | Word | Meaning |
|---|---|---|
| `0x4057AE88` | `E309302B` | `movw r3,#0x902b` (base opcode) |
| `0x4057AE94` | `E2833015` | `+0x15` → **`0x9040`** |
| `0x4057AE98/0x4057AEA0` | `E1500003` / `EA000ECE` | `0x9040` → `0x4057E9E0` |
| `0x4057EB1C/0x4057EB20` | `05D91058` / `02892059` | `len = sb[0x58]`, `src = sb+0x59` (the request's **string parameter**) |
| `0x4057EB48`–`0x4057EB6C` | `E552C002`, `E2833001`, `E6EF0073`, `E3530028`, `E2822002` | loop: take **every other byte** (UTF-16LE → ASCII), ≤ `0x28` chars |
| `0x4057EC60`–`0x4057EC68` | `E3A01028`, `E59F2…` (`"H:\\%s"` @ `0x40BDA6DF`), `snprintf` | format `"H:\<name>"` into a 0x28-byte buffer |
| `0x4057ECE0`/`0x4057ECE4` | `E3A02028` / `E2850020` | `memset(0x413DA534, 0, 0x28)` |
| `0x4057ED00`/`0x4057ED04` | `E2850020` / `memcpy` | `memcpy(0x413DA534, formatted, strlen)` |

**The `+3`/`0x25` arithmetic explained:** the stored string is `"H:\" + name` in a `0x28`-byte
buffer, so `0x20 + 3 = 0x23` (the reply reads after the `"H:\"` prefix) and `0x28 − 3 = 0x25`
(the reply copy length). This is asserted as arithmetic, not inferred.

The state base has exactly one reference outside the PTPIP module — `0x40672878` in
`Hce/hce_Command.c` — and it writes only `state+0` (`0x40672884` `strb r2,[r3]`), not the
`+0x20` name area. Within the PTPIP module the register-constant scan finds no other
destination in `[0x413DA524, 0x413DA568)` except the `0x9040` block's `memset`/`memcpy`
(plus the reply builder's counter resets). So the name field has one producer.

Because the state buffer is zeroed before the copy and the `snprintf` cap is `0x28`, the
0x25-byte echo is NUL-terminated for any name shorter than 37 characters. (Latent
observation, not a claim: a `"H:\"`-prefixed name of 40 characters would leave no NUL in the
copied 0x25 bytes, and Linux's `%s` would then continue into the rest of its zeroed 0x84-byte
reply buffer and beyond — the same shape T-139 §11 flagged from the other side.)

### 2.5 The inbound hop — how a request reaches `Customer_Opration_Handle` — **PASS** (one link PROVISIONAL)

**T141-C14/C15**):

* `Customer_Opration_Handle` (`0x4057AE4C`) has exactly one direct caller: `0x40582A04`,
  inside **`Hce_PTP_RecvPacket_Process`** (`0x405802A0`, self-named at `0x40BD9042`), which
  parses a 12-byte PTP container header (`ldrh [r5,#4]` type, `ldrh [r5,#6]` opcode) and
  logs `"-- OpCode=0x%X ID=0x%X LEN=%d TYPE=0x%x STATE=%d"`.
* `Hce_PTP_RecvPacket_Process` is installed as the PTP/IP "sys PTP callback":
  `0x406192C0` (`HceWiFi_PTPIPResponder_SetSysPTPCallback`) does
  `strne r0,[r3,#0x34]` on `0x413E9C00` (`0x406192C4/0x406192C8`), and the value it is
  given is the constant `0x405802A0`, carried as a message field at `0x405B9330`–`0x405B933C`
  (`stored at [msg+8]`, `str r2,[r4+8]`).
* The **invocation site** is in the raw-packet handler `0x4061898C`:
  `0x40618B84` loads `0x413E9C00`, `0x40618B88` `ldr r3,[r1,#0x34]`, `0x40618B9C`
  `blx r3` (argument 2 = `state+0x38`).

Grading: message-carried constant → `record[0x34]` → invoked callback is
**INDIRECT-RESOLVED** but the step "the specific installer message that carries
`0x405802A0` is the one consumed by `HceWiFi_PTPIP_WiFiCore`" is **PROVISIONAL** (the
message transport `0x405E5BF0` → `0x405B6F5C`/`0x405B6EA8` was not decoded). Everything
downstream of the callback is DIRECT.

### 2.6 Chain with link grades

| # | Link | Grade | Evidence |
|---|---|---|---|
| L1 | host PTP/IP client → `AbilityWiFi` receive path | **DIRECT** (reused, validated T-136/T-138) | not re-derived |
| L2 | `AbilityWiFi` → ThreadX raw-packet forward (cmd 1 / channel 1) | **DIRECT** (validated, T-139) | not re-derived |
| L3 | ThreadX channel-1 handler `0x4061898C` parses the forwarded container | **DIRECT** | `0x40618A2C`–`0x40618AF8` (PacketType, container header) |
| L4 | `0x4061898C` → PTP callback `[0x413E9C34]` | **DIRECT** | `0x40618B84`–`0x40618B9C` |
| L5 | `[0x413E9C34] == 0x405802A0` | **INDIRECT-RESOLVED** (constant in the installer message); **PROVISIONAL** that it is this message instance | `0x405B9330`–`0x405B933C`, `0x406192C8` |
| L6 | `0x405802A0` → `Customer_Opration_Handle` | **DIRECT** | `BL` `0x40582A04` |
| L7 | opcode `0x9040` → handler block | **DIRECT** | `0x4057AE88`–`0x4057AEA0` |
| L8 | request string `sb+0x59`/`sb+0x58` → `"H:\%s"` → `0x413DA534` | **DIRECT** | `0x4057EB48`–`0x4057ED04` |
| L9 | Linux `0x5152` → `0xF80E` → `0x40579D00` → `0x413DA537` → `reply+4` | **DIRECT** | §2.1–§2.3 |
| L10 | `reply+4` → `snprintf("/media/diskh/%s")` | **DIRECT** (validated Linux side, T-139) | not re-derived |
| L11 | the `0x5152` request's own payload influences the name | **ABSENT** (proved: payload never read) | §2.3 |
| L12 | the host-facing *protocol label* of opcode `0x9040` (PTP `SendObjectInfo` 0x1008 vs a FujiFilm vendor op) | **UNKNOWN** | see §4 |

**Effect on the lead's picture:** the destination name is **host-supplied end to end** —
the filename arrives in the 0x9040 request's string parameter, is stored by ThreadX, and is
echoed back to Linux, which appends it to `/media/diskh/`. The only unresolved label is
what the *protocol* calls that field; the data-flow provenance is not in doubt.

---

## 3. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T141-C1** | Provenance: slice hash/size, container range, `VA = 0x40000000 + off` | **PASS** |
| **T141-C2** | `0x406188A8` initialises DualosIpc `type=1, id=5` `"ThreadX WiFiMonitor IPC channel"`, `config={0x1B,0x100,0x40,0x40617F48}`, record at `0x413E7B84` | **PASS** |
| **T141-C3** | The id-5 receive callback is `0x40617F48` = cache-invalidate(`pkt`, `0x40`) only; no dispatch | **PASS** |
| **T141-C4** | Exactly two senders on id 5: `0x406184B0` (string) and `0x406186DC` (len+data+reply); no third reader of the record slot | **PASS** (scoped: computed pointers excluded) |
| **T141-C5** | ThreadX command dispatcher `0x406185F0` over table `0x40C0DE48`; unmatched lines go verbatim to `0x406184B0` → Linux | **PASS** |
| **T141-C6** | The relay's only feeders are (i) the debug-shell `wifi` command `0x4067D380`, (ii) the fixed literal `"linuxipctest 0 "`, (iii) `0x406187B8` (unreferenced). No path from the PTP-IP handlers | **PASS** (scoped) |
| **T141-C7** | `json` occurs 0 times in the image; `groupA`/`LnxIpc`/`net\0` occur 0 times; positive control passes | **PASS** |
| **T141-C8** | PTPIP channel pair `type=4, id=0/1`, `"RTOS PTPIP IPC channel_%d"`, handlers `0x40618928` / `0x4061898C` | **PASS** |
| **T141-C9** | `0x40618928` forwards the 12-byte descriptor to `0x405E5CE0` → `0x405FB7EC` → `0x405B7404`; reply length `repdesc[8]+0x18` | **PASS** |
| **T141-C10** | `0x5152` → `0xF80E` (16-bit `movw`, no `movt`) | **PASS** |
| **T141-C11** | `0xF80E` → `0x405B73BC` (`REMOTE_WIFI_PTPIP_SEND_OBJECT_INIT`) → `0x40579D00` | **PASS** |
| **T141-C12** | The reply is 4 zero bytes + `memcpy(reply+4, 0x413DA537, 0x25)`; the payload is unused | **PASS** |
| **T141-C13** | `0x413DA537` is written by the opcode-0x9040 handler from the request's UTF-16 string parameter as `"H:\<name>"` | **PASS** |
| **T141-C14** | `Customer_Opration_Handle` ← `Hce_PTP_RecvPacket_Process`; the packet opcode is read from the container header | **PASS** |
| **T141-C15** | `Hce_PTP_RecvPacket_Process` is installed at `state+0x34` and invoked from the channel-1 handler | **PASS** / installer *identity* **PROVISIONAL** |
| **T141-C16** | The reply name is **host-supplied**, not RTOS-generated | **PASS-host-influenced** |
| **T141-C17** | (a) overall | **PASS-internal/rtos-fixed** for "ThreadX emits a `json` command" (no such literal), and a **scoped negative** for host-packet reachability |

---

## 4. Scoped negatives, alternatives, blind spots

**Negatives (with their exact scope):**

1. *No `json` literal.* Searched: all 14,910,464 bytes, case-insensitive substring. Blind
   spots: a string assembled from immediates/stack stores at runtime; a non-ASCII encoding;
   an earlier/later boot stage.
2. *No static feeder of the relay from the PTP-IP path.* Searched: every B/BL/BLX(imm) word
   in the slice (targets recomputed), every aligned 4-byte word, every adjacent MOVW/MOVT
   pair. The relay addresses appear only in the dispatcher table (`0x40C0DE64`) and the
   shell table (`0x40E18030`); the dispatcher only via `0x406187B0`. Blind spots: computed
   branch targets (`add pc`, register `blx`), runtime-registered function pointers, and any
   other image. **Note the negative is genuinely weaker than "unreferenced":** this firmware
   *does* register pointers at runtime — the shell dispatcher itself is installed into
   `0x412C702C` — so a computed/registered feeder elsewhere cannot be excluded from this
   image alone.
3. *No ThreadX `groupA`.* Searched: `groupa`, `lnxipc`, `lnx`, `net\0` (case-insensitive).
   Scope: this image only.
4. *The `0x5152` payload does not influence the name.* Proved by instruction census over
   `[0x40579D00, 0x40579D30)`: no load through `r0`.

**Alternatives considered.**

* *"`0x5152` is a PTP object-name request and ThreadX therefore derives the name from the
  object it is about to receive."* — Confirmed in substance, but the mechanism is the
  reverse of the guess: the name is echoed from state written by the **0x9040** request,
  not from the `0x5152` request. The two are the same object's init and name-query halves.
* *"The name is a counter or template because ThreadX never parses a filename."* —
  Excluded: `0x4057EB48`–`0x4057EB6C` is an explicit UTF-16→ASCII conversion loop over the
  request's string parameter, followed by `snprintf("H:\\%s")`.
* *"`0x406186DC` is the id-5 receive callback (it takes (data,len,reply,&len))."* —
  Excluded: `config[3]` is `0x40617F48`; `record+0x20` is the callback slot; `0x406186DC`
  only ever appears as a `BL` target of the EMI helpers.
* *"`0x406184B0` is an unknown-command printer"* (the T-074 §8 reading) — Refined: its body
  is `strlen` + channel send, i.e. it is the **relay** that forwards unmatched command lines
  to Linux. T-074's own CLI table description is otherwise reproduced exactly.

**Blind spots of this task.**

* the **line source** of the ThreadX debug shell (UART console? USB? an internal test
  harness?) was not traced. `0x4067880C` is registered at `0x412C702C`; who calls that slot
  is UNKNOWN here. Until it is traced, "the gate is operator-settable" has no interface.
* the message transport that installs `0x405802A0` (`0x405E5BF0` → `0x405B6F5C`/`0x405B6EA8`)
  was not decoded (the PROVISIONAL link L5).
* the protocol identity of vendor opcode `0x9040` (FujiFilm `SendObjectInfo` variant vs a
  private "begin object" op) is UNKNOWN; only its *field layout* is established.
* the RX path for `Linux → ThreadX` on the WiFiMonitor channel beyond
  `record+0x20` (a poller would be invisible).
* runtime behaviour of any kind: nothing here shows the shell, the PTP/IP service or the
  storage write is enabled/reachable on a retail device.

---

## 5. Function index (tentative; this task's additions)

Roles come from each function's own `__func__` string plus behaviour; extents are
end-exclusive and report-derived (not index-validated).

| VA | range | tentative role | evidence | confidence |
|---|---|---|---|---|
| `0x406188A8` | `[0x406188A8,0x40618914)` | `HceWiFiMonitor_IPC_Init` | `__func__`; `type=1,id=5` init | DIRECT |
| `0x40617F48` | `[0x40617F48,0x40617F50)` | id-5 receive callback (cache sync) | `config[3]`; `os_wrap_cache.c` | DIRECT |
| `0x406184B0` | `[0x406184B0,0x40618540)` | `WiFiMonitor_PassToLinux` (relay) | `__func__`; `strlen`+send | DIRECT |
| `0x406186DC` | `[0x406186DC,0x40618798)` | `WiFiMonitor_PassToLinuxAndPassRawData` | `__func__`; `(data,len,reply,&len)` | DIRECT |
| `0x406185F0` | `[0x406185F0,0x406186D4)` | ThreadX WiFiMonitor command dispatcher | `%15s` + `strcmp` + `blx` | DIRECT |
| `0x406187AC` | `[0x406187AC,0x406187B8)` | dispatcher thunk (table baked in) | `ldr r1,=table; b` | DIRECT |
| `0x406187B8` | `[0x406187B8,0x40618898)` | `WiFiMonitor_SwitchCommandFormat` | `__func__`; unreferenced | DIRECT (unreachable statically) |
| `0x4067D380` | `[0x4067D380,0x4067D390)` | debug-shell `wifi` handler | shell table slot `0x40E18030` | DIRECT |
| `0x4067D30C` | `[0x4067D30C,0x4067D374)` | second argv-join (`"%s "`/`"%s%s "`) | called from `0x4067D384` | DIRECT |
| `0x4067880C` | `[0x4067880C,0x40679210)` | `{name,help,handler}` shell dispatcher | stride `0xC`, bound `0x88` | DIRECT |
| `0x406191A8` | `[0x406191A8,0x40619290)` | `HceWiFi_PTPIP_OSIPC_Init` | `__func__`; `type=4` pair | DIRECT |
| `0x40618928` | `[0x40618928,0x4061898C)` | PTPIP ch-0 request forwarder | 12/24-byte descriptor copies | DIRECT |
| `0x4061898C` | `[0x4061898C,0x40618FD4)` | `PTPIP_FujiFilm_DataProcess` | `__func__`; callback at `state+0x34` | DIRECT |
| `0x406192C0` | `[0x406192C0,0x406192E4)` | `HceWiFi_PTPIPResponder_SetSysPTPCallback` | `str r0,[state+0x34]` | DIRECT |
| `0x405FB7EC` | 2 ranges, `0x1008` B | `HceWiFi_TransferHceWifiMsg2RemoteDeviceMsg` (cmd→opcode map) | its own `__func__` string; `0x5152→0xF80E` | DIRECT (map) / PROVISIONAL (role) |
| `0x405B7404` | — | internal HCE opcode dispatcher | class masks `0xF000`/`0xFF00` | DIRECT |
| `0x405B72F8` | `[0x405B72F8,0x405B73EC)` | per-opcode reply stub (logs + calls) | `0xF80E`→`SEND_OBJECT_INIT` | DIRECT |
| `0x40579D00` | `[0x40579D00,0x40579D30)` | `0x5152` reply-name builder | `memcpy(…,0x413DA537,0x25)` | DIRECT |
| `0x4057AE4C` | multi-range | `Customer_Opration_Handle` (vendor opcode dispatcher) | `__func__`; `0x9040` case | DIRECT |
| `0x4057E9E0` | `[0x4057E9E0,0x4057ED90)` | opcode `0x9040` handler (name store) | §2.4 | DIRECT |
| `0x405802A0` | `[0x405802A0,…)` | `Hce_PTP_RecvPacket_Process` | `__func__`; container header parse | DIRECT |

---

## 6. Corrections / refinements for the lead (not applied to other agents' files)

1. **The ThreadX PTPIP channel is named `"RTOS PTPIP IPC channel_%d"`, type 4** — not
   `"ThreadX PTPIP …"`. The Linux side builds the same string, so the two sides use one
   name; the pairing key is still `(type, id)`.
2. **`0x5152` on ThreadX does not carry a name-request semantic.** It is mapped (via
   `0x405FB7EC`) to the internal HCE opcode `0xF80E`, logged as
   `REMOTE_WIFI_PTPIP_SEND_OBJECT_INIT`. The *effect* is the name query Linux expects, but
   the ThreadX-side reading of the command differs from the Linux-side one.
3. **The name's producer is vendor opcode `0x9040`**, the same opcode Linux's own receive
   callback treats as "start a new object / reset the filename". Both sides see the same
   packet; ThreadX stores the name, Linux writes the bytes.
4. **T-074 §8's "unknown-command printer" at `0x406184B0` is actually the relay** that sends
   unmatched command lines to Linux. The rest of T-074 §8's CLI description reproduces.
5. **`groupA` is not a ThreadX label in this image.** The residual should be re-scoped to the
   Linux libraries (or dropped) rather than carried as a ThreadX question.

---

## 7. Single best next experiment

**Trace the ThreadX debug shell's line source** — the function that calls the pointer stored
at `0x412C702C` (installed by `0x4067D3E0`) and the buffer it fills — and determine whether
that source is a UART console, a USB endpoint, or an internal test harness. That single hop
decides whether the `json` gate is *operator*-settable only or *externally* settable, and it
is the only remaining link in sub-question (a). Bounded: one pointer, one reader function,
same slice, no hardware.

Secondary (only if the lead wants it): name vendor opcode `0x9040`'s protocol identity by
comparing its field layout against the PTP/IP `SendObjectInfo` dataset — a
documentation/comparison question, not a new firmware hop.

---

## 8. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-141-threadx-producers.md` |
| Assertions (282 checks, exit 0) | `scripts/disassembly/t141_threadx_producers.py` |

```sh
python3 scripts/disassembly/t141_threadx_producers.py   # 282 PASS, 0 FAIL
```

Nothing was written under `firmware/`; no file was executed; no Linear/Notion record was
modified; the legacy `fujifilm-firmware-playground` repository was not read. The UPD slice
was not opened.
