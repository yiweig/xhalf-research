# T-206 — the vendor PTP-over-TCP dialect on live port 55740: listener, byte framing, session open, and the 0x9040 surface

**Task:** T-206 (Linear XHF-364) · **Agent:** `disassembly-analyst` · **Date:** 2026-11-23
**Scope:** offline, read-only static analysis. No device action, no extraction, no
writes outside this report and `scripts/disassembly/t206_*.py`.

---

## 0. Provenance and method

| Item | Value |
|---|---|
| Linux component | `usr/sbin/AbilityWiFi`, 1,718,936 B, sha256 `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` — **matches the T-202/T-146 pin** |
| Location | temp decompressed rootfs `/private/var/folders/6v/…/h12-session/rootfs/sq` (T-202 approval); nothing committed from it |
| Binary format | ELF32 little-endian, ARM EABI5, dynamically linked, uClibc, **stripped** |
| Address convention | `VA = file_offset + 0x10000` across `.text` (`addr 0x163C8` / `off 0x63C8`) and `.rodata` (`addr 0x14B358` / `off 0x13B358`); mechanically asserted in the script |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, sha256 `80350bd2bc37b4ce…62f1d923` (verified by `scripts/analysis/locate.py` on every run) |
| Tools | Apple LLVM `objdump` 21.0.0 (reading), **capstone 5.0.7** (scripted decode of every instruction this report cites) |
| Scripts | `scripts/disassembly/t206_aw_ptpip.py` (all assertions PASS), `scripts/disassembly/t206_probe_packets.py` |

Every instruction asserted below is re-decoded from the hash-verified bytes and its
**operands recomputed** (branch targets from `PC+8+imm`, `movw`/`movt` halves
reassembled, `[start,end)` ranges end-exclusive). Disassembler-supplied function
names are not used as evidence; the `__func__` strings compiled into the binary are.

Names in `code font` inside AbilityWiFi are my labels derived from those `__func__`
strings; they are **not** symbol-table entries (the binary is stripped).

---

## 1. (a) The listener's identity — **PASS**

### 1.1 The binary and the function

**`HceWiFi_PTPIP_Init`, `[0x73E04, 0x740C8)`** in `usr/sbin/AbilityWiFi`, is the only
code that creates the port-55740 socket. `__func__` = `"HceWiFi_PTPIP_Init"`
(`.rodata 0x165B7C`).

The port is an **immediate**, not a table entry and not a string:

```
0x73EE0  E30D09BC   movw  r0, #0xD9BC          ; 0xD9BC = 55740
0x73EE4  E3A01001   mov   r1, #1               ; connection slots        = 1
0x73EE8  E3A02A01   mov   r2, #4096            ; per-connection buffer   = 4096
0x73EEC  E3A03C71 / E3403002  movw r3,#0x71C4 / movt r3,#0x2   ; = 0x271C4 (send chunk cap)
0x73EF4  EB00479F   bl    0x85D78              ; Network_TCPServer_Init
```

* `0xE30D09BC` is the **single** `movw rX,#0xD9BC` in `.text` (full scan of
  `.text`, asserted by the script).
* No ASCII `"55740"` and no ASCII `"15740"` occurs anywhere in the file (asserted) —
  which is why the rootfs string census could not find the port.
* No `movt` follows into `r0`, so the port really is 16-bit (`0xD9BC`), not part of a
  32-bit constant.

`Network_TCPServer_Init`, `[0x85D78, 0x8680C)`, `__func__` = `"Network_TCPServer_Init"`
(`0x16B0C8`) is a generic TCP server:

| Step | Evidence |
|---|---|
| `getprotobyname("tcp")` | `0x860AC` loads `0x16AD94`; the string there is `"tcp"` |
| `getaddrinfo(host, "%u" port, hints)` | `0x86124` loads `.rodata 0x16ADBC` = `"%u"`; hints at `0x86148/50/58` = `{5, AF_INET=2, SOCK_STREAM=1}` (AI_PASSIVE\|AI_NUMERICSERV) |
| `socket(AF_INET, SOCK_STREAM, tcp)` | `0x861D4` → `socket@plt` |
| `setsockopt(SO_REUSEADDR)` | `0x8624C`, level 1, opt 2 |
| `fcntl(O_NONBLOCK)` | `0x862B0/0x862D4` |
| `bind()` | `0x8634C` → `bind@plt` (`0x16290`) |
| `listen(16)` | `0x863AC` backlog `#16`, `0x863B0` → `listen@plt` (`0x15D68`) |
| 3 callbacks from the caller's struct | copied to `conn+0x34/0x38/0x3C` at `0x86488/…/0x864A8` |
| one 92-byte connection object per slot | `0x86404`–`0x865D8`, stride 92 (`#0x5C`) |
| accept thread + per-connection thread | `0x8661C` entry `0x852F0`, `0x866D0` entry `0x84DC0` |

**Bind address:** the address comes from `getaddrinfo(host_string, port_string, …)`
with `AI_PASSIVE`, i.e. **`INADDR_ANY`** for the `0.0.0.0`/NULL host (the host string is
produced by `0x76C9C`; the live evidence — 55740 reachable on the AP interface while 53
is the only other listening port — is consistent). *PROVISIONAL:* that the host string
resolves to the wildcard; the code path that supplies it was not fully traced.

### 1.2 The callback trio (installed by `HceWiFi_PTPIP_Init`)

| conn field | value | `__func__` | role |
|---|---|---|---|
| `+0x34` (recv) | **`0x72218`** | `PTPIP_FujiFilm_RecvDataProcess` (`0x165AF0`) | parses every received packet |
| `+0x38` (send) | `0x729DC` | `PTPIP_Command_SendDataProcess` (`0x165B10`) | builds/sends the reply |
| `+0x3C` (event) | `0x73C64` | `PTPIPResponder_ErrorProcess` (`0x165B30`) | disconnect/state notification |

All three are ARM function prologues (`push {…,lr}`) — asserted.

### 1.3 Lifecycle — why the port is only open while the AP is up

`HceWiFi_PTPIP_Init` is reached from a **WiFi IPC message dispatcher**:

```
0x70F0C  bl 0x73E04        ; word == 0x5001  -> start PTPIP service
0x70F28  bl 0x73D50        ; word == 0x5000  -> stop  PTPIP service
```
(`0x70E7C`–`0x70F48`, `__func__` = `"LinuxIPC_WiFiMessageDispatchCore"`, `0x1659E8`).
A second dispatcher at `0x74764` (`"HceWiFi_PTPIP_WiFiCore"`, `0x165C7C`) does the same
for message ids 2/3/4 including `0x5010`, and `0x73CB8` (`"PTPIPResponder_DeInit"`)
tears the server down.

*CONFIRMED (code):* the 55740 listener is created by IPC message `0x5001` and destroyed
by `0x5000`. *PROVISIONAL:* that ThreadX emits `0x5001` exactly when the AP is started
(consistent with the live observation that 55740 appeared only on the AP network); the
producer on the APP side was not traced here.

### 1.4 Transport behaviour that constrains every probe (CONFIRMED)

* **One packet per `recv()`.** `0x84AFC` is a plain `recv(fd, buf, bufsize, 0)`
  (`EAGAIN`/`EWOULDBLOCK` → treated as "no data", length 0). Its single return value is
  handed straight to `PTPIP_FujiFilm_RecvDataProcess(buf, len, ctx)` — there is **no
  stream reassembly at the container level** (`0x84F1C`–`0x84FD4`). A packet split
  across two TCP segments is misparsed.
* **`SO_RCVTIMEO = 8 s`, `SO_SNDTIMEO = 16 s`** on the accepted socket
  (`0x85560` opt 20 with `timeval{8,0}`; `0x85590` opt 21 with `{16,0}`).
* **Three read timeouts in a row** make the handler `sleep(2000)` and call
  `0x71748(0xE301)` (responder reset): `0x7227C`–`0x722B8`.
* **One connection slot** (`n = 1`); the accept thread `accept()`s, works the
  connection to completion (`SemaphoreToGet(conn+0x8, -1)`), then accepts again
  (`0x854F0`–`0x856FC`). The phone must be gone before a new connect() can be served.
* Receive buffer 4096 B; a `len > 0x5B4` (1460) packet only logs a warning
  (`0x72230`).

---

## 2. (b) The exact byte framing — **PASS**

The wire format is **PTP containers, little-endian, with no PTP-IP wrapper**. There is
no 8-byte PTP-IP `{length, type}` header: byte 0 is the PTP container length.

```
offset  size  field
+0x00   u32   container length, LE (includes the 12-byte header)
+0x04   u16   container type: 1 = command, 2 = data, 3 = response
+0x06   u16   operation code (commands) / response code (responses) / 0 (data)
+0x08   u32   transaction id  (LE)
+0x0C   ...   payload
```

Evidence: `PTPIP_PacketType` (`0x7438C`, `__func__` `"PTPIP_PacketType"` at
`0x165C30`) builds the type by `ldrb [p+5] << 8 | ldrb [p+4]` (`0x743A0`/`0x743B4`) →
type is the **u16 at +4**. `PTPIP_FujiFilm_RecvDataProcess` reads the opcode with
`ldrh r3,[r3,#6]` (`0x725E0`) and the data-packet payload as `data+12` with length
`*(u32*)data - 12` (`0x728D0`–`0x728F8`).

Length and code values are written back byte-by-byte on the response side, which pins
the endianness exactly: `0x72ACC` `orr r2,r2,#12` + `0x72AD0` `strb r2,[r3]` → the low
byte of the length is `0x0C`; `0x72AFC` `orr r2,r2,#3` + `0x72B00` `strb r2,[r3,#4]`
→ type 3; `0x72B1C/0x72B28` → code bytes `19 20` = **`0x2019`**; `0x72C00/0x72C0C` →
`1D 20` = **`0x201D`**; `0x72CE4/0x72CF0` → `1E 20` = **`0x201E`**.

### 2.1 The initial ("session open") packet — the thing that was blocking the session

`PTPIP_FujiFilm_RecvDataProcess` starts in state `g_state = 0`. The **first** packet
must satisfy four checks (`0x722D4`–`0x7242C`):

| # | Check | Instruction | Meaning |
|---|---|---|---|
| A | `*(u32*)(p+4) == 1` | `PTPIP_PacketType`-style helper `0x743D8`–`0x74434`; called at `0x722EC`, compared at `0x722F4` | **type u16 @+4 = 1 and code u16 @+6 = 0** (one 32-bit compare covers both halfwords) |
| B | `memcmp(p+8, magic, 16) == 0` | `0x72308` (`add r3,r3,#8`) → `0x718A4`–`0x718C4`; magic at `.rodata 0x164F44` | a fixed **16-byte cookie** at +8 |
| C | `*(u32*)(p+0x18) == peer IPv4` | `0x7215C` `ldr r2,[r3,#0x18]`, compared with the `ntohl`-converted socket peer address stored at `conn+0x54` (`0x855D4`) | the client's IPv4, **host order** |
| D | `p[0x1C] != 0` and `strpbrk(p+0x1C, "!\"#$%&'();<>?[\\]{|}") == NULL` | `0x72178`, `0x721A4`–`0x721C4`; reject set `.rodata 0x1651F8` | a NUL-terminated **hostname** |

The magic is:

```
f2 e4 53 8f ad a5 48 5d 87 b2 7f 0b d3 d5 de d0
```

(`.rodata 0x164F44`, 16 bytes, asserted against the binary.)

So the first packet is:

```
+0x00  u32  total length
+0x04  u16  1                 (container type = command)
+0x06  u16  0
+0x08  16B  f2e4538fada5485d87b27f0bd3d5ded0     <- overwrites the tid field
+0x18  u32  client IPv4, host order (LE on the wire: 192.168.0.2 -> 02 00 a8 c0)
+0x1C  ...  hostname, NUL-terminated ASCII, <= 54 bytes (incl. NUL)
```

Nothing on this path reads `p[0..4)`, so the length field is **free** (the script writes
the self-consistent total).

**This explains the one live answer exactly.** A standard PTP-IP
`Init_Command_Request` is `{u32 len=32, u32 type=1, u32 tid, GUID[16]}`: its bytes
`+4..+8` are `01 00 00 00` → check A **passes** (type 1, code 0), and then check B
compares `tid‖GUID[0..12]` with the cookie → **fails** → the handler logs
`"Unknown Initial Command..."` (`0x1652A4`, `0x724B8`) and returns status 3, which the
send path turns into a **12-byte Response with code `0x201D`**
(`0x72B84`–`0x72C64`). The live capture
`0c000000 0300 1d20 00000000` is that byte sequence. Two consequences:

1. The `0x201D` the live session saw came from the **initial-command path in
   AbilityWiFi**, not from `Hce_PTP_SetDevicePropValue` in the APP. The coincidence of
   the code value is the shared `PTP_InvalidParameter` enum, not a shared code path.
2. The response's `tid` is **not** echoed on the failure path (bytes `+8..+12` of the
   reply are never written for `0x201D`; the buffer is zero at init) — so a
   non-zero request tid will still get `tid = 0`. Do not use it as a correlator.

### 2.2 Cross-check: the cookie occurs exactly once in all held material

A byte search for `f2e4538fada5485d87b27f0bd3d5ded0` over every held artifact finds
**one** occurrence:

| Artifact | Result |
|---|---|
| `usr/sbin/AbilityWiFi` | present at file offset **1,396,548** (`0x154F44` → VA `0x164F44`) |
| every other file in the decompressed rootfs (all sizes ≤ 8 MB) | absent |
| APP slice (14,910,464 B) | absent |
| `updater_…bin` (666,112 B) | absent |
| `zimage_…bin` (2,084,976 B) | absent |
| `squashfs_…bin` | absent (as expected: it is the container the rootfs came from) |

So the initial-command handshake exists **only** in AbilityWiFi; ThreadX never sees it,
and no other camera component shares the cookie. That is consistent with the APP-side
PTPIP entry point (T-141: `0x4061898C` `PTPIP_FujiFilm_DataProcess`) being a *raw
container* processor fed by the IPC tunnel.

### 2.3 Reply shapes

| Situation | Bytes | Evidence |
|---|---|---|
| Init accepted | **68-byte Data container**: `44 00 00 00 | 02 00 | 00 00 | 00 00 00 00`, payload = `08 70 b0 61 0a 8b 45 93 b2 e7 93 57 dd 36 e0 50` + UTF-16LE `"Finepix XP170"` + padding | canned in `.rodata 0x164F54`, copied by `0x72A54`–`0x72A88` (len 68) |
| Init refused | 12-byte Response `0x201D` | `0x72B84`–`0x72C64` (log `…_INIT_FAIL_INVALIDPARAMETER`) |
| Session already open / permission refused | 12-byte Response `0x201E` | `0x72C68`–`0x72D48` (log `…_SESSIONALREADYOPEN`); reached with result word 4, which `0x72454` sets when the permission query returns 0 |
| (unreachable) | 12-byte Response `0x2019` DeviceBusy | `0x72AA0`–`0x72B7C`, log `…_INIT_FAIL_DEVICEBUSY`. **No writer of the result word `2` exists in this binary** — every store to `0x1D3E5C` in `[0x70F00,0x75000)` writes 0, 1, 3, 4, 5 or 6 (scoped negative). Treat `0x2019` as dead code here: a busy slot manifests as "connection never accepted", not as a reply. |

(The log strings are `HCE_WIFI_PTPIP_RESPONDER_RESPONSE_STATUS_INIT*` at
`0x16547C/0x1654AC/0x1654EC/0x165534`. `PTPIPResponder_ServiceReset` `0x715F0` zeroes
the result word at `0x71620` between sessions.)

---

## 3. (c) The session-open + function-mode sequence, link by link

Legend: **CONFIRMED** = read from the bytes and mechanically checked; **PROVISIONAL** =
code-supported but one link rests on prior work or on behaviour not exercised; **UNKNOWN**.

| # | Link | Grade | Evidence / gap |
|---|---|---|---|
| L1 | TCP connect to 192.168.0.1:55740 | **CONFIRMED** | live; and `Network_TCPServer_Init(0xD9BC, …)` |
| L2 | First write = the cookie packet (§2.1) | **CONFIRMED** (code) | `0x722D4`–`0x7242C`; the script builds it |
| L3 | Camera answers the 68-byte DeviceInfo-style Data container | **CONFIRMED** (code) | `0x72A54` branch, source `.rodata 0x164F54` |
| L4 | Permission query to ThreadX with a 60-byte record `{6 bytes (uninitialised), hostname[54]}` | **PROVISIONAL** | `PTPIP_GetConnectionPermission` `0x718DC`: builds a 60-byte record and sends IPC command `0xE100` (57600 at `0x718F4`) via `0x710D0`; reply word 0 = permission. The 6-byte prefix is written by `0x76890`, which is an **empty stub** (`str r11`/`mov r3,#0`/`mov r0,r3`, no store) — so the prefix is stack garbage on every call. The APP-side `0xE100` handler and its accept policy are **UNKNOWN here** (not in this task's bounds). |
| L5 | Subsequent containers are either handled locally or tunnelled to ThreadX | **CONFIRMED** (code) | `PTPIP_FujiFilm_RecvDataProcess` opcode switch at `0x725DC`–`0x72648`; anything not listed falls through `0x729A4` → send branch 5 (`0x72D4C`) → `PTPIP_Data_OSIPC_SendMessage` (`0x7197C`) |
| L6 | The tunnel is the DualosIpc PTPIP pair **type 4, ids 0/1** | **CONFIRMED** | `NetworkLinux_IPC_PTPIP_Init` `0x713D0`: channel name `"RTOS PTPIP IPC channel"` (`0x165090`, formatted `"%s_%d"`), `mov r0,#4` at `0x71548`, id = loop index → 0 then 1. This is the **same pair T-141 found on the APP side** (`HceWiFi_PTPIP_OSIPC_Init`, type 4, ids 0/1). Independent confirmation from the opposite bank. |
| L7 | Function mode carried by opcode **`0x1016`** (`SetDevicePropValue`) + a Data container | **PROVISIONAL** | `0x1016` → branch `0x7264C` logs `PTPIP_OPCODE_SETDEVICEPROPVALUE, keep recv`, memcpy's the command to the staging buffer `0x1D3E88`, forces its type to 2, and returns "keep receiving" (rc 0). The following type-2 packet is stripped of its 12-byte header, its payload copied to `0x1D0EAC`, and the pair is tunnelled with length `payload + 36`. The *specific* property id and the apmode values 3/5 come from T-204 §11, not re-derived here. |
| L8 | Responses `0x2005` (AccessDenied) / `0x201D` (InvalidParameter) for a bad function mode | **PROVISIONAL** | `0x201D` as a *response from ThreadX* is not visible in this binary; the camera-side function-mode rejection seen live at §11 is consistent but the mapping response-code ⇒ cause is T-204's, not mine. |

### 3.1 What the phone app sends first (the answer the live session needed)

```
1. connect(192.168.0.1:55740)
2. write(P1)                     # 32+N bytes, §2.1 — ONE write()
3. read()  ->  68-byte Data container "Finepix XP170"
4. write(command containers 1 per write(), each answered or tunnelled)
```

### 3.2 The local opcode switch (`0x725DC`–`0x72648`), decoded

| opcode | destination | log string at that branch | behaviour |
|---|---|---|---|
| `0x1016` | `0x7264C` | `PTPIP_OPCODE_SETDEVICEPROPVALUE, keep recv` | stash, wait for the Data packet |
| `0x9040` | `0x7275C` | `PTPIP_OPCODE_FMSENDOBJECTINFO, keep recv` | stash, wait for the Data packet |
| `0x9051` | `0x72690` | `PTPIP_OPCODE_SETSEARCHMODEALL, keep recv` | stash |
| `0x9060` | `0x726D4` | `PTPIP_OPCODE_SETCAMERAEVENT, keep recv` | stash |
| `0x9804` | `0x72718` | `PTPIP_OPCODE_SETOBJECTPROPVALUE, keep recv` | stash |
| `0x101B` | `0x72830` | `get partial object start at %lu ms` | `GetPartialObject`, timing log |
| `0x9041`,`0x9042` | `0x727B0` | `PTPIP_OPCODE_FMSENDPARTIALOBJECT, keep recv size:%u` | → `Network_TCPServer_PartialData_Process`; on success result 6, state 2, send |
| anything else | `0x729A4` | `Unsupported PTP packet type [0x%4x]` | result 5 → tunnel to ThreadX |

(The log strings are at `0x1652DC/0x165308/0x165334/0x16535C/0x165388/0x1653B4/0x1653EC`;
notes: the `0x9051` branch reuses the `SETSEARCHMODEALL` text, so treat the *opcode*
side as authoritative and the log text as approximate.)

---

## 4. (d) Where `0x9040` surfaces, and what it actually does — **PASS, with a correction**

### 4.1 The 0x9040 hop on the Linux side

`0x9040` is a **type-1 command** whose branch (`0x7275C`–`0x727A8`) only *stages* it:

```
0x7275C  log "PTPIP_OPCODE_FMSENDOBJECTINFO, keep recv"
0x72778  memcpy(0x1D3E88, pkt, len)      ; staging buffer
0x72788  *(u16*)(0x1D3E88+4) = 2         ; re-label it as a Data container
0x72798  memset(0x1CD4F8, 0, 256)        ; clear the *file path* buffer
0x727A8  return 0                        ; "keep receiving", send nothing
```

`0x1CD4F8` is the path buffer that `Network_TCPServer_PartialData_Process` later fills
with `snprintf(dst, 256, "/media/diskh/%s", ...)` (`0x71BC8`, template `0x165154`).
So `0x9040` is the **name/Prepare step** of the network object write: it clears the
destination path and stages the command; the payload phase follows as opcode
`0x9041`/`0x9042`.

### 4.2 The byte-moving lane: `Network_TCPServer_PartialData_Process`, `[0x71A74, 0x72138)`

`__func__` = `"Network_TCPServer_PartialData_Process"` (`0x165AA8`). On the first
partial-object packet it:

1. runs a shell command `"mountdisk start diskh"` (`0x71B14`, `.rodata 0x16513C`) —
   this is a **`system()`-class call**, run once per transfer;
2. asks ThreadX for the object name with IPC command **`0x5152`** (`0x71B50`:
   `movw r3,#0x5152`, len 4, payload 0), then
   `snprintf(path, 256, "/media/diskh/%s", reply+4)` (`0x71BC8`) and logs
   `"[FF537] FW file path:%s\n"` (`0x165164`). *PROVISIONAL:* that `reply+4` is the
   name. It interlocks with T-141 §2.3, where the APP answers `0x5152` with 4 zero
   bytes followed by the 0x25-byte name slice — and with the `0x9040` handler that
   wrote `"H:\<name>"` into the same state block, so `reply+4` is the name *after* the
   `"H:\"` prefix;
3. accumulates bytes into a static buffer (`0x1CD5F8` = cursor, total at `0x1CD4F0`),
   and once ≥ 32 bytes are present parses the **32-byte extended header**;
4. shifts the payload down by 32 (`0x71EA4` `sub r3,r3,#32`), and when
   `total ≥ containerLength − 12` writes it:
   `fopen(path, "a")` (`0x71C2C`, mode `.rodata 0x165180` = `"a"`) →
   `fwrite(buf, len, 1, f)` (`0x72030`) → `fclose` (`0x72044`);
5. replies with a 16-byte container `len=16, type=3, code=0x2001`, `tid` from the
   header, and `header[+0x00] − 12` at `+0x0C` (`0x71F3C`–`0x71FE8`) — **corrected in
   §12**: the parameter is *not* `containerLength − 12` and is not derived from any
   I/O result.

The header layout, from the log call at `0x71D00`–`0x71D64`
(`"[FF537]OperationCode:%04x TransactionID:%u Offset:%u TotalSize:%u ContainerLength:%u\n"`,
`.rodata 0x165184`) and the 20+12 byte split at `0x71CCC`/`0x71CF0`:

```
+0x00  u32  (not read by the parser/log; **echoed by the reply builder** — §12)
+0x04  u16  1
+0x06  u16  opcode (0x9041 / 0x9042)
+0x08  u32  transactionID
+0x0C  u32  offset
+0x10  u32  totalSize      (0 => "transfer cancelled" path -> 0x201D reply)
+0x14  u32  containerLength = payload length + 12
+0x18  u32  (not read)
+0x1C  u32  (not read)
+0x20  ...  payload
```

### 4.3 The correction to the map's wording

The validated claim in the H12 map says *"0x9040 is the NETWORK edge's file-write
lane"*. On the bytes, `0x9040` is the **object-name (Send-Object-Info) step**: its
handler writes only the name. The **bytes** travel under `0x9041`/`0x9042`
(`FM SendPartialObject`), which `Network_TCPServer_PartialData_Process` reassembles and
appends to `/media/diskh/<name>`.

This does not weaken the H12 route-1 story — it sharpens it: an object write over the
network is a **three-packet sequence** (`0x9040` name → `0x9041` data → optional
`0x9042` continuation), and a probe that sends only `0x9040` will register a name and
write no bytes. Proposed canonical wording: *"`0x9040`+`0x9041/0x9042` is the network
edge's object-write lane; `0x9040` carries the name, `0x9041/0x9042` the payload."*

**Scope caveat (important for H12):** the destination is `/media/diskh/<name>`, opened
in append mode after `mountdisk start diskh` — i.e. **volume `H`** (`/etc/config/ampmount`:
`diskh volume 'H' mount_point /tmp/diskh`, `enabled 1`), the ampfsd-backed user volume,
**not** the firmware/rootfs partition. Any ingress claim built on this lane must say
which volume it lands on.

---

## 5. (e) The single best live probe sequence

Recipe generator: `python3 scripts/disassembly/t206_probe_packets.py --host-ip 192.168.0.2 --name Mac`
(prints hexdumps; it never opens a socket).

**P1 — the decisive 32-byte write** (one `send()`, then read):

```
20 00 00 00  01 00  00 00  f2e4538fada5485d87b27f0bd3d5ded0
02 00 a8 c0  4d 61 63 00
```

Read the reply:

* **68 bytes starting `44 00 00 00 02 00 00 00 00 00 00 00`** → **PASS**: the dialect is
  open. Capture the 68 bytes verbatim (first protocol-level proof).
* `0c 00 00 00 03 00 1d 20 …` → **FAIL**: the cookie or the IPv4/hostname check refused
  it. Same answer as before ⇒ the write was split, the IP word is in the wrong byte
  order, or the hostname hit the reject set.
* `… 1e 20 …` (0x201E) → accepted, but ThreadX refused the connection permission
  (`0xE100`).
* **Silence / no accept** (connection stays in the backlog or resets) → the single slot is
  still held by the phone or a previous socket; a busy slot does **not** produce a
  `0x2019` reply in this build (§2.3).

**P2 — only after P1 passes:** a normal command container on one write, e.g.
`0c 00 00 00 01 00 02 10 01 00 00 00` (OpenSession), and record what comes back
(forwarded to ThreadX ⇒ a real ThreadX response proves L5/L6 end to end).

**P3 — function mode:** `0c 00 00 00 01 00 16 10 t t 00 00` then, in a **separate
write**, the Data container `0e 00 00 00 02 00 00 00 t t 00 00 03 00` (apmode 3;
`05 00` for fw-update per T-204 §11).

**P4/P5 — the object-write lane:** `0x9040` with the UTF-16 name, then a `0x9041`
packet with the 32-byte header of §4.2 and a short payload; expect a 16-byte
`0x2001` response.

Operational rules: one packet per write; expect the 8 s read timeout; wait for the
previous socket to die before reconnecting; each relaunch costs a fresh pairing cycle.

---

## 6. Negative evidence, alternatives, blind spots

* **No PTP-IP 8-byte wrapper.** Checked for and absent: every length read on the path
  is `*(u32*)data` and every type read is the u16 at `+4`; the reply builders write the
  length as a bare little-endian u32 at `+0`. Alternative considered: the vendor could
  be wrapping PTP containers in a PTP-IP header that starts *after* a 4-byte
  handshake — contradicted by `0x728D0` (`payload = *(u32*)data − 12`) and by the
  68-byte reply being a naked container.
* **The cookie is not a UUID in the standard PTP-IP sense** (that one sits at +16 of
  `Init_Command_Request`); putting it at +8 is what makes a standard init fail check B.
* **`0x201D` is not diagnostic of the function-mode path** — it is produced locally by
  the init validator. This corrects the working assumption in the live-session log.
* **Scope of the negative searches:** "55740 appears nowhere as a string" covers this
  binary only (the port is an immediate); it does not cover the APP slice, other rootfs
  binaries, or a runtime config. The cookie search covers *all* held artifacts (one hit,
  §2.2). The type-4 id 0/1 channel name search covers this binary; T-141 covered the APP.
* **Not established:** (i) whether the APP's `0xE100` permission handler grants an
  arbitrary hostname (the live test answers it); (ii) the exact host string passed to
  `getaddrinfo` (so "binds INADDR_ANY" is PROVISIONAL); (iii) whether the app in fact
  uses container length = 32+N or 36+N for P1 (the camera never reads it);
  (iv) the semantics of the 4 payload words in the 68-byte reply (static constants, so
  almost certainly a fixed identity blob, not a per-session token).
* **Latent bug worth knowing:** the 6-byte prefix of the 60-byte permission record is
  never written (`0x76890` is a stub). Anything the APP might do with it is undefined.
* **Dead reply branch:** the `0x2019` DeviceBusy response builder has no producer of its
  dispatch key (result word 2) in this binary. A "busy" slot therefore looks like an
  unaccepted connection, which is exactly the symptom the live session saw when the phone
  held the AP. Anyone diagnosing a silent connect() should not wait for a reply.
* **Not executed:** no firmware, no emulation, no network. All statements above are
  read from bytes; none is an on-device observation.

---

## 7. Claims

| ID | Claim | Grade |
|---|---|---|
| T206-C1 | `usr/sbin/AbilityWiFi` (sha256 `d9770f5c…9dbf`) contains the port-55740 listener | **CONFIRMED** |
| T206-C2 | `HceWiFi_PTPIP_Init` `[0x73E04,0x740C8)` calls `Network_TCPServer_Init` with port `0xD9BC`, 1 slot, 4096 buffer | **CONFIRMED** |
| T206-C3 | The port exists only as a `movw` immediate; no `"55740"`/`"15740"` string in the binary | **CONFIRMED** |
| T206-C4 | The service is started by WiFi IPC message `0x5001`, stopped by `0x5000` | **CONFIRMED** (code) |
| T206-C5 | The wire format is naked little-endian PTP containers; one packet per `recv()` | **CONFIRMED** |
| T206-C6 | The first packet must be `type=1, code=0`, carry the 16-byte cookie at +8, the client IPv4 at +0x18, a hostname at +0x1C | **CONFIRMED** |
| T206-C7 | The live `0x201D` reply is the init validator refusing a standard PTP-IP init | **CONFIRMED** (the reply bytes and the validator both match) |
| T206-C8 | A passing init is answered with the 68-byte `"Finepix XP170"` Data container | **CONFIRMED** |
| T206-C9 | Containers not in the local switch are tunnelled to ThreadX on DualosIpc type 4 ids 0/1 | **CONFIRMED** |
| T206-C10 | `0x9040` stages the object *name* and clears the destination path; `0x9041`/`0x9042` carry the payload | **CONFIRMED** |
| T206-C11 | The payload is appended to `/media/diskh/<name>` (volume `H`) after `mountdisk start diskh` | **CONFIRMED** (code); the name source via `0x5152` is **PROVISIONAL** |
| T206-C12 | The tunnel's ThreadX side and the `0xE100` permission policy | **UNKNOWN** (out of this task's bounds) |

---

## 8. The single best next experiment

**Send P1 alone** (the 32 bytes above, one write, then read) on the next approved
hardware round, with the phone's BLE released and the AP host-launched exactly as in
the T-204 run. It costs one connection and one packet, needs no ThreadX cooperation,
and its reply discriminates three states at once (dialect open / validator refusal /
slot busy). If the 68-byte blob comes back, the session-open question is closed and
every later link (L5–L7, P4/P5) becomes testable without further static work; if
`0x201D` returns again, the remaining variable is the IPv4 word order, which the
`--host-ip` flag of the generator can vary in one re-run.

---

*Scripts:* `scripts/disassembly/t206_aw_ptpip.py` (assertions over the binary;
`# all assertions PASS`), `scripts/disassembly/t206_probe_packets.py` (offline byte
recipes).

---

# 9. Live follow-up — 2026-11-23 14:00–14:25 (the session opened)

**Status change.** The §8 experiment was run and **P1 passed**: the camera answered
with the exact 68-byte `44 00 00 00 02 00 … "Finepix XP170"` container predicted in
§2.3. OpenSession then succeeded (`0x2001`) *after* a `0x1016` exchange that produced
`0xA103`. GetDeviceInfo (`0x1001`) produced silence. This section answers (i)–(iii)
from the APP bytes and re-grades the earlier checklist against the live facts.

**Provenance for this section.** APP slice `main-app_0x8FE3D20-0x9E1C120.bin`,
14,910,464 B, sha256 `80350bd2bc37b4ce…62f1d923` (re-verified by `xhalf.load_slice`).
Script: `scripts/disassembly/t206_app_ptp_dispatch.py` — every instruction word and
branch target cited below is asserted there (`# all assertions PASS`). APP VAs use the
same PROVISIONAL `VA = 0x40000000 + file_offset` convention.

---

## 9.1 The two live corrections, re-derived from the bytes

### 9.1.1 The IPv4 field — **CONFIRMED** (as §2.1 already said)

The validator compares `*(u32*)(p+0x18)` with `ntohl(sin_addr)` (a host-order word,
`0x855D4`/`0x855E0`), so the wire bytes must be the **little-endian encoding of the
dotted-quad integer** — `192.168.0.2` → `02 00 a8 c0`. `socket.inet_aton`'s
network-order bytes are the reversed form and fail check C. §2.1 and the P1 recipe in
`t206_probe_packets.py` were already correct; the live result confirms them.

### 9.1.2 The hostname — **the code imposes only two rules; the `"Mac"` refusal is NOT explained by them**

`PTPIP_FujiInitCommandValidation` `[0x7213C, 0x72218)` implements exactly two hostname
conditions:

| # | Condition | Instruction |
|---|---|---|
| D1 | `p[0x1C] != 0` (non-empty) | `0x72178` `add r3,r3,#0x1C`, `0x7217C` `ldrb`, `0x72180` `cmp #0` |
| D2 | `strpbrk(p+0x1C, "!\"#$%&'();<>?[\\]{|}") == NULL` | `0x721A4`, `0x721B0` `bl strpbrk` |

`"Mac"` satisfies **both** (non-empty, no rejected character) exactly as `"iPhone"`
does, and the init path reads no length field (`p[0..4)` is never loaded on this path).
So the bytes do **not** support an "app-style hostname" rule. Two candidate
explanations for the live `"Mac"` → `0x201D`:

1. **Collateral of the same batch's IP-order error.** The live note records that the
   network-order-IP attempts were refused in the same round; a `"Mac"` packet with
   `c0 a8 00 02` fails check C, which yields the same `0x201D`.
2. **A rule in the APP's permission consumer** — ruled out as the *source of
   `0x201D`*: the 60-byte permission record `{6 uninitialised bytes, hostname[54]}` is
   shipped to ThreadX (`0xE100`), and a refusal there sets the result word to 4, which
   the Linux side answers with **`0x201E`**, not `0x201D` (`0x72454` → send branch 4).

The **empty-hostname reset** is a second divergence from the bytes: D1 failing sets the
result word to 3 and would produce the same 12-byte `0x201D`, not a TCP reset
(`0x72188`/`0x724A0`). Neither live hostname datum matches the code, which points at a
difference in the *packets* (length/coalescing/IP) rather than in the name.

*Grade:* D1/D2 **CONFIRMED**; "app-style hostname required" **not supported**
(the discriminating experiment is one `"Mac"` packet with a verified
`02 00 a8 c0` IP — 10 s of work).

### 9.1.3 What the live evidence *does* settle

* The `0x201D` refusal of OpenSession **echoed the tid**, whereas the Linux init
  validator never writes reply bytes `+8..+12` (§2.1). Two different producers share
  the code value: the Linux init validator (`tid` stays 0) and the APP request
  validator, which **does** copy the request tid (`0x40582AA8`–`0x40582AC4`). §2.1's
  explanation stands for the *init* case and is now explicitly scoped away from the
  *command* case.
* `0x1016` followed immediately by its Data container produced **exactly one** reply,
  confirming the Linux-side "keep recv / no reply for the command" behaviour of §3 L7.

---

## 9.2 (i) What `0xA103` is — **PASS**

`0xA103` is a **vendor "understood, nothing applicable / not supported here" code**.
It is never a `movw` immediate: it is the 32-bit pool word **`0xFFFFA103`** at
`0x40580290`, stored as a halfword, which is why both a `movw #0xA103` instruction scan
and a `03 a1 00 00` byte scan miss it. Two producers in the APP use it:

**Producer A — `Hce_PTP_CheckRequestCommandValid` `[0x4058010C, 0x405802A0)`**
(`__func__` = `"Hce_PTP_CheckRequestCommandValid"` @ `0x40BD9021`). It pre-loads the
reply code with `0x2001` (`0x4058010C` `movw r3,#0x2001`; `0x40580114` `strh r3,[r1]`)
and then validates each opcode's **container length and type**:

| opcode | expected length | expected type | on mismatch |
|---|---|---|---|
| `0x1002` | `0x10` | 1 | `0x201D` (`0x405801DC`) |
| `0x1003` | `0x0C` | 1 | `0x201D` |
| `0x1008`, `0x1009`, `0x100A`, `0x1015` | `0x10` | 1 | **`0xA103`** (`0x40580214`→`0x40580218`) |
| `0x101B` | `0x18` | 1 | **`0xA103`** |
| `0x9050`, `0x9052` | `0x0C` | 1 | `0xA103` |
| `0x9053` | `0x14` | 1 | `0xA103` |
| `0x9054` | `0x10` | 1 | `0xA103` |
| `0x9056` | `0x1C` | 1 | `0xA103` |
| anything else (incl. `0x1016`) | — | — | returns "valid", no code written |

**Producer B — the device-property dispatcher `Hce_PTP_SetDevicePropValue`-family,
`[0x4057FA88, 0x40580018)`**, reached from the `0x1016` arm (`0x405822E0` `bl
0x4057FA88`). It switches on the request's **first inline parameter** `*(u32*)(req+0xC)`
(`0x4057FA8C`) over the device-property ids `0xD001…0xD250`, `0xD604…0xD621`,
`0xDF00/0xDF01`, `0xDF27/0xDF28`; **recognised → `0x2001`**, **anything else → the
`0xA103` exit** (`0x4057FF5C` `mvn r2,#0x5e` = high byte `0xA1`; `0x4057FF68`
`mov r0,#3` = low byte `3`; six "not in the set" branches feed it at `0x4057FAE0`,
`0x4057FAFC`, `0x4057FB28`, `0x4057FB3C`, `0x4057FB80`, `0x4057FBC0`). The same exit also
sets the small `0x2005`/`0x200A`/`0x201D` variants on other arms (`0x4057FF3C`
`0x200A`, `0x4057FE54` `0x2005`, `0x4057FE7C` `0x201D`).

**Producer C — the `0x9803…0x9805` band** answers `0xA103` as well
(`0x405829F0` `mvn r3,#0x5e`, same low byte 3).

**Reading.** `0xA103` = "opcode/property recognised at the transport level, but there is
nothing to return / this request is not applicable". It is **not** an error that aborts
the session (the live session opened right after it) and **not** `0x2001`.

**Which producer fired on 2026-11-23.** The live `0x1016` had `len 12` (no inline
parameter) and a 2-byte Data payload, so:

* Producer A does not apply — `0x1016` is not in its table (it takes the "valid" default);
* Producer B applies exactly: `*(u32*)(req+0xC)` reads 4 bytes where the *command*
  carried no parameter (stale staging bytes → not a known `0xD0xx`/`0xDFxx` id) →
  unknown property → `0xA103`.

⇒ **the function mode was not set by that exchange.** The OpenSession interlock
therefore has a different cause than "the function mode was applied" (see §9.4), and the
0x1016 packet must be reshaped (§9.5, P3).

---

## 9.3 (ii) The APP command dispatch the tunnel feeds — **PASS**

### 9.3.1 Route

```
Linux AbilityWiFi                   DualosIpc (type 4)              APP (ThreadX)
PTPIP_Data_OSIPC_SendMessage  ──►  channel 1  ──►  0x4061898C  HceWiFi PTPIP recv CB
  A = {1, len, container}                           └─► dispatcher 0x405802A0
                                                         ├─ 0x4058010C  Hce_PTP_CheckRequestCommandValid
                                                         ├─ opcode switch 0x405803E8
                                                         └─ default → 0x405829F8 → Customer_Opration_Handle
```
(The descriptor route 0x40618928 → 0x405E5CE0 → 0x405FB7EC → 0x405B7404 is the *other*
channel, index 0, used by HCE-level messages such as the `0x5152` name fetch; the PTP
container path is channel index 1 — `0x710D0(A, B, 2)` indexes the channel handle table
at `0x1D3638[arg2]` (`0x71164`–`0x71178`), and `PTPIP_Data_OSIPC_SendMessage` passes
`r2 = 1`, the permission query passes `r2 = 0`.)

The dispatcher receives the tunnelled buffer
`{container[0..32), u32 payload_len @32, payload @36}` — the Linux side builds it with
`[staging+0x20] = payload_len` and total `= payload_len + 36`
(`0x728D8`/`0x72918`), which is why the APP reads the *value* at `req+0x24` (= 36).

### 9.3.2 The opcode table (switch on `ldrh [req+6]`, `0x405803E8`)

| opcode | target | role evidence |
|---|---|---|
| `0x1001` | `0x40582AC8` | shares the generic case with `0x1004`–`0x1007`, `0x100C`–`0x100E`, `0x1014` (`0x40580410` `bhs`, `0x40580420` `movls r2,#0x1001` + `0x40580424` `bls`, `0x4058046C` `bls`, `0x4058047C`) |
| `0x1002` | `0x405804B4` | OpenSession handler |
| `0x1003` | `0x405805E4` | session-close arm: logs, calls `0x405B97F8`/`0x405B96E8`, clears the reply name area, replies with a 4-byte value |
| `0x1004`–`0x1007` | `0x40582AC8` | generic |
| `0x1008` | `0x40580690` | |
| `0x1009` | `0x40582118` | |
| `0x100A` | `0x40580690` | |
| `0x100B`, `0x100F`–`0x1013` | — | **not in the switch** (fall through to the default) |
| `0x100C`–`0x100E` | `0x40582AC8` | generic |
| `0x1014` | `0x40582AC8` | generic |
| `0x1015` | `0x40582284` | calls the property getter `0x4057EEA0` |
| `0x1016` | `0x405822AC` | calls the property setter `0x4057FA88` (§9.2 B) |
| `0x101B` | `0x405822E8` | partial-object path |
| `0x9803`–`0x9805` | `0x405829AC` | answers `0xA103` |
| everything else | `0x405829F8` | → `Customer_Opration_Handle` `0x4057AE4C`; if that returns 0, a 12-byte **`0x2005`** reply (`0x40582A2C` `#5`, `0x40582A58` `#0x20`) |

The **vendor (`0x90xx`) space** is only reached through that default
(`0x4057AE4C`): `0x902B`→`0x4057AF0C`, **`0x9040`** (`= 0x902B+0x15`, `0x4057AE94`)→
`0x4057E9E0`, **`0x9041`**→`0x4057ED90`, `0x9042` (`0x4057AEA4`)→…, `0x9051`→
`0x4057C2BC`. So `0x9040/0x9041/0x9042` are *not* in the standard switch at all.

### 9.3.3 Is `0x1001` handled? — **no body; that is the silence**

`0x1001` is accepted (validated by default → "valid"), dispatched to the **generic case**
`0x40582AC8`, and that case contains no device-info producer: it reads the reply's
length/type from the caller's buffer and, for a request that produced nothing, the
length is 0 → the transport sends a zero-length write, i.e. **silence**, which then
costs the client a read timeout (`SO_RCVTIMEO` 8 s) and can wedge the single slot.

*Grade:* "no GetDeviceInfo body exists in the network dispatch" **CONFIRMED**
(the opcode shares the generic arm; the arm has no per-opcode branch); the exact
zero-length-send mechanism is **PROVISIONAL** (it is the only consistent reading, but
the send path itself was not single-stepped).

### 9.3.4 Then is the 68-byte init reply the device-info? — **yes, for this dialect**

* The 68-byte `Finepix XP170` container is delivered by the Linux responder at session
  open (§2.3) and is the only identity blob on this path.
* The APP *does* carry `PTPIP_MANUFACTURER`, `PTPIP_MODEL`, `PTPIP_DEVICE_VERSION`,
  `PTPIP_SERIALNUMBER`, `PTPIP_VENDOREXT_DESC` (`0x40B0DAB0`–`0x40B0DAF7`), but their
  **only** literal-pool references in the whole slice are at `0x4018D5D8`–`0x4018D5F0`,
  consumed by the code around `0x4018D384`–`0x4018D534` that reads
  `"A:\RO_RES\PTPIPSTR.TXT"`. **No network-dispatch function references them.**
* There is no `0x9xxx` op that returns a device-info container: the `0x90xx` space the
  tunnel can reach (`Customer_Opration_Handle`) has `0x902B/0x9040/0x9041/0x9042/0x9051…`
  and no GetDeviceInfo.

⇒ The dialect's op-surface answer is: **identity arrives once, in the session-open Data
container; `0x1001` is a dead opcode; the useful reads are the property ops
(`0x1014`/`0x1015`) and the object ops (`0x101B`) which the switch does implement.**

---

## 9.4 (iii) The write lane's minimal preamble — **PASS (no extra arming)**

**Nothing needs to be armed between a successful OpenSession and `0x9040`:**

| candidate requirement | verdict | evidence |
|---|---|---|
| a storage-select op (`GetStorageIDs`/`GetStorageInfo`) | **not needed** | the destination is a hard-coded template `/media/diskh/%s` (`0x165154`), not a storage id; nothing in `Network_TCPServer_PartialData_Process` reads a storage handle |
| a mount op | **not needed — the server mounts itself** | `0x71B14` runs `system("mountdisk start diskh")` (string `0x16513C`) on the first partial-object packet |
| an event channel / second TCP connection | **not needed** | the listener has one slot (`n = 1`, §1.1) and the APP-side name fetch (`0x5152`) is a synchronous request/reply on the already-open DualosIpc pair (`0x710D0` with a 5000-unit wait, `0x71128`). No second socket, no event port. |
| a PTP session state check before the vendor opcode | **UNKNOWN** | the vendor path is reached from the dispatcher default without an obvious session test; the live OpenSession interlock (§9.4.1) hints at one, but the check was not located |
| the `0x9040` name registration | **required** | the name that `PartialData_Process` formats into the path comes from ThreadX (`0x5152` reply + 4, `0x71BC8`), and ThreadX's copy is written only by the `0x9040` handler (`0x4057E9E0`, T-141 §2.4). Without it the path is `/media/diskh/` + stale bytes. |

### 9.4.1 What the live interlock probably was

`0x1016` did **not** set a function mode (§9.2). The OpenSession refusal before it and
acceptance after it therefore track something else on the APP side — most plausibly a
"the PTPIP client has spoken at least one command" state, or the reply/state bytes that
`0x405822AC` clears (`reply+0x21…0x24`) and `0x4057FA88` writes. *This is a live
observation looking for its mechanism*: the discriminating experiment is a single
OpenSession **without** any preceding `0x1016` on a fresh connection (already done: it
fails) versus OpenSession **after** a deliberately malformed `0x1016` that provably
returns `0xA103` and sets nothing (the 2026-11-23 run — it succeeded). If a malformed
`0x1016` also unlocks OpenSession, the gate is "one prior container", not the mode.

**Practical consequence:** the write lane needs the *sequence*, not the semantics —
`0x9040` → `0x9041` on the same connection, after OpenSession.

---

## 9.5 The next live packet plan (one clean round, STOP before any write)

Generator: `python3 scripts/disassembly/t206_probe_packets.py --name iPhone --mode view`.
Every packet is one `send()`; read after each.

| step | bytes | expected | meaning if it differs |
|---|---|---|---|
| **P1** | `20 00 00 00 01 00 00 00 f2e4…ded0 02 00 a8 c0 4d 61 63 00` (name `Mac`) | 68-byte blob | `0x201D` ⇒ §9.1.2 experiment: the hostname rule is real after all; anything else ⇒ IP/length |
| **P1'** | same with the ASCII name `"iPhone"` (`49 70 68 6f 6e 65 00`) | 68-byte blob | control for P1 |
| **F** | `10 00 00 00 01 00 16 10 02 00 00 00 00 df 00 00` then `0e 00 00 00 02 00 00 00 02 00 00 00 14 00` | `0x2001` (12-byte Response, tid 2) | `0xA103` ⇒ inline param still not seen (property id wrong); `0x2005` ⇒ id seen but current mode ≠ 3 (retry with `13 00`); `0x201D` ⇒ value not `0x13/0x14` |
| **OS** | `10 00 00 00 01 00 02 10 01 00 00 00 01 00 00 00` | `0x2001` | `0x201D` ⇒ the interlock needs something else (§9.4.1) |
| **G** | `10 00 00 00 01 00 15 10 04 00 00 00 00 df 00 00` (GetDevicePropValue, read-only) | Data container with the property value | silence ⇒ 0x1015 has no body either; a value ≠ 0x14 ⇒ F did not stick |
| **stop** | — | — | do **not** send `0x9040`/`0x9041` in this round (writes to volume H; owner-gated) |

Why this order: P1/P1' settles the hostname question with one variable changed; F is the
corrected function-mode packet (the 2026-11-23 form could never work — §9.2); OS
re-tests the interlock; G is a **read-only** verification of F, so the round needs no
write permission at all.

---

## 9.6 Claims added or revised

| ID | Claim | Grade |
|---|---|---|
| T206-C13 | `0xA103` is the vendor "recognised but not applicable / nothing to return" reply code; it exists only as the pool word `0xFFFFA103` at `0x40580290` | **CONFIRMED** |
| T206-C14 | The 2026-11-23 `0x1016` exchange produced `0xA103` because the property id was absent (read from `req+0xC`); the function mode was **not** set | **CONFIRMED** (code) / **PROVISIONAL** (that no other side-effect occurred) |
| T206-C15 | The APP network dispatch handles `0x1001,0x1002,0x1003,0x1004–0x100A,0x100C–0x100E,0x1014,0x1015,0x1016,0x101B,0x9803–0x9805`; everything else goes to the vendor dispatcher and then `0x2005` | **CONFIRMED** |
| T206-C16 | `0x1001` has no GetDeviceInfo body; the dialect's identity blob is the 68-byte session-open container | **CONFIRMED** (code) / **PROVISIONAL** (zero-length-send mechanism) |
| T206-C17 | The APP's `PTPIP_MANUFACTURER/MODEL/…` strings are not reachable from the network dispatch (one pool, `A:\RO_RES\PTPIPSTR.TXT` loader) | **CONFIRMED** (scoped negative over literal-pool references) |
| T206-C18 | The write lane needs no storage op, no mount op and no second connection; `0x9040` must precede `0x9041` | **CONFIRMED** (Linux side) / **UNKNOWN** (APP-side session gating) |
| T206-C19 | The hostname rule is (non-empty, charset); an "app-style name" requirement is **not** in the code | **CONFIRMED**; the `"Mac"` refusal is **UNRESOLVED** |

**Single unresolved link that a live capture settles:** whether the `"Mac"` refusal is a
real hostname rule or the IP-order error of the same batch (§9.1.2) — one packet, one
variable.

---

*Scripts for this section:* `scripts/disassembly/t206_app_ptp_dispatch.py` (APP
assertions; `# all assertions PASS`), `scripts/disassembly/t206_probe_packets.py`
(updated P1/P2/P3/P6 recipes).

---

## 12. Addendum (2026-11-23) — the live `0x2001` reply: the parameter's producer, and what it does *not* prove

**Trigger.** The owner-approved write test (§ live log §12) returned
`len=16 type=3 code=0x2001 tid=3 body=f4ffffff` — one Response parameter reading
`0xFFFFFFF4` (−12), where §4.2 predicted the payload length (10). Two questions: what
does the builder actually write there, and does `0x2001` mean the append succeeded?

**Reproduction:** `python3 scripts/disassembly/t206_partial_reply_param.py` — 70
assertions, all PASS, fail-closed on the T-202/T-146 hash pin. Every instruction below
is re-decoded from the bytes; branch targets are recomputed as `PC+8+imm<<2`, never
taken from the disassembler.

### 12.1 An address correction first: `0x165B10` is a string, not a function

`0x165B10` lies in `.rodata` (file offset `0x155B10`) and holds
`"PTPIP_Command_SendDataProcess"`. The callback the earlier table meant is
**`0x729DC`** (`push {r4,r5,fp,lr}`), which loads that string as its log tag at
`0x72A58`/`0x72A5C` (`movw r1,#0x5B10`; `movt r1,#0x16`). Its status switch is on
`[0x1D0E5C] − 1` (`0x72A28`–`0x72A34`, `ldrls pc,[pc,r3,lsl#2]`), table at `0x72A3C`;
**entry 5 (status 6) → `0x73A9C`**, which sends `*(u32*)[0x1D2EAC]` bytes from the
container buffer `0x1D2EAC` (`0x73AC4`/`0x73AD4`, `bl 0x71824`). Status 6 is set by the
partial-data function's return-1 arm (`0x727F0`–`0x7280C`), i.e. only when a container
was built.

### 12.2 The producer — one store, `str r3,[r2,#0xC]` at `0x71FE8`

`Network_TCPServer_PartialData_Process` `[0x71A74, 0x72138)` keeps two header copies
made on the first complete packet:

```
0x71CD0  memcpy(0x1CD5FC, cursor, 20)        ; header bytes +0x00 .. +0x13
0x71CF4  memcpy(0x1CD610, cursor+0x14, 12)   ; header bytes +0x14 .. +0x1F
```

The success builder (reached only after the gates in §12.3) writes:

| VA | instruction | effect on the reply container `[0x1D2EAC]` |
|---|---|---|
| `0x71F3C`–`0x71F44` | `movw/movt r3,#0x1D2EAC` / `ldr r3,[r3]` | `r3` = container pointer; the byte stores below use `[r3,#n]`, and `0x71FB8` (`ldr r2,[r3]`) reloads it into `r2` for the word stores |
| `0x71F4C`/`0x71F50` | `orr r2,r2,#0x10` / `strb r2,[r3]` | length byte `+0x0` = **16** |
| `0x71F7C`/`0x71F80` | `orr r2,r2,#3` / `strb r2,[r3,#4]` | type `+0x4` = **3** |
| `0x71F9C`/`0x71FA0` | `orr r2,r2,#1` / `strb r2,[r3,#6]` | code low byte = `0x01` |
| `0x71FA8`/`0x71FAC` | `orr r2,r2,#0x20` / `strb r2,[r3,#7]` | code high byte = `0x20` ⇒ **`0x2001`** |
| `0x71FC4`/`0x71FC8` | `ldr r3,[r3,#8]` / `str r3,[r2,#8]` | transaction ID = header `+0x8` |
| `0x71FD8`/`0x71FDC` | `movw r3,#0xD5FC` / `movt r3,#0x1C` | `r3` = `0x1CD5FC` (header copy base) |
| `0x71FE0` | `ldr r3,[r3]` | `r3` = **`*(u32*)(0x1CD5FC)` = the received packet's `+0x00` word** |
| `0x71FE4` | `sub r3,r3,#0xC` | subtract the 12-byte PTPIP header |
| `0x71FE8` | `str r3,[r2,#0xC]` | **Response parameter 1** |

So `param1 = LE32(packet[+0x00]) − 12`, modulo 2³². For the live packet the probe
generator itself put **0** in `+0x00` (`t206_probe_packets.py`, `struct.pack("<IHHIIII",
0, 1, 0x9041, 3, 0, 10, 22)`), so `0 − 12 = 0xFFFFFFF4`. The live value is an artifact of
*our* zero in that field, not a vendor error code. (`[0x1D2EAC]` is a pointer to the
container; the send path dereferences it at `0x73AD4`, and the live 16-byte reply proves
it was valid in that session.)

| `packet[+0x00]` | param |
|---|---|
| `0` (what the probe sent) | `0xFFFFFFF4` (−12) ← **live** |
| `10` (totalSize) | `0xFFFFFFFE` (−2) |
| `22` (containerLength) | `10` (the §4.2 prediction) |
| `42` (12 + 20 + 10, the packet's own length) | `30` (the bytes kept after the PTPIP header) |

**Discriminating the candidates:**

* **(a) `totalSize − containerLength`** — numerically `10 − 22 = −12` for this packet,
  i.e. a genuine coincidence, but **refuted as the mechanism**: the data path at
  `0x71FE0` loads `0x1CD5FC` (header `+0x00`), never `[0x1CD5FC+0x10]` (totalSize) or
  `0x1CD610` (containerLength), and the only immediate subtracted is `12`.
* **(b) a byte count that includes/derives the 12-byte inner header** — **close, and
  the right reading**: the field is the packet's declared length minus the 12-byte
  PTPIP header, i.e. *what the receiver keeps* (Fuji extension + payload). Whether the
  vendor's own client fills `+0x00` with `12+20+payload` is **UNKNOWN** (no real-client
  `0x9041` capture exists); the arithmetic is CONFIRMED, the intended semantics
  PROVISIONAL.
* **(c) something else** — nothing else writes `reply+0xC` on this path; the only other
  builder (the `totalSize == 0` "cancelled" branch, `0x71E7C`–`0x71E8C`) uses the very
  same `header[+0] − 12` operand chain.

### 12.3 The reply-code branch — and the append's status is not part of it

Gates on the live path, in order (each recomputed branch target):

| VA | test | taken ⇒ |
|---|---|---|
| `0x71BFC`/`0x71C00` | cursor `[0x1CD5F8] != 0` | else return 0, **no reply** |
| `0x71D74`/`0x71D78` | `header[+0x10] != 0` (totalSize) | `≠0` ⇒ branch to `0x71E98` (payload shift); `0` falls through to `0x71D7C`… **`0x201D`** cancelled reply |
| `0x71F10`/`0x71F14` | parsed-flag `[0x1CD620] == 1` | `≠1` ⇒ `0x720AC` (no reply) |
| `0x71F34`/`0x71F38` | `total >= [0x1CD610] − 12` | `<` ⇒ `0x720AC` (keep receiving) |
| — | fall-through | **`0x71F3C`–`0x71FE8`: reply built (code `0x2001`)** |
| `0x71FF4`/`0x71FF8`/`0x71FFC` | `FILE* [0x1CD4F4] == 0` | `0` ⇒ **`0x72084`**: skip `fwrite`/`fclose` |

* `0x71FF4`–`0x71FFC` decomposes as `E5933004` (`ldr r3,[r3,#4]`), `E3530000`
  (`cmp r3,#0`), `0A000020` (`beq 0x72084`).
* There is **no branch of any kind in `[0x71F3C, 0x71FEC)`**, so the 16-byte reply —
  code *and* parameter — is complete before the file is touched.
* `fwrite(cursor, total, 1, f)` at `0x72030` → `0x15EDC`; the next instruction
  (`0x72034`) reloads `0x1CD4F0` and never tests `r0`. `fclose` at `0x72044` →
  `0x1611C`, result also ignored. `fopen(path, "a")` at `0x71C2C` → `0x15F24`, and its
  result (NULL included) is stored verbatim at `0x71C3C`.
* The last log on the write arm, `"[FF537] write data size:%d\n"` (`0x1651DC`, at
  `0x72080`), prints `total` — the *intended* size, not `fwrite`'s return. It is inside
  the non-NULL-`FILE*` path, so such a line would prove `fopen` succeeded and 10 bytes
  were *handed to* `fwrite`; it still would not prove they were written.
* Upstream, the mount is equally unguarded: `WirelessUtility_LinuxSingleSysCallCore(
  "mountdisk start diskh")` at `0x71B2C` → `0x16158` has its return value dropped, and
  the `0x5152` name reply's status is tested only to decide whether to `snprintf` the
  path (`0x71BA4`/`0x71BAC`) — a failure leaves `/media/diskh/` empty and `fopen`
  fails, with no effect on the reply.

**Attribution.** The 16-byte shape with a body can only be this builder. The APP-side
`0x9041` arm (`0x4057ED90`, Thumb-free A32 in the signed slice) builds a **12-byte**
Response instead: length byte `0x0C` at `0x4057EDA8`, type `3` at `0x4057EDB0`, code
bytes `0x01`/`0x20` at `0x4057EE00`–`0x4057EE0C`, no `str …, [r4,#0xC]` anywhere in
`[0x4057ED90, 0x4057EE38)`. The live `len=16` therefore identifies the Linux builder.

### 12.4 Verdict

* **Param producer: PASS.** `str r3,[r2,#0xC]` at `0x71FE8`, `r3 = *(u32*)0x1CD5FC − 12`
  = the received packet's `+0x00` word minus 12. Header `+0x00` was 0, hence −12.
* **"Does `0x2001` mean the file was appended?" — NO / INDETERMINATE.** The code is
  built and stored before the `FILE*` test; `fopen`, `fwrite` and the mount all have
  their statuses discarded, and a NULL `FILE*` skips the write while leaving the reply
  byte-identical. `0x2001` is a **reassembly-complete** acknowledgement
  (`totalSize ≠ 0`, `total ≥ containerLength − 12`, header parsed), not a write ack.
* What the live result *does* establish: the 32-byte header parsed (20+12 split), the
  payload threshold was met with `total = 10`, the builder ran, and the `0x5153`
  notification carrying 4-byte value `10` (`containerLength − 12`) was sent to the APP
  (`0x720C0`/`0x720D0`, `0x72124`).
* What it does **not** establish: that `mountdisk` mounted volume H, that
  `fopen("/media/diskh/IPHONE","a")` succeeded, or that "T206-PROOF" is on the card.
  Because `fopen` is attempted first and its NULL is detected only after the reply is
  built, a 10-byte file, a **0-byte** file (opened, then `fwrite` failed — result
  unread) and an **absent** file (`fopen` failed) are *all* consistent with the live
  reply.

### 12.5 Claims added or revised

| ID | Claim | Grade |
|---|---|---|
| T206-C20 | The `0x9041`/`0x9042` Response parameter is `LE32(packet[+0x00]) − 12`, written at `0x71FE8`; it is not `totalSize − containerLength` (numeric coincidence for the live packet) and not `containerLength − 12` | **CONFIRMED** (arithmetic/operands) |
| T206-C21 | `0x2001` is emitted on the reassembly-complete branch before any file I/O; `fopen`/`fwrite`/mount statuses are unread, so the reply cannot evidence a successful append | **CONFIRMED** (code) |
| T206-C22 | The live 16-byte `0x2001` with one 4-byte parameter is the Linux builder's container, not the APP `0x9041` arm's 12-byte ack | **CONFIRMED** (shape difference, both builders read) |
| T206-C23 | §4.2 item 5 and the header table's `+0x00` note were wrong/typo'd (`0x201F` → `0x201D`); corrected in place | **CORRECTION** |

### 12.6 Smallest next experiment

One A/B on a single field, still inside the owner-approved write shape: send a second
`0x9041` with a different object name and **`+0x00 = 22`** (everything else identical,
`totalSize = 10`, `containerLength = 22`). Mechanism (b) predicts `param = 10`;
hypothesis (a) predicts −12 again. That settles the field's semantics with no new
permission, and changing `+0x00` is safe on this path: inside the two functions that
touch the header, the word is loaded **only** at `0x71E84` and `0x71FE0` (both reply
builders — script-checked), never for validation or dispatch. The append outcome needs an *out-of-band* look at volume H (in-camera
file list: 0-byte vs 10-byte vs absent) — there is no read-back opcode on this lane
(`0x9042` is a send continuation).

*Script for this section:* `scripts/disassembly/t206_partial_reply_param.py`.

---

## 13. Addendum (2026-11-23) — the storage ops: why `0x1004` is silent, and is there a read-back of volume H?

**Trigger.** Live, clean session: `0x1004` GetStorageIDs (len 12, no params) produced
**no bytes** (8 s read timeout). The next probe (`0x1007`, store `0x00010001`, len 24)
never ran because the slot wedged. Both written files are still INDETERMINATE (§12).

**Reproduction:** `python3 scripts/disassembly/t206_storage_reply_paths.py` — 41
assertions, all PASS (Linux `AbilityWiFi` hash-pinned; APP slice via `xhalf`). Branch
targets are recomputed; APP code is A32.

### 13.1 The plumbing: request on IPC channel 1, reply in a descriptor, zero length = no bytes

A PTP command container that is not special-cased on the Linux side is forwarded and
answered on the **same TCP connection**:

| step | VA | what happens |
|---|---|---|
| recv dispatcher default | `0x729A4`–`0x729B0` | status `5` = "forward"; reply-state `[0x1D0E64] = 0` |
| send callback, status 5 | `0x72D4C`–`0x72D5C` | if the reply-state is still 0 → forward |
| **descriptor reset** | `0x72D6C`–`0x72D88` | zero `[reply+0x21..0x24]` (data length) |
| | `0x72D9C`–`0x72DB4` | zero `[reply+0x25..0x28]` (data pointer) |
| | `0x72DC4`–`0x72DE0` | zero the container's own length field `[reply+0..3]` |
| **forward** | `0x72DE4`–`0x72E14` | `0x7197C(pkt, len, reply)` → `0x710D0(…, ch=1)` at `0x71A30` |
| read back | `0x71A38` / `0x71A48` | `len = [reply+0x21]`, `payload = [reply+0x25]` (APP-filled) |
| len == 0 | `0x72E94` → `0x72F48` | state `4` |
| state 4 | `0x738F0`–`0x73A4C` | queues `*(u32*)reply` bytes and returns 0 at `0x73B30` |

So the APP writes its answer **into the shared reply buffer** (no separate APP→Linux
message), and the Linux side queues exactly `*(u32*)reply` bytes on the same socket
(`0x71824` at `0x73A4C`). A **zero-length container is the "no reply" idiom**: a
0-byte queue and a `0` return — exactly what the client sees as silence.

When the APP does return data, the descriptor `{len@+0x21, ptr@+0x25}` points at the
APP's shared-memory container; the Linux side maps the pointer
(`DualosTunnel_Phy2VirtMmap`, `0x15A50`) and, in states 2/3 (`0x730A0`, `0x735D4`),
copies the container header + payload into the 1 MiB staging buffer `[0x1CD624]` and
queues it — same socket again. (State 1, `0x72F88`, holds a 20-byte type-9
"START_DATA" lead packet, but no store of `1` to `[0x1D0E64]` exists in this function,
so it is not on the observed path.)

### 13.2 The arm map (APP dispatcher `0x405802A0`, switch at `0x405803E8`)

| opcode | validator `0x4058010C` | arm | does it write the reply descriptor? |
|---|---|---|---|
| `0x1001` | not listed → default **accept** (`0x40580260` `mov r0,#1`) | `0x40582AC8` | **no** — pass-through |
| `0x1004` GetStorageIDs | not listed → accept | `0x40582AC8` | **no** (`0x40580410` `bhs`) |
| `0x1005` GetStorageInfo | not listed → accept | `0x40582AC8` | **no** |
| `0x1006` | not listed → accept | `0x40582AC8` | **no** |
| `0x1007` GetObjectHandles | not listed → accept | `0x40582AC8` | **no** |
| `0x1008` GetObjectInfo | len `0x10`, type `1` (`0x405801F0`/`0x4058020C`) | `0x40580690` | **yes** — `0x40580C60` len, `0x40580C68` ptr |
| `0x1009` GetObject | len `0x10`, type `1` | `0x40582118` | **yes** — `0x405821A4` len, `0x405821B0` ptr |
| `0x100C`–`0x100E`, `0x1014` | not listed → accept | `0x40582AC8` | **no** |
| `0x101B` GetPartialObject | len `0x18`, type `1` (`0x405801FC`) | `0x405822E8` | yes (partial-object arm) |

`0x40582AC8` is not a handler: it loads a byte flag, and only if that flag is 1 does it
`printf` the reply fields and a timestamp (`0x40004064`, `0x4000CD00`) before the shared
epilogue at `0x40582BD4`. It contains **no store to the reply buffer** — no
`[r4,#0x21]`/`[r4,#0x25]` write in the whole block (script-scanned); its only stores
are made through `sp` for the log call. The "generic case" is an accept-and-return.

### 13.3 Why `0x1004` produced nothing

1. `0x1004` is not in the validator's list, and the default returns "accepted"
   (`0x40580260`), so it is **not** rejected with `0xA103`.
2. The dispatcher routes `0x1004..0x1007` with one `bhs` to `0x40582AC8`
   (`0x40580408`/`0x40580410`).
3. That block never writes the reply descriptor, so `[reply+0x21]` stays at the zero
   the Linux side wrote at `0x72D6C`–`0x72DB4`.
4. `[reply+0x21] == 0` → state 4 (`0x72F48`) → `0x738F0` → queues
   `*(u32*)reply` = 0 bytes → returns 0 (`0x73B30`).

**Silence is the designed answer for an unimplemented opcode**, not a transport fault.
`0x1005` and `0x1007` are in the same bucket: had the `0x1007` probe run, it would have
timed out identically. (`0x1008`/`0x1009`/`0x101B` instead return real containers —
`0x1009`'s failure branch builds a 12-byte type-3 `0x2013`, `0x40582150`–`0x40582164`.)

*Alternatives excluded:* a validator rejection would have produced a 12-byte `0xA103`
reply (`0x40580214`/`0x40582A60`), not silence; and a forwarding/transport fault would
also have broken the `0x1015`/`0x1016` exchanges that succeeded in the same session.
The observed zero bytes are the zero-length container of §13.1.

### 13.4 Is there a packet sequence that reads `/media/diskh/<name>` back?

**No — not by name, and not for these files.** The mechanics exist but the chain is
broken at the handle:

* The data-returning ops are **handle-based**. `0x1009` hands the 16-byte request to
  the APP's object worker (`0x405B97F8` copies it into the worker block, `0x405B9720`
  waits), and the worker fills the data descriptor; `0x1008`/`0x101B` are the same
  family. None of them takes a path or a name.
* The two ops that would yield a handle — `0x1004` (storage IDs) and `0x1007` (object
  handles) — are **unimplemented pass-throughs** (§13.3). There is no enumeration.
* The files were written by the **Linux** responder: `0x9040` returns 0 at `0x727A8`
  and `0x9041` returns 1 at `0x727E0`/`0x72814`, and **neither branch forwards the
  container to the APP** (no `0x7197C`/channel-1 call; the only IPC on this path is the
  `0x5152` name query and the `0x5153` size notify, both on channel 0). The APP never
  sees the name or the bytes, so it cannot have registered an object handle for them.

**What remains as evidence about volume H (all out-of-band):**

1. **In-camera file list / playback.** A file of exactly 10 bytes proves the append;
   a **0-byte** file means `fopen` succeeded and `fwrite` did not; an **absent** file
   means `fopen` failed (mount or path). All three are consistent with the live reply.
2. **Camera log lines.** `"[FF537] FW file path:%s"` (`0x71BEC`, `.rodata 0x165164`)
   records the path actually used, and `"[FF537] write data size:%d"` (`0x72080`,
   `.rodata 0x1651DC`) is printed only inside the non-NULL-`FILE*` branch — so that
   line would prove `fopen` succeeded (it prints the *intended* size, not `fwrite`'s
   return — §12).
3. **USB / MTP.** The camera's USB PTP interface is a different ingress (it bypasses
   the Linux PTPIP responder); enumerating the media volume there would show H: if
   the volume is exposed. Not a held interface — owner action only.
4. **No IPC query is reachable.** The only storage-adjacent IPC verbs on this path are
   Linux→APP `0x5152` (name) and `0x5153` (size notify, `0x720C0`/`0x72124`), both
   *outbound* from the Linux side and not exposed as TCP opcodes.

**Caveat worth flagging (adjacent, not settled here):** the path the Linux side opens
comes from the APP's `0x5152` answer (`reply+4`), **not** from the `0x9040` packet we
send (`0x71B50`–`0x71BC8`). Since `0x9040` is not forwarded to the APP on this lane,
the name used for the live writes is whatever the APP already held. That is one more
reason the file state is INDETERMINATE, and the `FW file path` log line is the only
witness.

### 13.5 Verdict, claims and the smallest next probe

**PASS (route named): no same-connection read-back exists for a file written on this
lane.** The dialect has a working data-phase return (`0x1008`/`0x1009`/`0x101B`) but it
is handle-gated, the handle discovery ops (`0x1004`/`0x1005`/`0x1007`) are accept-only
no-ops, and the write lane never reaches the APP's object model. `0x1004`'s silence is
the unimplemented-op idiom (§13.3), not a framing error.

| ID | Claim | Grade |
|---|---|---|
| T206-C24 | `0x1004`/`0x1005`/`0x1006`/`0x1007` (and `0x1001`, `0x100C`–`0x100E`, `0x1014`) dispatch to the pass-through `0x40582AC8`, which never writes the reply descriptor; the reply length stays 0 and the Linux side queues 0 bytes | **CONFIRMED** (code) + live `0x1004` silence |
| T206-C25 | The APP's answer rides the shared reply buffer on IPC channel 1 and is sent by the Linux side on the same TCP connection (`0x71824` from state 2/4) | **CONFIRMED** |
| T206-C26 | `0x1008`, `0x1009`, `0x101B` are the only data-returning arms; all are object-handle based | **CONFIRMED** (arms); handle semantics per-request **PROVISIONAL** |
| T206-C27 | The `0x9040`/`0x9041` write lane is Linux-only (no channel-1 forward of the container), so the APP cannot index the written files | **CONFIRMED** (scoped: this function) / the object worker's index source **UNKNOWN** |

**Smallest next probe (read-only, safe):** one `0x1009` GetObject with a deliberately
unknown handle — `10 00 00 00 01 00 09 10 <tid> 01 00 01 00` (16 bytes, handle
`0x00010001`). Expect a 12-byte `0x2013` (proves the arm is live and the framing is
right) or silence (arm not reached). It cannot read anything back, but it converts the
"handle-gated" claim into wire evidence at the cost of one round, with no write. Do it
**after** a successful `0x1015` read-back in the same session, and stop on the first
timeout (three consecutive 8 s timeouts reset the responder, §5).

*Script for this section:* `scripts/disassembly/t206_storage_reply_paths.py`.
