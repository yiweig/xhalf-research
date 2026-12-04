# T-204 — the BLE → `0x1004131` AP-launch command: transport, framing, auth

**Task:** T-204 (`disassembly-analyst`), Linear `XHF-362`. Offline, read-only static
analysis only: no device action, no firmware writes, no extraction, no firmware
execution, no Linear/Notion writes. `firmware/original/` was not opened. The legacy
`fujifilm-firmware-playground` repository was not read.

**Question.** What exact bytes must a BLE central write to which GATT characteristic so
that the camera (fw 2.00, APP slice) delivers the command word `0x1004131`
(mapper `0x405FB7EC` → internal opcode `0xE60F` →
`BTInterface_SetFromAPP_FunctionLaunchRequest` `0x404CE7B4`, payload halfword ∈
{3,5,0xff} → msg `0xFC000090` → the WiFi-AP launch), and does the BLE auth machinery
gate that path?

**Answer in one paragraph.**

**A GATT write of exactly two bytes, value `03 00` (or `05 00`), to characteristic
`600655e6-3637-42f1-8fb2-44efc5c63b13` in service `6514eb81-4e8f-458d-aa2a-e691336cdfac`
is the lane.** The camera's GATT server is built by Linux userspace
(`usr/sbin/AbilityWiFi`, not the APP slice); its write core dispatches on the
characteristic id `0x55E6`, requires `len == 2`, and sends the DualosIpc message
`{cmd=0x01004131, len=2, payload=&halfword}` on channel **type=1, id=1
(`Linux WiFiMain IPC channel`)**, which the APP slice receives in
`HceWiFiMain` callback **`0x405FA6B0`**, maps through `0x405E5CE0`/`0x405FB7EC` to
`0xE60F`, and handles in `0x404CE7B4`. **The auth machinery does not gate this lane:**
the "auth" on characteristic `f557d96b` is a 4-byte *echo* — a read returns the u32 at
RAM `0x413CA5C8` (live value `70 27 d6 19`) via cmd `0x01003151`/opcode `0xE419`, and a
4-byte write sends cmd `0x01004134`/opcode `0xE614`, which merely compares the written
u32 against the same location (`SetFromAPP_DeviceIDNumber`, `bConnectWithPairKey`). No
auth-state read exists on either side of the launch path.

**Status:** investigative, pending independent validation. Reproduction:
`python3 scripts/disassembly/t204_ble_aplaunch_framing.py` → **109 PASS, 0 FAIL, 0 SKIP**,
exit 0, deterministic, no writes. The Linux-side sections SKIP cleanly (exit 0) when the
uncommitted `AbilityWiFi` extraction is unavailable.

**Follow-up (2026-11-23 12:43 live run):** the write crossed the chain and was rejected
inside the APP core. **§11** names the rejection condition
(`0x404C9CC8(mode) != 1` → `"TurnOn WifiAp FAILED !!"` → `MSG 0xFC000104`
`MSG_UI_WIFI_APCMD_DEVICE_LOST`), the alternative deferral condition, resolves 3/5 to the
image-view / firmware-update PTP functions, shows that **no auth/pairing state is read on
this path** (echo-first cannot change the outcome), and gives the ordered retry variant.

---

## 0. Provenance, tools, address models

| Item | Value |
|---|---|
| Container (context only) | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (not opened this task) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = container `[0x8FE3D20, 0x9E1C120)` |
| APP size / SHA-256 | **14,910,464 B** (`0xE38400`) / **`80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`** (recomputed by the script; fail-closed) |
| APP address model | `VA = 0x40000000 + file_offset` — **PROVISIONAL** (inherited; physical load address UNKNOWN) |
| Linux producer | `usr/sbin/AbilityWiFi` from the 2.00 SquashFS slice `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` (9,497,344 B, SHA-256 `8c8602a0…b113`); 1,718,936 B; SHA-256 **`d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf`** (recomputed; matches T-146's pin) |
| Linux address model | `VA = 0x10000 + file_offset` (first `PT_LOAD`: offset 0 → vaddr `0x10000`), asserted in T-146 and re-derived here from the ELF program headers |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (`Slice` hash-pinning, `decode_word` incl. MOVW/MOVT `pair_value`, `branch_target`, `literal_refs`); Capstone 5.0.7 for **interactive reading only — no assertion depends on it**. REA not used (not needed) |
| Command | `python3 scripts/disassembly/t204_ble_aplaunch_framing.py [-v] [--abilitywifi PATH]` |
| Exit codes | 0 all executed assertions pass; 1 assertion failure; 2 artifact/hash failure |

Every range below is **end-exclusive**. `container_offset = 0x8FE3D20 + (VA − 0x40000000)`
for the APP slice.

**The `AbilityWiFi` file is not committed.** It was read from the still-present T-202
extraction (`…/opencode/t202-rootfs/rootfs/usr/sbin/AbilityWiFi`) after re-hashing it
against T-146's pin. The script accepts `--abilitywifi PATH`; without it the Linux
sections print SKIP and the APP-side result still stands. The report's Linux-side
offsets are **file offsets** (add `0x10000` for the VA).

### 0.1 Corrections to the supplied anchors (both cosmetic, no chain changes)

1. `BTInterface_SetFromAPP_FunctionLaunchRequest` **starts** at `0x404CE7B4` with
   `push {r4,lr}`; the `ldrh r1,[r4]` that reads the payload halfword is at
   **`0x404CE7BC`** (T-155's table lists it at the entry address).
2. The descriptor forwarder `0x405E5CE0` has **five** incoming branches, not four:
   `0x405FA700` (`bl`, WiFiMain), `0x405FB5AC` (`bl`, BluetoothMain), `0x40618978`
   (`bl`, PTPIP ch-0), `0x40619310` (`bl`, `HceWiFi_PTPIP_DeInit`) **and
   `0x405FB530` (`b`, a tail branch at the end of `HceWiFi_PTPIP_WiFiCore`
   `0x405FB430`)**. The fifth is a *queue-fed* producer and is analysed in §2.4.

---

## 1. Three layers, and where the GATT table lives

| Layer | Where | Evidence |
|---|---|---|
| GATT server (services, characteristics, ATT) | **Linux userspace** `AbilityWiFi` + `bsa_server` (Broadcom BSA) | all eight live-dump service UUIDs and all ten labelled characteristic UUIDs are byte-present in `AbilityWiFi` (§3.1); **none** of them occurs in the 14.9 MB APP slice in either byte order (**T204-C9.1**) |
| App command protocol → camera core | Linux `AbilityWiFi` → DualosIpc **type=1, id=1** | `NetworkLinux_IPCWiFiTunnelToThreadX` `0x5CE50` body (§3.3); channel identity from T-146 (1 send primitive, 9 channel inits) |
| Camera-side execution | APP slice (ThreadX): receiver → mapper → opcode dispatcher → `BTInterface_*` → UI message | §2 |

Consequence that matters for the task's stop-condition: the fallback ("the BLE module's
own firmware defines the GATT services; the camera host only sees UART frames") is
**half right and half wrong**. The custom GATT table is *not* in the module firmware and
*not* in the APP slice — it is in the hash-pinned Linux userspace image, so the
characteristic mapping **is** statically determinable (§3). What remains unproven is the
ATT-level plumbing below `AbilityWiFi` (BSA callback delivery) and any link-layer
(bonding/encryption) requirement.

---

## 2. (a) The inbound transport parse chain in the APP slice

### 2.1 The frame the receiver consumes — **PASS**

Both type=1 channel callbacks are byte-identical in shape (`0x405FA6B0`, `0x405FB55C`):

| VA | Word | Meaning |
|---|---|---|
| `+0x00` | `E92D407F` | `push {r0-r6,lr}` |
| `+0x0C` | `E3A01B02` | `mov r1,#0x800` (shared-buffer size, cache flush) |
| `+0x18` | `E2851010` | `add r1,r5,#0x10` → **reply descriptor at msg+0x10** |
| `+0x1C` | `E3A02018` | `mov r2,#0x18` → **24-byte reply descriptor** |
| `+0x2C` | `E3A0200C` | `mov r2,#0xC` → **12-byte request descriptor at msg+0** |
| `+0x40` | `E2855028` | `add r5,r5,#0x28` → **inline payload at msg+0x28** |
| `+0x4C` | `E58D500C` | `str r5,[sp,#0xC]` → descriptor word 2 := `msg+0x28` |
| `+0x50` | `EBFFAD76` | `bl 0x405E5CE0` (forwarder) |

So the descriptor handed to the forwarder is `{word0 = cmd, word1 = len (unused here),
word2 = msg+0x28}`; `word2` is **overwritten** — the Linux pointer is discarded and the
inline payload is used. The channel identity:

| Channel | init | type/id | receive callback | record slot |
|---|---|---|---|---|
| WiFiMain | `0x405FA714` (`HceWiFiMain_IPC_WiFiMain_Init`) | **1 / 1** | **`0x405FA6B0`** (`config[3]`) | `0x413E4BF0` |
| BluetoothMain | `0x405FB5C0` (`HceBluetoothMain_IPC_BluetoothMain_Init`) | **1 / 3** | **`0x405FB55C`** | `0x413E53F4` |

Both inits call the generic wrapper `0x4061ACF4` with `config = {0x1B, 0x800, 0x800, cb}`;
`IPCService_RecieveCallback` (`0x4061A7D0`) dispatches on the channel record to
`[record+0x20]` = `config[3]`.

### 2.2 Which callback carries the command — **WiFiMain**

The correlating fact is on the Linux side: `AbilityWiFi` sends the `0x01004131` command
through `NetworkLinux_IPCWiFiTunnelToThreadX` (`0x5CE50`), and that function loads its
handle from `0x1C9C4C`, the record written by the **id-1 WiFiMain** init (`0x5D708`)
(T-146 §2.2–2.3, re-read here at `0x5D020`–`0x5D028`: `movw/movt r3,#0x1C9C4C;
ldr r2,[r3]`). Therefore the message lands on **type=1 id=1 → record `0x413E4BF0` →
callback `0x405FA6B0`**.

The BluetoothMain callback `0x405FB55C` is a full copy of the same forwarding path but is
**dormant in the shipped configuration**: T-146's whole-rootfs census (594 files) found a
single Linux→ThreadX send primitive with five constructors, and **none of them uses id 3**.
Scoped negative: computed handles, other boot stages and the module's own firmware are not
covered.

### 2.3 The other two producers

* `0x40618928` (PTPIP channel 0, `type=4 id=0`) forwards the same `{cmd,len,ptr}` shape;
  this is the lane that carries `0x5152` (T-141) and the opaque PTP-IP relay. It cannot
  carry `0x01004131` before the camera is already on the network (it *is* the PTP-IP
  surface), so it is not the launch lane.
* `0x406192F0` (`HceWiFi_PTPIP_DeInit`) calls the forwarder during teardown.

### 2.4 The fifth producer: `HceWiFi_PTPIP_WiFiCore` — **PASS, and it cannot carry this id**

`0x405FB430` is the `WiFiMsgQueue` class-`0x5000` consumer
(`WiFiMsgQueue_ThreadEntry` `0x405B6D9C`). After its class-specific work it always
evaluates a status, stores `{status,status}` into the reply, and **tail-branches into the
forwarder** (`0x405FB530` `b 0x405E5CE0`) with `r0 = msg`, `r1 = reply`. Because the
forwarder immediately does `ldr r0,[r0]`, the queue message's **word 0** is treated as an
HCE-WiFi command id and re-mapped.

That does **not** open a path for `0x01004131`: the queue consumer dispatch masks the id
with `0x0F00F000` (`0x405B6E00`). `0x01004131 & 0x0F00F000 = 0x01004000`, and the class
tree at `0x405B6CF0`–`0x405B6D08` sends `0x01004000` to `0x405FB644`
(`BluetoothMain_TunnelMsgToLinux`), i.e. *out to Linux*, never to `0x405FB430`. So a
queue message bearing this id would be tunnelled, not dispatched. The DualosIpc callback
is the only route.

Also unique: exactly **one** branch in the whole mapper reaches the `movw r0,#0xE60F` slot
(`0x405FD274` → `0x405FE5B8`), so `0x01004131` is the *only* command id that produces
`0xE60F`.

### 2.5 Mapper and dispatcher (re-verified)

```
405E5CE0  push {r3,r4,r5,lr}          ; r0 = &descriptor
405E5CE4  mov  r4,r0
405E5CE8  ldr  r0,[r0]               ; cmd = descriptor[0]
405E5CF0  bl   0x405FB7EC            ; HceWiFi_TransferHceWifiMsg2RemoteDeviceMsg
405E5CF4  mov  r1,r4 ; mov r2,r5
405E5D00  b    0x405B7404            ; internal opcode dispatcher(opcode, desc, reply)
```
Mapper block for the `0x0100412x/31/32` family (pool `0x405FC8AC = 0x0100412F`,
`0x405FC8A8 = 0x01004132`):

| input | opcode |
|---|---|
| `0x0100411C` | `0xE611` |
| `0x0100412B`/`2C`/`2D` | `0xE609`/`0xE60A`/`0xE60B` |
| `0x0100412E` | `0xE60C` |
| `0x0100412F` | `0xE60D` |
| `0x01004130` | `0xE60E` |
| **`0x01004131`** | **`0xE60F`** |
| `0x01004132` | `0xE610` |
| `0x01004133` / `0x01004134` / `0x01004140` | `0xE613` / `0xE614` / `0xE612` |

Unmapped ids return **0** (`0x405FE7E8 mov r0,#0; pop {r4,pc}`), so an already-internal
opcode such as `0xE60F` can never be injected directly — the id must be `0x01004131`.

Dispatcher `0x405B7404` → `0x405B78AC` `movw r3,#0xE60F; cmp r4,r3` → `0x405B7CC0`:
```
405B7CC0  ldr r0,[r7,#8]     ; descriptor word 2 = msg+0x28
405B7CC4  bl  0x404CE7B4     ; BTInterface_SetFromAPP_FunctionLaunchRequest
```
```
404CE7B4  push {r4,lr} ; mov r4,r0
404CE7BC  ldrh r1,[r4]       ; the 2-byte payload halfword
404CE7CC  cmp r1,#3 ; cmpne r1,#5 ; cmp r1,#0xFF
404CE7EC  ldr r0,=0xFC000090 ; MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP
404CE7F4  bl  0x4006F330     ; event post
```
`3` and `5` take the thread-create path; `0xFF` takes the firmware/DPS sub-path and does
**not** create the AP thread (T-155 §3.2, unchanged).

---

## 3. (b) The exact framing, the characteristic, and the honest GATT boundary

### 3.1 The camera's GATT table (Linux side) — **PASS**

`AbilityWiFi` file offsets `0x19E1D4`–`0x19E248` hold the eight service UUIDs in on-air
(fully byte-reversed) order; each is copied verbatim into the server config by a
constructor (`0x68DB8` for `91f1de68`, `0x69114` for `4e941240`, `0x69438` for
`4c0020fe`, `0x6975C` for `6514eb81`, `0x698E4` for `e872b11f`, `0x69994` for
`3b46ec2b`; the device-info service is built at `0x6895C`). The derived strings match the
live GATT dump **exactly** — all eight services, and for the ten labelled characteristics
the lead's short labels are the first eight hex digits:

| service (file offset) | characteristics (file offset) |
|---|---|
| `cc74bd26-4abb-4911-ae72-9cd93109a772` (`0x19E1D4`, advertised) | — |
| `117c4142-edd4-4c77-8696-dd18eebb770a` (`0x19E1E8`) | 5 read chars (not in this table; live values seen) |
| `91f1de68-dff6-466e-8b65-ff13b0f16fb8` (`0x19E1F8`) | `85b9163e-…d4a1` (`0x19E2F8`, write), `8b5ecf55-…53c7` (`0x19E318`, write), **`ab835737-5382-4a62-8ba2-4030101d5a0a`** (`0x19E328`, write+indicate), **`f557d96b-8284-4667-8793-b971c1deca2a`** (`0x19E338`, read+write) |
| `4e941240-d01d-46b9-a5ea-67636806830b` (`0x19E208`) | `bf6dc9cf-…3ea4` (`0x19E348`), `e809256a-…d213` (`0x19E358`, read), `aab609c4-…b828` (`0x19E368`), `c95d91ae-…f85b` (`0x19E378`) |
| `4c0020fe-f3b6-40de-acc9-77d129067b14` (`0x19E218`) | 5 chars referenced from the `0x65170`–`0x65384` constructor group: `75823784-…2e3c` (`0x19E388`), `a68e3f66-…77fa` (`0x19E398`), `f9150137-…da50` (`0x19E3A8`), `ad06c7b7-…9122` (`0x19E3B8`), `049ec406-…51f0` (`0x19E3C8`); the per-slot binding of this group was **not** needed for this task and is not claimed |
| **`6514eb81-4e8f-458d-aa2a-e691336cdfac`** (`0x19E228`) | **`600655e6-3637-42f1-8fb2-44efc5c63b13`** (`0x19E3E8`, write), `b1307521-7ac5-4199-aaee-9d094781ce69` (`0x19E3F8`, write) |
| `e872b11f-d526-4ae1-9bb4-89a99d48fa59` (`0x19E238`) | `c52edbce-1fe2-4ecc-9483-907e6592be9e` (`0x19E408`, write) |
| `3b46ec2b-48ba-41fd-b1b8-ed860b60d22b` (`0x19E248`) | `0f36ec14-29e5-411a-a1b6-64ee8383f090` (`0x19E418`, write) |

The per-service handler table at VA `0x161A0C` (entries `{u16 service-uuid-low-half, u32
handler}`) binds `0xEB81 → 0x678E4` (`6514eb81`), `0xDE68 → 0x66C24` (`91f1de68`),
`0x1240 → 0x674EC`, `0x20FE → 0x67560`, `0xB11F → 0x67B6C`, `0xEC2B → 0x67D58` — the
`0x678E4` binding is independently confirmed by its body (it dispatches the two
`6514eb81` characteristics). Each handler reads the characteristic id from the
profile-callback argument (`memcpy(&id, arg2+0x24, 2)`) and dispatches:

| dispatcher | service | char id | condition | action |
|---|---|---|---|---|
| **`0x678E4`** | `6514eb81` | `0x55E6` (`600655e6`) | `len == 2` | copy the 2 bytes, `bl 0x34588` → **cmd `0x01004131`** |
| `0x678E4` | `6514eb81` | `0x7521` (`b1307521`) | `len == 0x5C` (92) | copy 92 bytes, `bl 0x3463C` → cmd `0x01004132` |
| `0x66C24` → `0x66718` | `91f1de68` | `0xD96B` read (`f557d96b`) | — | `bl 0x32260` → cmd `0x01003151` (§4) |
| `0x66C24` → `0x66718` | `91f1de68` | `0xD96B` write | `len == 4` | copy 4 bytes, `bl 0x342B8` → cmd `0x01004134` (§4) |
| `0x66C24` → `0x66718` | `91f1de68` | `0x5737` (`ab835737`) | — | handled in the same dispatcher; not needed here |

`0x66718` is called only from `0x66C7C` (inside the `91f1de68` handler `0x66C24`), so it is
that service's per-characteristic helper, not a shared dispatcher.

### 3.2 The wire message produced by the write (`0x34588` → `0x5CE50`) — **PASS**

`0x34588` (called only from `0x679F0`, inside the write core):

```
0345CC  movw r3,#0x4131 ; movt r3,#0x100   ; header[0] = 0x01004131
0345D8  mov  r3,#2      ; str [fp,#-0x10]  ; header[1] = 2   (length)
0345E0  ldr  r3,[fp,#-8]; str [fp,#-0xC]   ; header[2] = payload pointer
034624  bl   0x5CE50                       ; NetworkLinux_IPCWiFiTunnelToThreadX
```

`0x5CE50` builds the DualosIpc buffer (verified instruction by instruction):

```
memcpy(buf,      header, 0x0C)                       ; {cmd, len, ptr}
memcpy(buf+0x10, replydesc, 0x18)                    ; 24-byte reply descriptor
if (header[1] && header[2])
    memcpy(buf+0x28, header[2], header[1])           ; inline payload
send(handle_0x1C9C4C, buf, header[1] + 0x28)
```

So the complete on-channel frame for the AP launch is **0x2A bytes**:

| offset | bytes | meaning |
|---|---|---|
| `+0x00` | `31 41 00 01` | cmd `0x01004131` |
| `+0x04` | `02 00 00 00` | payload length 2 |
| `+0x08` | (any) | payload pointer — overwritten with `msg+0x28` by the receiver |
| `+0x0C` | `00 00 00 00` | padding |
| `+0x10` | 24 bytes | reply descriptor — `{1,0,0,0,0,0}` for the launch (no reply expected); `{1,0,4,0,0,0}` for the echo lane (expects 4 bytes back) |
| `+0x28` | `03 00` | payload halfword (3 → launch) |

Note the asymmetry: the wire format is entirely **Linux-defined**; the APP-slice receiver
ignores `header[1]` and reads only `descriptor[0]` (cmd) and `descriptor[2]`
(= `msg+0x28`). A host that could write this frame directly would not need the payload
pointer to be meaningful.

### 3.3 What is and is not statically determinable about the GATT layer

**Determinable (CONFIRMED):** the camera's GATT server is built from the table in §3.1;
the write core binds characteristic id `0x55E6` (i.e. `600655e6-…`) to the `0x01004131`
command and requires a 2-byte value; the value is forwarded unchanged.

**Not determinable from the held images (UNKNOWN):**

1. the ATT operation the server accepts (Write Request `0x12` vs Write Command `0x52`);
   BSA normally answers both, but that is not proven here;
2. whether the BLE link must be bonded/encrypted before the server delivers a write to
   this characteristic (the live session connected with **no bonding**, and *reads*
   worked; writes were not tried);
3. whether the phone app uses `600655e6` for the launch (the *camera* handler does; the
   app's choice is not in the image);
4. delivery of the write from `bsa_server` to `AbilityWiFi`'s profile callback (standard
   BSA plumbing; the callback registration is in `AbilityWiFi`, the event source is in
   `bsa_server`, and that hop is not traced byte-for-byte).

---

## 4. (c) The auth machinery, and whether it gates the launch

### 4.1 What `f557d96b` actually is: a 4-byte echo, not a challenge

| direction | APP-slice command | opcode | app handler | effect |
|---|---|---|---|---|
| **read** | `0x01003151` (len 0, reply len 4) | **`0xE419`** | reply builder `0x404CD8C8` | returns the u32 at **`0x413CA5C8`** (`[0x413CA050+0x578]`), little-endian, 4 bytes |
| **write** (must be 4 bytes) | `0x01004134` (len 4) | **`0xE614`** | **`BTInterface_SetFromAPP_DeviceIDNumber`** `0x404CECCC` | builds the same u32 from the 4 written bytes, `cmp` with `0x413CA5C8`; equal → `bConnectWithPairKey = 1`; not equal → posts `MSG 0xFC000013` |

`0x404CECCC` logs `pDeviceIDNum->IdentificationNumber=0x%08x bConnectWithPairKey=%d`, and
the "pair-key status" comes from `BTInterface_ConnectedDevice_PairingKeyStatus_Get(1)`
(`0x404CC0A0`). There is **no nonce, no signature, no stored secret in the comparison** —
the verifier compares the written value with the value the reader hands out.

**The live read `70 27 d6 19` is therefore the expected write value** (u32 `0x19D62770`),
for as long as that RAM word does not change. The writer of `0x413CA5C8` was not located
(scoped negative: no `str` to `+0x578` within `0x100` bytes of any of the 159 literal
references to the base `0x413CA050`; blind spots: other bases/aliases, computed offsets,
another core, initialisation from non-volatile config).

### 4.2 The other BLE auth objects are different objects

| Item | Evidence | Relation to the launch |
|---|---|---|
| `BLE_SET_AUTHENTICATION_ID` | app command **`0x01004101`** → mapper slot `0x405FE560` → opcode **`0xE621`**; the handler (`0x405B7C28`) loads the name string `REMOTE_BLUETOOTH_BLE_SET_AUTHENTICATION_ID` and tail-calls the logger only | **no state change**, no gate |
| `BLE_DEVICE_AUTH_COMPLETE` (`0xE1C4`) | `0x405B7618` → `0x404CC3AC` (`BTInterface_NotifyFromBT_AuthComplete`) | posts the `MSG_UI_WIFI_BLE_DEVICE_AUTH_COMPLETE` UI event; no branch on it in the launch path |
| `BLELocalKey` (6 bytes) | `BTInterface_GetBLELocalKey` `0x404CB6EC` / `SetBLELocalKey` `0x404CB7A0`; log `pBLELocalKey->key_size=%d keys[…6]`; reached from opcode `0xE125` (`0x405B767C`) | a **6-byte pairing key** in a different struct — **not** the 4-byte `0x413CA5C8` seed |
| `BLE_GATT_SERVICE_READY` (`0xE284`) | `0x405B7C38` logs and tail-calls the generic responder | informational |

So the live 4-byte value at `f557d96b` is **not** the 6-byte `BLELocalKey`; it is the
`DeviceIDNumber`/auth-seed word that the same characteristic lets the host read.

### 4.3 Does AUTH_COMPLETE have to precede the command lane? — **No static gate**

* APP side: the `0xE60F` handler's only transfer instructions are the logger and the event
  post (T204-C4.6), and its byte range contains no reference to `0x413CA5C8`, `0x413CB569`
  or `0x413CB56C` (T204-C4.5). `SetFromAPP_FunctionLaunchRequest` has no branch at all.
* Linux side: between the characteristic-id/length test and the `0x34588` call the only
  transfers are the `len != 2` guard and the 2-byte `memcpy` (T204-L3.5). No auth-state
  read is on that path.

**Grade:** CONFIRMED for "no app-level auth check on the launch lane in either image";
**UNKNOWN** for BLE-link-layer enforcement (bonding/encryption) and for any check inside
`bsa_server`, which was not analysed.

---

## 5. (d) Proposed exact sequence, with a grade per link

### 5.1 The minimal launch (no auth)

| # | Action | Bytes | Grade |
|---|---|---|---|
| 1 | Connect to the camera's BLE peripheral (`X-HF1`); the link the phone holds must be free | — | operational (out of scope) |
| 2 | ATT write to characteristic **`600655e6-3637-42f1-8fb2-44efc5c63b13`** (service `6514eb81-4e8f-458d-aa2a-e691336cdfac`), **exactly 2 bytes**: `03 00` (fallback `05 00`) | `03 00` | **GATT value → write core: PROVISIONAL** (BSA delivery + ATT opcode unproven); **write core → 0x01004131: CONFIRMED** (`0x6798C`, `len==2`, `0x679F0`) |
| 3 | AbilityWiFi → `0x5CE50` → DualosIpc type=1 id=1 | `{31 41 00 01, 02 00 00 00, …}` | **CONFIRMED** (wrapper `0x34588`; tunnel body; channel handle `0x1C9C4C` from the id-1 init) |
| 4 | WiFiMain callback `0x405FA6B0` → forwarder `0x405E5CE0` | — | **CONFIRMED** (frame consumption; branch census) |
| 5 | mapper `0x405FB7EC`: `0x01004131` → `0xE60F` | — | **CONFIRMED** (pool constants, cascade, unique branch to the slot) |
| 6 | dispatcher `0x405B7404` → `0x405B7CC0` → `0x404CE7B4` | — | **CONFIRMED** |
| 7 | payload `03 00` ∈ {3,5} → post `0xFC000090` → UI pump → case `0x404DD1A8` → gates → `bl 0x40583C74` → `ThrdWifiApPwrOn` → `TurnOn WifiAp` → installer `0x404CA3E8` | — | **CONFIRMED** statically (T-155, unchanged); **runtime posting UNKNOWN** |

`0xFF` as the halfword is **not** a launch: it takes the firmware/DPS sub-path and does
not create the AP thread.

### 5.2 The optional echo (cheap, and it validates the lane)

1. Read `f557d96b-8284-4667-8793-b971c1deca2a` → 4 bytes (live: `70 27 d6 19`).
2. Write those **same 4 bytes** back to the same characteristic.
   * success: `bConnectWithPairKey = 1`, no message posted;
   * failure: posts `MSG 0xFC000013` (an error/UI state) — so do not write a guessed
     value; read first.
3. The echo is **not required** to accept step 5.1-2, but it makes the host's state
   consistent with what the phone app does and it proves the command lane end-to-end.

The camera's own reply to the echo is delivered back through the same DualosIpc reply
descriptor; nothing else is needed.

---

## 6. Claim table

| ID | Claim | Result | Grade |
|---|---|---|---|
| **T204-C1** | Provenance: slice hash/size, VA model, `AbilityWiFi` hash/size/VA model | **PASS** | CONFIRMED |
| **T204-C2** | The forwarder `0x405E5CE0` = `{map cmd, dispatch opcode}` with `r0=&descriptor` | **PASS** | CONFIRMED (words) |
| **T204-C3** | Mapper: `0x01004131 → 0xE60F` via slot `0x405FE5B8`; the only branch to that slot is `0x405FD274`; unmapped → opcode 0 | **PASS** | CONFIRMED |
| **T204-C4** | Dispatcher `0xE60F` → `0x405B7CC0` → `0x404CE7B4`; payload halfword read at `0x404CE7BC`; {3,5,0xFF} test; post `0xFC000090` | **PASS** | CONFIRMED |
| **T204-C5** | The forwarder has **5** branch sources; two are the type=1 channel callbacks (`0x405FA6B0` id 1, `0x405FB55C` id 3); one is a tail branch in `HceWiFi_PTPIP_WiFiCore` | **PASS** | CONFIRMED (whole-image branch census) |
| **T204-C6** | Both channel callbacks consume `{cmd,len,ptr}` + 24-byte reply desc at `+0x10` + inline payload at `+0x28`, and overwrite `ptr` with `msg+0x28` | **PASS** | CONFIRMED |
| **T204-C7** | The queue-fed fifth producer cannot carry `0x01004131`: class `0x01004000` routes to `0x405FB644` (tunnel to Linux), not to the dispatcher | **PASS** | CONFIRMED for the mask/class table; scoped to the in-image queue |
| **T204-C8** | The Linux producer is `AbilityWiFi` `0x34588` (cmd `0x01004131`, len 2) called from the write core at `0x679F0` for char id `0x55E6` with `len == 2` | **PASS** | CONFIRMED (hash-pinned file) |
| **T204-C9** | The DualosIpc frame is `{u32 cmd}{u32 len}{u32 ptr}` + 24-byte reply desc at `+0x10` + payload at `+0x28`, total `len+0x28` | **PASS** | CONFIRMED (both sides) |
| **T204-C10** | The GATT table (8 services, 12 characteristics) is in `AbilityWiFi` and matches the live dump; no GATT UUID occurs in the APP slice | **PASS** | CONFIRMED (byte search, both orders) |
| **T204-C11** | `f557d96b` read returns the u32 at `0x413CA5C8`; a 4-byte write compares against it (`SetFromAPP_DeviceIDNumber`) | **PASS** | CONFIRMED |
| **T204-C12** | The launch lane has no app-level auth gate in either image | **PASS** | CONFIRMED (scoped to the analysed ranges) / link-layer UNKNOWN |
| **T204-C13** | The 4-byte `f557d96b` value is not the 6-byte `BLELocalKey` | **PASS** | CONFIRMED (different handlers, sizes, opcodes) |
| **T204-C13b** | `BLE_SET_AUTHENTICATION_ID` is app command `0x01004101` → `0xE621`, a log-only arm (no state change) | **PASS** | CONFIRMED |
| **T204-C14** | Writer of `0x413CA5C8` | **INCONCLUSIVE** | UNKNOWN (scoped negative) |
| **T204-C15** | ATT operation/bonding requirement for a write to `600655e6` | **NOT DETERMINABLE** | UNKNOWN (BSA/link layer outside the images) |

### 6.1 Per-sub-question verdict (task stop condition)

| Sub-question | Verdict |
|---|---|
| (a) inbound transport parse chain with VAs and forwarder-caller correspondence | **PASS** — `0x405FA6B0` (WiFiMain, id 1) is the lane; `0x405FB55C` (BluetoothMain, id 3) is dormant; `0x40618928` is PTP-IP; `0x405FB530` is a queue-fed fifth producer that cannot carry this id |
| (b) exact byte framing + the GATT characteristic | **PASS** — `03 00` (or `05 00`) to `600655e6-…`; internal frame given in §3.2. The link-layer caveats in §3.3 are named, not glossed |
| (c) the auth sequence, the local key, and whether auth gates the lane | **PASS** — a 4-byte read/echo on `f557d96b`; the 6-byte `BLELocalKey` is a different object; no app-level gate |
| (d) the exact byte sequence with per-link grades | **PASS** — §5 |

---

## 7. Scoped negatives and blind spots

1. **No GATT UUID in the APP slice.** Searched all 14,910,464 bytes for the 10 UUIDs in
   both string and on-air byte order: 0 hits (T204-C9.1). Blind spot: UUIDs assembled at
   runtime from immediates.
2. **No Linux sender on channel id 3.** Reused from T-146 (594-file census, one send
   primitive, nine channel inits). Blind spots: computed handles, other boot stages,
   another rootfs.
3. **No auth-state read in the launch path.** Searched the `0xE60F` handler's byte range
   for the three known flags/structures and its BL targets (T204-C4.5/C4.6), and the
   Linux write-core window `0x679B4`–`0x679F0` (T204-L3.5). Blind spots: a gate *before*
   the write core (bsa_server/BSA), a global consulted in the profile callback above
   `0x678E4`, and the link layer.
4. **Writer of `0x413CA5C8` not found.** 159 literal references to the base
   `0x413CA050`; no `str` to `+0x578` within `0x100` bytes of any of them. Blind spots:
   other bases/aliases, computed offsets, another core, non-volatile initialisation.
5. **Runtime not proven.** Nothing here shows a retail camera brings the AP up, that BSA
   delivers the write, or that the UI state gates let the launch through on the
   live camera (T-155's gate chain still applies: DSC capture/store/playback/DPS states).

---

## 8. Refinements for the lead (not applied to other agents' files)

1. `BTInterface_SetFromAPP_FunctionLaunchRequest`'s payload read is `0x404CE7BC`, not the
   entry `0x404CE7B4` (cosmetic correction to T-155's table).
2. The forwarder has **five** incoming branches; the fifth (`0x405FB530`, tail branch in
   `HceWiFi_PTPIP_WiFiCore`) is a queue-fed producer and is *not* a caller of the mapper's
   input space — the earlier "four direct callers" is an undercount.
3. The **GATT table lives in Linux userspace** (`AbilityWiFi`), so the BLE/GATT layer is
   not "the module's own firmware" for the custom services — the module carries the link
   layer, BSA the GATT stack, `AbilityWiFi` the service/characteristic table and the
   app protocol. This is a structural correction to the task's fallback assumption.
4. The command ids are **32-bit `0x0100xxxx`** values built as `movw #low16; movt #0x0100`
   (e.g. `0x0100310A` at `0x2F388`, `0x01004131` at `0x345CC`). T-146's range
   "`[0x0402, 0xD23D]`" describes the low half of the ids its call-site scan resolved;
   `0x01004131` (low half `0x4131`) belongs to the same generated-wrapper family, so the
   range should not be read as an upper bound on the id space.
5. `MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP` remains the only producer-side gate; the auth
   characteristic is an echo, so **no auth step is a precondition for the launch**.

---

## 9. Single best next experiment

**Live (already-approved hardware session): read `f557d96b`, then write `03 00` to
`600655e6-3637-42f1-8fb2-44efc5c63b13`, and watch for the camera's AP.**

* Preconditions: the phone app's BLE link released (the camera's BLE server is
  single-connection in practice), no system-file writes, AP scan from the Mac.
* PASS: SSID `FUJIFILM-X-HF1-[redacted]` appears **without** the app driving it; then the Mac
  can join (the `-3913` race is irrelevant once the AP is up from the host).
* FAIL: no AP → the write did not reach the server (try ATT Write Request vs Write
  Command; try `05 00`; try the echo first). A second FAIL shape — the AP comes up but
  the camera tears it down — would point at the UI gate chain (T-155 §3.2).
* Record: the exact ATT operation, the write result (`0x00`/error code), and whether
  `ab835737` (write+indicate in the same service) emits an indication after the write —
  that would confirm the service's response lane.

Static secondary (only if the live step fails to show a write reaching the core):
trace `bsa_server`'s BLE-server write event into `AbilityWiFi`'s
`AbilityBTInterfaceBleServerProfileCallback` to pin the `char_id` → callback hop
(`--abilitywifi` path, hash-pinned; the one link still graded PROVISIONAL in §5.1).

---

## 10. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-204-ble-aplaunch-framing.md` |
| Assertions (109 checks, exit 0, deterministic, ~0.6 s) | `scripts/disassembly/t204_ble_aplaunch_framing.py` |

```sh
python3 scripts/disassembly/t204_ble_aplaunch_framing.py        # 109 PASS, 0 FAIL
python3 scripts/disassembly/t204_ble_aplaunch_framing.py -v     # per-check detail
```

No file under `firmware/` was written or executed; no extraction was performed (the
uncommitted `AbilityWiFi` was read from the existing T-202 temp extraction after
re-hashing it against T-146's pin and is not copied into the repository); no Linear/Notion
record was modified.

---

# 11. Follow-up (2026-11-23 12:43 live run): the launch tail and the named rejection

**Live result being explained.** BLE connect OK (fresh Just Works bond, MTU 515). Read of
`f557d96b` returned `a8 b0 1c 31` (this morning `70 27 d6 19` — the RAM word rotated, as
expected for `0x413CA5C8`). An ATT Write Request of `03 00` to `600655e6` was **accepted at
the ATT level**, no indication arrived on `ab835737`, **no AP came up**, and the camera's
screen showed *"not found please check the app and select the function again."* The camera
stayed in its pairing/"searching" screen context.

So the write demonstrably crossed BSA → `AbilityWiFi` → DualosIpc → APP core (§5.1 link 2–3
is now live-confirmed, not merely PROVISIONAL), and the request was rejected **inside the
APP slice**, downstream of the dispatch. The new checks are section **E** of the script
(`E1.1`–`E8.2`).

## 11.1 (i) What the case body does with the argument after the gates

The gates themselves are unchanged (T-155 §3.2–3.3). Past them, the argument `r4` has
exactly four consumers, in this order:

| # | Site | What happens | Grade |
|---|---|---|---|
| 1 | `0x404DD4DC`–`0x404DD4F0` | if bit 0x20 of `[0x40DF22B4]` is set, posts `0xF100000B` to the UI dispatcher with `r1=1` and seeds `r7=1` (a UI busy/notify message; not on the reject path) | DIRECT |
| 2 | `0x404DD770`–`0x404DD784` | saves the current `gsUI.uwMode` to `0x413CB570` and **writes `gsUI.uwMode := 0x6000`** (`mov r3,#0x6000 ; strh r3,[r6,r5]`) — i.e. the command itself switches the camera out of whatever screen it was on | DIRECT |
| 3 | `0x404DD79C`–`0x404DD7A0` | `mov r0,r4 ; bl 0x40583C74` — the request becomes the **thread argument** | DIRECT |
| 4 | `0x40583E9C` → `0x40583B40` | thread entry `uxtb r0,r4 ; bl 0x40583B40` → `TurnOn WifiAp(mode)`; `r5` = mode is passed to `0x404CA3E8(mode)` (PTP/IP bring-up) and to `0x404C9CC8(mode)` (the resolver) | DIRECT |

**The resolver is `0x404C9CC8(mode)`** (called only from `TurnOn WifiAp`), and it is *not*
a table lookup on the request value. It:

1. reads the "already enabled" byte `[0x413CA05E]`; if **0** it posts the WiFi-enable burst
   `HCE_RemoteDevice_SendMsg(0xF106)`, `(0xF107)`, `(0xF10B)`, `(0xF10A)`, `(0xF105)`
   (`0x404C9CE4`–`0x404C9D38`, each bracketed by the `0x404C9A78`/`0x404C9A94` mutex pair);
2. **returns 1 only if the AP-state byte `[0x413CA05A]` is already 1** at that instant
   (`0x404C9D44` `ldrb r1,[+0xA]`; `0x404C9D4C` `cmp r1,#1`; `moveq r0,#1`). On success it
   also stores `mode` at `[0x413CA05C]`;
3. otherwise returns 0.

`TurnOn WifiAp` treats anything but 1 as failure: `0x40583BA0 cmp r0,#1 ; bne
0x40583BF0`, which logs **`"TurnOn WifiAp FAILED !!"`** (`0x40BDB9B6`, loaded at
`0x40583BA4`) and returns 0. On success it selects the PTP-IP *function* mode:

```
40583BAC  bl 0x404C9DC4 (get apmode)      ; 0x404C9DC4 = ldrh r0,[0x413CA050+0xC]
40583BB0  cmp r0,#3 ; moveq r0,#6         ;   mode 3 -> func 6
40583BBC  cmp r0,#5 ; moveq r0,#0x13      ;   mode 5 -> func 0x13
40583BCC  bl 0x40577960                   ; PTPIPInterface_SetFuncMode
40583BD0  mov r0,#0 ; bl 0x405779F0       ; PTPIPInterface_SetCameraState(0)
```

**What 3 and 5 name.** They are carried as `FunctionLaunchRequest` values all the way into
`PTPIPInterface_SetFuncMode`, and the PTP-IP property resolver names the two functions
explicitly (`Hce_PTP_SetDevicePropValue`, `0x4057FD9C`–`0x4057FE88`):

```
4057FDF8  cmp r3,#0x13          ; requested function
4057FE00  cmp r3,#0x14
4057FDD0  bl 0x404C9DC4          ; apmode
4057FDD4  r2 = (apmode == 5)     ; IS_LAUNCH_AP_FW_UPDATE
4057FDE0  r1 = (apmode == 3)     ; IS_LAUNCH_AP_IMAGE_VIEW
4057FDEC  log "-- IS_LAUNCH_AP_IMAGE_VIEW=%d IS_LAUNCH_AP_FW_UPDATE=%d"
4057FE0C  func 0x13 accepted only if apmode == 5   -> post 0xFC000114
4057FE28  func 0x14 accepted only if apmode == 3   -> post 0xFC000110
4057FE54/80/88  otherwise: response bytes 0x05,0x20  (0x2005 = Access Denied)
4057FE7C/80/88  unrecognised function mode: 0x1D,0x20 (0x201D)
```

So **3 = the AP-launch mode for the image-view/transfer function** (`IS_LAUNCH_AP_IMAGE_VIEW`)
and **5 = the AP-launch mode for the firmware-update function**
(`IS_LAUNCH_AP_FW_UPDATE`). The mapping in `TurnOn WifiAp` (3→6, 5→0x13) and the resolver's
accept set (0x14 needs apmode 3; 0x13 needs apmode 5) are the same two functions.

**The failure chain.** The AP thread reports completion with
`MSG 0xFC000101` (`0x40583EE0`), argument **0 = success, 1 = failed** (`0x40583ED4`–
`0x40583EF8`). Its case body (`0x404DD7B8`) then:

```
404DD7C8  bl 0x40583CE0            ; delete the thread handle
404DD7CC  ldrb r6,[0x413DCA19]     ; "AP thread still alive" flag
404DD7D4  ldrne r0,=0xFC000104 ; bne post   ; still alive -> DEVICE_LOST
404DD7DC  cmp r4,#0                ; message argument
404DD7E0  bne 0x404DD7F0           ; arg != 0  -> failure
404DD7E4  movw r0,#0x4001 ; bl 0x404CED80   ; success -> AP status 0x4001
404DD7F0  mov r0,#3 ; bl 0x404CD764         ; failure -> DscErrorDetails = 3
404DD7F8  ldr r0,=0xFC000104 ; b 0x404DE5B8 ; failure -> post 0xFC000104
```

`0xFC000104` is **`MSG_UI_WIFI_APCMD_DEVICE_LOST`** (`0x404DDB88`, log `0x40BBB45C`). Its
case either waits (`0x4006A074(3, 250)` between re-posts while the AP thread handle is
non-null — but the handle was just deleted at `0x404DD7C8`, so in the failure case this
never happens) or gives up. The give-up then splits on the *actual* AP state
(`0x404DDBB8` `bl 0x404C9D98`):

* **AP state == 0** → `0x404DE0E0` with the log **`"== [%s:%d] WIFI AP already OFF !! =="`**
  (`0x40BBB10B`, `ProcessHCEWifiMessage`; `0x404DDBC0`–`0x404DDBCC`) and straight to the
  epilogue. The AP was never up; `TurnOff WifiAp` (`0x40583C18`) is **not** called, so a
  late-arriving enable burst is not actively undone by this path.
* **AP state != 0** → `0x404DDBD0`–`0x404DDBE8`: clear a flag, `bl 0x40583C18`
  (**`TurnOff WifiAp`**, which calls `0x404C9D6C` — the AP-state clear), AP status `0x4000`
  (`0x404DDBEC`), then either the "enter browse mode" branch when
  `PTPIPInterface_GetFuncMode() == 0x14` (`0x404DDBF4` `cmp r0,#0x14`) or `0x4055D2A8(0)` +
  **`MSG 0xF0000069`** (`0x404DDC78`–`0x404DDC88`, passed to the UI-message dispatcher entry
  `0x404D57A0`), followed by the UI-mode restore.

## 11.2 The named rejection condition

Three code conditions on this path produce a rejection; they are mutually exclusive and
distinguishable by what the screen does.

| ID | Condition (raw) | Immediate effect | Evidence | Grade |
|---|---|---|---|---|
| **R1 deferral** | `gsUI.uwMode == 0x2000` exactly (`0x404DD358`), **or** `[0x40E06590+0xA0] != 0` (`0x404DD36C`), **or** `gsUI.uwMode == 0x1010` (`0x404DD39C`) | **no thread, no AP**; `[0x413CB569] := 1` and `[0x413CB56C] := r4` (the request is parked for the UI re-posters); the camera stays on its current screen | `0x404DD384`–`0x404DD394` | CONFIRMED (words) |
| **R2 AP-enable failure** | `0x404C9CC8(mode) != 1`, i.e. `[0x413CA05A] != 1` after the `0xF105`–`0xF10B` burst, or `bIsLinuxOn == 0` (`0x40583B50`) | **no AP**; `"TurnOn WifiAp FAILED !!"` → `MSG 0xFC000101(1)` → `DscErrorDetails=3` → `MSG 0xFC000104` (`DEVICE_LOST`) → **`"WIFI AP already OFF !!"`** if the state is still 0, else `TurnOff WifiAp` + status `0x4000` + `MSG 0xF0000069` | `0x40583BA0`–`0x40583BF0`, `0x404DD7DC`–`0x404DD7F8`, `0x404DDB88`–`0x404DDC88` | CONFIRMED (words) |
| **R3 PTP function mismatch** | app requests func `0x13` while `apmode != 5`, or `0x14` while `apmode != 3` | PTP response `0x2005` (Access Denied); needs the AP up and a PTP-IP session | `0x4057FDF8`–`0x4057FE88` | CONFIRMED (words) / field meaning PROVISIONAL |

**Which one the live run hit.** R3 is excluded (no AP, no PTP session). R1 vs R2 is decided
by whether the camera *left the pairing screen*: R1 leaves `gsUI.uwMode` untouched, while
R2's path has already executed `gsUI.uwMode := 0x6000` (`0x404DD780`). The lead reports an
**error page appeared**, i.e. the screen changed → most consistent with **R2**, with the
page being the `0x6000`-mode / `DEVICE_LOST` rendering. This is a PROVISIONAL conclusion
because two facts are outside the slice:

1. **the dialogue text** is a UI-resource string (`A:\RO_RES\…`), not in the 14.9 MB APP
   slice — no ASCII match for "not found", "check the app" or "select the function" exists
   (searched); the *text↔message-id* mapping is **UNKNOWN**;
2. **why the WiFi core did not bring the AP up**. `0x404C9CC8` demands the AP-state byte be
   1 *synchronously*, so a first attempt in a fresh session is expected to fail this test
   unless the AP is already up — which is exactly the shape of a "first try fails, the retry
   loop recovers" design. The state byte's producer is in the WiFi core; the only writers of
   `[0x413CA050+0xA]` in this image are `0x404C9D8C` (clear) and `0x404C9DAC` (set), and
   `0x404C9DAC` has **no direct caller and no data pointer** (scoped negative) — the setter
   is reached by an unresolved route (inlined/aliased/another module). **UNKNOWN.**

Also worth recording: R1's tail is the **writer of `0x413CB569`** that T-155 could not find.
`0x413CA9F8+0xB71 = 0x413CB569` and `0x413CA9F8+0xB74 = 0x413CB56C`; the case body writes
both (`strb r0,[r3,#0xB71]` with `r0=1` at `0x404DD38C`, `str r4,[r3,#0xB74]` at
`0x404DD390`; also the `0x1010` branch at `0x404DD3BC`/`0x404DD3C0`). So the "pending launch
flag" is set by the launch case itself when it defers, and consumed by the five UI handlers
T-155 already enumerated. That closes T-155-C8's open item.

## 11.3 (ii) Does anything on the consumer path read pairing/app-auth state? — **No**

Mechanical scan (`E8.1`/`E8.2`) over the whole consumer path — case body, `0xFC000101` case,
thread creator, thread entry, `TurnOn WifiAp`, resolver, installer — for the auth seed
`0x413CA5C8`, the PTP-IP init flag `0x413E7C08`, the pending-launch flag/request, and for any
call to `BTInterface_ConnectedDevice_PairingKeyStatus_Get` (`0x404CC0A0`):

| Range | auth/seed literals | status-getter calls |
|---|---|---|
| `[0x404DD1A8,0x404DD7A8)` case body | none | none |
| `[0x404DD7B8,0x404DD804)` case `0xFC000101` | none (reads only `0x413DCA19`, the AP-thread-alive flag) | none |
| `[0x40583C74,0x40583CD0)` creator | none | none |
| `[0x40583E9C,0x40583EFC)` thread | none | none |
| `[0x40583B40,0x40583C00)` TurnOn WifiAp | none | none |
| `[0x404C9CC8,0x404C9D68)` resolver | none | none |
| `[0x404CA3E8,0x404CA468)` installer | none | none |

`0x413CA5C8` is read only by the echo lane itself (`0x404CD8C8` reply builder and
`0x404CECCC` compare, §4.1). **Writing the echo first (cmd `0x01004134`) cannot change the
launch outcome** — it only sets `bConnectWithPairKey`, which is read by the auth-complete /
device-info UI paths, not by this one. It remains useful only as a lane-liveness proof and to
keep the camera's app state consistent (and a *wrong* echo posts `MSG 0xFC000013`, so it must
be read-then-written, never guessed).

## 11.4 (iii) Does the resolver depend on the current UI mode?

* The **resolver** `0x404C9CC8` does **not** read `gsUI.uwMode` at all — it reads only the
  WiFi struct. So 3/5 are equally resolvable in any UI mode.
* The **case body** is mode-dependent in two places: the deferral gates (§11.2 R1) and the
  `0xF000`-masked prep branches (`0x404DD54C` `== 0x2000` family → clears `0x40E06590`
  fields + `0x4049F690`; `0x404DD57C` `== 0x1000` family; `0x404DD59C` `== 0x8000` → DPS
  "leave DPS first"). Only the exact `== 0x2000` comparison defers; the masked ones just
  prepare.
* The deferral therefore needs `uwMode` **exactly `0x2000`** ("UI_MODE_VIEW_CREATE" per the
  firmware's own log string). The many UI-mode writers in the slice store `0x2100`, `0x2010`,
  `0x2101`… for menu/view screens (`mov r2,#0x2100 ; strh r2,[r4,r3]`, e.g. `0x4020964C`,
  `0x402097E8`, `0x4020986C`, `0x4020CB6C`), and `0x2100 & 0xF000 == 0x2000` but `!= 0x2000`, so a menu
  mode does **not** trip the exact-match deferral gate. **Pairing mode's exact `uwMode` value
  is UNKNOWN here** (no mode→name table in the slice); the balance of evidence is that the
  launch was *not* deferred and did create the thread (**PROVISIONAL**).
* One more mode fact: the case body itself sets `uwMode := 0x6000` *before* creating the
  thread, so the host does **not** need to leave pairing mode for the request to be
  processed — but it does need the request to arrive when `uwMode != 0x2000`.

## 11.5 Single best live retry variant

Ordered by expected information gain per attempt, all cheap and reversible:

1. **Write `03 00`, wait ~2–4 s, then write `03 00` again.** The resolver tests the AP-state
   byte *synchronously*, so the first attempt is expected to fail while the queued
   `0xF106`–`0xF105` enable burst is still in flight; crucially, the state-0 give-up path
   (`0x404DE0E0`) does **not** call `TurnOff WifiAp`, so the burst is not undone. If the WiFi
   core brings the AP up a second or two later, the second write takes the `"*** bApStarted"`
   early return (`0x40583B6C`) → `TurnOn WifiAp` returns 1 → `MSG 0xFC000101(0)` → AP status
   `0x4001` and the 9 s connection timer, i.e. the camera settles into the "app may connect"
   state. This is the highest-value single test: it separates "synchronous-check race" from
   "the WiFi core never started the AP".
2. **Do it from the normal shooting screen, not the pairing screen** (leave the pairing view
   first). Cheap insurance rather than the expected cause: it removes the exact-match
   deferral (`uwMode == 0x2000`) and any pairing-screen state machine, and §11.4 already
   suggests pairing runs at a `0x2100`-family mode that would not defer. (The command
   switches to `0x6000` itself, so the host does not otherwise need to leave pairing.)
3. **If 1–2 fail, send `05 00`.** That is the *other* AP mode (firmware-update function,
   func mode `0x13`). It exercises the same resolver with a different mode value; if it also
   fails identically, the fault is common (WiFi core / `bIsLinuxOn` / AP-state producer), not
   mode-specific.
4. **Echo-first: not recommended as a gate**, but harmless as step 0 if a lane-liveness proof
   is wanted (read `f557d96b`, write the same 4 bytes). It cannot change the launch outcome
   (§11.3).
5. **Record the discriminators**: (a) does the screen leave pairing and show the error page
   *immediately* (R2) or does nothing change (R1)? (b) does the SSID appear at all
   (`FUJIFILM-X-HF1-[redacted]`)? (c) does an indication arrive on `ab835737`? (d) does a second
   `03 00` produce a different screen? Those four answers separate R1 / R2 / "AP up but app
   never connected" without any firmware change.

If the retries fail identically, the next *static* step is the WiFi core side of
`[0x413CA05A]`: find the unresolved producer of the AP-state byte (the setter `0x404C9DAC`
has no caller/data pointer in this image) and which `HCE_RemoteDevice_SendMsg(0xF10x)` path
is supposed to reach it — that is the missing link between "API 0x404C9CC8 posted the enable
burst" and "the AP is up".

## 11.6 Follow-up claims

| ID | Claim | Result | Grade |
|---|---|---|---|
| **T204-C16** | The case body sets `gsUI.uwMode := 0x6000` and passes the request value as the AP thread argument | **PASS** | CONFIRMED |
| **T204-C17** | `TurnOn WifiAp` succeeds only if `0x404C9CC8(mode) == 1`; failure logs `"TurnOn WifiAp FAILED !!"` and the thread reports `MSG 0xFC000101(1)` | **PASS** | CONFIRMED |
| **T204-C18** | The failure then posts `DscErrorDetails=3` and `MSG 0xFC000104` = `MSG_UI_WIFI_APCMD_DEVICE_LOST`, which waits and then gives up with AP status `0x4000` | **PASS** | CONFIRMED |
| **T204-C19** | 3 and 5 are the AP modes for the image-view and firmware-update functions (`IS_LAUNCH_AP_IMAGE_VIEW` / `IS_LAUNCH_AP_FW_UPDATE`), resolved to PTP function modes 6 / `0x13`; the PTP resolver accepts `0x14` only with apmode 3 and `0x13` only with apmode 5, else answers `0x2005` | **PASS** (bytes) / field meaning PROVISIONAL | CONFIRMED / PROVISIONAL |
| **T204-C20** | The deferral tail writes `0x413CB569 := 1` and `0x413CB56C := request` — the writer T-155 left UNKNOWN | **PASS** | CONFIRMED |
| **T204-C21** | No pairing/auth state (`0x413CA5C8`, `0x413E7C08`, `PairingKeyStatus_Get`) is read anywhere on the launch consumer path | **PASS** | CONFIRMED (scoped scan) |
| **T204-C22** | The resolver is UI-mode independent; only the exact `uwMode == 0x2000` gate defers | **PASS** | CONFIRMED |
| **T204-C23** | Which of R1/R2 produced the observed page | **PROVISIONAL (R2)** | not provable from the slice |
| **T204-C24** | The dialogue text ↔ code mapping | **INCONCLUSIVE** | UI resource not in the slice |
| **T204-C25** | The producer of the AP-state byte `0x413CA05A` | **INCONCLUSIVE** | setter has no caller/pointer in this image |

**Stop condition:** the rejection condition **is named with raw evidence**
(`0x404C9CC8 != 1` → `"TurnOn WifiAp FAILED !!"` → `MSG 0xFC000104`), and the alternative
deferral condition is named with its flag writes. The residual `INCONCLUSIVE` items are the
UI-resource text and the WiFi-core-side AP-state producer; the analysis stops there rather
than speculating past the code.
