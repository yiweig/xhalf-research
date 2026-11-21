# T-146 — Is there a Linux-side producer for the EUC `PcProc` request?

**Task:** T-146 (`disassembly-analyst`). Bounded question set by the research lead: *who produces
the EUC shared request (`pSR[1]` = service number, string at `pSR+4`) that reaches the ThreadX EUC
handler registered as post-out id 1 — and can host data set it?*

**Status:** investigative, **pending independent validation** (T-147, separately chartered).
Nothing promoted; no Linear/Notion writes.

**Scope actually used.** The approved 2.00 SquashFS slice only, unpacked into the pre-approved
temp directory. **No APP/UPD bytes were opened.** The ThreadX-side contract is *cited* from T-143
(commit `dcf9577`) and its validation T-145 (commit `ed9e19a`), never re-derived. No device, USB,
network or emulation interaction. The legacy repository was not touched. The extracted rootfs is
not committed.

---

## 0. Bottom line

**The premise does not survive the bytes: there is no EUC/`PcProc` producer in the Linux rootfs.**

1. **The EUC vocabulary is absent from the entire Linux userspace.** Across all **594** regular
   files of the extracted rootfs (126 ELF32 binaries, 468 scripts/config/data files), no
   printable ASCII run contains `PcProc`, `FromPcProc`, `EUC_SERVNO`, `FWD_CMD`, `USBUVC`,
   `uvc_req_share` or `RO_RES`. The only occurrence of the letters `EUC` is the charset name
   `EUC-JP` inside `bin/bsa_app/bsa_server` (**T146-C1**). The rootfs contains **no** `uvc`
   substring anywhere — not in a path, a module name, or a string (**T146-C2.4**).
2. **The general-purpose Linux→ThreadX messaging surface is small, fully enumerated, and does not
   contain a service-byte request.** Every *channel* send in the rootfs passes through exactly
   **one** function, `0x5E47C` (`HceWiFi_LinuxIPC_SendDataToRemote`), which contains the image's
   **only** call of `DualosIpc_ChannelSend` (`0x5E5E4`). It has exactly **five** call sites, each
   with a known 32-bit-word payload shape (**T146-C5/C6**). None of them can express “byte +1 =
   service selector, string at +4”:
   * zero-length live-stream poll,
   * `{u32 cmd; u32 len; u32 ptr}` + a 24-byte reply descriptor + payload at `+0x28`
     (twice: WiFiMain tunnel and PTP-IP tunnel),
   * `{u32 totalLen; char name[]; …; data at +0x44}` (one fixed RPC name),
   * a fixed test pattern from the `linuxipctest` debug command.

   The two other Linux→ThreadX transport families in the rootfs are not message channels and are
   excluded in §2.4: the `groupA` LnxIpc tunnel (CLI tools only) and the AMPFS FUSE transport
   (fixed numeric op set, T-125).
3. **No byte-level field writer exists on that path at all.** All ten functions that build,
   carry or send these messages contain **0** `STRB` instructions; their headers are written with
   32-bit stores (**T146-C6.7**). The WiFiMain command space is 16-bit ids in
   `[0x0402, 0xD23D]`, none `≤ 0xFF` (**T146-C6.8**).
4. **The UVC side of the camera is not in the Linux image.** The rootfs ships 11 kernel modules,
   none for UVC; the USB-gadget scripts expose only Ethernet (ECM/EEM) and mass storage; the
   gadget modules they name are not even in the image (**T146-C2**). By contrast the ThreadX
   contract places the EUC handler in `Hce/openpv/app_uvc_req_share.c`, registered from the
   `A:\RO_RES\USBUVC.BIN` module (T-143 §5.2).

### Answer to the decisive question, in the task's own three-way frame

| Outcome | Verdict |
|---|---|
| **PASS-host-reachable via a Linux path** | **FAIL** — no Linux producer exists to be reachable (**T146-C9, T146-C10**) |
| **PASS-internal (fixed commands, no host input)** | **NOT ESTABLISHED** — this would require showing the *actual* producer ignores host data, and the actual producer is outside this image (**T146-C12: INCONCLUSIVE**) |
| **INCONCLUSIVE — producer outside the extracted rootfs** | **This is the result.** The producer is ThreadX-side, in the APP slice (`app_uvc_req_share.c` / `USBUVC.BIN`), which is out of T-146's charter (**T146-C11: PROVISIONAL, cited**) |

**What this changes for the second edge.** The Linux-side hypothesis is retired as a scoped
negative — a genuinely useful result, because it removes `libwlssut.so`, `libdualosipc`,
`systemipcd`, the PTP-IP tunnel and every AbilityWiFi IPC channel from the suspect list. But the
second edge does **not** retire as “operator + internal only”: the EUC `FWD_CMD` lane remains a
live host-facing possibility whose only remaining candidate producer is ThreadX USB/UVC code. The
next task is an APP-slice question, not a Linux question.

---

## 1. Provenance, tools, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c6629…5d68` (context) |
| SquashFS slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` = container `[0x86C3D20,0x8FD2820)`, **9,497,344 B**, SHA-256 `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` (**recomputed, matches**) |
| Extraction | `unsquashfs -no-xattrs -no-progress -d /private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/pcproc-t146/rootfs firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` — `unsquashfs 4.7.5`; 594 regular files, 192 symlinks (190 file links — 113 → busybox — plus `/var`→`/tmp`, `/media`→`/tmp`), 23 MB; **not committed** |
| Tools | Python 3.14.6; `scripts/disassembly/t125_elflib.py` (ELF32 parser + independent A32 decoders); `scripts/disassembly/t136_lib.py` (AbilityWiFi PLT/function index). Capstone 5.0.7 is present only transitively through `t125_elflib`; **no assertion in the T-146 scripts depends on it**. REA not used (Ghidra provider unconfigured; not needed) |
| Reproduction | `python3 scripts/disassembly/t146_producer.py` → **90 PASS, 0 FAIL, exit 0** (~0.5 s; two runs byte-identical). `python3 scripts/disassembly/t146_function_index.py` prints the function index of §9 |

**Address model (asserted, not assumed).** `AbilityWiFi`: ELF32 LSB `ET_EXEC`/`EM_ARM`, first
`PT_LOAD` file offset 0 vaddr `0x10000` ⇒ **file offset = VA − 0x10000** for `.plt`/`.text`/
`.rodata`. `.text [0x163C8, 0x14B344)` (1,265,532 B); `.rodata [0x14B358, 0x19C6BF)`;
`.data [0x1B8F48, 0x1C3548)`; `.bss [0x1C3548, 0x235FBC)` (no file backing). Every range in this
report is **end-exclusive**.

### 1.1 Pinned components (re-hashed before any decode)

| Rootfs path | Size | SHA-256 |
|---|---:|---|
| `usr/sbin/AbilityWiFi` | 1,718,936 | `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` |
| `usr/lib/libdualosipc.so.1.0.0` | 34,620 | `27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa` |
| `usr/lib/liblnxipc.so.1.0.0` | 7,564 | `97632d5c857e49705c332b241b2b0a4dc7da030d30c5407fa7d246f1378e81ff` |
| `lib/libipc_core.so` | 9,204 | `f8310ebff0285a8794e68d6be0984ffe65dae1afdf72e31eef4f47cd59b9fef5` |
| `usr/bin/systemipcd` | 8,220 | `87881f377a349c0a7b2ab41b3566b0dc052d7ffdb067d1ad02c66f7a1d728a82` |
| `bin/bsa_app/bsa_server` | 2,059,676 | `2b1fadcf4862ca37858bc665b153cf9c69bef72b35b9f3bcf33b46b2271a2e4c` |
| `usr/sbin/algd` | 19,596 | `80aaf6f48d6e5cc92291e8d468a3e4fd56712e4b3acf0913b73e2c88d2a6b6be` |
| `usr/sbin/dbg` | 3,488 | `d906b5bed3c5de784dfa7f2e03b57341473151c7d91d681300a1b327ef8d3601` |

### 1.2 The ThreadX contract this task joins to (cited, **not** re-derived)

From T-143 (`dcf9577`, validated T-145 `ed9e19a`):

* EUC handler `0x40645900` switches on `pSR[1]`; for service **`0x20`** (`EUC_SERVNO_FWD_CMD`) and
  **`0xFF`** it passes **`pSR+4`** to `0x401EFACC`, the same console parser that reaches
  `appBkCmd → FUN_40295948 → [0x412C702C] → 0x4067880C` (the command dispatcher, entry 115 `wifi`).
* The handler is registered as EUC **post-out id 1** (`0x501/1 → 0x401C16B8 → 0x40FC88C0`); the
  registration is reached from the **USBUVC** module function `0x405E2A44`
  (`A:\RO_RES\USBUVC.BIN`, `Disconnect UVC..Start MSDC..`), itself invoked from a USB request
  handler at `0x404024A4`.
* **T-143 explicitly leaves the producer open**: *“the step ‘a host USB/UVC request becomes this
  `pSR` with `pSR[1] == 0x20`’ is NOT in this image — it lives in the Linux-side `PcProc` code”*.
  T-146 tests that specific hypothesis.

**Reading dependence, stated once.** T-143 fixes the *string* at `pSR+4`. The service selector is
written as `pSR[1]`. The only self-consistent byte-address layout is a 4-byte header
`{u8 x; u8 service; u16 y; char str[]}`. §6 below also tests the alternative word-address reading
(`{u32 No; char str[]}`) and reaches the same negative.

---

## 2. The complete Linux→ThreadX data surface

### 2.1 Transport graph — **T146-C3**

* The dual-OS shared-memory node **`/dev/sharemem`** is referenced by exactly **one** file in the
  entire rootfs: `lib/libipc_core.so` (the transport under `libdualosipc`).
* Exactly **11** binaries carry a `DT_NEEDED` edge into the IPC stack
  (`libdualosipc`, `liblnxipc`, `libipc_core`):

| Binary | Role (evidence) |
|---|---|
| `usr/sbin/AbilityWiFi` | the only **sender** of data to ThreadX (below) |
| `usr/bin/systemipcd` | ThreadX→Linux command **server** (`popen`); T-074 |
| `usr/sbin/algd` | ALGIPC "computing" channel; imports `ChannelConnect` + `GetShareMemoryInfo`, **no** send; not started by any boot script |
| `usr/sbin/ampfsd`, `usr/sbin/ampmount` | AMPFS transport over `libipc_core`; T-125 |
| `usr/sbin/dbg`, `usr/bin/lnxipcm`, `usr/bin/test_liblnxipc`, `usr/local/bin/test_libdualosipc` | CLI/test tools; not started by `etc/preinit` or `etc/init.d` |
| `usr/bin/gpio_int_test` | test tool |
| `usr/lib/libdualosipc.so.1.0.0` | the library itself |

The shipping userland is started from `etc/preinit` (`systemipcd`, `AbilityWiFi`), `etc/init.d`
(`ampfsd`, OpenWrt defaults) and `etc/inittab` (getty). **`algd`, `dbg` and `lnxipcm` are never
started** in this configuration; `dbg`/`lnxipcm` additionally send only on the `groupA` LnxIpc
tunnel (`dbg` format `[[|%d|%s|]]`), i.e. they are operator CLI tools.

### 2.2 Channels — **T146-C4**

`DualosIpc_ChannelInit` is reached through one wrapper (`0x5E6A0`) at **nine** static sites: seven
named `type=1` endpoints, one dynamic (`0x70558`, `NetworkLinux_IPCAPIChannelInit`) and the
`type=4` PTP-IP tunnel.

| init | call | type | id | name (rodata) |
|---|---|---:|---:|---|
| `0x5C898` | `0x5C8DC` | 1 | `0x02` | `Linux LiveStream IPC channel` (`0x15F3E0`) |
| `0x5D708` | `0x5D7AC` | 1 | `0x01` | `Linux WiFiMain IPC channel` (`0x15F6DC`) |
| `0x5D808` | `0x5D84C` | 1 | `0x03` | `Linux BluetoothMain IPC channel` (`0x15F6F8`) |
| `0x5DEC0` | `0x5DF04` | 1 | `0x04` | `Linux WiFi API IPC channel` (`0x15F9A0`) |
| `0x5D668` | `0x5D6AC` | 1 | `0x05` | `Linux WiFiMonitor IPC channel` (`0x15F660`) |
| `0x5D5C8` | `0x5D60C` | 1 | `0x06` | `Linux WiFiEMI IPC channel` (`0x15F628`) |
| `0x5DFE8` | `0x5E02C` | 1 | `0xFF` | `Linux WiFi XML event IPC channel` (`0x15FAA0`) |
| `0x70558` | `0x70604` | dynamic | dynamic | `Linux WiFiMain IPC channel` (`0x164CAC`) |
| `0x713D0` | `0x71550` | 4 | dynamic | PTP-IP (`NetworkLinux_IPC_PTPTunnelToThreadX`, `0x165A0C`) |

**None of the nine is an EUC endpoint.** The `id=0xFF` channel is the WiFi *XML event* channel, not
the EUC service `0xFF`; the id spaces are unrelated objects (a channel id vs. a request service
byte), and the message shapes differ (§3).

### 2.3 One send primitive, five constructors — **T146-C5**

```
DualosIpc_ChannelSend imported stub 0x15B1C
   ^ single call site 0x5E5E4   (word 0xEBFEDD4C, BL -> 0x15B1C)  inside
0x5E47C  HceWiFi_LinuxIPC_SendDataToRemote   [0x5E47C,0x5E6A0)
   prologue 0xE92D4800
   memcpy(dst = request-SHM buffer, src = arg2, len = arg1)   @0x5E5B8 -> 0x15C3C
   ChannelSend(handle, buffer, arg1, &out, &outlen, 0)        @0x5E5E4
   ^ exactly 5 call sites (each asserted word-exact):
```

| Constructor | Call site | Channel (handle init) | Payload shape |
|---|---|---|---|
| `0x5C720` `HceWiFiLiveStreamingInterface_PopData` | `0x5C770` | id 2 LiveStream (`0x1C9C08` ← `0x5C898`) | **`len = 0`** (`mov r1,#0` @`0x5C764`) |
| `0x5CE50` `NetworkLinux_IPCWiFiTunnelToThreadX` | `0x5D044` | id 1 WiFiMain (`0x1C9C4C` ← `0x5D708`) | `{u32 cmd; u32 len; u32 ptr}` + 24-byte reply desc @`+0x10` + payload @`+0x28` |
| `0x5D8D0` `WiFiMain_APIInterfaceToThreadX` | `0x5D9BC` | id 4 WiFi API (`0x1CA4F4` ← `0x5DEC0`) | `{u32 totalLen; char name[]}` at `+4`, data at `+0x44` |
| `0x7050C` linuxipctest send thunk | `0x7054C` | WiFiMain-named handle (`0x1CD44C` ← `0x70558`) | verbatim `(len, src)` — fixed test pattern from `0x70660` |
| `0x710D0` `NetworkLinux_IPC_PTPTunnelToThreadX` | `0x71278` | type 4 PTP-IP (`0x1CD638` table) | `{u32 cmd; u32 len; u32 ptr}` + 24-byte desc + payload @`+0x28` (T-139 layout) |

`DualosIpc_ChannelSend` is imported by only two binaries in the whole rootfs — `AbilityWiFi` and
`usr/local/bin/test_libdualosipc` (**T146-C5.7**). `systemipcd` and `algd` are server/connect-side
only. **There is no second, unnamed channel send path.**

### 2.4 The other two Linux→ThreadX transport families (excluded, with reasons)

| Family | Users | Shape | Why it cannot carry the EUC request |
|---|---|---|---|
| `groupA` LnxIpc tunnel (`LnxIpc_TunnelSend`) | `usr/sbin/dbg`, `usr/bin/lnxipcm`, `usr/bin/test_liblnxipc` | free-form `(id, hex msgid, string)` monitor message (`lnxipcm 1 100 0x11223344 "Test Message 1"`) | **CLI tools only**, never started by any boot script; `AbilityWiFi`'s own `groupA` handle (`0x1CD4EC`) is init/deinit only — no sender (T-138 §3.4) |
| AMPFS over `libipc_core` (`/dev/sharemem`) | `usr/sbin/ampfsd`, `usr/sbin/ampmount` | fixed numeric FUSE op set with a dispatch table (`ampfsd` `0x14D40`, T-125 §2) | the ThreadX peer is the **disk server**, not a command dispatcher; every message is a filesystem op with a fixed opcode, never a shell line |

Neither family produces a `{service byte @+1, string @+4}` request, and neither is a general
command channel.

---

## 3. Query (a) — identify the producer function and its library → **FAIL (scoped negative)**

There is no producer function to identify, because the request structure does not exist in the
Linux image. The negative rests on four independent probes:

1. **Vocabulary (T146-C1).** 594 files scanned as printable runs ≥ 4 bytes: `pcproc` 0,
   `euc_servno` 0, `servno` 0, `fwd_cmd` 0, `usbuvc` 0, `uvc` 0, `ro_res` 0, `frompc` 0. The
   single `euc` match is `euc-jp` in `bsa_server` (a charset list; `EUC-KR` on the same page).
2. **Structure (T146-C6.7).** Ten functions — the five constructors plus their immediate
   send/thunk/writer neighbours `0x5E47C`, `0x5C0D0`, `0x5DAB8`, `0x70660`, `0x71A74` — contain
   **zero** `STRB` instructions. A byte-field writer at payload offset `+1` does not exist; every
   header is built with 32-bit `STR`.
3. **Command space (T146-C6.8).** The WiFiMain constructors send 16-bit command ids resolved at
   385 of 404 call sites, **382 distinct**, range `0x0402 … 0xD23D`; **none ≤ 0xFF**. The EUC
   selector values `0x20`/`0xFF` are not representable in that command space.
4. **Absent library.** `libwlssut.so` — the named blind spot from T-138/T-140 — imports none of
   the IPC APIs (`DT_NEEDED` = `libc.so.0`, `libgcc_s.so.1` only, T146-C3.3) and contains no
   EUC/PcProc vocabulary. Its
   `WirelessUtility_iCatOSPath2LinuxPath` (T-136) is a path mapper, not an IPC producer.

**Alternative reading tested.** If `pSR[1]` were the *second 32-bit word* (`{u32 No; char str[]}`,
string at `+4` — internally inconsistent with T-143 but worth excluding), the only Linux message of
that exact shape is the WiFi API interface `{u32 totalLen; char name[]}`. It sends exactly one
name, `HceWiFi_AbilityBLE_Adv_AuthSeed_Get` (`0x15F9F8`), from a function (`0x5DAB8`) with **no
direct caller**; the first word is a length, never `0x20`/`0xFF`. Excluded.

---

## 4. Query (b) — decode the request construction → **nothing to decode on the Linux side**

No Linux code writes a service selector. The two questions in the charter therefore have no
Linux-side answer, and their real answer is on the other side of the boundary:

* **Who sets `pSR[1]`?** By the cited contract the request is posted inside ThreadX through the EUC
  dispatcher `0x401C16CC` (post-out direction 1; call site `0x401E1EB0` region), and the handler is
  registered from the USBUVC module. The constructing function is therefore in the APP slice
  (`Hce/openpv/app_uvc_req_share.c`). **Out of T-146's scope; not opened.**
* **Who sets the `+4` string?** Same: the ThreadX-side request builder. The Linux side never sees
  the string — the `FWD_CMD` payload is created after the USB/UVC request is parsed.

This is the point where T-143's PROVISIONAL label should be *narrowed*, not resolved: the residual
is not “Linux `PcProc`” but “ThreadX USBUVC request parsing”.

---

## 5. Query (c) — host reachability through Linux → **FAIL (scoped), with the exact capability of each reachable sender**

Reachability of the five constructors (**T146-C7**), by direct `BL` edges:

| Constructor | Direct chain | Reached from host data? | Carries a string? |
|---|---|---|---|
| `0x5C720` LiveStream pop | `0x519D4` (JSON handler object `0x1BB758`) → `0x5C0D0` → `0x5C720` | **yes** (HTTP/JSON, T-136) | **no — len = 0** |
| `0x710D0` PTP-IP tunnel | `0x72218` (PTP-IP recv callback, T-136) → `0x71A74` → `0x710D0` | **yes** (PTP-IP TCP, T-136) | opaque host bytes *after* a 0x28-byte header (3 word fields + 24-byte reply descriptor); byte `+1` is a cmd-id byte |
| `0x7050C` linuxipctest | `0x708CC` (table slot `linuxipctest` `0x14FA70`, T-138) → `0x70660` → `0x7050C` | **no** — operator command behind the ThreadX-fed dispatcher | fixed test pattern (`buf[0]=1`, payload filled with a loop counter) |
| `0x5D8D0` API interface | `0x5DAB8` (no direct caller) | **no** | one fixed RPC name |
| `0x5CE50` WiFiMain tunnel | ~404 generated wrappers, each a distinct WiFi API command | depends on the wrapper; none can express the EUC selector | many carry strings (SSID, passphrase…) as *payload at `+0x28`* |

So the honest statement is: **host bytes do reach ThreadX from Linux — through the PTP-IP tunnel
(`0x710D0`) — but they arrive behind a Linux-chosen 16-bit command id and a 0x28-byte header.** A
host byte can therefore never be the `pSR+1` service selector of the EUC request unless the
ThreadX-side PTP-IP responder *reinterprets* its payload as an EUC request. That reinterpretation
is not visible in the rootfs and is not supported by any cited evidence.

**What is now positively excluded from the suspect list:** `libwlssut.so`, `libdualosipc`
internals, `systemipcd`'s command channel, `algd`, `dbg`/`lnxipcm`, all seven named AbilityWiFi
channels, the JSON/HTTP handler table, the live-stream path, and the `linuxipctest` path.

---

## 6. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T146-C0** | Provenance: slice size/hash, 8 pinned binaries, `file offset = VA − 0x10000`, decoder controls | **PASS** |
| **T146-C1** | No `PcProc`/`FromPcProc`/`EUC_SERVNO`/`FWD_CMD`/`USBUVC`/`uvc_req_share`/`RO_RES` in any of the 594 rootfs files; `EUC` only as a charset name | **PASS** (scoped negative) |
| **T146-C2** | No UVC kernel module, no `uvc` path, no UVC USB gadget; Linux gadget surface is ECM/EEM/MSDC only | **PASS** |
| **T146-C3** | `/dev/sharemem` only in `libipc_core`; exactly 11 binaries with an IPC `DT_NEEDED` edge | **PASS** |
| **T146-C4** | 9 static channel-init sites (7 named `Linux … IPC channel`, 1 dynamic, 1 PTP-IP); none EUC | **PASS** |
| **T146-C5** | Exactly one Linux→ThreadX send primitive (`0x5E47C` → the sole `DualosIpc_ChannelSend` call `0x5E5E4`); exactly 5 constructors | **PASS** |
| **T146-C6** | Every constructor uses 32-bit header words; 0 `STRB` in all 10 send-path functions; WiFiMain cmd ids `[0x0402,0xD23D]`, none ≤ `0xFF` | **PASS** |
| **T146-C7** | Reachability of each constructor (including the two host-reachable ones and the three internal ones) | **PASS** |
| **T146-C8** | The PTP-IP tunnel is the only constructor that forwards an **opaque** host packet body; its byte `+1` is a cmd-id byte | **PASS** |
| **T146-C9** | **A producer of the EUC `PcProc` request exists in the Linux rootfs** | **FAIL** (refuted; scoped negative) |
| **T146-C10** | **The producer is host-reachable through a Linux data path** | **FAIL** (no producer to reach) |
| **T146-C11** | The producer is ThreadX-side (`app_uvc_req_share.c` / `USBUVC.BIN`), per the cited T-143 contract | **PROVISIONAL** (cited, not re-derived) |
| **T146-C12** | The producer is firmware-internal with fixed commands, so the revival retires | **INCONCLUSIVE** — the actual producer's input path is not in this image |
| **T146-C13** | The Linux-side `PcProc` hypothesis (as stated in the task) is retired | **PASS** (as a refutation) |

---

## 7. Link grades — producer → request → IPC → ThreadX

| # | Link | Grade | Evidence |
|---|---|---|---|
| 1 | host HTTP/JSON/PTP-IP → Linux handler | **DIRECT** (runtime enablement UNKNOWN) | T-136 §3/§6; re-used, not re-derived |
| 2 | Linux handler → IPC send (`0x519D4→0x5C0D0→0x5C720`; `0x72218→0x71A74→0x710D0`) | **DIRECT** | T146-C7.1, word-exact call sites |
| 3 | IPC send → wire message (`{u32 …}` framing) | **DIRECT** | T146-C5/C6; T-074 for the framing |
| 4 | wire message → ThreadX channel | **DIRECT** | T-074 (both-side framing) |
| 5 | any Linux wire message → ThreadX EUC post (`0x401C16CC` dir 1) | **UNKNOWN — no candidate exists in the rootfs** | the five constructors are enumerated; none carries a service selector |
| 6 | **producer builds `pSR` with `No=0x20` + string** | **UNKNOWN — outside this image** | the entire gap |
| 7 | EUC post → handler `0x40645900` → `FUNC_401EFACC` → dispatcher → `wifi` entry 115 | **DIRECT** | T-143 (cited) |
| 8 | dispatcher `wifi json 100 1` → AbilityWiFi `0x1C6D71` gate → `SaveFile` | **DIRECT from the IPC command line; host link absent** | T-138 |

End-to-end: **links 1–4 and 7–8 are demonstrated; link 6 is the single missing edge, and it is not
a Linux edge.** The chain therefore remains unproven end-to-end, and the failure is now localised
precisely at the ThreadX request constructor rather than anywhere in the Linux image.

---

## 8. Scoped negatives, alternatives, blind spots

**Negatives, scoped to what was actually searched**

1. *No EUC vocabulary in the rootfs.* Searched: all 594 regular files, printable ASCII runs
   ≥ 4 bytes, case-insensitive, seven needles (T146-C1). Blind spot: a runtime-assembled or
   encrypted string; an overlay added by `/overlay` at runtime (the image ships empty `/overlay`
   and `/rom`).
2. *No Linux→ThreadX send outside `0x5E47C` in `AbilityWiFi`.* Searched: the sole call site of the
   `DualosIpc_ChannelSend` import; `DualosIpc_ChannelSend` imports in all 126 ELF32 files
   (T146-C5.1/C5.7). Blind spot: register-indirect `blx`, a runtime-resolved PLT slot, or a direct
   write to the shared-memory node by a non-ELF component.
3. *No byte-field writer on the send path.* Searched: `STRB` (imm) encodings in ten function
   extents (T146-C6.7). Blind spot: a byte written by an overlapping 32-bit store whose value or
   alignment happens to produce the wanted byte; a byte written by a *register-offset* `STRB`
   outside those functions.
4. *No 16-bit command ≤ `0xFF` on the WiFiMain tunnel.* Searched: 404 call sites, 385 resolved ids
   (T146-C6.8). Blind spot: 19 unresolved sites (id computed, not a `movw` immediate).
5. *No UVC anywhere in the rootfs* — path names, module names and strings (T146-C2). Blind spot:
   the kernel image itself.

**Alternatives considered**

* *“`PcProc` is the camera's own Linux process, so `FromPcProc` is an internal channel.”* —
  Excluded as far as the rootfs goes: there is no such process, and no channel carries that shape.
  The naming evidence (`ToPcProc`/`FromPcProc`/`UvcReq`) points at the **PC host**, not at a Linux
  daemon.
* *“The EUC request travels over the PTP-IP tunnel.”* — Structurally possible only if ThreadX
  reinterprets the tunnel payload; the wire header is a Linux-chosen 32-bit command id, and the
  ThreadX peer of that tunnel is the PTP-IP responder (T-136/T-139), not the EUC post. Unsupported.
* *“The EUC request is the WiFi API interface message (`{u32, char[]}`).”* — Excluded: one fixed
  RPC name, no caller, and the first word is a length.
* *“The `0xFF` channel is the EUC `0xFF` service.”* — Excluded: it is `Linux WiFi XML event IPC
  channel`; a channel id and a request service byte are different objects with different wire
  shapes.

**Blind spots carried forward**

* The **APP slice** — the entire ThreadX request-construction path. Deliberately not opened.
* The **zImage** (`firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, 2,084,976 B, SHA-256
  `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118`) is a self-extracting ARM
  zImage; its payload is compressed, so a string scan is meaningless without decompression. It is
  named as an unexamined candidate **but no current evidence places a request producer there** —
  the cited ThreadX contract places it in `app_uvc_req_share.c`.
* Runtime overlay (`/overlay`), `mtdoops`/UBI volumes, and any stage loaded after boot.
* Register-indirect `blx` targets (694 such sites in `AbilityWiFi` per T-136), computed addresses,
  and runtime-registered callbacks — the direct-call graph cannot follow them.

---

## 9. Function index (T-146 set)

Produced by `scripts/disassembly/t146_function_index.py` (file offset = VA − 0x10000; `xref` =
number of distinct functions with a **direct BL** to the entry — a lower bound).

| VA | file off | xref | Tentative role | Evidence | Grade |
|---|---:|---:|---|---|---|
| `0x5E6A0` | `0x4E6A0` | 9 | IPC channel-init wrapper `(type,id,name,config)` | sole `DualosIpc_ChannelInit` call `0x5E844` | DIRECT |
| `0x5E3A4` | `0x4E3A4` | 2 | `HceWiFi_LinuxIPC_GetCleanSHM_Address` (tag `0x15FD84`) | `DualosIpc_GetRequestShmBuffer` @`0x5E41C/0x5E540` | DIRECT |
| `0x5E47C` | `0x4E47C` | 5 | `HceWiFi_LinuxIPC_SendDataToRemote` (tag `0x15FDAC`) | sole `DualosIpc_ChannelSend` call `0x5E5E4` | DIRECT |
| `0x5C720` | `0x4C720` | 1 | `HceWiFiLiveStreamingInterface_PopData` (tag `0x15F41C`) | `len = 0` on handle `0x1C9C08` | DIRECT |
| `0x5CE50` | `0x4CE50` | 401 | `NetworkLinux_IPCWiFiTunnelToThreadX` (tag `0x15F718`) | `0xABCDEF01/2` gate (`0x543210FF`); 404 call sites | DIRECT |
| `0x5D8D0` | `0x4D8D0` | 1 | `WiFiMain_APIInterfaceToThreadX` (tag `0x15F9D8`) | `{u32 totalLen; name@4; data@0x44}` | DIRECT |
| `0x70558` | `0x60558` | 1 | `NetworkLinux_IPCAPIChannelInit(type,id)` | name `0x164CAC`; stores handle `0x1CD44C` | DIRECT |
| `0x7050C` | `0x6050C` | 1 | linuxipctest send thunk | handle `0x1CD44C` → `0x5E47C` | DIRECT |
| `0x70660` | `0x60660` | 1 | linuxipctest loopback body | `buf[0]=1`, payload = loop counter, 0x800 B | DIRECT |
| `0x710D0` | `0x610D0` | 4 | `NetworkLinux_IPC_PTPTunnelToThreadX` (tag `0x165A0C`) | `{u32 cmd;u32 len;u32 ptr}` + 24 B desc + payload @`0x28` | DIRECT |
| `0x71A74` | `0x61A74` | 1 | PTP-IP chunk writer → `/media/diskh/%s` | T-136/T-139; calls `0x710D0` | DIRECT (T-139) |
| `0x72218` | `0x62218` | 1 | PTP-IP receive callback | registered at `conn+0x34` by `0x73E04` | DIRECT (T-136) |
| `0x519D4` | `0x419D4` | 0 | JSON live-view handler (object `0x1BB758`) | reaches `0x5C0D0` → live-stream pop | DIRECT (T-136) |
| `0x5D480` | `0x4D480` | 0 | WiFiMonitor rx callback → `0x21C5C` | channel `+0x28` config | DIRECT (T-138) |
| `0x21C5C` | `0x11C5C` | 2 | `WiFiMonitor_Main` command dispatcher | table `0x14FA30`, 2 BL callers | DIRECT (T-138) |
| `0x52E30` | `0x42E30` | 0 | `"json"` handler → writes `0x1C6D71` | table slot `0x14FA90` | DIRECT (T-138) |

Nothing in this set constructs, or is a candidate for constructing, the EUC request.

---

## 10. Single best next experiment

**Decode the ThreadX `USBUVC` request path that produces `pSR`, in a bounded APP-slice task**
(the natural successor to T-143/T-144, under the same kind of narrowly scoped T-056 exception).

Concretely, one falsifiable question: *in the `USBUVC.BIN` module path — `0x404024A4` (USB request
handler) → `0x405E2A44` (`Disconnect UVC..Start MSDC..`) → `0x405E67B8` → `0x4061B0BC`
(registration) and the EUC post site in the `0x401E1EB0` region — is `pSR[1]` written from a
host-supplied USB request field, and is `pSR+4` filled from that request's data stage?*

* **PASS (host-fed)** ⇒ the second edge revives as a **USB host path** and the AMPFS lead gains a
  genuine external ingress edge, with the remaining gate being only the retail boot-mode byte
  (`0x40E38074`, T-143 §7).
* **FAIL (fixed command table)** ⇒ the revival retires as an operator/internal-only lane, and the
  `PcProc` naming becomes an internal tag.

A cheaper Linux-side experiment does not exist: T-146 closed that surface.

**Do not** re-open the Linux rootfs for this question. The one Linux-side item that would change
the answer is a runtime overlay or a process not present in the shipped image, which is a
runtime question, not a static one.

---

## 11. Handoff

* **Result and grade:** **INCONCLUSIVE-as-chartered / PASS-as-refutation.** The Linux-side EUC
  `PcProc` producer does not exist: 594 files, 126 ELF32 binaries, 5 IPC constructors, 9 channels
  and 11 IPC-linked binaries are enumerated, and none can express a `{service byte @+1, string @+4}`
  request. `T146-C9` (producer in rootfs) and `T146-C10` (host-reachable via Linux) are **FAIL**;
  `T146-C13` (Linux hypothesis retired) is **PASS**.
* **New evidence:**
  1. `/dev/sharemem` belongs to one library (`libipc_core`); 11 binaries have IPC edges.
  2. `AbilityWiFi` has exactly **one** `DualosIpc_ChannelSend` call site (`0x5E5E4`) and **five**
     payload constructors, all enumerated with word-exact evidence.
  3. Zero `STRB` instructions across the whole send path — no byte-field writer exists.
  4. The WiFiMain command space (`0x0402–0xD23D`, 382 distinct) cannot encode `0x20`/`0xFF`.
  5. The only host-byte-bearing Linux→ThreadX sender is the PTP-IP tunnel, behind a 4-word header.
  6. No UVC kernel module, path, gadget or string anywhere in the rootfs.
* **Remaining uncertainty:** the ThreadX request constructor (`app_uvc_req_share.c` /
  `USBUVC.BIN`) — APP slice, not opened by charter; the compressed zImage; runtime overlay; and
  register-indirect/`blx` targets the direct call graph cannot follow.
* **Reproducible artifacts:** `scripts/disassembly/t146_producer.py` (90 checks, exit 0),
  `scripts/disassembly/t146_function_index.py`, this report. Extracted rootfs lives only in
  `/private/var/folders/…/T/opencode/pcproc-t146/rootfs` and is **not committed**.
* **Failures encountered:** none blocking. Two mechanical self-corrections during the analysis, both
  fixed in the script before handoff: the send wrapper's memcpy is at `0x5E5B8` (not `0x5E5A8`,
  which is the preceding `memset`), and the handle `0x1CD44C` used by the `linuxipctest` sender is
  created by `0x70558` (the dynamic `NetworkLinux_IPCAPIChannelInit`), not by the monitor-channel
  init `0x5D668` — the monitor channel (id 5) is receive-only from Linux.
* **Single best next experiment:** the APP-slice `USBUVC → pSR` decode above.
* Nothing promoted; independent validation is T-147's, separately chartered.
