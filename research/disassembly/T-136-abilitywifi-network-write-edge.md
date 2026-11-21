# T-136 — `AbilityWiFi` network-reachable write edge into the AMPFS mount roots

**Task:** T-136 (investigator; T-135 validator is in flight and disjoint).
**Question:** does any *network-reachable* code path in the `AbilityWiFi` daemon perform a
write-class file operation whose destination resolves into the AMPFS FUSE mount roots
(`/media/diskb`…`/media/diskh`), and is any component of that destination host-influenced?

**Status:** **PASS-reach (scoped).** A PTP-IP TCP packet received by the daemon reaches a
plain POSIX `fopen("/media/diskh/%s", "a")` + `fwrite(...)` through a fully decoded direct
call chain. The destination *prefix* is a fixed literal under the AMPFS mount root `diskh`;
the `%s` component is a DATA FLOW from the RTOS PTP-IP IPC reply and its host influence is
**UNKNOWN**. Runtime enablement (service up, WiFi interface, pairing) remains **UNKNOWN**
and is outside this task.

No ThreadX APP/UPD bytes were inspected (T-056 STOP in force). No device, network or
emulation interaction. Only the approved SquashFS slice was unpacked, into the assigned
temp directory; the extracted rootfs is **not** committed.

---

## 0. Reproduction

```sh
python3 scripts/disassembly/t136_census.py    # 13 assertions, exit 0
python3 scripts/disassembly/t136_reach.py     # 53 assertions, exit 0
```

Both scripts fail closed on the SquashFS slice SHA-256 and the extracted `AbilityWiFi`
SHA-256; `t136_reach.py` additionally fails closed on `libwlssut.so`. Unpack (approved
input only):

```sh
unsquashfs -no-xattrs -no-progress \
  -d /private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/abilitywifi-t136/rootfs \
  firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin
```

Tools: `unsquashfs 4.7.5`; Python 3.14.6; Capstone 5.0.7 (display only — every assertion
decodes raw little-endian words with the independent A32 helpers in
`scripts/disassembly/t125_elflib.py`, or with the small helper in `t136_lib.py`). REA was
not used.

---

## 1. Provenance — PASS

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT` |
| SquashFS slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin`, `[0x86C3D20,0x8FD2820)`, 9,497,344 B |
| Slice SHA-256 | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` (**recomputed**) |
| `AbilityWiFi` rootfs path | `…/T/opencode/abilitywifi-t136/rootfs/usr/sbin/AbilityWiFi` |
| `AbilityWiFi` size | **1,718,936 B** (matches T-125 §6 L1) |
| `AbilityWiFi` SHA-256 | `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` (**recomputed**) |
| ELF identity | ELF32 LSB, `EM_ARM`, `ET_EXEC`, EABI5, interpreter `/lib/ld-uClibc.so.0`, stripped |
| Address model | first `PT_LOAD` vaddr `0x10000` @ file offset 0 → **file offset = VA − 0x10000** |
| `.text` | `[0x163C8, 0x14B344)`, 1,265,532 B |

Auxiliary files read from the same slice (Linux userspace, not APP/UPD):

| Path | Size | SHA-256 |
|---|---:|---|
| `usr/lib/libwlssut.so` | 27,660 | `e5c5015c06da046864073faf50f6247a423d0e06636a08de88ec2a0c3a3f676d` |
| `etc/config/ampmount` | 491 | `635f9f6300aae5428433a2dbf68df02398bf59b2572c57a866b55f1e5392db9e` |
| `etc/preinit` | 2,862 | `84282d864a4605335105eccbee404f7bc32f02f1ab4f00264ad6d4473de00924` |

Shipping launch: `etc/preinit` line 23 starts `/usr/sbin/AbilityWiFi` as root in the
`icatchtek_optimize_boot=1` fast path, and lines 57/60/63 mount `diskc`/`diskb`/`diskh`
at `/media/disk{c,b,h}` with `ampmount -o direct_rw` before `exit 0`.

---

## 2. Import / PLT census — PASS

`AbilityWiFi` has exactly **218 dynamic imports**, PLT0 20 B + 12 B entries. The network
surface is small and enumerated (BL sites):

| Import | Sites | Import | Sites |
|---|---|---|---|
| `socket` | 3 | `accept` | **1** (`0x854F0`) |
| `bind` | **1** (`0x8634C`) | `listen` | **1** (`0x863B0`) |
| `recv` | 2 | `send` | 1 |
| `select` | 5 | `poll` | 2 |
| `connect` | 2 | `setsockopt` | 3 |
| `getaddrinfo` | 1 | `getprotobyname` | 1 |
| `socketpair` | 2 | `shutdown` | 1 |

Write-class imports: `write` 26, `fwrite` 12, `open` 13, `fopen` 22, `fopen64` 2,
`unlink` 2, `remove` 1, `truncate` 1, `system` 1, `popen` 1, `fputc`/`__fputc_unlocked` 4.
There is **no** `rename`, `mkdir` or `rmdir` import.

The single `bind`/`listen` pair lives inside `Network_TCPServer_Init` (`0x85D78`,
`[0x85D78, 0x867DC)`); it has exactly two callers: the PTP-IP init `0x73E04` (call at
`0x73EF4`) and the HTTP group wrapper `0x384D4` (call at `0x38908`, used by the port-80
setup `0x5B664`). So the daemon exposes at most two listening TCP services.

---

## 3. The PTP-IP listener and receive callback — PASS

### 3.1 Listener and callback registration

`0x73E04` is the PTP-IP responder init (self-referenced strings `"HceWiFi_PTPIP_Init"`,
`"PTPIP Responder initialization done"`, `"Fail to initialize necessary TCP server"`; all
DETECTED, not proof of protocol identity). It builds a callback array at `fp-0x1C`:

| Instruction | Value | Meaning |
|---|---|---|
| `0x73E24`/`0x73E28` (`movw r3,#0x2218` / `movt r3,#7`) | `0x00072218` | callback[0] |
| `0x73E48`/`0x73E4C` | `0x000729DC` | callback[1] |
| `0x73E6C`/`0x73E70` | `0x00073C64` | callback[2] |
| `0x73E90` | `0` | callback[3] (state flag) |

and passes it as the **6th argument** (`sub r3,fp,#0x1c ; str r3,[sp,#4]` at
`0x73ED0`/`0x73ED4`) to `Network_TCPServer_Init(port, maxconn, bufsz, ctx, 10, &cb, 1)` at
`0x73EF4`. The call uses `r0 = 0xD9BC` (55,740) as the port and `r1 = 1` (one connection).
The canonical PTP/IP port is 15,740; the service's application identity therefore rests on
the string/opcode set, **not** on the port number (see blind spots).

`Network_TCPServer_Init` copies the callbacks into every connection record
(`[0x85D78,0x867DC)`):

| Instruction | Store |
|---|---|
| `0x86488` | `str r2,[r3,#0x34]` ← cb[0] = `0x72218` |
| `0x86498` | `str r2,[r3,#0x38]` ← cb[1] = `0x729DC` |
| `0x864A8` | `str r2,[r3,#0x3C]` ← cb[2] = `0x73C64` |

The per-connection thread (`0x84DC0`, `[0x84DC0,0x852F0)`) receives with `0x84AFC`, then
loads `[conn+0x34]` (`ldr r3,[r3,#0x34]` at `0x84FBC`) and invokes it with
`(buffer, received_len, conn+0x44)` via `blx r3` at `0x84FD4` (raw word `0xE12FFF33`).
`conn+0x34` is therefore the receive/process callback = **`0x72218`**.

### 3.2 Packet gate and dispatch

`0x72218` (`[0x72218, 0x729DC)`, log tag `"PTPIP_FujiFilm_RecvDataProcess"`) treats the
received bytes as a packet with a 16-bit type at `+4..5` and a 16-bit opcode at `+6..7`
(both big-endian; independently decoded: `ldrh r3,[r3,#6]` at `0x725E0`).

- **State gate:** if the global `0x1D0E60` equals `3`, it calls `0x71A74(packet, len)` at
  `0x72508` and sets the state to `2`/`6` on success (`0x724EC`/`0x724F4`/`0x724F8`).
- **Opcode path:** otherwise, for a packet whose type field (big-endian `u16` at `+4..5`) is
  `1`, it compares the opcode: `cmp` with `0x9042` (`0x725E8`) sends larger values to
  `0x72624`, then `movw r2,#0x9041` (`0x725F0`), `cmp` (`0x725F4`), `bge 0x727B0`
  (`0x725F8`) sends **`0x9041` or `0x9042`** to the handler at `0x727B0`, which calls
  `0x71A74(packet, len)` at `0x727DC`.

Two mechanical notes from the bytes:

- the earlier type check `0x743D8` copies 4 bytes from `packet+4` and compares the
  little-endian `u32` with `1`, while the dispatch classifier `0x7438C` reads a big-endian
  `u16` at `+4..5`; a packet with `+4..7 = 00 01 90 41` therefore takes the `0x724EC` path
  and still classifies as type 1 at `0x72584`. This is an observed quirk of the two
  classifiers, and it is why the opcode path does not require `0x1D0E60 == 3`;
- the state byte `0x1D0E60` is a process global set by earlier packets, while the
  type/opcode halfwords are read directly from the received TCP payload. No authentication
  check is visible in the decoded dispatch; a connection-permission gate could still live in
  the undecoded `0x7438C` classifier (blind spot, §11).

**L1 grade:** **DIRECT** for the code-level host → accept → recv → callback wiring
(`bind`/`listen`/`accept`/`recv`/`blx [conn+0x34]`). Runtime enablement of the service
(message `0x5001` delivery, WiFi interface, pairing) is **UNKNOWN**.

---

## 4. Path construction at `0x71A74` — PASS

`0x71A74` (`[0x71A74, 0x7213C)`) is the partial-data/file writer reached from `0x72218`.
The instruction-accurate path construction is:

| VA | Raw / operand | Meaning |
|---|---|---|
| `0x71BC0`/`0x71BC4` | `movw r2,#0x5154` / `movt r2,#0x16` | `r2 = 0x00165154` = `"/media/diskh/%s"` (verified bytes `2f 6d 65 64 69 61 2f 64 69 73 6b 68 2f 25 73 00`) |
| `0x71BB8` | `ldr r0,[pc,#0x578]` → pool `0x72138` = `0x001CD4F8` | destination buffer (0x100 B) |
| `0x71BC8` | `BL 0x15FB4` | `snprintf(dst=0x1CD4F8, 0x100, "/media/diskh/%s", src)` |
| `0x71C24`/`0x71C28` | `movw r1,#0x5180` / `movt r1,#0x16` | `r1 = 0x00165180` = `"a"` |
| `0x71C2C` | `BL 0x15F24` | `fopen(0x1CD4F8, "a")` |
| `0x71C68` | `BL 0x15C3C` | `memcpy(0x1CD5F8 + [0x1CD4F0], packet, len)` — accumulates received bytes |
| `0x72030` | `BL 0x15EDC` | `fwrite([0x1CD5F8], [0x1CD4F0], 1, FILE)` |

The function first runs `LinuxSingleSysCallCore("mountdisk start diskh", …)` at `0x71B2C`,
then builds the path and opens it, then appends every subsequent chunk. The receive buffer
`[0x1CD5F8]` is allocated in the PTP-IP init (`0x740A8` → `AllocCleanMemCore(0x400040)`);
the append offset is `[0x1CD4F0]`.

**L2 grade:** **DIRECT** for the fixed mount-root prefix and the `snprintf`/`fopen("a")`/
`fwrite` calls; **DATA FLOW** for the received bytes (packet → `0x1CD5F8` → file).

---

## 5. What fills the `%s`, and is it host-influenced?

The `%s` argument is the stack buffer at `fp-0xC0` (0x84 bytes, zeroed then filled). The
filling call is `0x710D0` (`[0x710D0, 0x713D0)`), which references
`"NetworkLinux_IPC_PTPTunnelToThreadX"` and is the RTOS PTP-IP IPC tunnel; the channel it
uses is initialised by `0x713D0` (`"NetworkLinux_IPC_PTPIP_Init"`, `"Failed to init IPC
channel: WIFI_PTPIP_IPC_CHANNEL"`, `"PTPIP sending to remote OS mutex"`). `0x710D0` sends a
request over `DualosIpc_ChannelSend` and copies the reply payload at `reply+0x18` into the
caller buffer (`memcpy` at `0x713A0`, length from the reply descriptor). `0x71A74` then
reads that buffer+4 as the `%s`.

So:

- the **mount-root component** (`/media/diskh/`) is a fixed literal — **DIRECT**, not
  host-influenced;
- the **name component** (`%s`) is a **DATA FLOW from the ThreadX PTP-IP IPC reply**
  (recipient-side of the named RTOS boundary). Whether it is derived from a host-supplied
  PTP object name cannot be established without ThreadX bytes (T-056 STOP) — **UNKNOWN**;
- the **file content** is host-supplied packet data appended by `memcpy`/`fwrite` —
  **DATA FLOW, host-controlled**.

`/media/diskh` is created and mounted by `etc/preinit` line 63
(`ampmount -o direct_rw -o disk=H /media/diskh`); `ampmount` is the FUSE client validated by
F56, so the `fopen`/`fwrite` become AMPFS op-12 write requests. No AMPFS symbol is imported
or needed for this edge (F37 correction): it is a plain POSIX write on a FUSE mount path.

---

## 6. HTTP/JSON surface — a second, weaker edge

The port-80 server (`0x5B664`, `r0 = 0x50` at `0x5B7A0`) registers a static handler
object at `[0x1BB748, 0x1BB774)` (`.data`): a leading `2`, then 9 handler pointers at
`[0x1BB74C, 0x1BB770)`, then a trailing `1`. It is referenced by the JSON dispatcher at
`0x48A20`:

```
{2, 0x51D78, 0x52138, 0x51D34, 0x519D4, 0x51B94, 0x51FB8, 0x5326C, 0x53228, 0x53244, 1}
```

- `0x52138` is `HceAbility_JSON_Append_Receive_Process`; it references the string
  `"camera._writeFile"` (at `0x1585E0`, instruction `0x5225C`) and reaches
  `0x510E0` (`Ability_JSON_WriteFile_Process`) → `0x50D80`
  (`Ability_JSON_FWUpgrade_PreProcess`) → `0x59958` (SaveFile: `fopen` `"ab+"`/`"wb+"` +
  `fwrite`). The filename is parsed from the request (`0x5a1c4`, `"Null file name"` check at
  `0x51410`), then converted by `WirelessUtility_iCatOSPath2LinuxPath`.
- That library function (`libwlssut.so` `0x43FC`, `[0x43FC,0x45A4)`) lowercases the drive
  letter, runs **`uci get ampmount.disk%c.mount_point`** (`0x5E92`; format string
  materialised at `0x44D4`), and appends the remainder with `\`→`/`
  (`mov r1,#0x2f` at `0x4550`, `cmp r2,#0x5c` at `0x4568`).
- The shipping `/etc/config/ampmount` mount points are **`/tmp/diska`…`/tmp/diskh`**, and
  `etc/preinit` mounts the AMPFS roots separately at `/media/disk{c,b,h}`.

**Scoped negative:** under the shipping config, `camera._writeFile` maps to `/tmp/diskX`,
**not** to the AMPFS `/media/diskX` roots (unless the UCI config is mutated at runtime — not
observed statically). It is therefore *not* an AMPFS ingress under the recovered config.

A separate mapper, `0x2E7D4` (`[0x2E7D4, 0x2EA2C)`), does hard-code the AMPFS roots:
`movw/movt` at `0x2E944` → `0x15023C` (`"/media/diskb/"`) and at `0x2E980` → `0x15024C`
(`"/media/diskc/DCIM"`). It is called by `0x2EA2C`, which is reachable from the JSON get-file
handler `0x50A78` (`path 0x50A78 → 0x2EDB0 → 0x2EA2C → 0x2E7D4`). However the open mode is
**`"rb+"`** (`0x1502BC`, `movw/movt` at `0x2EB34`), i.e. an existing-file read/update open,
not a create/truncate — so this is **not** a demonstrated write edge.

Finally, the two H.264 writers (`0x5BA38`, `0x5BBE0`) do `fopen("/media/diskc/DCIM/…",
"wb+"/"ab+")` and are reachable from the JSON live-view handler `0x519D4`
(`0x519D4 → 0x5C0D0 → 0x5BA38/0x5BBE0`), but each is gated by a byte at `0x1C9BF1` /
`0x1C9BF0` that no static writer in the binary sets (only the two readers reference those
addresses). They are **INCONCLUSIVE** (likely dead debug recorders in the shipping state).

---

## 7. Correction to T-125 §8.3

T-125 §8.3 states: *"no LDR-literal, no `movw/movt` pair and no pointer-table entry in any
file-backed section references `/media/diskb/`"*. **The `movw/movt` part is false.**
Raw words at file offsets `0x01E944`/`0x01E948` are `0xE300323C` (`movw r3,#0x23C`) and
`0xE3403015` (`movt r3,#0x15`), i.e. `0x0015023C` = `"/media/diskb/"` bytes
`2f 6d 65 64 69 61 2f 64 69 73 6b 62 2f 00`. The function is `0x2E7D4`, and the same
function references `0x15024C` (`/media/diskc/DCIM`) at `0x2E980`. The LDR-literal and
pointer-table halves of the negative still hold (no hits in `.rodata`, `.data.rel.ro` or
`.data`). This narrows, but does not by itself change, T-125's conclusion: the references
are direct, but the demonstrated write edge is the PTP-IP path, not this read/update mapper.

---

## 8. Chain-link verdicts L1/L2

| Link | Grade | Evidence |
|---|---|---|
| **L1** external host → PTP-IP handler in `AbilityWiFi` | **DIRECT** (code-level wiring); runtime enablement **UNKNOWN** | `bind`/`listen` in `0x85D78`; PTP-IP init `0x73E04` registers `0x72218`; accept `0x854F0` → connect thread `0x84DC0` → `recv` `0x84AFC` → `blx [conn+0x34]` `0x84FD4` |
| **L2** handler → write into an AMPFS mount root | **DIRECT** (fixed `/media/diskh/` prefix + `fopen("a")`/`fwrite`); **DATA FLOW** (received bytes); name component **DATA FLOW → ThreadX, host influence UNKNOWN** | `0x72218` → `0x71A74` (`0x72508`, `0x727DC`); `snprintf` `0x71BC8`; `fopen` `0x71C2C`; `fwrite` `0x72030`; mount `etc/preinit:63` |

This is a **code-level host-ingress edge**: external bytes can plausibly reach the
transport validated by F56–F58 through a plain POSIX write on `/media/diskh`, without any
AMPFS import (F37 correction). It does not show that the service is enabled at runtime, that
the peer completes the write, or that the written bytes persist or execute.

---

## 9. Claims

| Claim | Verdict |
|---|---|
| T136-C1 Provenance: slice hash, `AbilityWiFi` hash/size, ELF identity, address model | **PASS** |
| T136-C2 Import/PLT census; single `bind`/`listen`; network and write-class surface enumerated | **PASS** |
| T136-C3 Two listening-service inits: PTP-IP (`0x73E04`) and HTTP group (`0x384D4`→`0x5B664`) | **PASS** |
| T136-C4 PTP-IP callback wiring: `0x72218` stored at `conn+0x34`, invoked with `(buf,len,ctx)` | **PASS** |
| T136-C5 A received packet reaches `0x71A74` via state 3 or opcode `0x9041` | **PASS** (static) |
| T136-C6 `0x71A74` builds `/media/diskh/%s` and performs `fopen(...,"a")` + `fwrite` | **PASS** |
| T136-C7 Destination prefix `/media/diskh/` is fixed (DIRECT); `%s` is a ThreadX IPC reply (DATA FLOW); host influence of `%s` | **PASS** / **UNKNOWN** |
| T136-C8 HTTP/JSON handler table and `camera._writeFile` → SaveFile chain | **PASS** |
| T136-C9 `camera._writeFile` maps through UCI to `/tmp/diskX`, not the AMPFS roots (shipping config) | **PASS** (scoped negative) |
| T136-C10 Hard-coded `/media/diskb` & `/media/diskc/DCIM` mapper is JSON-reachable but opens `"rb+"` only | **PASS** (read/update, not a demonstrated write) |
| T136-C11 H.264 writers to `/media/diskc/DCIM` gated by unset globals `0x1C9BF0/F1` | **INCONCLUSIVE** |
| T136-C12 T-125 §8.3 `movw/movt` negative is false; `0x2E944`/`0x2E948` → `/media/diskb/` | **PASS** (correction) |
| T136-C13 **L1** host → PTP-IP handler | **DIRECT**; runtime **UNKNOWN** |
| T136-C14 **L2** handler → mount-root write | **DIRECT** (prefix/calls) / **DATA FLOW** (bytes) / name **UNKNOWN** |
| T136-C15 **Does a network-reachable write into an AMPFS mount root exist?** | **PASS-reach (scoped)** |

---

## 10. Explicit non-implications

- Does **not** show the PTP-IP service is enabled at runtime: `0x73E04` is invoked by the
  internal message dispatcher `0x70E7C`/`0x74914` on message ID `0x5001`; whether that
  message is delivered, the WiFi interface is up, or pairing succeeds is **UNKNOWN**.
- Does **not** show the write completes: the peer-side AMPFS parsing/completion is F58 /
  T-125 L6–L8, unchanged.
- Does **not** show persistence, boot-block overlap, or execution of the written bytes.
- Does **not** show the `%s` filename is host-controlled; that is a ThreadX-side DATA FLOW
  (T-056 STOP).
- Does **not** investigate the RTOS-side PTP-IP forwarding (named boundary; T-056 STOP).
- Does **not** establish that `/media/diskh` is the same medium as any other AMPFS letter;
  letter→medium identity remains a server-side question (T-125 §4).
- Does **not** re-interpret APP/UPD slices (T-056 STOP).

---

## 11. Scoped negatives and blind spots

**Negatives (scoped):**

1. *No direct `movw/movt`/LDR-literal/pointer-table reference to `/media/diskb/`* —
   **falsified** for `movw/movt` (T-125 §8.3 correction above); LDR-literal and pointer-table
   halves still hold for the 8 mount strings scanned.
2. *`camera._writeFile` does not reach the AMPFS roots under the shipping config* — it maps
   through `uci get ampmount.disk<l>.mount_point`, whose values are `/tmp/diskX`. Blind spot:
   a runtime UCI mutation would change this; none was observed.
3. *The `/media/diskb`/`/media/diskc/DCIM` mapper is not a write* — the only call site opens
   `"rb+"`. Blind spot: a caller could still write through the returned `FILE*`; the decoded
   handler reads.
4. *The H.264 writers are gated off* — no static writer to `0x1C9BF0/F1` was found. Blind
   spot: a base-register store (not materialising the absolute address) would evade the
   `movw/movt` scan and the absolute-address disassembly filter; within that direct-reference
   model, only the two reads were found.

**Blind spots:** 694 register-indirect `blx` sites (the direct call graph does not follow
them; the specific PTP-IP callback chain was resolved by hand); function boundaries are
heuristic (BL targets, `push {…,lr}`, data-section pointers), so a mis-boundary could hide a
path; the PTP-IP packet framing (`type` at `+4..5`, `opcode` at `+6..7`) is inferred from the
classifier/dispatch and was not checked against a capture; the ThreadX IPC reply content and
the RTOS-side PTP stack are out of scope (T-056 STOP); `/dev` node modes and kernel routing
are F56/T-125 L6 unknowns.

---

## 12. Single best next experiment

**Decode the PTP-IP object-info handler (`0x72640`–`0x729C8`) and the `0x710D0` IPC
request/reply framing to decide whether the `/media/diskh/%s` filename is copied from a host
packet.** This stays entirely inside `AbilityWiFi` (no ThreadX bytes, no T-056 violation):
if a host-supplied name is stored in a global that the IPC request carries (or that the
reply at `0x713A0` returns), the `%s` becomes **DATA FLOW (host-influenced)**; if not, the
name is RTOS-internal. The mount-root prefix, the `fopen("a")`/`fwrite` calls and the
receive-callback wiring are already DIRECT, so this is the only remaining link between the
host and the destination *name*.

Secondary (only if the above is inconclusive): decode the `0x9041`/state-3 packet layout
end-to-end from the classifier `0x7438C` to produce a minimal wire-format note for a future
owner-approved lab capture.

---

## 13. Artifacts

- `scripts/disassembly/t136_lib.py` — hash verification, PLT/function/call-graph helpers.
- `scripts/disassembly/t136_census.py` — 13 assertions (provenance, PLT, import census,
  direct-reference scan, T-125 §8.3 correction).
- `scripts/disassembly/t136_reach.py` — 53 assertions (callback wiring, packet gate,
  path construction, HTTP table, UCI mapping, gate bytes).
- No other files written; no Linear/Notion writes; no commits of extracted firmware; the
  rootfs stays in the approved temp directory.
