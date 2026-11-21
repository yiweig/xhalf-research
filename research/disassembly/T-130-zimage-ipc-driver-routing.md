# T-130 — zImage ipc driver: does ioctl(0x8201) route `"ampfs"` to a remote core?

**Task:** T-130 (disassembly-analyst). Scope: the approved 2.00 Linux zImage slice only.
No APP/UPD (ThreadX main-app or updater) function-level work; the T-056 STOP is untouched.
No device, USB, network, execution, emulation or camera interaction. The legacy
`fujifilm-firmware-playground` repository was not read or referenced.

**Question.** In the approved Linux zImage slice, does the ipc kernel driver's
`/dev/ipc_send` ioctl(`0x8201`) handler route a message addressed by name `"ampfs"` to a
**remote-core (ThreadX/AMP-side) mailbox**, or only to **local registrants** (Linux-side
`ipcResRecv` receivers)? Recover the three load-bearing companions from T-125 §8:
(a) byte-count / length semantics on the `0x8201` path, (b) `/dev/ipc_send` node mode and
creation path, (c) the name→endpoint resolution table and the exact `"ampfs"` path.

**Status: PASS-ADVANCE (remote-core routing).** The `0x8200` name-inquiry and the `0x8201`
send path both leave the Linux core through a hardware mailbox at `0xF1002000`, ring
**SGI 14** through the GIC distributor (`GICD_SGIR` at `0xF0401F00`, target CPU0), and
receive through `0xF1000000` / `0xF1001000` (SGI 12/13). The outgoing path does **not**
consult the local 31-name registry; that registry serves the reverse direction through a
separate `"inquiry"` kthread. The peer's ThreadX/iCatOs *handler identity* remains
PROVISIONAL (ThreadX-side, STOP-gated), but the local-only interpretation is excluded.

---

## 0. Result in one paragraph

The decompressed 2.00 Linux kernel is a Thumb-2 ARM `Image` (Linux 3.18.11) with the ipc
driver statically present. `/dev/ipc_send`'s `file_operations` (file `0x335970`) points its
ioctl slot at file `0x179f8`, which subtracts `0x8200` from the command and dispatches
`0x8200→0x17a1c`, `0x8201→0x17a9c`. The `0x8201` handler reads five user words
`{handle, msg_id, req_ptr, reply_ptr, word4}`, copies exactly **0x70 bytes** from
`req_ptr`, calls `ampIpcMsgSend` (file `0x16eb8`), and copies exactly **0x70 bytes** back
to `reply_ptr`; there is no user length. `ampIpcMsgSend` queues a 0x70-byte request that a
kthread (entry file `0x16e48`) drains and hands to the MMIO TX routine at file `0x166f4`.
That routine writes `0xF1002000` (`+8` channel selector, `+0xa/+0xb` msg-id bytes, `+0xc`
handle, `0x70` payload at `+0x10`) and raises SGI 14 to CPU0. The `0x8200` name inquiry
takes a shorter, fully direct path: `ampIpcInquiryReq` (`0x175ac`) → control send
(`0x16fb8`, channel id `0xFFFF`) → the same TX routine. There is no name lookup on either
outgoing path. A 31-entry name registry at file `0x3358f0` exists (`[5] = "ampfs"`) but is
built by `ampIpcInit` for the **incoming** inquiry server (`procInquiry`, `0x1746c`); the
outgoing handlers do not call it. The kernel also has its own ampfs client (helper
`0x181b0`, op 11/12 at `0x18220`/`0x18322`) that resolves `"ampfs"` through the same remote
inquiry and uses the same `ampIpcMsgSend`. `/dev/ipc_send` is created by
`device_create()` under class `ipc-class` as major 100 minor 0, with no driver-side mode or
devnode callback; devtmpfs is present in the kernel, so the node gets the devtmpfs
default (0600 root:root) unless a userspace mdev/udev policy overrides it.

---

## 1. Provenance, tools, reproduction

### 1.1 Inputs (re-hashed before use; fail-closed in the scripts)

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT` (immutable; not modified) |
| zImage slice | `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, original `[0x82C3D20,0x84C0D90)`, 2,084,976 B (`0x1FD070`) |
| zImage SHA-256 | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` (**recomputed**) |
| Header magic | `+0x24 = 0x016F2818`; `+0x28 = 0`; `+0x2C = 0x001FD070`; `+0x30 = 0x04030201` (T-018 §3.6; not a load/entry field) |
| Compression | **gzip** magic `1F 8B 08` at zImage file offset `0x3193`; stream `[0x3193,0x1FD037)`, 57 trailing bytes `[0x1FD037,0x1FD070)` |
| Decompressed Image | 3,486,368 B (`0x3532A0`), SHA-256 `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` (**recomputed**) |
| Image identity | raw ARM kernel `Image` (not ELF), Thumb-2 `stext` prologue `01 90 8F E2 / 19 FF 2F E1`; string `Linux version 3.18.11 (oscar_lin@RDFW-SRV13232) ...` |
| Provisional base | `VA = 0x90008000 + file_offset` (see §1.3) |

Only gzip was found: scans for xz (`FD 37 7A 58 5A 00`), LZMA-alone (`5D 00 00 00`),
LZ4, zstd, bzip2 and LZO/LZOP magics over the whole slice returned no hit. The decompressor
reaches `eof=True` with 57 trailing zero bytes, which is the expected zImage padding, not a
second stream.

### 1.2 Tools

| Tool | Version / settings | Use |
|---|---|---|
| Python | 3.14.6 | scripts, `zlib`, `hashlib`, `struct` |
| Capstone | 5.0.7, `CS_ARCH_ARM`, `CS_MODE_THUMB \| CS_MODE_LITTLE_ENDIAN` | **exploration/rendering only**; all assertions decode raw words/halfwords and recompute branch/TBH targets with the independent helpers in `t130_zimage_common.py` |
| `shasum` | macOS | independent input hash check |
| REA MCP | server reachable; **Ghidra provider not configured** (`GHIDRA_INSTALL_DIR` unset), and Hopper/IDA/Kuna reject headerless `raw-binary` | no REA evidence is relied on; see §1.4 |

### 1.3 Address model and why the base is `0x90008000`

The decompressed Image has no ELF header or section table. The base is **PROVISIONAL-strong**,
derived from three mutually consistent pointer chains (all end-exclusive, file-local):

1. The `__register_chrdev`-shaped call at file `0x17e5c` passes the 5th argument
   `0x9033d970` (literal at file `0x18020`). Subtracting `0x90008000` gives file `0x335970`,
   where a `file_operations`-shaped block begins (owner `0` at `+0`, ioctl pointer
   `0x9001f9f9` at `+0x28`, open `0x9001f621` at `+0x34`, release `0x9001f625` at `+0x3c`).
2. `0x9001f9f9 & ~1 = 0x9001f9f8` maps to file `0x179f8`, which is exactly the
   `sub r1,#0x8200 / cmp #6 / tbh` dispatcher.
3. `ampIpcInit` is called with the pointer `0x9033d8f0` (literal at file `0x317a80`);
   subtracting the base gives file `0x3358f0`, where all 31 words are valid pointers to
   ASCII names (`inquiry`, `demo1`, …, `ampfs`, …, `end`).

Every routing assertion is also stated as a **file offset**, so the claim does not depend
on the base being exactly right. A wrong base would break the fops/ioctl and name-array
consistency simultaneously.

### 1.4 REA limitation (recorded, not worked around with fabrication)

`rea` MCP is connected, but `procedure_pseudo_code` returns
`provider_unavailable`: Ghidra is not configured (`GHIDRA_INSTALL_DIR` unset), Hopper
rejects headerless `raw-binary`, and IDA/Kuna are not configured or do not admit raw
binaries. The target is therefore analysed with bounded Capstone decoding and raw-word
assertions, consistent with T-074/T-125 precedent. No REA evidence ID is relied on.

### 1.5 Reproduction

```sh
python3 scripts/disassembly/t130_ipc_routing.py
# expected: T-130 ipc routing: 145 PASS, 0 FAIL ; exit 0
```

The script re-hashes the zImage, checks the header, decompresses in memory, re-hashes the
Image, and fails closed (exit 2) on any mismatch before asserting anything. It writes
nothing.

---

## 2. Claim table

| ID | Claim | Verdict | Evidence |
|---|---|---|---|
| **T130-C1** | The slice is the 2.00 Linux kernel; gzip piggy decompresses to a 3,486,368-byte Thumb-2 ARM Image (Linux 3.18.11) with the ipc driver statically present | **PASS** | §1.1, §3.1 |
| **T130-C2** | `/dev/ipc_send` fops is at file `0x335970`; its ioctl slot points at file `0x179f8`; `0x8201` dispatches to file `0x17a9c` | **PASS** | §3.2 |
| **T130-C3** | The `0x8201` path copies a fixed **0x70 bytes** user→kernel and **0x70 bytes** kernel→user; it does not take a byte count from userspace | **PASS** | §3.3 |
| **T130-C4** | Both the `0x8200` inquiry and the `0x8201` send leave the Linux core through MMIO `0xF1002000` + **SGI 14** to CPU0; reception is `0xF1000000`/`0xF1001000` + SGI 12/13 | **PASS** (remote transport) | §4 |
| **T130-C5** | The outgoing `"ampfs"` resolution does **not** consult the local 31-name registry; it is a peer inquiry. The registry (`[5]="ampfs"`) serves the reverse-direction `"inquiry"` kthread | **PASS** (path); returned index `5` **PROVISIONAL** (runtime) | §5 |
| **T130-C6** | `/dev/ipc_send` is created by `device_create()` under class `ipc-class` (major 100, minor 0); the driver supplies no mode/devnode; devtmpfs default applies | **PASS** (driver path); exact 0600 runtime **PROVISIONAL** (kernel policy) | §6 |
| **T130-C7** | A kernel-side ampfs client independently resolves `"ampfs"` via the same remote inquiry and sends op 11/12 through `ampIpcMsgSend` | **PASS** | §5.5 |
| **T130-C8** | T-125 chain link **L6** is remote transport, not a local registrant lookup; **L7**'s remote-core half is confirmed, ThreadX handler identity remains PROVISIONAL | **PASS-ADVANCE / L7 PROVISIONAL** | §7 |
| **T130-C9** | The competing interpretation "the `ampfs` peer is a Linux-local `ipcResRecv` registrant such as `ampfsd`" is excluded for the outgoing path | **PASS (scoped negative)** | §5.4, §8 |
| **T130-C10** | The peer is specifically the ThreadX/iCatOs AMPFS server, not merely "another core" | **INCONCLUSIVE** (ThreadX bytes; T-056 STOP) | §7, §9 |

No claim is based on a string alone. The version/init strings are corroboration; the
verdicts rest on instruction words, branch arithmetic and pointer tables.

---

## 3. The ipc driver, its fops, and the `0x8201` handler

### 3.1 Driver identity and code cluster

The driver’s own strings are in the Image: `ipc_send` (file `0x2af890`), `ipc_recv`
(`0x2af899`), `icatmem` (`0x2af8a2`), `kmem` (`0x2af8aa`), `ipc-class` (`0x2af91a`),
`Initial ipc driver` (`0x2af904`), and the boot log
`---iCatchTek ampIpc init ---` (`0x2af73a`). The driver code cluster is file
`[0x16000,0x18200)` (VA `[0x9001e000,0x90020200)`), with the MMIO/SGI helpers at file
`[0xb614,0xb66c)` and the ioctl/user-copy block at file `[0x179f8,0x17ba0)`.

### 3.2 fops and ioctl dispatcher — **PASS**

`__register_chrdev`-shaped call at file `0x17e5c`:

```
0x17e4c  ldr  r4,=0x902b7890        ; "ipc_send"
0x17e4e  movs r0,#0x64              ; major 100
0x17e52  movs r1,#0
0x17e54  mov.w r2,#0x100            ; 256 minors
0x17e58  mov  r3,r4                 ; name
0x17e5a  str  r7,[sp]               ; fops = 0x9033d970
0x17e5c  bl   0x9008c3b8            ; __register_chrdev shape
```

The fops block at file `0x335970` has:

| Offset | Word | Meaning |
|---:|---:|---|
| `+0x00` | `0x00000000` | owner (built-in) |
| `+0x28` | `0x9001f9f9` | ioctl entry (Thumb bit set) |
| `+0x34` | `0x9001f621` | open stub |
| `+0x3c` | `0x9001f625` | release stub |

Dispatched from `0x9001f9f8` = file `0x179f8`:

```
0x179f8  A1 F5 02 41   sub.w r1,r1,#0x8200   ; cmd - 0x8200
0x179fc  2D E9 F0 41   push.w {r4-r8,lr}
0x17a04  06 29         cmp   r1,#6
0x17a06  00 F2 FA 81   bhi.w 0x17dfe          ; unsupported
0x17a0a  DF E8 11 F0   tbh   [pc,r1,lsl#1]
```

TBH table at file `0x17a0e` (`07 00 47 00 D2 00 51 01 A7 01 F8 01 F4 01`), target
`base = 0x17a0e`:

| index | cmd | target file | target VA |
|---:|---:|---:|---:|
| 0 | `0x8200` | `0x17a1c` | `0x9001fa1c` |
| 1 | **`0x8201`** | **`0x17a9c`** | **`0x9001fa9c`** |
| 2 | `0x8202` | `0x17bb2` | `0x9001fbb2` |
| 3 | `0x8203` | `0x17cb0` | `0x9001fcb0` |
| 4 | `0x8204` | `0x17d5c` | `0x9001fd5c` |
| 5 | `0x8205` | `0x17dfe` | default |
| 6 | `0x8206` | `0x17df6` | `0x9001fdf6` |

(Only `/dev/ipc_send`’s fops is claimed here; `/dev/ipc_recv`, `icatmem`, `kmem` and
`sharemem` are separate registrations in the same init function.)

### 3.3 The `0x8201` path — exact ABI and fixed 0x70 length — **PASS**

Handler file `[0x17a9c,0x17b90)` reads five 32-bit words from the user argument pointer
(`r4` = 3rd ioctl argument) using the `get_user`-shaped helper at `0x90118384`:

| User word | Read at | Role (from use) |
|---|---|---|
| `word0` @ `arg+0x00` | file `0x17aac` | handle (→ `r8`) |
| `word1` @ `arg+0x04` | file `0x17acc` | msg id (→ `r7`) |
| `word2` @ `arg+0x08` | file `0x17ae8` | request buffer pointer (→ `r1`, then `copy_from_user`) |
| `word4` @ `arg+0x10` | file `0x17b2e` | fifth word (timeout/flag; passed on stack) |
| `word3` @ `arg+0x0c` | file `0x17b58` | reply buffer pointer (used by `copy_to_user`) |

Copies and call (end-exclusive ranges):

```
0x17b0e  70 22         movs r2,#0x70        ; fixed request length
0x17b10  BL 0x90116f9c                       ; copy_from_user(sp+8, word2, 0x70)
0x17b3c  str r2,[sp]                         ; 5th arg = word4
0x17b3e  mov r1,r7                            ; msg id
0x17b40  add r3,sp,#0x78                      ; kernel reply buffer
0x17b42  mov r0,r8                            ; handle
0x17b44  add r2,sp,#8                         ; kernel request buffer
0x17b46  BL 0x9001eeb8                        ; ampIpcMsgSend(handle,msgid,req,reply,word4)
0x17b8a  70 22         movs r2,#0x70        ; fixed reply length
0x17b8c  BL 0x90117440                        ; copy_to_user(word3, sp+0x78, 0x70)
```

**There is no user-supplied byte count.** `word2`/`word3` are pointers to caller buffers;
the kernel copies a fixed 0x70 bytes in each direction. Inside `ampIpcMsgSend` (file
`0x16eb8`) the request is copied in `queue_req` with `movs r2,#0x70` (`0x16c42`), and
the reply is copied back with `movs r2,#0x70` (`0x16f5a`). The transport TX routine
copies 0x70 bytes from the request object at `+0x2c` to `0xF1002010` (`0x16744`–`0x16746`).
The data unit is therefore **0x70 bytes in every hop**, independent of the callers’ own
0x70-byte stack framing noted in T-125 §2.

**Caveat.** The fifth word (`word4`) is not a length in any recovered use; it is passed as
the last argument to `ampIpcMsgSend` and stored for the timeout/jiffies comparison
(`0x1ef68`–`0x1ef82`). Calling it a “timeout” is PROVISIONAL.

---

## 4. Transport: MMIO mailboxes + SGIs to the other core — **PASS**

### 4.1 The `0x8201` send path reaches `ampIpcMsgSend`

`ampIpcMsgSend` (file `0x16eb8`) calls the queue/link helper at file `0x16c18`
(`BL 0x16ee2 → 0x16c18`), which:
- stores the handle at `[request+0x14]`,
- stores the msg-id byte at `[request+0x13]` and `0` at `[request+0x12]`,
- copies 0x70 bytes of request to `[request+0x2c]`,
- links the request into the driver’s request list under the global at `0x9035bde8`.

The kthread created by `ampIpcInit` (fn pointer `0x9001ee49` in the pool at file `0x17594`;
thread-create call at `0x17526`) runs the drain loop at file `0x16e48`:

```
0x16e4c  BL 0x16d34    ; pop a pending request
0x16e52  BL 0x16cdc    ; obtain a channel object
0x16e5c  BL 0x16dfc    ; attach request to per-channel list
0x16e62  BL 0x166f4    ; MMIO TX
```

The enqueue→pop list-field identity is **INDIRECT/PROVISIONAL** (both paths use the same
driver global at `0x9035bde8`, but the exact list offsets were not fully reconciled);
the **worker→TX** edge is DIRECT and sufficient for the routing verdict. The `0x8200`
inquiry path (below) reaches the same TX routine **directly**, without the queue.

### 4.2 The TX routine writes `0xF1002000` and raises SGI 14

File `[0x166f4,0x1675c)`:

```
0x1675c  00 20 00 F1   literal 0xF1002000    ; TX block base
0x16760  2D 43 50 49   literal 0x4950432D    ; magic ("IPC-" as a 32-bit value)
0x16764  10 20 00 F1   literal 0xF1002010    ; payload register
```

The routine checks `[0xF1002004] == 0x4950432d`, then writes:

| Register | Value | Source |
|---|---|---|
| `0xF1002008` | channel/queue selector (u16) | `strh r2,[r3,#8]` at `0x1673e` (`0x811A`) |
| `0xF100200A` | 0 | `strb` from `[r4+0x12]` at `0x16736` |
| `0xF100200B` | msg-id byte | `strb` from `[r4+0x13]` at `0x1673a` |
| `0xF100200C` | 32-bit handle | `ldr [r4+0x14]` → `str [r3,#0xc]` at `0x16742` |
| `0xF1002010..0xF100207F` | 0x70 payload | `memcpy` at `0x16746` (`BL 0x90118c20`) |

Then it calls the SGI trigger at file `0xb614` with `r0=0`, `r1=14` (`0x1674c`/`0x1674e`;
`BL 0x16752`).

### 4.3 SGI trigger is GICD_SGIR at `0xF0401F00`

File `[0xb614,0xb62c)`:

```
0xb614  4F F4 80 33   mov.w r3,#0x10000        ; target-list bit 16 = CPU0
0xb618  03 4A         ldr   r2,[pc,#0xc]
0xb61a  03 FA 00 F0   lsl.w r0,r3,r0            ; r0=0 -> 0x10000
0xb61e  01 43         orrs  r1,r0               ; r1 = 0x10000 | 14
0xb620  C2 F8 00 1F   str.w r1,[r2,#0xf00]     ; GICD_SGIR
0xb624  70 47         bx    lr
0xb628  00 10 40 F0   literal 0xF0401000        ; GIC distributor base
```

`0xF0401000 + 0xF00 = 0xF0401F00` is the ARM GIC distributor’s `GICD_SGIR` register.
The written value for SGI 14 is `0x0001000E` (target CPU0, SGI 14); for SGI 15 it is
`0x0001000F`. This is a **software-generated interrupt to CPU0**, not a local function
call.

### 4.4 RX path and SGI handlers

`ampIpcInit` calls the RX/SGI init at file `0x167e8`. That function:
- memsets 0x80 bytes at `0xF1000000` and `0xF1001000` (RX blocks) and clears
  `0xF1002000`/`0xF1003000` (TX blocks),
- installs vector 13 handler `0x9001e4fd` and vector 12 handler `0x9001e44d` through the
  SGI-registration helper at `0x90013668` (r0=13/12; helper accepts only r0 ≤ 15),
- writes the `0x4950432d` magic to `0xF1001004` and `0xF1000004`.

The RX handlers read:

| Handler | File | Block | Payload | Channel id | Ack |
|---|---:|---|---|---|---|
| A (SGI 12) | `0x1644c` | `0xF1000000` | `0xF1000010` | `ldrh [r2,#8]` | `str 0,[r2]` |
| B (SGI 13) | `0x164fc` | `0xF1001000` | `0xF1001010` | `ldrh [r3,#8]` | ack path |

Both copy 0x70 bytes into a channel object and release a semaphore; the `0xFFFF`/`0xFFFE`
channel IDs select the control slots (`obj+0xF18`/`obj+0x1008` and `obj+0x1A8`/`obj+0x2B4`).

### 4.5 Why this is a remote core, not a local callback

1. The TX blocks `0xF1002000`/`0xF1003000` are written only; no Linux RX handler reads
   them. The Linux RX handlers read different blocks (`0xF1000000`/`0xF1001000`).
2. The TX writes are followed by `GICD_SGIR` targeting **CPU0**; the Linux kernel runs on
   CPU1 per T-018 (`[CPU1]amp_boot_main`, `[CPU1]AMP BOOT`), with the ThreadX application on
   CPU0. A local callback would not need an SGI to another CPU.
3. The incoming replies arrive through different MMIO blocks and SGI 12/13, which is the
   mirror of the TX path.
4. No local name lookup or callback table is invoked on either outgoing path (§5.4).

The exact peer task (ThreadX `ampfs` server) is a ThreadX-side question; see §7.

---

## 5. Name resolution: the 31-name registry and `"ampfs"` — **PASS (outgoing path)**

### 5.1 The registry at file `0x3358f0`

A 31-pointer array at file `[0x3358f0,0x33596c)` (VA `[0x9033d8f0,0x9033d96c)`) contains:

| idx | name | idx | name | idx | name |
|---:|---|---:|---|---:|---|
| 0 | `inquiry` | 11 | `stream` | 22 | `tul2_T` |
| 1 | `demo1` | 12 | `video0` | 23 | `tul2_L` |
| 2 | `demo2` | 13 | `video1` | 24 | `tul3_T` |
| 3 | `frame_send` | 14 | `video2` | 25 | `tul3_L` |
| 4 | `nand` | 15 | `video3` | 26 | `tul4_T` |
| **5** | **`ampfs`** | 16 | `alsa` | 27 | `tul4_L` |
| 6 | `nand` | 17 | `ampgpio` | 28 | `tul5_T` |
| 7 | `upgrade` | 18 | `tul0_T` | 29 | `tul5_L` |
| 8 | `power_I2L` | 19 | `tul0_L` | 30 | `end` |
| 9 | `power_L2I` | 20 | `tul1_T` | | |
| 10 | `boot_trace` | 21 | `tul1_L` | | |

`"ampfs"` is at **index 5**. The table is populated at boot by `ampIpcInit`, called from
the boot code at file `0x317a5c` (call site `0x317a68`) with `r0 = 0x9033d8f0`
(literal at `0x317a80`) and `r1 = 0x1f` (31)
(`movs r1,#0x1f` at `0x317a66`; `BL 0x174ea` at `0x317a68`). The caller logs
`---iCatchTek ampIpc init ---` (file `0x2af73a`).

`ampIpcInit` builds two parallel arrays under the driver object: 0x20-byte inline name
entries at `[obj+0x10]` (`add.w r0,r0,r4,lsl#5` at file `0x16a38`) and 12-byte
descriptors at `[obj+0x14]`, with the count at `[obj+0xc]` (`str r4,[r0,#0xc]` at
`0x16a90`). The RX handler indexes the 12-byte array by the 32-bit `+0xc` value
(`mla r0, r0, r2, r3` at file `0x164d8`), i.e. the transport’s `+0xc` field is used as an
index into the same namespace. The registry index of `"ampfs"` is therefore the expected
handle value (5); the peer’s actual reply is a runtime fact. The registry is a
shared name/index namespace, not evidence that a Linux-side `"ampfs"` service is
running: `ampfsd` is absent from the shipping fast path (T-125 §5), and the local
descriptors are populated by `ampIpcInit` regardless of whether a Linux-side handler is
active.

### 5.2 The local registry is consulted only by the reverse-direction server

`procInquiry` at file `0x1746c` (kthread name `"inquiry"`, literal `0x902b76ed` at pool
`0x175a4`; thread entry `0x9001f46d` at pool `0x175a0`) walks the 0x20-byte entries with
`strcmp` (file `0x1165ea`) and returns an index. It is the handler for **incoming** name
inquiry messages received through the RX blocks. The init creates it as the second
kthread (`0x17542`–`0x1755c`).

### 5.3 The outgoing `0x8200` inquiry does not use the local registry

`ampIpcInquiryReq` at file `0x175ac`:

```
0x175d0  memset(sp, 0, 0x70)
0x175da  strlen(name)
0x175e4  memcpy(sp, name, len)
0x175ee  mov.w r3,#0x3e8            ; 1000 (timeout unit PROVISIONAL)
0x175f2  BL 0x16fb8                 ; control send
0x175f8  ldr r0,[sp,#0x70]          ; returned handle
```

`0x16fb8` sets channel id `0xFFFF` (`movw r2,#0xffff` at file `0x1701a`;
`strh r2,[r0,#-0x1c]` at `0x17022`), copies 0x70 bytes of name request, and calls the
MMIO TX routine at `0x166f4` (`BL 0x1704e`). There is **no** call to `procInquiry`
(`0x1746c`), no `strcmp`, and no local table walk. The script asserts that neither the
`0x8200` nor the `0x8201` handler calls `0x1746c` or the kernel ampfs helper.

On the stock client side, `ampmount` passes the literal `0x136B2` (`"ampfs"`) to
`ipcInquiryReq` at VA `0x11F04` (T-125 §3); the returned handle is the one later used
in `ipcMsgSend(handle,10,...)`. The kernel bytes above are the receiving half of that
call.

The `0x8200` ioctl handler itself (file `0x17a1c`) reads a user `word0` as a **pointer to
a 0x20-byte name buffer** (`copy_from_user(sp+0x78, word0, 0x20)` at `0x17a64`), calls
`ampIpcInquiryReq(sp+0x78)` at `0x17a7e`, and writes the returned handle to `arg+4`
(`put_user`-shaped call at `0x17a8a`).

### 5.4 The competing local-only interpretation is excluded

The local-only reading required `"ampfs"` to resolve through Linux-side `ipcResRecv`
registrants (e.g. `ampfsd`). That is not what the bytes do:

1. The outgoing inquiry path (`0x17a1c → 0x175ac → 0x16fb8 → 0x166f4`) sends the name to
   the peer; it never looks up the local registry.
2. The local registry lookup (`procInquiry` / `strcmp`) is in the reverse-direction
   `"inquiry"` kthread, which is fed by RX hardware messages.
3. The `0x8201` path uses the handle returned by that remote inquiry.
4. The only Linux registrant of `ampfs` (`ampfsd`) is not started on the shipping fast
   path (T-125 §5), but even if it were, the outgoing inquiry would not consult it.

**Scoped negative:** the scan for calls to `0x1746c` covers the `0x8200`/`0x8201` handler
bodies and their direct BL targets. It does not exclude a computed/indirect call elsewhere
in the kernel, or a modified driver; the specific outgoing handlers do not call it.

### 5.5 Kernel-side ampfs client corroborates the remote path

File `0x181b0` is a small helper:

```
0x181b0  push {r4,lr}
0x181b2  ldr  r4,=0x9033dbc0        ; cached handle
0x181b4  ldr  r3,[r4]
0x181b6  adds r3,#1
0x181b8  bne  return 0              ; already resolved
0x181ba  ldr  r0,=0x902b77d2        ; "ampfs"
0x181bc  BL   0x175ac               ; ampIpcInquiryReq("ampfs")
0x181c0  adds r3,r0,#1
0x181c2  str  r0,[r4]
...
```

Two kernel callers use it and then call `ampIpcMsgSend`:

- `0x18220` builds request word0 = `0xb` (op 11, read), calls the helper (`0x18236`), then
  `ampIpcMsgSend` (`0x1824e`).
- `0x18322` builds request word0 = `0xc` (op 12, write), calls the helper (`0x18364`),
  then `ampIpcMsgSend` (`0x1837c`).

This is an independent kernel-side AMPFS client (separate from the FUSE `ampmount`); it
resolves `"ampfs"` through the same remote inquiry and uses the same MMIO transport. It
strengthens the conclusion that `"ampfs"` is a peer service, not a userspace-only
convention.

---

## 6. `/dev/ipc_send` creation and permissions

### 6.1 Driver-side creation path — **PASS**

The driver init at file `0x17e24`:

```
0x17e32  ldr  r1,=0x902b791a        ; "ipc-class"
0x17e34  add.w r2,r6,#0x20
0x17e38  BL   0x9013c30c            ; class_create shape (owner, "ipc-class", key)
...
0x17e4c  ldr  r4,=0x902b7890        ; "ipc_send"
0x17e4e  movs r0,#0x64              ; major 100
0x17e54  mov.w r2,#0x100            ; count
0x17e5c  BL   0x9008c3b8            ; __register_chrdev(100,0,0x100,"ipc_send",fops)
...
0x17e6e  str  r4,[sp]               ; fmt "ipc_send"
0x17e74  mov.w r2,#0x6400000        ; MKDEV(100,0)
0x17e7a  BL   0x9013a5e2            ; device_create(class, NULL, devt, NULL, "ipc_send")
```

The node is therefore created through the Linux device model under class `ipc-class`, as
major 100 minor 0, named `ipc_send`. `device_create()` has no mode argument and the driver
does not install a `devnode` callback in the recovered init path; the Image contains no
`devnode` symbol string. The kernel contains the devtmpfs implementation and mount strings
(`devtmpfs: mounted`, `kdevtmpfs`, `devtmpfs: error mounting`), so devtmpfs is the
kernel-default creator of the node; a userspace mdev/udev helper may also act on the
uevent, but the driver itself does not set a mode.

### 6.2 Permissions — **PASS (driver has no mode); 0600 runtime PROVISIONAL**

Because the driver supplies no mode and no devnode callback, `/dev/ipc_send` inherits the
kernel devtmpfs default, **0600 root:root**. This is a kernel-policy inference, not a
driver constant: a userspace mdev/udev rule in the rootfs could override it, and the
rootfs policy is outside the approved zImage input. T-125 notes that the SquashFS `/dev`
contains only `console` and `null`, consistent with nodes being created at boot by
devtmpfs/mdev rather than shipped in the image.

**Practical consequence.** `ampmount` is started as root by `/etc/preinit` (T-125 §4), so
0600 root:root is sufficient for the stock AMPFS client; a non-root local process would
need a policy override to open `/dev/ipc_send`.

---

## 7. Chain-link verdicts (T-125 §6)

| Link | T-125 grade | T-130 verdict | Basis |
|---|---|---|---|
| **L6** `/dev/ipc_send` → the `ampfs` endpoint | UNKNOWN | **PASS (remote transport)** | `0x8201 → ampIpcMsgSend → queue → worker → MMIO 0xF1002000 + SGI14`; `0x8200 inquiry → ampIpcInquiryReq → control send → same TX`. No local registrant lookup on either path. |
| **L7** endpoint is the ThreadX/iCatOs AMPFS server | PROVISIONAL | **PASS (remote core) / PROVISIONAL (ThreadX handler identity)** | The transport targets CPU0 by SGI; T-018 places Linux on CPU1 and ThreadX on CPU0. The peer’s internal handler is ThreadX-side and STOP-gated. |
| L5 request → peer | DIRECT | unchanged | T-125 §6 |
| L8 server performs the write | UNKNOWN | unchanged | T-056 STOP |
| L9 persistence / L10 execution | UNKNOWN | unchanged | T-056 STOP |

**Net:** the decisive fork is resolved on the remote side. The AMPFS ingress lead is not
a Linux-internal file proxy; the `0x8201` request leaves the Linux core. The next missing
edge is the ThreadX-side argument parser/op-12 handler, which is separately chartered and
STOP-gated — this task does not cross that line.

---

## 8. Alternative explanations, negative controls, blind spots

**Alternative 1: hardware loopback / same-core service.** The TX block `0xF1002000` could
in principle be looped back to `0xF1000000` by the SoC, making the “peer” the same Linux
core. *Why it is not adopted:* the TX path raises an SGI to **CPU0**; the Linux kernel is
on CPU1 (T-018), and the RX handlers are separate SGI 12/13 handlers on different MMIO
blocks. A same-core loopback would not need an inter-processor SGI or a second core’s
execution context. *Residual:* a hardware loopback that also targets CPU0 is not
electrically excluded by Linux bytes alone, but it would still deliver the message to the
CPU0/ThreadX context, not to a Linux-local registrant.

**Alternative 2: a local registrant reached through the queue.** The local registry
contains `"ampfs"`, and `procInquiry` can resolve it. *Why it is excluded for `ampmount`:*
the outgoing `0x8200` handler does not call `procInquiry`; it sends the name through the
control channel. The local registry is used by the reverse-direction `"inquiry"` kthread
for messages arriving from the peer. A local `ampfsd` registration would be relevant to
the reverse direction, not to `ampmount`’s outgoing handle.

**Negative controls.**
1. *No local callback on the `0x8201` path.* The handler’s direct BL targets are
   `get_user` (`0x90118384`), `copy_from_user` (`0x90116f9c`), `ampIpcMsgSend`
   (`0x9001eeb8`) and `copy_to_user` (`0x90117440`). There is no `procInquiry`, no
   `strcmp`, and no handler-table call.
2. *Fixed length.* The `0x70` constants appear at the request copy, reply copy, internal
   request copy and TX payload copy; no user length is loaded.
3. *Compression identity.* Only gzip is present; the decompressed stream reaches EOF with
   zImage padding.
4. *Transport direction.* The RX handlers are bound to `0xF1000000`/`0xF1001000`; the TX
   routines write `0xF1002000`/`0xF1003000`. No Linux code reads the TX blocks.

**Blind spots.**
- The provisional base `0x90008000` is inferred from pointer consistency, not a symbol
  table; every claim is also stated as a file offset.
- The enqueue→worker list-field identity is INDIRECT/PROVISIONAL; the worker→TX edge and
  the direct inquiry→TX edge are demonstrated.
- The peer’s internal ThreadX handler, the op-10/12 argument parsing and the server’s
  completion are ThreadX-side (T-056 STOP) and remain UNKNOWN.
- The exact runtime device-node mode is a devtmpfs/kernel policy inference; a rootfs
  mdev/udev override is outside the zImage.
- Computed/indirect calls elsewhere in the kernel are not exhaustively excluded; the
  scoped negative is limited to the recovered `0x8200`/`0x8201` handler bodies.

---

## 9. Single best next experiment

**ThreadX-side, STOP-gated (not authorized by this task):** decode the ThreadX peer’s
control-channel (`0xFFFF`) name-inquiry handler and its op-10/12 AMPFS handler, and verify
that the 31-name registry index `5` is accepted as the `"ampfs"` handle. This is the
smallest experiment that would convert L7’s PROVISIONAL ThreadX identity into a confirmed
finding. It requires the T-056 STOP decision to be revisited by the lead and the owner;
this report does not propose to do it here.

**Linux-side, if more evidence is wanted first (lower value):** confirm the exact
runtime handle value by reading the peer reply in a controlled trace; this requires device
interaction and is therefore also gated.

---

## 10. Artifacts

- `scripts/disassembly/t130_zimage_common.py` — fail-closed zImage hash/header/gzip/Image
  verification and independent Thumb BL/TBH/LDR-literal decoders.
- `scripts/disassembly/t130_ipc_routing.py` — 145 assertions, exit 0 on PASS; covers C1–C6.
- No firmware bytes, decompressed Image, or temporary files are committed.
- `firmware/original/` and `firmware/extracted/` were opened read-only and not modified.
- No Linear/Notion writes; no canonical finding promotion (the lead does that after
  independent validation).

**Reproduction:**

```sh
python3 scripts/disassembly/t130_ipc_routing.py
# T-130 ipc routing: 145 PASS, 0 FAIL
```
