# T-125 — Linux AMPFS/DualosIPC file-operation ingress boundary

**Task:** T-125 (investigator; one of two, validator T-124 and investigator T-126 are
disjoint). Notion:
<https://app.notion.com/p/4197cf2cb513818287dfc25503f549dc>.

**Question.** From the Linux rootfs alone, can `libdualosipc` / `systemipcd` /
`ampmount` / the AMPFS FUSE client convey privileged file writes or executable
bytes to ThreadX, and is that a cleaner **host-ingress** lead than the exhausted
USB/SD chains?

**Status (reconciled 2026-11-15): independently validated with narrowing by T-128**,
commit `152c3663b89fcde19e5fe44f61ebf9225beee1a9` (288/288 independent checks;
T-125's 398/398 also reproduced). The lead owns canonical grades. **No ThreadX
APP/UPD disassembly was performed** (T-056 STOP stands), so every ThreadX-side step
is marked UNKNOWN, not guessed. No new firmware extraction: only the approved
SquashFS slice was unpacked, to the assigned temp directory. No binary was executed.

**Result in one paragraph (T-128 narrowed).** AMPFS is a **local,
kernel-driver-mediated IPC file-operation protocol**, not a direct network
protocol. The Linux side is a FUSE *client* (`ampmount`) that mounts server-named
volumes by letter and translates ordinary VFS reads/writes into 0x70-byte request
messages sent through `/dev/ipc_send` `ioctl(0x8201)`, with payload in a
driver-allocated shared buffer. Its operation set and per-operation argument
layout are recovered exactly, including write (`op 12`,
`{fh, off_lo, off_hi, size, driver_buffer_word}`). The **Linux-side write request
is DIRECT**, with shared-buffer/ioctl **DATA FLOW**; the ThreadX endpoint is
**PROVISIONAL**, and the driver copy length and server completion are UNKNOWN.
The only Linux registrant of `ampfs` is `ampfsd`, which is statically absent from
the shipping fast path and parses open/read/write with different word positions.
No host binary directly imports the AMPFS transport symbols in the scoped census,
so **no direct host-protocol edge is demonstrated**. `AbilityWiFi` and `algd`
nevertheless `DT_NEEDED` `libipc_core.so`, and an indirect host→Linux-service→FUSE
write is **NOT ESTABLISHED**, not disproved. Net: this is a Linux-process→peer
file-write-request lead, not a demonstrated host-ingress or execution route.

---

## 0. Reproduction

```sh
python3 scripts/disassembly/t125_provenance.py            # 18 file hashes + slice hash
python3 scripts/disassembly/t125_provenance.py --re-extract /tmp/t125-re   # byte-identical
python3 scripts/disassembly/t125_ampfs.py                 # 398 PASS, 0 FAIL
```

Unpack (approved input only):

```sh
unsquashfs -n -d /private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/linux-ampfs-t125/rootfs \
  firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin
```

Tools: `unsquashfs 4.7.5`; Apple LLVM `objdump` 21.0.0 (`elf32-littlearm`
disassembly used for reading, but **no assertion depends on it**); Python 3
stdlib + Capstone 5.0.7 (exploration only). All 398 assertions in
`t125_ampfs.py` decode instruction fields with the small independent decoder in
`scripts/disassembly/t125_elflib.py` (`movw/movt`, LDR-literal with U-bit,
`B`/`BL` with `pc+8+sext(imm24<<2)`, `MOV` imm8-rotate, STR/BL masks), not with
Capstone. REA was **not** used: the components are small and fully decoded from
raw words, so no REA evidence ID is relied on.

---

## 1. Provenance — **PASS**

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT` |
| SquashFS slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin`, original `[0x86C3D20,0x8FD2820)`, 9,497,344 B |
| Slice SHA-256 | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` (**recomputed**, matches task) |
| Fresh re-extraction | byte-identical for all 18 analysed files (`--re-extract` check) |

| Path in rootfs | Size | SHA-256 | ELF |
|---|---:|---|---|
| `usr/sbin/ampmount` | 18,436 | `6897708b30619c400cac5b97a90d8f2d4c5d5a3d720128e6e858b92829d354d1` | ET_EXEC ARM EABI5, entry `0x10D44`, `.text [0x10BF0,0x12EA4)` |
| `usr/sbin/ampfsd` | 26,292 | `b8e661bcaf79a8caadbc49435e2a65a40147946513c987dafa670af749e92478` | ET_EXEC ARM EABI5, entry `0x116BC`, `.text [0x11044,0x14AA0)` |
| `lib/libipc_core.so` | 9,204 | `f8310ebff0285a8794e68d6be0984ffe65dae1afdf72e31eef4f47cd59b9fef5` | ET_DYN ARM EABI5 |
| `usr/lib/libdualosipc.so.1.0.0` | 34,620 | `27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa` | ET_DYN (T-075 value, unchanged) |
| `usr/bin/systemipcd` | 8,220 | `87881f377a349c0a7b2ab41b3566b0dc052d7ffdb067d1ad02c66f7a1d728a82` | ET_EXEC (T-075 value, unchanged) |
| `usr/lib/liblnxipc.so.1.0.0` | 7,564 | `97632d5c857e49705c332b241b2b0a4dc7da030d30c5407fa7d246f1378e81ff` | ET_DYN (not used by AMPFS) |
| `usr/lib/libfuse.so.2.9.7` | 152,524 | `c28314444da9125fdb81327ff42eb1d61239ceccfc8c0f4fbe7ad14cf67e9a25` | ET_DYN |
| `etc/preinit` | 2,862 | `84282d864a4605335105eccbee404f7bc32f02f1ab4f00264ad6d4473de00924` | — |
| `etc/config/ampmount` | 491 | `635f9f6300aae5428433a2dbf68df02398bf59b2572c57a866b55f1e5392db9e` | — |
| `etc/config/ampfsd` | 194 | `4603bb803b373b3795adad0903cca3dced1113e7fd03ccad44c681d3b0792ee6` | — |
| `etc/init.d/ampmount` = `usr/sbin/mountdisk` | 1,387 | `9289496764b16402024d07384f07222d3493daf6e707fba142c181cae11220a6` | — (same bytes) |
| `etc/init.d/ampfsd` | 1,009 | `410578c165526cb4079088507fa669ed827bc55148e11bd1960e8b9aa6aaf254` | — |
| `usr/scripts/udiskformat.sh` | 1,361 | `3f32821b4db94763c7d84c8c90e3c90da47279fdd4b87a17fc2bcd7461a74b54` | — |
| `usr/scripts/udiskrm.sh` | 68 | `e428216a1ef502f2b60eac4b0b2c3c2d6e8016acc49829e6976efc29f7d49b86` | — |
| `usr/scripts/udiskremount.sh` | 1,337 | `d786eae312d54b1d33fea5cdcbc58cc39d2c343c18dac42625d6b87644e1e1bd` | — |
| `usr/scripts/ampfsdstate2host.sh` | 85 | `03315a655fc88c76a4b485c5e08b26be208bd9a3a69376b43e7c0aedfc70a9da` | — |

Address model: `ampmount`/`ampfsd` are ET_EXEC with the first `PT_LOAD` at
vaddr `0x10000`, file offset 0 → **file offset = VA − 0x10000** for all code
cited here. `libipc_core.so` is ET_DYN, image-local VAs (`VA = file offset` in
`.text`). End-exclusive ranges throughout.

Key routine file offsets (subtract `0x10000` from the VA):

| `ampmount` | file off | `ampfsd` | file off |
|---|---:|---|---:|
| `ampFscFuncReq` `0x10E60` | `0x0E60` | `ampFsdMain` `0x11044` | `0x1044` |
| `ampFscOpen` `0x110EC` | `0x10EC` | `ampFsdPathFormat` `0x119D8` | `0x19D8` |
| `ampFscVerMatch` `0x11F20` | `0x1F20` | `ampFsdFormat` `0x11CA8` | `0x1CA8` |
| `ampFscGetAttr` `0x11B9C` | `0x1B9C` | `ampFsdShellCmd` `0x11B84` | `0x1B84` |
| `ampFscReaddir` `0x120F0` | `0x20F0` | `ampFsdDiskWrite` `0x12410` | `0x2410` |
| `ampFscRelease` `0x123E8` | `0x23E8` | `ampFsdUnlink` `0x12E9C` | `0x2E9C` |
| `ampFscFlush` `0x12488` | `0x2488` | `ampFsdWrite` `0x13104` | `0x3104` |
| `ampFscRead` `0x12638` | `0x2638` | `ampFsdRead` `0x131E0` | `0x31E0` |
| `ampFscDevicesGet` `0x127A8` | `0x27A8` | `ampFsdOpen` `0x13314` | `0x3314` |
| `ampFscParseDeviceId` `0x1287C` | `0x287C` | `ampFsdRename` `0x12C3C` | `0x2C3C` |
| `ampFscTruncate` `0x11290` | `0x1290` | dispatch table `0x14D40` | `0x4D40` |
| `ampFscRename` `0x11430` | `0x1430` | version helper `0x147CC` | `0x47CC` |
| `ampFscWrite` `0x12CF4` | `0x2CF4` | op-name resolver `0x14A84` | `0x4A84` |
| `op_common` `0x115A8` | `0x15A8` | `ampFsdOpName` table `0x15B8C` | `0x5B8C` |

---

## 2. Transport actually used by AMPFS — `libipc_core`, not `libdualosipc`

Both AMPFS binaries import `libipc_core.so` only; **neither imports
`libdualosipc`** (`t125_elflib` dynsym scan; `t125_ampfs.py`). The two transports
are distinct:

| Primitive | Device | ioctl | Notes |
|---|---|---|---|
| `ipcInquiryReq(name)` | `/dev/ipc_send` | `0x8200` | returns a channel handle for a *name* |
| `ipcMsgSend(handle,id,req,reply,x)` | `/dev/ipc_send` | `0x8201` | synchronous request+reply in one ioctl |
| `ipcNotify(handle,buf,...)` | `/dev/ipc_send` | (send path) | one-way, no reply |
| `ipcResRecv(name,&chnl,&buf)` | `/dev/ipc_recv` | `0x8205` | server registration/receive |
| `ipcResSend(chnl,buf)` | `/dev/ipc_recv` family | — | reply |
| `ipcIcatmemMap()` | `/dev/icatmem` | `0x8207` | `mmap(0x40000000, size, RW, SHARED, fd, 0)` |
| `ipcAlloc(&desc,size)` | `/dev/kmem` | `0x8208` | allocates a shared buffer, rounds size up to 4 KiB |

Evidence (`libipc_core.so`): `ipcInquiryReq` `0xF80` (`mov r1,#2` open, `mov r1,#0x8200` at
`0xFC4`); `ipcMsgSend` `0x102C` (`movw r1,#0x8201` at `0x1080`, 5-word arg block
stored at `0x1034`/`0x1048` = `{handle, msg_id, req*, reply*, word5}`);
`ipcResRecv` `0x1308` (`/dev/ipc_recv`, `movw r1,#0x8205` at `0x135C`);
`ipcIcatmemMap` `0x14A0` (`movw r1,#0x8207`, `mov r0,#0x40000000` at `0x152C`);
`ipcAlloc` `0x1580` (`/dev/kmem`, `movw r1,#0x8208` at `0x15E4`, `mmap` of the
returned range at `0x1650`).

**`ipcMsgSend` carries no explicit length.** The five-word argument block is
`{handle, msg_id, req_ptr, reply_ptr, word5}`; the number of bytes copied in
each direction is chosen by the kernel driver (in `zImage`, out of scope).
*Client-side preparation*, however, is unambiguous: every request site
`memset`s a **0x70-byte** stack area to zero and places the reply buffer exactly
**0x70 bytes** above the request
(`open`: memset `[sp+0x18,sp+0x88)`, req `sp+0x18`, reply `sp+0x88`;
`read`: `sp+0x10` / `sp+0x80`; `write`: `sp+0x20` / `sp+0x90`). The 0x70-byte
message size and the `0x40000000` window are therefore **structural facts on the
Linux side**; the driver's actual copy length is **UNKNOWN**.

`ipcAlloc` returns `{handle(+0), ?(+4), local_va(+8), size_or_ok(+0xC)}`
(`0x1630..0x165C`); the *address* `ampmount` passes to the server is that
driver-issued handle — **the stock client never chooses a physical destination
address**, only the size and contents. (A modified client could of course
fabricate the word; whether the server validates it is **UNKNOWN**.) This is a
real limit on any "write-anywhere" reading of the stock path.

**0x70 coincidence, not a claim:** T-075 §5 records that the ThreadX DualosIPC
receive path copies a fixed `0x70` bytes (`memcpy(obj+0x120,mailbox+0xF20,0x70)`,
`0x40022E60`). The AMPFS message unit is also 0x70. The two transports are
different (`ioctl` vs shared-memory doorbell), so this is **DETECTED only** and
must not be used to merge the channels.

---

## 3. AMPFS client (`ampmount`) — operation inventory — **PASS (static)**

`ampmount` is a libfuse 2.9 client. `fuse_main_real(argc,argv,&ops,184,NULL)` at
`0x10D00`; `fuse_operations` at `0x241B0`. Registered handlers (offset → VA):

| FUSE op | VA | AMPFS op | request words prepared by the client |
|---|---:|---:|---|
| `getattr` | `0x11B9C` | **1** | `{1, path_handle}` |
| `utimens` | `0x10FE0` | **2** | `{2, 4, path_handle}` (w1 is a constant `4`; no timestamps are transmitted) |
| `mkdir` | `0x11734` | **3** | `{3, path_handle}` (trampoline) |
| `readdir` | `0x120F0` | **5** | `{5, path_handle}` |
| `rmdir` | `0x1171C` | **9** | `{9, path_handle}` (trampoline) |
| `open` | `0x110EC` | **10** | `{10, flags, path_handle}` |
| `read` | `0x12638` | **11** | `{11, fh, off_lo, off_hi, size}` |
| `write` | `0x12CF4` | **12** | `{12, fh, off_lo, off_hi, size, buf_addr}` |
| `unlink` | `0x11728` | **14** | `{14, path_handle}` (trampoline) |
| `release` | `0x123E8` | **15** | `{15, fh}` |
| `rename` | `0x11430` | **16** | `{16, base_handle, base_handle+len(old)+1}` |
| `flush` | `0x12488` | **17** | `{17, fh}` |
| `truncate` | `0x11290` | **18** | `{18, size_lo, size_hi, path_handle}` |
| `mknod` | `0x11994` | **10** | `{10, 0xC2, path_handle}` then `{15, fh}` — create via `open(O_CREAT\|O_EXCL\|O_RDWR)` |
| `chmod`/`chown` | `0x11970`/`0x1194C` | — | return 0 locally, **no request** |
| `readlink`,`getdir`,`symlink`,`link`,`utime`,`statfs`,`fsync`,`setxattr`…`removexattr`,`opendir`,`releasedir`,`fsyncdir`,`init`,`destroy`,`access`,`create`,`ftruncate`,`fgetattr`,`lock`,`bmap`,`ioctl`,`poll`,`write_buf`,`read_buf` | unset | — | **not implemented** (`lseek`/`tell` are not FUSE callbacks in 2.9; positioning is carried per request) |

Internal (non-FUSE) users of the same protocol: `ampFscDevicesGet` issues
**op 21 (diskinfo)** (`0x127C4` `mov r3,#21`), `ampFscVerMatch` issues **op 40
(version)** (`0x11F20` `mov r3,#40`), `ampFscFreeIbuf` issues **op 38** as a
`ipcNotify` with a NULL reply (`0x12070` `mov r1,#38`; `0x120A4` `mov r1,#0`
for the reply pointer). T-128 additionally confirmed the main debug timing probe
issuing **op 39** (`0x10C64`), which was omitted from this prose list in the
original report; the server treats op 39 as reply-only.

**Envelope.** `ampFscFuncReq(req, reply)` (`0x10E60`):

```
word0 = op | (volume_id << 16)          ; 0x10E6C/0x10E74/0x10E80/0x10E84
ipcMsgSend(handle=[glob+0x28], 10, req, reply, 0)   ; 0x10EF4/0x10EF8/0x10F00
if (reply == NULL) ipcNotify(handle=[glob+0x28], req, 0)  ; 0x10F10/0x10F1C
```

- `msg_id` is **10 for every `ipcMsgSend` call in both AMPFS binaries**; the reply-NULL `ipcNotify` path carries no msg id.
- `volume_id` is a 16-bit field taken from `glob+0x20`, set only by
  `ampFscParseDeviceId` (§4).
- `handle` comes from `ipcInquiryReq("ampfs")` (`0x11F04` literal `0x136B2`,
  `0x11F08` call, stored at `+0x28`).
- Reply consumption is per-op: `reply[1]` = file handle (`open` `0x111F4`),
  byte count (`read` `0x126EC`, `write` `0x12E0C`), or error flag
  (`op_common` `0x116B0`, `release` `0x12448`, `flush` `0x124E8`);
  `reply[0]` is not consulted by the client (both roles echo the opcode there,
  §5); `read` additionally takes `reply[2]` as a buffer address and converts
  `addr-0x40000000` plus the iCatMem map base (`0x12720/0x12730/0x12738`) before
  `memcpy` into the caller's FUSE buffer; `readdir` requires `reply[2]==1` and
  takes `reply[3]` as the listing address (`0x12248..0x12298`).

Version gate: `ampFscVerMatch` sends op 40 and requires `reply[1] > 0x00010103`
(the comparison literal is `0x1202C = 0x010103`, branch `bhi` at `0x11F60`);
otherwise it prints *"the AMPFS server version(%d.%d.%d) is too old, please
update FW."* and aborts the mount.

**Scoped negative (op namespace).** A scan of every `mov rX,#imm` immediately
stored into a request slot in `ampmount`'s `.text` yields the immediates
`{0,1,2,4,5,10,11,12,15,16,17,18,21,38,39,40}` — i.e. the client **never issues
op 22 (mount), 23 (umount), 24 (diskread), 25 (diskwrite), 26 (format) or 27
(del)**, although those opcodes exist in the shared name table. The raw-disk and
format operations are therefore **not reachable through the Linux mount**.
Blind spot: a computed opcode (never observed) or a different instruction mode
would evade this scan.

---

## 4. Disk letters and the `volume_id` field — Linux facts vs ThreadX identity

`ampFscParseDeviceId` (`0x1287C`) reads the **single character** stored by the
FUSE option `disk=%c`:

- option table (`0x24268`): `{"ampfs_debug",+0x2C}`, `{"stat",+0x24}`,
  `{"direct_rw",+0x10}`, `{"disk=%c",+0x1C}`;
- letter read at `0x12890`, `- 'A'` at `0x12898`, range check `<= 25` at
  `0x1289C`; outside `A–Z` → *"invalid disk(%c)!"*;
- `'D'` skips the "is the device currently reported by the server?" check
  (`0x128E4` `cmp r4,#68`), every other letter must appear in the `diskinfo`
  reply (`ampFscDevicesGet`, op 21), else *"the disk(%c) hasn't been mounted."*;
- the letter is then looked up in a **26 × 8-byte table at `0x12F9C`** whose
  first byte is the letter and whose `+4` word is the ordinal
  (`0x1294C..0x12960`, `ldrb`/`ldr [+0xEC]`), and the ordinal is stored to
  `glob+0x20` — i.e. it becomes `volume_id` in `word0`.

The table is exactly `A→1, B→2, C→3, D→4, …, Z→26` (all 26 entries asserted).
`ampmount` therefore **never decides which medium a letter names**: it forwards
`letter−'A'+1` and lets the peer resolve it. Letter→medium identity is
**server-side and UNKNOWN** from Linux bytes.

Shipping mounts (static):

| Source | Letter | Mount point | Note |
|---|---|---|---|
| `etc/preinit` | **C** | `/media/diskc` | `ampmount -o direct_rw -o disk=C`, as root, before `exit 0` |
| `etc/preinit` | **B** | `/media/diskb` | same |
| `etc/preinit` | **H** | `/media/diskh` | same |
| `etc/preinit` (commented) | D | `/media/ampsd` | disabled |
| `etc/config/ampmount` | A | `/tmp/diska` | `enabled 1`, but no boot-time mount |
| `etc/config/ampmount` | B, D, H | `/tmp/diskb`,`/tmp/diskd`,`/tmp/diskh` | superseded by the preinit `/media` mounts |
| `etc/config/ampmount` | C | `/tmp/diskc` | `enabled 0` in UCI, mounted anyway by preinit |
| `etc/init.d/ampmount` (= `mountdisk`) | any UCI entry | per config | **not** wired into `rc.d` (no `S30ampmount`) |

**Comparison only (no new APP claims).** Findings #29/#30/#35 establish a
*ThreadX-side* name→id namespace in which `A:`→0 and `B:`→7 (`vfsDevIdGetByName`,
`0x40011478`, table `0x40D6418C`) and both alias the id-1 disk record, with a
shared logical storage controller. The AMPFS namespace recovered here is
**different**: `B`→**2** in `word0`'s high half, and it is a server-defined
ordinal, not a VFS id. The two namespaces must not be equated; whether AMPFS
`B`(2) resolves to ThreadX `B:`(7) or to the same medium as `A:`(0) is
**UNKNOWN** and is a ThreadX-side question (T-056 STOP).

---

## 5. AMPFS server reference implementation (`ampfsd`) — and why it is not the peer

`ampfsd` is the vendor's *server* for the same opcode namespace: it registers
the name `ampfs` (`ipcResRecv("ampfs",…)` at `0x110E0..0x110EC`, string
`0x15815`), dispatches `opcode = u16 req[0]` (`0x11100`), bounds it at 41
(`0x11104`), and indexes a 42-entry function table at **`0x14D40`**
(`r6 = [0x14AB0 + 4*op + 0x290]`, `0x11110..0x11114`) whose entries are the
`ampFsd*` handlers. Opcode→handler is **identical to the client's name table**
for 0–19, 21–27, 38, 41 (0 `getcwd` … 10 `open`, 11 `read`, 12 `write`,
13 `lseek`, … 25 `diskwrite`, 26 `format`, 27 `del`, 38 `freeIbuf`, 41 `sync`),
with two extras: op **20 = `ampFsdFcntl`** (`0x128A4`) and op **22/23 =
mount/umount** (`0x1448C`/`0x146B4`).

**Reply convention (both roles): `reply[0]` echoes the opcode.** Every handler
writes the op back into the first word of its reply buffer before
`ampFsdFuncRet` sends it — e.g. op 12 at `0x13148`, op 4 at `0x13E04`, op 3 at
`0x13FF0`, op 22 at `0x1453C`, op 27 at `0x12390`, op 38 at `0x121BC`, op 24/25
at `0x1268C`/`0x12508`. These immediate stores are **replies, not outbound
requests** (a first pass that read them as outbound ops was wrong and is
recorded here to prevent the same misreading).

The only demonstrated *outbound requests* from `ampfsd` are the version query
**op 40** (`0x11570`) and an **op 35** whose purpose is not established
(`0x115D4`), both sent through the helper at `0x147CC` — which itself uses
`ipcMsgSend(handle=[glob+0x450], 10, req=sp+0x78, reply=sp+0x08, 1000)`
(`0x147D8..0x147FC`; the fifth argument is `1000` here versus `0` in
`ampmount`, role **UNKNOWN**). Opcode 39 is handled
as reply-only (`0x11160..0x11170`). So the channel is request/response in both
directions in principle, but only two opcodes are demonstrated in the
server→peer direction, and nothing suggests ThreadX issues file ops to Linux on
this build.

**The per-operation argument order differs from the client's.** This is the
single most important finding for the boundary:

| op | `ampmount` (client) prepares | `ampfsd` (server) reads | verdict |
|---|---|---|---|
| 10 `open` | `{10, flags, path_handle}` (`0x111B4`, `0x111BC`) | `w1 = shared-buffer handle (PA) to the path string`, `w2 = flags` (`0x1334C`, `0x1337C`) | **swapped** |
| 11 `read` | `{11, fh, off_lo, off_hi, size}` (`0x126B4`,`0x126B0`,`0x12698`) | `w1 = fd`, `w2 = size`, data → fixed `glob+0x460` (`0x13208`,`0x13204`) | **no offset, no caller buffer** |
| 12 `write` | `{12, fh, off_lo, off_hi, size, buf_addr}` (`0x12DA4`,`0x12D9C`,`0x12D8C`,`0x12DAC`) | `w1 = fd`, `w2 = size`, `w3 = addr` (`0x13130`,`0x1313C`,`0x13128`) | **different** |
| 16 `rename` | `{16, h1, h2}` | `w1`, `w2` are handles to the two path strings (`0x12C88`) | matches |

So: the **opcode namespace is stable across independent implementations**, but
the **argument struct is build-specific**. Consequences:

1. The client's layout (§3) is a *fact about the Linux side* and is what any
   peer must parse; it is **not** corroborated by `ampfsd`.
2. The ThreadX server's actual parsing of `{fh, off, size, addr}` is
   **UNKNOWN** and cannot be inferred from `ampfsd`. Resolving it requires
   ThreadX bytes, which T-056 forbids.
3. `ampfsd`'s version gate demands an exactly-equal peer version `0x010104`
   (`0x116A0`), while `ampmount` requires `> 0x010103`; the two are *compatible*
   numerically, which makes the argument-order divergence a **genuine
   build/role divergence**, not a version mismatch.

Server-side semantics are nonetheless informative as the vendor's *intended*
design (all cited, none assumed for ThreadX):

- `ampFsdWrite` `0x13104`: `write(fd, base + (w3 - 0x40000000), w2)` — plain
  descriptor write, no path, no bounds check (`0x13128..0x13140`).
- `ampFsdOpen` `0x13314`: path is rebuilt as **`root_dir + peer_path`**
  (`ampFsdPathFormat`, entry `0x119D8`: `memcpy(root, glob+0x38)`,
  `0x11A38..0x11A48`; backslash→slash in `ampFsdBackslashToSlash`, `0x1184C`).
  The formatter only collapses duplicate `/` (`0x11B10`); there is **no `..`
  filtering** in the recovered code — a *latent* path-traversal weakness of the
  Linux server (DETECTED, not demonstrated).
- `ampFsdUnlink` `0x12E9C` with the `unlink2rm` flag (`glob+0x18`, `0x12F34`)
  runs `sprintf("%s %s", "/usr/scripts/udiskrm.sh", path)` (`0x12F40`) through
  `ampFsdShellCmd` (`0x11B84` → `popen(cmd,"r")` at `0x11BAC`); the script does
  `/bin/rm -r $1` **unquoted**, so a peer-supplied filename with shell
  metacharacters would be command injection *as root on Linux*. Latent,
  reverse-direction, and only when `ampfsd` runs.
- `ampFsdFormat` `0x11CA8` (op 26) builds
  `sprintf(buf, "%s %s", "/usr/scripts/udiskformat.sh", req+4)` — the second
  `%s` reads the request's bytes at offset 4 as an **inline string** and
  concatenates it into a shell command *unquoted* (`0x11CD4..0x11CF4`). Another
  latent reverse-direction injection hazard, with the same caveat (server only,
  and not started in the shipping path).
- `ampFsdDiskWrite` `0x12410` (op 25) is a **raw block-device** write with an
  offset (`ldrd [req+0xc]` = 64-bit offset) and a size check against the device
  geometry (`0x12488..0x124B0`), then `lseek`+`write` on the opened `/dev/sdX`
  descriptor.

**But `ampfsd` is not started in the shipping configuration** (PROVISIONAL —
depends on the boot model, `linux-rootfs.md` §4): `etc/preinit` unconditionally
takes the `icatchtek_optimize_boot=1` fast path and `exit 0`s before
`/sbin/init`, so `rcS` and `S30ampfsd` never run; no other script, hotplug rule
or init fragment starts `ampfsd`; `rc.d` contains **no** ampmount/ampfsd
autostart besides `S30ampfsd`. Its hotplug notification
(`etc/hotplug.d/block/10-udisk` → `kill -s 10 $(pidof ampfsd)`) is therefore
inert on this boot path. Whether the kernel ever starts it by another route is
**UNKNOWN** (not observed).

---

## 6. Chain table — host/WiFi/Linux → AMPFS → ThreadX

| # | Link | Grade | Evidence / why |
|---|---|---|---|
| L1 | external host → WiFi/PTP-IP/HTTP handler in `AbilityWiFi` | **UNKNOWN** | `AbilityWiFi` (1,718,936 B, ARM) contains host-facing strings (`camera.uploadFile`, `Content-Length:`, `HTTP/1.1`, `PTPIP sending to remote OS mutex`, `RTOS PTPIP IPC channel`). Not analysed beyond strings (budget; T-126 scope). |
| L2 | `AbilityWiFi` → `write/open` on `/media/diskb`…`/media/diskh` | **UNKNOWN** | Strings `/media/diskb/`, `/media/diskc/DCIM`, `/media/diskh/%s`, `/media/diskd/%s` exist, but **no** LDR-literal, no `movw/movt` pair and **no pointer-table entry** in any file-backed section references `/media/diskb/` (`t125_provenance`/ad-hoc scan). The reference, if any, is computed. **DETECTED only.** |
| L3 | VFS/FUSE → `ampmount` handler | **DIRECT** | `fuse_operations` at `0x241B0`: `open 0x110EC`, `read 0x12638`, `write 0x12CF4`, `truncate 0x11290`, `rename 0x11430`, `unlink 0x11728`, `mkdir 0x11734`, `rmdir 0x1171C`; mounts created by `etc/preinit` as root. |
| L4 | user bytes → driver-allocated shared buffer | **DIRECT** | `ipcAlloc(size)` (`0x12D5C`) then `memcpy(alloc_va, user_buf, size)` (`0x12DD4`); `buf_addr` placed in w5 (`0x12DAC`). |
| L5 | request → peer | **DIRECT** | `ipcMsgSend(handle,10,req,reply,0)` (`0x10EF4..0x10F00`) → `ioctl(0x8201)` on `/dev/ipc_send` (`libipc_core 0x1080`). |
| L6 | `/dev/ipc_send` → the `ampfs` endpoint | **UNKNOWN** | Name→channel routing lives in the kernel driver (zImage), not analysed here. No length, no destination check visible in user space. |
| L7 | endpoint is the ThreadX/iCatOs AMPFS server | **PROVISIONAL** | Inferred: (a) *"the AMPFS server version is too old, please update FW"*; (b) the version handshake reads an **iCatOs** version (`ampfsd` prints `iCatOs: %d.%d.%d` for its peer); (c) the only Linux registrant `ampfsd` is not started in the shipping path and disagrees on argument order. Not proven without ThreadX bytes. |
| L8 | server performs the file write | **UNKNOWN** | T-056 STOP. The vendor's Linux mirror does `write(fd, base+(addr-0x40000000), size)` with **different** argument positions. |
| L9 | write reaches persistent storage / boot blocks | **UNKNOWN** | Requires the server's VFS/FAT layer and the storage geometry. Related context only: #35 shows a shared logical controller and `UNKNOWN` same-block identity; nothing here narrows it. |
| L10 | written bytes become executable | **UNKNOWN / no mechanism shown** | Every recovered data flow is copy-to/from a caller buffer (`memcpy` in `read` `0x12740`, `write` `0x12DD4`). No `mmap(PROT_EXEC)` of server data and no icache maintenance in either AMPFS binary; no indirect branch on a server-returned value appears in the decoded handlers. A slice-wide indirect-branch census was **not** attempted and is the main blind spot. |

---

## 7. Graded assessment

**(a) A Linux process can ask the peer to write a file — PASS (request side),
INCONCLUSIVE (completion).**
Any Linux process able to write a path under `/media/disk{b,c,h}` causes
`ampmount` to emit a well-formed `op 12` request containing the target handle,
a 64-bit offset, the byte count and a driver-allocated buffer address
(§3). Because `ampmount` runs as root from `preinit` and FUSE by default admits
only the mounting user, the practical writers are root processes (`systemipcd`'s
`popen` shell, `AbilityWiFi`, `algd`). Whether the peer executes the write is
**not** established. Note the design asymmetry: the *client* cannot name a
destination address, but it *can* name any path — and `open` accepts arbitrary
`O_CREAT|O_TRUNC` flags (`mknod` uses `0xC2`), so a create-with-content write is
expressible.

**(b) An external host can reach that operation — INCONCLUSIVE / not
demonstrated.** The scoped 295-ELF census shows the AMPFS transport symbols
imported only by `ampmount`, `ampfsd` and `libdualosipc`; inline encodings examined
by T-128 occur only in `libipc_core`. Thus **no direct network AMPFS service was
identified**. This does not exclude a host→Linux-service→mounted-file path:
`AbilityWiFi` and `algd` `DT_NEEDED` `libipc_core.so`, and `AbilityWiFi` has network
and POSIX file primitives plus disk strings. The specific network→write edge is
**not demonstrated** (§6 L2). The host-facing PTP/IP path forwarded to the RTOS
uses a separate channel; the host-ingress question therefore does not reduce to
AMPFS. Inline/computed ioctls and `dlsym` remain explicit census blind spots.

**(c) Bytes become executable — INCONCLUSIVE; no mechanism.**
No decoded AMPFS handler in either binary transfers server-supplied data to an
executable mapping or a branch target (not an exhaustive census). The write path moves *user* bytes into a
shared buffer that the peer reads. Whether the peer treats the resulting file as
code is a ThreadX question (T-056 STOP) and is not implied by anything in these
bytes. Note separately that the known in-image execution primitive (item 32:
`memcpy(0x3F000000,…)` + icache invalidate + `blx`) reads from **device id 1**,
not from an AMPFS path; nothing here connects the two.

**(d) Persistent modification — UNKNOWN.**
The write is a file-level operation on a server-named volume; persistence,
block placement and boot-block overlap are entirely server-side. Item #35's
scope (`same storage blocks UNKNOWN`, `successful persistent writes UNKNOWN`)
still stands; AMPFS adds a *new ingress route*, not new persistence evidence.

---

## 8. Competing interpretations, scoped negatives, blind spots

**Best competing interpretation.** The peer behind the name `ampfs` is a
**Linux-local** service (i.e. `ampfsd`), making AMPFS a Linux-internal file
proxy rather than a Linux→ThreadX channel. *Why it is not adopted:* (i) the
client's own diagnostics say *"please check device and FW version"* and
*"server version … too old, please update FW"*; (ii) the version handshake
`ampfsd` performs asks its peer for an **iCatOs** version; (iii) the only Linux
registrant is not started on the shipping fast path; (iv) the two
implementations disagree on argument order, which would break the pairing.
*Why it cannot be excluded:* the kernel driver's name routing is unseen — the
decisive evidence is in `zImage`, outside this task's scope.

**Scoped negatives (each with its blind spot).**
1. *No client use of raw-disk ops.* `ampmount` never stores immediates
   22/23/24/25/26/27 into a request slot (scan of every `mov rX,#imm` followed
   within 3 instructions by a store to `[sp,#8..0x100]`). Blind spots:
   computed opcodes, other instruction modes, unreached code paths.
2. *No direct network AMPFS service identified.* T-128 independently scanned all
   295 ELF files for direct AMPFS imports, selected inline ioctl encodings and
   `/dev/ipc_send`; direct transport symbols occur only in
   `ampmount`/`ampfsd`/`libdualosipc`, and the selected inline encodings only in
   `libipc_core`. `DT_NEEDED` is broader and includes `AbilityWiFi`/`algd`.
   Blind spots: computed/encoded ioctls, literal-loaded constants and `dlsym`,
   plus an indirect POSIX write into the FUSE mount that needs no AMPFS import.
3. *No static reference to `/media/diskb/` in `AbilityWiFi`.* LDR-literal,
   `movw/movt` (6-instruction window over 316 k instruction words) and 4-byte pointer scans
   over every file-backed section. Blind spot: computed addresses (`add pc`),
   dead strings, and this task's budget excluded disassembling the 1.7 MB binary.
4. *No `..` filtering in the recovered `ampfsd` path formatter.* Scoped to
   `0x119D8..0x11B64`; `'..'` was not searched slice-wide.
5. *`ampfsd` is not started by the shipping boot path.* Static script evidence
   only; the live `/proc` state is a runtime fact not available offline.

**Other blind spots.** (i) The kernel driver (`zImage`) decides message length,
endpoint routing and `/dev/ipc_send` permissions — **all three are load-bearing
and all three are UNKNOWN**. (ii) `/dev` in the SquashFS contains only `console`
and `null`, so device-node modes are created at boot by the kernel/`mdev` and
cannot be read statically. (iii) FUSE access control depends on the
server-reported `st_mode`; if the server reports world-writable directories,
non-root local processes could write, which would widen (a) but not (b).
(iv) The ThreadX server's argument parsing is unknown and, per §5, cannot be
assumed to match `ampfsd`.

---

## 9. Verdicts

| Claim | Verdict |
|---|---|
| T125-C1 Provenance and component identity (slice, 18 files, fresh re-extraction) | **PASS** |
| T125-C2 AMPFS client opcode set, argument layout and envelope (`op \| vol<<16`, msg id 10, 0x70-byte message, `PA-0x40000000`) | **PASS** (static) |
| T125-C3 A Linux process can emit a complete peer file-write request | **PASS** (request DIRECT); ThreadX endpoint **PROVISIONAL**; completion **INCONCLUSIVE/UNKNOWN** |
| T125-C4 External host can reach an AMPFS write | **INCONCLUSIVE** — no host→AMPFS edge demonstrated; AMPFS has no network consumer |
| T125-C5 AMPFS bytes become executable | **INCONCLUSIVE** — no mechanism in the Linux bytes |
| T125-C6 Persistent modification through AMPFS | **UNKNOWN** |
| T125-C7 Opcode namespace is stable but per-op argument order is build-specific (`ampmount` vs `ampfsd`) | **PASS** (byte-level) |
| T125-C8 AMPFS is a cleaner *host-ingress* lead than USB/SD | **NOT ESTABLISHED (INCONCLUSIVE)** — narrowed “not a direct host protocol” **PASS**; indirect host→Linux→FUSE path UNKNOWN |
| T125-C9 Disk letters are server-named ordinals; `ampmount` sends `letter−'A'+1` and `D` bypasses the mount check | **PASS**; letter→medium identity **UNKNOWN** (ThreadX) |

**Stop condition reached:** the file-op semantics and the first missing edge
(§6 L6/L7 — kernel-driver routing and the server's argument parsing) are
settled as *specific* unknowns rather than open-ended speculation.

---

## 10. Single best next experiment

**Decode the `ipc` kernel driver's ioctl handlers in the approved zImage slice
and recover the name→endpoint routing for `"ampfs"` (plus the byte count copied
by `0x8201` and the `/dev/ipc_send` node mode).** This is *not* ThreadX
APP/UPD work (T-056 STOP is untouched), it uses an already-supplied artifact
(`zimage_0x82C3D20-0x84C0D90.bin`, SHA-256 `877dc1b0…5118`), and it converts
three UNKNOWNs (L6, message length, device permissions) into facts:

- if `0x8201` routes by name to a *remote-core* mailbox, L7 becomes CONFIRMED
  and the ThreadX argument parser becomes the next (STOP-gated) question;
- if it routes only to local `ipcResRecv` registrants, the competing
  interpretation in §8 wins and AMPFS collapses to a Linux-internal proxy —
  a decisive negative that would retire this lead.

Secondary (only if the above is unavailable): a bounded `AbilityWiFi`
HTTP-upload/PTP-IP handler analysis to decide L2, i.e. whether any
network-reachable path performs `write()` on `/media/diskb|diskc|diskh`.

---

## 11. Artifacts

- `scripts/disassembly/t125_provenance.py` — slice hash, 18 file hashes, ELF
  identity, optional byte-identical re-extraction.
- `scripts/disassembly/t125_ampfs.py` — 398 assertions over `ampmount`,
  `ampfsd`, `libipc_core`, and the init/config scripts.
- `scripts/disassembly/t125_elflib.py` — independent ELF/A32 helper used by the
  above (no Capstone in any assertion).
- No other files written; no Notion writes; no commits; `firmware/original/`
  untouched; extraction confined to
  `…/T/opencode/linux-ampfs-t125/rootfs`.


---

## 12. T-128 reconciliation and canonical disposition (2026-11-15)

T-128 independently validated the request-scoped protocol and disk/argument-layout
claims with 288 fresh checks and its own ELF/A32 decoders. It **did not sustain** the
original broad host-ingress FAIL or the statement that no host/WiFi component
`DT_NEEDED` `libipc_core.so`. The material and editorial corrections above apply its
§8 findings: direct-host versus indirect-host scope, op 39, open `reply[1]` at
`0x111F4`, handle-versus-inline-string wording, `msg_id` scope, `DT_NEEDED` versus
undefined-symbol imports, and the UNKNOWN fifth-argument role.

Canonical Finding **#56** promotes only the narrowed byte-level boundary: DIRECT
Linux request construction, DATA FLOW to a driver-allocated buffer and ioctl,
PROVISIONAL ThreadX endpoint, and UNKNOWN driver copy length, server completion,
indirect host reachability, persistence and execution. Correction **F37** retains
the superseded broad wording and the smaller corrections. H12 remains UNKNOWN.
The proposed zImage ioctl-routing follow-up is not authorized by this reconciliation.
