# T-413 — the verifier data route: key acquisition, verdict path, physical reachability

**Task:** T-413 (Linear `XHF-654`). **Role:** `disassembly-analyst` (continuing session).
**Date:** 2026-12-13. **Mode:** offline, read-only; descriptive mapping only — no design, no
build, no live work. The only write is the approved zImage manifest JSON (metadata); no
firmware bytes are persisted. The `.brn` route is untouched.

**Question (the owner's C3a direction).** The RSA pre-check runs Linux-side (`AbilityWiFi`,
`etc/.bpub.pem`, CPU1); CodeSentry fences only the APP code range; the APP's L1 map covers
all DRAM. Map, from the held bytes: (1) how AbilityWiFi obtains the key; (2) how the verdict
travels back to the APP on `0xFC000200`; (3) whether the key/verdict are reachable as
physical addresses from CPU0, and how a payload could locate them read-only; (4) the
failure modes of a wrong data write into Linux memory and the recovery for each; (5) a
grading with the settle-list for each UNKNOWN.

**Verdict in one line.** The key is **read per verify** from `/etc/.bpub.pem` into a 1 MiB
heap buffer and parsed; the verdict is a **ThreadX UI-queue message** (`0xFC000200`, arg1
0/1) plus a `FWVerifySetting` Result byte at `0x413CA0D0`; the Linux 124 MiB window is
identity-mapped in the APP L1 as **AP=101 (PL1 read-only)**, so CPU0 can **read** the
key/page-cache/process memory but **cannot write** it under the stock map; the verdict
lives in **ThreadX RAM (RW)**, not Linux. **Read-only locate: feasible** at descriptor
level. **Direct Linux-memory write: infeasible under the stock map.** The end-to-end
"alter the verdict through Linux memory" is **UNKNOWN and misdirected** (the verdict is not
in Linux memory); the settle-list is §7.

---

## 1. Provenance and tooling

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (unchanged; not re-opened) |
| SquashFS slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin`, 9,497,344 B, SHA-256 `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` (re-hashed) |
| AbilityWiFi | `…/linux-rootfs.unpacked/usr/sbin/AbilityWiFi`, 1,718,936 B, SHA-256 `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` (re-hashed) |
| zImage carve | `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, container `[0x082C3D20,0x084C0D90)`, 2,084,976 B, SHA-256 `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` (re-hashed) |
| Decompressed Image | 3,486,368 B, SHA-256 `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87`; gzip member at slice `+0x3193`, `eof=True`, 57 trailing bytes; **in memory only**, not persisted |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`; `VA = 0x40000000 + slice_offset` (PROVISIONAL, inherited) |
| L1 capture | `research/captures/l1-map-complete.json`, 1,030 entries, SHA-256 `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` (F99/T-285 live read) |
| Key file | `…/etc/.bpub.pem`, 451 B, SHA-256 `515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22` (RSA-2048 SPKI PEM; DER 294 B) |
| `libdualosipc.so.1.0.0` | 34,620 B, SHA-256 `27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa` |
| Manifest | `research/extracted/T-413-zimage-manifest.json`, SHA-256 `377b45d0aa1a04c4b045182a2364ae5b87b57c1e213544b8c80ef2fedf9013b1` |
| Tooling | Python 3.12.12 (`.venv`), zlib 1.2.12 (in-memory `decompressobj(31)`); `xhalf` (APP slice), `t136_lib` (ELF/PLT names); every assertion decodes raw little-endian words in `scripts/disassembly/t413_verifier_route.py` — **no Capstone** |
| Script | `scripts/disassembly/t413_verifier_route.py`, SHA-256 `dfa17a8870b4ac9c4698c89d3c1a6e3ecc7affcd6abee0d3e6f46c3cf13a5d44`; **39/39 checks PASS**, **17/17 byte mutants caught**; two runs byte-identical |

Reproduce:

```sh
.venv/bin/python3 scripts/disassembly/t413_verifier_route.py            # 39 checks, exit 0
.venv/bin/python3 scripts/disassembly/t413_verifier_route.py --self-test # 17 mutants, exit 0
```

All ranges are end-exclusive. Linux source-file offset = `VA − 0x10000`; APP source-file
offset = `VA − 0x40000000 + 0x8FE3D20`.

**zImage manifest.** The approved bounded decompression records: carve
`[0x082C3D20,0x084C0D90)` inside `linux_raw_image [0x082A3D20,0x08FE3D20)`; zImage
SHA-256 `877dc1b0…`; gzip member `[0x3193,0x1FD037)`; Image 3,486,368 B / `d3e1cfb1…`;
Python 3.12.12 / zlib 1.2.12; `persisted: false`. The manifest is metadata only.

---

## 2. Q1 — how AbilityWiFi obtains the key

**Answer: read from the file system per verify, into a 1 MiB heap buffer; not cached in a
global.**

| Step | VA | Evidence |
|---|---|---|
| Key path constant | `0x1662C8` = `"/etc/.bpub.pem"` | `movw/movt` at `0x76484`/`0x76488`; 16 bytes copied to global `0x1D2F44` at `0x7648C`–`0x764A4` |
| OTA path buffer | `0x1D2EC4` (0x80 B) | `0x764A8`/`0x764AC`; the key path is the next field at `0x1D2F44` (`path+0x80`) |
| Verify thread | entry `0x761C0`, arg `0x1D2EC4`, stack `0x20000`; name `0x16635C` "OTA FW signature verify Thread" | `0x765AC`–`0x765BC` → `0x15DC8` (thread create) |
| Core buffer | `malloc(0x100000)` = 1 MiB | `0x75BC0` `mov r0,#0x100000`; `0x75BC4` → `0x16398` (malloc); stored `[fp-8]` |
| Key load | `0x7538C(keypath, size, buffer)` | `0x75CD0` loads `path`, `0x75CD4 add r2,r3,#0x80` (key path), `0x75CF0 bl 0x7538C` |
| Read | `memset(buf,0,0x100000)`; `fopen(keypath,"r")`; `fseek(END)`/`ftell`/`fseek(0)`; `fread(buf,1,size,fp)`; `fclose` | `0x753C4`/`0x753C8` (memset); `0x753E8`–`0x753F0` (`"r"` at `0x165D18`, fopen); `0x75424`–`0x75468` |
| Parse | local `0xC9BDC` (PEM/DER key parse; identity PROVISIONAL) | `0x75470`–`0x75478` |

**Buffers.** The key path is the 0x80-byte field at `0x1D2F44` (16 bytes copied: the
string + NUL); the OTA path is `0x1D2EC4`; the PEM bytes are in the 1 MiB `malloc` buffer;
the parsed public key is the `0xC9BDC` output; the core also holds the 0x400-byte header,
the 32-byte digest and the 0x100-byte signature on its stack/heap. The 1 MiB buffer is
freed after the header/hash/key steps (`0x15B88` = free). **No global holds the PEM bytes**;
the key path constant appears once (literal pool `0x7661C` for `0x1D2F44`; the
`/etc/.bpub.pem` string is formed by `movw/movt`). The file is read **per verify**; the
Linux page cache may retain the 451-byte file after the first read.

Grade: **CONFIRMED** (path, buffer, read sequence, parse, no global cache). The exact
lifetime of the parsed key structure and the page-cache eviction policy are runtime
details (not needed for the map).

---

## 3. Q2 — how the verdict travels back to the APP

**Answer: a ThreadX UI-queue message (`0xFC000200`, 4 words, arg1 = 0/1), posted by the
WiFi reply path; the APP blocks on the queue (30 s) and reads arg1. The `FWVerifySetting`
struct's Result byte at `0x413CA0D0` is read by the notify, not by the APP wait.**

| Step | VA | Evidence |
|---|---|---|
| Start | `0x404CA1DC` | copies the OTA path to `0x413CA050+0x56` (`0x404CA208 add r0,r4,#0x56`); `0x404C9A78`/`0x404C9A94`; sends `0xF901` (`0x404CA280 movw r0,#0xF901`; `0x405B860C`); returns 1 if `[+0xD8]`/`[+0xDC]` are zero (`0x404CA28C`–`0x404CA29C`) |
| Reply | `0xF902` case | `0x405B8084 movw r3,#0xF901`; `0x405B8090 add r3,#1`; `0x405B809C b 0x405B80E0` |
| Notify | `0x404CA330` (`WifiInterface_NotifyFromWifi_FWVerifyDone`) | `0x405B8120 bl 0x404CA330`; reads `[r0+0x80]` (`0x404CA330 ldrb r1,[r0,#0x80]`), normalizes to 0/1 (`0x404CA338 adds`/`0x404CA340 movne`), posts `0xFC000200` (`0x404CA34C`/`0x404CA350`) |
| Queue | UI queue 1, 4 words | `0x4006F330`: `stm sp,{r0..r3}`, `mov r1,sp`, `mov r0,#1`, `bl 0x4006993C` (send); `0x4006F34C`: `bl 0x40069A48` (receive), copies `[sp]`/`[sp+4]`/`[sp+8]`/`[sp+0xC]` to the four out pointers |
| APP wait | `0x40584014` | `ldr r0,=0xFC000200`; `movw r2,#0x7530` (30,000 ms); `bl 0x40400C64`; `0x4058402C ldr r2,[sp,#4]` (arg1); `0x40584030 cmp r2,#0`; `0x40584034 moveq r4,r2` → **0 = verified**; else `FAILE` |
| Queue control | `0x40F11390` | `0x40400C6C ldr r2,=0x40F11390`; `0x40400CAC`/`0x40400CEC` copy the received words |

**Shared buffer or flag?** The APP reads **the queue message**, not a shared flag: the wait
function `0x40400C64` references the queue control block `0x40F11390`, not the
`FWVerifySetting` struct `0x413CA050` (aligned-word census in `[0x40400C64,0x40400D3C)` is
empty for `0x413CA050`). The verdict is copied into the queue at post time and copied out
at receive time. The `FWVerifySetting` struct (`0x413CA050`: `+0x56` OTA path, `+0x80`
Result byte, `+0xD8`/`+0xDC` start result) is ThreadX RAM; the notify reads `+0x80` for
the log and the post.

**The window between verdict and check.** Linux verify result → WiFi reply (`0xF902`) →
`0x405B80E0` logs/reads `[+0x80]` → `0x404CA330` reads `[+0x80]` again and posts
`0xFC000200` → UI queue → APP receive. The queue send→receive is bounded by the 30,000 ms
timeout. A write to the Result byte between the Linux reply and the notify's read changes
the posted 0/1; a write to the queue entry between the post and the receive changes the
received 0/1. Both locations are **ThreadX RAM** (the `0x413CA050`/`0x40F11390` region),
not Linux memory.

**Correction to T-404.** T-404 cites the notify as `0x404CA33C`; that is the interior
`push {r4,lr}` of the function whose entry is **`0x404CA330`** (the `ldrb [r0,#0x80]`,
`adds`, `movne` precede it). The 0xF902 case calls `0x404CA330`.

Grade: **CONFIRMED** for the start/reply/notify/queue/wait chain. The function that writes
the `+0x80` Result byte before the `0xF902` send is the WiFi reply parser and is not yet
individually named (**UNKNOWN**, named in §7).

---

## 4. Q3 — physical reachability from CPU0, and the read-only locator

**Answer: the Linux 124 MiB `mem=` window is identity-mapped in the APP L1 as AP=101
(PL1 read-only), so CPU0 at PL1 can read the key/page-cache/process memory but cannot write
it under the stock map. The verdict queue/struct are in ThreadX RAM (PL1 RW), not Linux.
The Linux↔ThreadX IPC SHM is the 4 MiB sharemem (PL1 RW).**

### 4.1 The physical split (held-byte proof)

| Region | PA range | Size | L1 AP | Evidence |
|---|---|---|---|---|
| iCatos/ThreadX | `0x40000000..0x78000000` | 896 MiB | `001` PL1 RW / PL0 RW | APP `0x40001044` `mem=0x7C`, `0x40001050` `icatmem=0x380`; live L1 `0x400..0x77F` = `0x<idx>15406` (the in-image `0x40001240` builder uses `0x15406`) |
| Linux `mem=` | `0x78000000..0x7FC00000` | 124 MiB | **`101` PL1 RO / PL0 no access** | builder `0x4000332C` `ldr r2,=0x1D406`; live capture `0x780..0x7FB` = `0x<idx>1d406` |
| sharemem | `0x7FC00000..0x80000000` | 4 MiB | `001` PL1 RW / PL0 RW | builder `0x40003334` `ldr r2,=0x15406`; live capture `0x7FC..0x7FF` = `0x<idx>15406` |

The APP's own `0x400013B0` section writer writes `desc = ((0x400+r0+i)<<20) | r2`; the two
calls at `0x40003330`/`0x40003344` pass `0x1D406` (RO) for the Linux span and `0x15406`
(RW) for the sharemem (`0x4000332C` loads the first, `0x40003334` the second). The live
capture (F99/T-285) is an exact match: **1,024
identity sections, all XN=0**, 896 `|0x15406` at `0x400..0x77F`, 124 `|0x1D406` at
`0x780..0x7FB`, 4 `|0x15406` at `0x7FC..0x7FF`, and `0x800+` absent (TTBR1 disabled).

**AP decode.** `0x1D406`: AP[2]=bit15=1, AP[1:0]=bits[11:10]=01 → **101 = PL1 RO / PL0 no
access**. `0x15406`: AP[2]=0, AP[1:0]=01 → **001 = PL1 RW / PL0 RW**. XN (bit 4) = 0 on
all three spans (executable by descriptor). The APP runs at PL1; a PL1 **read** of the
Linux window is allowed, a PL1 **write** is not. If a payload ran at PL0, AP=101 gives no
access at all.

### 4.2 What is where

* **Key / PEM / page cache / process heap:** in the Linux `mem=` window
  `0x78000000..0x7FC00000`. A CPU0 PL1 payload can read those physical addresses at the
  identity VA (`VA = PA`); it cannot write them under the stock map.
* **Linux↔ThreadX IPC SHM:** `libdualosipc` `DualosIpc_GetShareMemoryInfo` returns a
  `0x400000` (4 MiB) window (`0x5FE8 add r2,r3,#0x400000`, `0x5FFC sub r3,r3,#0x400000`;
  `gShareMemBase`/`gShareMemSize` in `.bss`). That is the **sharemem** at
  `0x7FC00000..0x80000000`, **PL1 RW** — not the Linux RO window. The exact request/reply
  buffer offsets inside the 4 MiB are in the library and are not mapped here
  (**PROVISIONAL**).
* **Verdict struct (`0x413CA050`) and UI queue (`0x40F11390`):** in the iCatos/ThreadX
  partition `0x40000000..0x78000000`, **PL1 RW**. They are not Linux memory.

### 4.3 The read-only locator

The PEM is 451 bytes of ASCII with the distinctive header `-----BEGIN PUBLIC KEY-----`;
the parsed key is the 294-byte RSA-2048 SPKI DER beginning
`30 82 01 22 30 0D 06 09 2A 86 48 86 F7 0D 01 01 01 05 00 03 82 01 0F 00`. A payload
that can read the Linux window can scan the 124 MiB for either pattern; the page cache
(if the file has been read) and the per-verify 1 MiB heap buffer are the two candidate
copies. The scan is read-only and the AP=101 mapping permits it; the exact runtime
address and the scan cost/timing are not statically fixed (**UNKNOWN**).

### 4.4 CodeSentry

The multiboot loader registers `base=0x40001820, size=0x40D5D7C0` (end `0x40D5EFE0`) with
`set_region` (`0x4002AC6C`/`0x4002AC70`; `0x4000F310 bl 0x4002AC00`; `0x4002AC3C bl
0x40058EF8`). The owner's `[0x40001820,0x40D5EFD0)` is the same class (a 0x10 limit
difference). The fence covers the APP code range, **not** the Linux window
`0x78000000..0x7FC00000`. The per-master masks and the exact runtime regions are
runtime-unknown (T-364); the L1 AP is the CPU0 write gate for the Linux window.

Grade: **CONFIRMED** for the partition, the AP bits and the fence coverage; **PROVISIONAL**
for the IPC SHM buffer offsets; **UNKNOWN** for the runtime key location and the payload's
read primitive/timing.

---

## 5. Q4 — failure modes of a wrong data write into Linux memory

| Case | Mechanism | Immediate effect | Persistence / recovery |
|---|---|---|---|
| Direct CPU0 write to `0x78000000..0x7FC00000` under the stock L1 | AP=101 (PL1 RO) | **Data abort** on CPU0: vector `0x40000010` → `0x400002B0` → `0x40001E40` (SVC fault path); the write does not occur | Volatile; power cycle. The handler's exact action (log/panic/reset) is **UNKNOWN** |
| Write to the sharemem `0x7FC00000..0x80000000` | AP=001 (PL1 RW) | IPC/SHM corruption; a wrong message or reply; the verifier may fail or a stale reply may be read | Volatile; power cycle. The exact SHM consumers are **UNKNOWN** (T-201 §4.4) |
| Write to the ThreadX verdict struct/queue (`0x413CA050`/`0x40F11390`) | AP=001 (PL1 RW) | The APP may read a forged 0/1 verdict; a bad image may reach the flash-time engine | Volatile write; the consequence (flash) is persistent. The flash-time additive sum still applies; a bad flash can brick; H13/update recovery |
| If the L1 descriptor is changed to RW and a wrong write reaches Linux memory | outside the stock map | Depending on the target: AbilityWiFi crash/segfault (process heap/stack), Linux panic/hang (kernel text/data/page tables), or page-cache corruption of `/etc/.bpub.pem` | Process/kernel writes are volatile (power cycle). Page-cache corruption persists only if the page is dirtied and written back; the rootfs mount writability is **UNKNOWN** (SquashFS read-only vs overlay/UBIFS). Persistent corruption: H13/reflash |

**CodeSentry.** A write to the Linux window is **outside** the fenced APP code range, so it
does not produce a CodeSentry event; a write to the APP code range would. The unit's
error is latched/interrupt-driven (T-364). The L1 AP, not CodeSentry, is the stock-map gate
for CPU0 writes to Linux memory.

**Recovery summary.** Volatile RAM writes: power cycle. Persistent NAND/rootfs corruption
(only if a writable page is written back): H13/reflash. A forged verdict that leads to a
flash: the unkeyed flash-time checks (additive sum, T-406) still run; a bad flash can brick
and needs H13. No live step is part of this task.

---

## 6. Q5 — grading

| Question | Grade | Basis |
|---|---|---|
| Q1 key acquisition | **CONFIRMED** | path `0x1D2F44`; 1 MiB heap buffer; `fopen "r"`/`fread`/parse per verify; no global cache |
| Q2 verdict path | **CONFIRMED** (one named writer UNKNOWN) | `0xF901` start → `0xF902` → `0x404CA330` → `0xFC000200` queue → APP `cmp 0`; the `+0x80` Result-byte writer is not individually named |
| Q3 physical reachability | **CONFIRMED** for the L1 AP/ranges; **PROVISIONAL** for the IPC SHM offsets; **UNKNOWN** for the runtime key location | identity map, AP=101 RO Linux / 001 RW sharemem; `libdualosipc` 4 MiB SHM; PEM/DER locator |
| Q4 failure modes | **CONFIRMED** for the fault class; **UNKNOWN** for the handler/persistence details | AP=101 RO → data abort; volatile vs persistent split |
| **Overall** | **Read-only locate: FEASIBLE. Direct Linux-memory write: INFEASIBLE under the stock map. Verdict alteration via Linux memory: UNKNOWN / misdirected (verdict is ThreadX RAM).** | the L1 AP is the gate; the key/verdict locations are as above |

**Settle-list for each UNKNOWN.**

1. **Runtime key/page-cache address.** A live, read-only scan of the Linux
   `0x78000000..0x7FC00000` window for the PEM header/DER prefix (Tier 3; owner's call).
   Settles where the key sits and whether a read succeeds.
2. **The `+0x80` Result-byte writer.** Decode the WiFi reply parser that sets
   `FWVerifySetting+0x80` before the `0xF902` send (offline, APP slice). Settles the Q2
   window's first half.
3. **Linux IPC SHM buffer offsets.** Decode `libdualosipc` `DualosIpc_GetRequestShmBuffer` /
   `DualosTunnel_Phy2VirtMmap` and the kernel `ipc` driver's SHM layout (offline). Settles
   whether the Linux→ThreadX reply buffer is in the 4 MiB sharemem (PL1 RW).
4. **Data-abort behavior.** Decode `0x40001E40` (the SVC fault path) to know whether a
   wrong write logs, panics, resets or spins (offline). Settles the Q4 recovery statement.
5. **Rootfs writability.** Determine the `/etc` mount type (SquashFS read-only vs
   overlay/UBIFS) from `/proc/mounts` (live) or the rootfs image (offline). Settles whether
   a page-cache write can persist.
6. **CodeSentry runtime masks.** A live read of `0x10015800..0x100158AC` (T-364's stop) to
   confirm the exact fence base/size and master masks. Settles the fence's boundary.
7. **Payload read primitive/timing.** A live read-only scan of 124 MiB and its timing
   under the APP's watchdog (Tier 3). Settles the practical locator.

---

## 7. Claims

| ID | Claim | Verdict |
|---|---|---|
| T413-C1 | Provenance: slice/AbilityWiFi/zImage/APP/L1/key/lib hashes; zImage Image hash; manifest | **PASS** |
| T413-C2 | `/etc/.bpub.pem` is copied to `0x1D2F44`; the OTA path is `0x1D2EC4`; the verify thread is `0x761C0` | **PASS** |
| T413-C3 | The key is read per verify into a 1 MiB heap buffer (`malloc`), `fopen "r"`/`fread`, parsed at `0xC9BDC`, freed; no global key cache | **PASS** |
| T413-C4 | The verdict is a `0xFC000200` UI-queue message (arg1 0/1) posted by `0x404CA330`; the APP waits 30 s and reads arg1 (`payload==0` = verified) | **PASS** |
| T413-C5 | The APP reads the queue, not the `FWVerifySetting` struct; the struct Result byte is `0x413CA0D0` (`+0x80`) | **PASS** |
| T413-C6 | The Linux `mem=` window `0x78000000..0x7FC00000` is identity-mapped AP=101 (PL1 RO); the sharemem `0x7FC00000..0x80000000` is AP=001 (PL1 RW); the iCatos span `0x40000000..0x78000000` is AP=001 | **PASS** |
| T413-C7 | The Linux↔ThreadX IPC SHM is a 4 MiB window (`libdualosipc`), i.e. the sharemem (PL1 RW), not the Linux RO window | **PROVISIONAL** (base/size; offsets unmapped) |
| T413-C8 | The CodeSentry fence `[0x40001820,0x40D5EFE0)` covers the APP code, not the Linux window | **PASS** (T-364 base/size; runtime masks UNKNOWN) |
| T413-C9 | A direct CPU0 write to the Linux window faults (AP=101 RO); the data abort vector is `0x40000010` → `0x40001E40` | **PASS** |
| T413-C10 | Read-only locate of the key is feasible at descriptor level; direct Linux-memory write is infeasible under the stock map; the verdict is ThreadX RAM, not Linux | **PASS** (negative) |

---

## 8. Mutants (byte-level; Failure X116)

All operate on a copy fed back through the same check; each makes its **named** check fail.

| # | Target | Mutation | Check that fails |
|---|---|---|---|
| M1 | `0x1662C8` | key path string byte | K1 |
| M2 | `0x165D18` | mode `"r"` → `"w"` | K4 |
| M3 | `0x75BC0` | `0x100000` → `0x200000` | K3 |
| M4 | `0x75CD4` | `path+0x80` → `+0x7C` | K7 |
| M5 | `0x75478` | retarget key-parse BL | K6 |
| M6 | `0x404CA330` | `[r0+0x80]` → `[r0+0x7C]` | V3 |
| M7 | `0x4006F33C` | queue id 1 → 2 | V4 |
| M8 | `0x40584090` | `0xFC000200` → `0xFC000201` | V5 |
| M9 | `0x404CA280` | `0xF901` → `0xF902` | V1 |
| M10 | `0x40001044` | `mem=0x7C` → `0x70` | M1 |
| M11 | `0x40003434` | Linux `0x1D406` → `0x15406` | M2 |
| M12 | `0x40003438` | sharemem `0x15406` → `0x1D406` | M2 |
| M13 | `0x4002AC6C` | CodeSentry base `0x40001820` → `0x40001830` | M6 |
| M14 | `0x40000010` | data-abort vector target | F1 |
| M15 | `0x40400D40` | queue control `0x40F11390` → `0x40F11391` | V6 |
| M16 | manifest | Image SHA-256 → zeros | P7 |
| M17 | `libdualosipc 0x5FE8` | `0x400000` → `0x200000` | M10 |

Result: **17/17 caught**; default **39/39 checks PASS**.

---

## 9. Scoped negatives and blind spots

1. **The L1 capture is a live read, not a held byte.** The AP=101 Linux window is also
   encoded in the APP's own builder (`0x4000332C` → `0x1D406`), so the conclusion does not
   rest on the capture alone.
2. **The runtime key/page-cache location is dynamic.** The descriptor says the Linux window
   is readable; it does not say where in the 124 MiB the PEM/page-cache/process buffer is at
   any instant. A read-only scan is the locator; its timing is a live fact.
3. **The `+0x80` Result-byte writer is not individually named.** The notify reads it; the
   WiFi reply parser writes it. That function is the named Q2 gap.
4. **The Linux IPC SHM buffer offsets are not mapped.** `libdualosipc` returns a 4 MiB
   window (the sharemem), but the request/reply buffer offsets inside it are not decoded
   here.
5. **The data-abort handler's exact action is not decoded** (`0x40001E40` is a fault path;
   log/panic/reset is UNKNOWN). The fault class (AP=101 RO) is certain.
6. **The rootfs mount writability is UNKNOWN.** A page-cache write persists only if the
   file is on a writable mount and the page is written back; SquashFS is read-only.
7. **CodeSentry runtime masks are UNKNOWN** (T-364); the base/size are the multiboot
   loader's, and the fence does not cover the Linux window.
8. **The Image is decompressed in memory only.** The manifest records the provenance; no
   firmware bytes are persisted. The `mem=` values are the APP cmdline's (T-201), not a
   kernel static table.

---

## 10. Single best next experiment

**Offline (smallest): decode `libdualosipc.so.1.0.0` `DualosIpc_GetRequestShmBuffer` /
`DualosTunnel_Phy2VirtMmap` and the kernel `ipc` driver's SHM layout** to pin the
Linux→ThreadX request/reply buffer offsets inside the 4 MiB sharemem. That settles Q3's
"shared buffer" location and Q2's window: the SHM is PL1 RW, while the Linux key/process
memory is PL1 RO. It is bounded (one library + the kernel ipc driver already mapped in
T-130), offline, and needs no live step.

**Live (owner's call, Tier 3): a read-only scan of the Linux `0x78000000..0x7FC00000`
window for the PEM header/DER prefix** to confirm the page-cache/process location and the
PL1 RO read. That is the empirical confirmation of the descriptor-level feasibility; it is
not part of this task.

---

## 11. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-413-verifier-data-route-map.md` |
| Assertions (39 checks, 17 mutants) | `scripts/disassembly/t413_verifier_route.py` (SHA-256 `dfa17a88…`) |
| zImage manifest (metadata) | `research/extracted/T-413-zimage-manifest.json` |

No firmware bytes were committed; the Image exists only in the analysis process; nothing
was executed; no Linear/Notion writes. The lead owns canonical grades and the Linear
record.
