# T-154 — Where the AMPFS op-10/op-12 file operations physically land, and whether that write domain is in the read domain of the validated execution primitives

**Task:** T-154 (disassembly-analyst), investigative slot 1 of 2 on the 2.00 APP slice.
**Question:** through the ThreadX VFS/FAT/storage layer, where do the AMPFS server's
op-10 (open) / op-12 (write) operations land, and can an AMPFS-written file be
positioned in the read domain of (i) the Finding #42 boot-file command and (ii) the
APP state-6 boot copy's device-#1 read?

**Charter.** Owner blanket offline-analysis permission (2026-11-22, Linear XHF-13).
Static, read-only, offline. The APP slice only; the **UPD slice was not opened**.
No device, no execution, no extraction, no Linear/Notion writes. Nothing is promoted;
the lead owns canonical grades. `firmware/` was read only and is unmodified.

**Status:** investigative, **pending independent validation**.

**Result in one paragraph.** The AMPFS server's file operations are ordinary POSIX-style
file operations on the camera's single VFS, not a private AMPFS namespace (a
runtime RAM mount over a letter remains a mount-state blind spot, §4).
`ampFsdOpen` builds `"<letter>:" + peer_path` from a 27-entry prefix table whose
`A:/B:/C:/D:/G:` entries are *the same string objects* as the VFS device-name table;
`ampFsdWrite` calls the same `_write` (`0x4002F878`) that the camera's own image save
uses. That `_write` resolves the fd to a **mount-table entry**, takes its **filesystem
interface pointer** at `+0x264`, and dispatches the interface's `+0x50` write method —
for the mounted volume that is FAT's `Fat_write` (`0x4005AF74`). The FAT layer then runs
its ordinary cluster/sector-buffer write, `SynchWriteBuf` → `DriverWriteSector_C`
(`0x4005DE44`) → block-ops `+0x0C` → `0x40035DDC` → `table28[devid]` handle plus the
**`+0x18` NAND volume-write wrapper `0x400C83C0`**, which maps LBA→physical through
`0x400CC00C` (the same mapping function T-048 identified for the USB vendor-0x76 write)
and writes on the single libnand instance(1). The letter resolves `A:` → vfsDev id **0**
→ table28[0], which `mountVolume(0)` populated by byte-copying instance(1)'s op block.
The boot read of the state-6 primitive is device **1** → disk record op `0xA` →
`0x400C72A4` → `inst1+0x2C`, i.e. the **same controller and logical medium**, through a
different entry and a different address mapping. **Composability: COMPOSABLE at code
level in the FAT file namespace** — an AMPFS write to volume `A:` is a file in the same
FAT namespace that the boot-file command's `vfsOpen(path)` consumes — **with the
UPD-side letter→on-media-volume binding as the one unproven link (INCONCLUSIVE, out of
scope here)**, and **NOT ESTABLISHED for the state-6 raw-block read** (same medium,
block overlap UNKNOWN, exactly T-048/T-046's open L6).

---

## 0. Provenance, tools, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (read only, unmodified) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, original `[0x8FE3D20,0x9E1C120)`, 14,910,464 B (`0xE38400`) |
| APP slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed**, matches the task pin) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed**) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice verification, `branch_target`, LDR-literal resolution); Capstone 5.0.7 ARM/A32/LE **for exploration only** — no assertion depends on it |
| REA | not used (Ghidra provider unconfigured); no REA evidence is relied on |
| UPD slice | **not opened** (task scope); UPD-side facts are cited from T-072, not re-derived |
| Shared contracts cited | T-132 @ `2c56375` (AMPFS parser), T-133 @ `f3c9f79` (Finding F58), T-048/T-049 (storage controller), T-125 @ `9991951` (§6 L9), Finding #34/#35/#36, T-072 (boot-file command) |

**Address model.** `VA = 0x40000000 + file_offset` (**PROVISIONAL-strong**; physical load
address UNKNOWN). Slice file offset = `VA − 0x40000000`; absolute container offset =
`0x8FE3D20 + slice_offset`. Every range is **end-exclusive** `[start, end)`.

**Reproduction.**

```sh
python3 scripts/disassembly/t154_ampfs_landing.py            # 253 PASS, 0 FAIL; exit 0
python3 scripts/disassembly/t154_ampfs_landing.py verify -v  # per-assertion listing
python3 scripts/disassembly/t154_ampfs_landing.py dis 0x4002F878 0x4002FA10   # exploration
```

The script re-hashes the slice on every run and exits 2 on a hash/size mismatch, 1 on any
FAIL. It writes nothing.

---

## 1. Verdict and how to read the grades

| Grade | Meaning in this report |
|---|---|
| **DIRECT** | the instruction/word or the call edge is in this artifact and asserted |
| **DATA FLOW** | a value flow (pool word, copy, stored field) is demonstrated across ≥1 hop |
| **INDIRECT-RESOLVED** | a computed/table target is resolved to a concrete address by static value flow |
| **UNKNOWN** | not established by the inspected artifact |

**Composability verdict (question (d)): COMPOSABLE, file-namespace level, for the
boot-file command; the state-6 raw-block variant is INCONCLUSIVE.** Own grade:
**PROVISIONAL-strong** — every code-level link is DIRECT/INDIRECT-RESOLVED, except the
UPD-side letter→on-media-volume binding, which this task is not permitted to inspect.
"Composable" here means *the write path and the read path are the same namespaces and
the same storage stack at code level*; it is **not** a claim of on-device delivery,
mount state, block overlap or successful execution.

---

## 2. Claim table

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T154-C1** | Inputs and architecture: the approved APP slice is the hash-pinned A32/LE image; all cited sites are 4-aligned, in-slice, and every branch/literal used is recomputed from raw words | **PASS** | DIRECT |
| **T154-C2** | op-12 parses `{12, fh, off64, size, buf}` (word1/2:3/4/5) and calls `_write(fh, buf, size)` = `0x4002F878` | **PASS** | DIRECT |
| **T154-C3** | `_write` resolves fd → fd-table entry → mount entry + per-open handle, takes `[mount+0x264]` (FS interface), and dispatches interface `+0x50` with `(mount_ctx, handle, buf, size)`; `+0x54` is used only in the append path | **PASS** | DIRECT (dispatch) / INDIRECT-RESOLVED (target for the FAT interface) |
| **T154-C4** | op-10 parses `{10, flags, path_ptr}`, maps `flags&3`→access, maps create/append bits, builds `"<letter>:" + peer_path` through `0x40023218`, and calls `_open` `0x4001019C` → `posix_open` `0x4002ED9C` → mount interface `+0x38` | **PASS** | DIRECT |
| **T154-C5** | The AMPFS prefix table `0x40ADE600` is indexed by `word0[31:16]`; index 1..26 = `"A:"`..`"Z:"`, index 0 = `"*"`; the A:/B:/C:/D:/G: entries are the **same string objects** as the VFS device-name table `0x40D64130` | **PASS** | DIRECT |
| **T154-C6** | A drive-letter path is a first-class VFS form: `MtabLookupFromPath` (`0x4002D3E8`) detects `X:` and rewrites it to the mount-point form `"/hda" + hex(letter)` (`A`→`0`, `J`→`9`, `K`→`a`, `Z`→`p`); mount-point names are `hda0`..`hdac` (plus `RAM`, used as `"/hdaN"` paths) | **PASS** (mechanism) | DIRECT (`0x4002CCF4` mapping, template, strcmp) |
| **T154-C7** | The vfsDev name→id table `0x40D6418C` maps `A:`→**0**, `B:`→**7**, `C:`→1, `D:`→2, … `L:`→13 | **PASS** | DIRECT |
| **T154-C8** | The name→block-ops table `0x40D64130` maps `A:`/`B:`/`C:`/`D:`/`G:` to the block-ops vector `0x40D641F4`; ops `+0x0C`=write (`0x40031CA0`), `+0x10`=read (`0x40031C84`), `+0x14`=name→id resolver (`0x40031BE0`) | **PASS** | DIRECT |
| **T154-C9** | The FAT mount resolves the device name to a numeric id through ops `+0x14` and stores it at `disk_object+8`; `disk_object+0x38` = the block-ops vector | **PASS** | DIRECT / DATA FLOW |
| **T154-C10** | The block write path is `DriverWriteSector_C(0x4005DE44)` → `[disk+0x38]->[+0x0C]` → `0x40031CA0` → `0x40035DDC` → `table28[id].word0` (handle) + `table28[id]+0x18` (`0x400C83C0`) | **PASS** | DIRECT / INDIRECT-RESOLVED |
| **T154-C11** | For volume `A:` (id 0), `table28[0].word0`/`+0x08`/`+0x0C`/`+0x14`/`+0x18` are installed by `mountVolume(0)` from **the single libnand instance(1)** (`0x400CBF18`) — the op block is a 0x2C-byte copy of `inst1+0x28` | **PASS** | DIRECT + DATA FLOW (re-verifies T-048's copy) |
| **T154-C12** | `0x400C83C0` (block-ops `+0x18`) is a volume write wrapper: it maps `lba` through `0x400CC00C` (`phys = [vol+0x54] + u16[[vol+0x70]+2·lba]`) and issues the mapped write (`0x400CC26C`) | **PASS** | DIRECT |
| **T154-C13** | The camera's own still-image writer reaches the **same** `_write 0x4002F878` through its own wrapper `0x40010330` | **PASS** | DIRECT |
| **T154-C14** | The FAT interface vector is `0x40D64F9C` ("FAT"): `+0x38` Fat_open, `+0x40` Fat_fstat, `+0x48` Fat_close, `+0x4C` Fat_read, `+0x50` Fat_write, `+0x54` Fat_lseek, `+0x5C` Fat_mount probe, `+0x60` FAT volume-mount | **PASS** | DIRECT |
| **T154-C15** | The FAT write is the ordinary FAT data path: `Fat_write`→`FsWriteFile_S`→`ReadOrWriteBuffer`→cluster/sector buffers→`SynchWriteBuf`→`DriverWriteSector_C` | **PASS** | DIRECT |
| **T154-C15b** | FAT and exFAT are separate interface vectors but converge on the same write engine (`FsWriteFile_S`) and the same device-name resolver, so the landing does not depend on which of the two is mounted | **PASS** | DIRECT |
| **T154-C16** | Read side (state-6): `0x401E1F5C mov r0,#1` (device 1), `0x401E1F84 mov r0,#0xA`, dst `[base+0x800]`, len `−1`; the disk-record op-0xA stub `0x400BD560` → `0x400C72A4` → `inst1+0x2C`, block from `0x400CC154(unit+1, seed 0)`, 0x20 sectors; then `memcpy(0x3F000000, base+0x800, 0x4000)` and `blx 0x401EB1EC` | **PASS** | DIRECT (re-verifies T-048/T-045/F32) |
| **T154-C17** | Read side (Finding #42 boot-file command): the read source is a **VFS file** (`vfsOpen`/`vfsFileSizeGet`/`vfsRead` on the operator's path), so its read domain is the FAT namespace of whichever volume its letter resolves to | **PASS** (structure, cited T-072) | DATA FLOW (cited) / binding **UNKNOWN** (UPD out of scope) |
| **T154-C18** | Write∩read, file namespace: an AMPFS write to volume `A:` creates/overwrites a file in the FAT namespace that `vfsOpen("A:/…")` reads; AMPFS letter strings are the VFS device-name strings and the block stack is shared | **PASS** (code level) | COMPOSABLE / PROVISIONAL-strong (UPD binding open) |
| **T154-C19** | Write∩read, state-6 raw block: both use instance(1) (shared controller/medium), but the write is volume-mapped (`0x400CC00C`) and the read is a seeded block search (`0x400CC154`); no static relation ⇒ same block **not** established | **INCONCLUSIVE** | controller PASS / block **UNKNOWN** |
| **T154-C20** | Scoped negatives: within 2,230 scanned instruction words of the write chain there is no branch to the boot-read scanner `0x400CC154` or the op-0xA handler `0x400C72A4`; the volume map and the boot scanner are different functions | **PASS (scoped)** | DIRECT (bounded) |

**Explicit non-claims.** This report does **not** establish: that any host can reach
AMPFS (validated elsewhere for specific ingress edges); that a write succeeds, persists,
or is flushed; that A: is mounted FAT on a given boot; that the UPD image's `A:` is the
same on-media partition; that the state-6 read block overlaps any file's clusters; or
that any byte becomes executable. It also does not resolve the physical identity of the
ThreadX/Linux mailbox views (T-132 L7.5) or the buffer-address convention of op-12's
`word5` (T-132 §6.2) — neither is needed for the landing analysis.

---

## 3. The AMPFS write-landing chain, link by link

### 3.1 op-12 → `_write` (T-132 re-verified)

`ampFsdWrite 0x40023B34` (`[0x40023B34,0x40023C2C)`, file `0x23B34`, container
`[0x9007854,0x9007D4C)`) parses `fh=[msg+4]`, `off64=[msg+8..0x10)`, `size=[msg+0x10]`,
`buf=[msg+0x14]`, seeks when `off != 0`, and calls `_write(fh, buf, size)` at
`0x40023BD0` (`EB002F28` → `0x4002F878`). Asserted words: `E1C420D8` (ldrd),
`E5947004`, `E5948010`, `E594A014`, `EB002F28`.

### 3.2 `_write` → mount entry → filesystem interface

`_write 0x4002F878` (`[0x4002F878,0x4002FA00)`, container
`[0x9013598,0x9013710)`):

| Link | Evidence | Grade |
|---|---|---|
| fd → fd-table entry | `0x4002F8B4 BL 0x4002D1DC` (checks `[entry+0xC]`, returns `[entry+8]`) | DIRECT |
| write-permitted bit | `0x4002F8C0 tst r4,#2` | DIRECT |
| descriptor resolve → `{mount, handle}` | `0x4002F8E4 BL 0x4002D0DC`; `0x4002D150 ldr r2,[r2,#4]`→handle; `0x4002D154 ldr r3,[r3,r6]`→mount | DIRECT |
| lock / interface / context | `0x4002F908 ldr r0,[r3,#0x270]` lock; `0x4002F914 ldr r3,[r0,#0x264]` interface; `0x4002F9D8 ldr r0,[r0,#0x260]` context | DIRECT |
| method fetch | `0x4002F9A4 ldr ip,[r3,#0x50]`; null-check `0x4002F9AC` | DIRECT |
| method call | `0x4002F9E0 blx ip` with `r0=ctx, r1=handle, r2=buf, r3=size` | INDIRECT (resolved below for the mounted FAT volume) |
| append special case | `0x4002F8FC tst r4,#0x40000`; `0x4002F970 ldr ip,[r2,#0x54]`; `0x4002F984 blx ip` (lseek(0, SEEK_END)) | DIRECT |

The fd table entry for `fd ≥ 1` is at `0x40E4B3C4 + 0x1F8 + 0x10·fd`, four words
`{word0 handle, word1 mount, word2 mode, word3 valid}`: `0x4002D22C E3A03028/stride`
sets word2, `0x4002D074` sets word0=handle and word1=mount, the allocator sets
word3=1. So `[mount+0x264]` is the **mount entry's filesystem-interface pointer**, not a
per-file node — a point T-132 left as "the storage/FAT method, target not resolved".

### 3.3 Which interface is it? The FAT interface, resolved

`posix_open 0x4002ED9C` (`[0x4002ED9C,0x4002F02C)`) resolves the path through
`0x4002D3E8` and then calls, in order, `[mount+0x264]` methods `+0x38` (open),
`+0x40` (fstat), `+0x48` (close). The interface vectors are a linked list registered
by `FsInterfaceRegister 0x4002CF74`; the FAT node is at **`0x40D64F9C`** (name `"FAT"`,
`next=+0xA0`), the exFAT node at `0x40D65040`:

| offset | value | self-name (its own literal pool) |
|---|---|---|
| +0x38 | `0x4005A428` | Fat_open |
| +0x40 | `0x40059C00` | Fat_fstat |
| +0x48 | `0x4005AD00` | Fat_close |
| +0x4C | `0x4005A8DC` | Fat_read |
| +0x50 | **`0x4005AF74`** | **Fat_write** |
| +0x54 | `0x40059F10` | Fat_lseek |
| +0x58 | `0x4005AF14` | Fat_unlink |
| +0x5C | `0x4005A6BC` | Fat_mount (probe) |
| +0x60 | `0x4005A144` | FAT volume-mount |

So op-10's `+0x38` is **`Fat_open`** and op-12's `+0x50` is **`Fat_write`** — the dispatch
is no longer indirect at the target level: the interface vector is static and the mount
entry's `+0x264` is set to `FindFsInterfaceSet("FAT")` by the mount code (`0x4002FD48`).

**The landing does not depend on FAT vs exFAT.** The exFAT vector is a separate node
(`0x40D65040`, `"exFAT"`) whose `+0x50` is `ExFat_write 0x4005F7D8`; that function has the
same shape as `Fat_write` and calls the **same** `FsWriteFile_S 0x400332C8` (`0x4005F80C
EBFF4EAD`), and the exFAT mount calls the **same** device-name resolver `0x4002D9F0`
(`0x4005EBB0 EBFF3B8E`). Both filesystem interfaces therefore converge on the one block
layer and the one name→id binding traced below.

### 3.4 FAT write → block write → NAND volume wrapper

`Fat_write 0x4005AF74` (`[0x4005AF74,0x4005AFC0)`, container `[0x903EC94,0x903ECE0)`)
rejects `buf==0`, then calls `FsWriteFile_S(fh, size, buf)` at `0x4005AFA8`
(`EBFF60C6` → `0x400332C8`). `FsWriteFile_S` derives the volume from the high half of
the FAT handle (`lsr r0,r0,#0x10` → `0x4005BED0`), looks the file object up
(`0x4005C970`), and calls `ReadOrWriteBuffer(volume, inode, len, buf, mode=0)` at
`0x400333C4` (`EB00D420` → `0x4006844C`). Mode 0 is the write direction (mode 1 fills the
FS buffer from the medium).

`ReadOrWriteBuffer 0x4006844C` (`[0x4006844C,0x40069058)`, container
`[0x904C16C,0x904CD78)`) copies the caller's bytes into the cluster/sector buffer and
flushes via `SynchWriteBuf 0x40068258` (`0x400683C0 EBFFFFA4`), which calls
`DriverWriteSector_C 0x4005DE44` (`0x400682BC EBFFD6E0`).

`DriverWriteSector_C` (`[0x4005DE44,0x4005DF30)`, container
`[0x9041B64,0x9041C50)`):

```
4005dea0  ldr r3,[r4,#0x38]    ; block-ops vector
4005dea4  ldr r0,[r4,#8]       ; numeric device id (resolved from the volume name)
4005dea8  ldr ip,[r3,#0x0C]    ; write slot
4005deb8  blx ip               ; ip(id, sector, count, buf, 2)
```

The block-ops vector is `0x40D641F4` (set on the disk object at `0x4005D658` from the
name table entry). Its `+0x0C` = `0x40031CA0` → `0x40035DDC`
(`[0x40035DDC,0x400363B4)`, container `[0x9019AFC,0x901A29C)`), which is:

```
40035df4  bl 0x4002DEC4        ; method = table28[id]+0x18
40035f88  ldr fp = 0x4002DDA4(id)  ; handle = table28[id].word0
40035fa8  blx ip               ; ip(handle, sector, count, buf)
```

and `table28[id]+0x18` is `0x400C83C0` — the **volume-write wrapper** that maps
`lba`→physical with `[vol+0x54] + u16[[vol+0x70]+2·lba]` (call `0x400C8428` →
`0x400CC00C`) and issues the mapped write (`0x400C845C` → `0x400CC26C`). That is the
same LBA mapping function T-048 established for the USB vendor-0x76 write path.

**Result:** an AMPFS op-12 write ends in the ordinary FAT cluster write of a file on a
volume whose block operations are the single NAND instance's, not in a RAM buffer or a
private AMPFS store. The read counterpart (`Fat_read` `+0x4C`) uses the same stack with
`DriverReadSector_C 0x4005DF34` → block-ops `+0x10` → `0x40035A84` →
`table28[id]+0x08` (`inst1+0x48` copy).

---

## 4. Which storage do the AMPFS volume letters address? (question (b))

1. **The letter is host-influenced.** `ampFsdMain` takes `volume = u16(word0[31:16])`,
   bounds it `≤ 0x1A`, and `ampFsdOpen` feeds it to `0x40023218`, which copies the
   2-byte prefix `table[volume]` from `0x40ADE600` and appends the peer path. The table
   is `["*", "A:", "B:", …, "Z:"]` (asserted entry by entry).
2. **The prefix strings are the VFS device-name strings.** For volumes 1,2,3,4,7 the
   table words equal the `0x40D64130` name-table words exactly — same string objects
   (`0x40ADF05D "A:"`, `0x40ADF060 "B:"`, `0x40ADF063 "C:"`, `0x40ADA423 "D:"`,
   `0x40ADF06C "G:"`). The AMPFS volume namespace is therefore literally the VFS
   device-letter namespace, not an AMPFS-local naming scheme.
3. **A drive-letter path is a first-class VFS form.** `MtabLookupFromPath 0x4002D3E8`
   detects `path[1]==':'`, builds `"/hda"` + `hex(letter)` (the `0x4002CCF4` map:
   `A`→`'0'` … `J`→`'9'`, `K`→`'a'` … `Z`→`'p'`) and matches the mount table by
   `strcmp`. The mount-point name table is `0x40D64E74`: `"hda0".."hdac"` and `"RAM"`.
4. **Letter → numeric device.** `vfsDevIdGetByName 0x40011478` (validated, Finding #30)
   and the FAT mount's own `ops+0x14` resolver `0x40031BE0` both walk `0x40D6418C`:
   `A:`→**0**, `B:`→**7**, `C:`→1, `D:`→2, `E:`→3, `F:`→4, `G:`→5, `H:`→6, `I:`→11,
   `J:`→8, `K:`→12, `L:`→13. The FAT mount stores the resolved id at `disk+8`.
5. **Numeric device → storage.** `mountDevice(1)` (container
   `[0x90AC1DC,…)`) resolves `instance(1)` (`0x400CBF18`) and installs it into
   `table28[1]`; `mountVolume(0)` and `mountVolume(7)` then **byte-copy
   `inst1+0x28…+0x53` (0x2C bytes)** into their volume objects (`0x400C8B0C`, source
   `r7 = instance(1)`) and register the same op slots. T-048 already proved this copy;
   this task re-asserts the copy and the slot setters.
6. **Hence** `A:`/`B:` address volumes 0/7 of the **single libnand instance(1)** — the
   same controller and logical medium as Finding #35's shared logical controller and as
   the A:/B: boot-disk alias (`0x40021BD0` aliases ids 0 and 7 to the id-1 disk record).
   `C:`/`D:`/`G:` are further letters on the same ops vector. **Scoped negative:** the
   name→ops table `0x40D64130` has only five entries (A, B, C, D, G) and then a NULL
   terminator, so the FAT mount's `0x4002D9F0` path has **no binding for E/F/H…L** even
   though the separate name→id table lists them; an AMPFS open on such a letter would
   fail at the mount lookup on this path. This does not affect A: or B:.

**Alternative considered and not excluded:** a runtime mount of a **RAM-backed**
filesystem over a given mount point. The image contains `RAMInterfaceRegister`
(`0x40AE651A`) and a `"/RAM"` mount point, so the *letters* are a runtime mount-table
state, not a compile-time constant. That is the principal blind spot of (b): the static
binding is `letter → block device → volume → instance(1)`, but a runtime `mount` could
put a RAM filesystem on a path. Nothing in the inspected code shows AMPFS letters
bypassing the mount table.

---

## 5. The boot-read side, link by link (question (c))

### 5.1 Finding #42 — the boot-file command (UPD image; cited, not re-derived)

T-072 establishes: `boot <file> [addr]` is a registered console command; its handler
(`0x40009D84` UPD) tail-calls `0x4000F270`, which calls `vfsOpen(filename,0,0)`
(`0x4004061C`), `vfsFileSizeGet` (`0x4004151C`), seeks, `vfsRead(fd,buf,size)`
(`0x4004073C`) and requires `read == size`; the buffer is handed to a helper that
DMA-copies a 0x800-byte static stub, publishes `{image,len,entry}` at `0x3F00D000`, and
`blx`es the stub, which DMAs the image and `blx`es the entry. **The read source is a VFS
file** selected by the operator's path string; the drive-letter→device mapping happens
inside the UPD's VFS and T-072 records it as **UNKNOWN**. The UPD slice is out of scope
here, so the concrete device behind the operator's letter is not re-derived.

Grade for the boot-file chain:
`operator path` (DIRECT, T-072) → `vfsOpen` (DIRECT, T-072) → `mount table` (DATA FLOW)
→ `FAT volume` (DATA FLOW) → `block device` (**UNKNOWN** in the UPD image) →
`DRAM + blx` (DIRECT, T-072). The *file-namespace* part is DIRECT; the *device* part is
UNKNOWN in this task's scope.

### 5.2 State-6 device-#1 copy (APP; re-verified)

`[0x401E1F40,0x401E1FE0)`, container `[0x91C5C60,0x91C5D00)`:

```
401e1f5c  mov r0,#1                    ; device id 1
401e1f74  blx 0x40021C7C               ; disk-record dispatcher
401e1f7c  ldr r3,[r0,#0x60]            ; record op table
401e1f84  mov r0,#0xA                  ; raw read
401e1f88  add r1,r1,#0x800             ; dst = [base+0x800]
401e1f8c  mvn r2,#0                    ; length -1
401e1f90  blx r3
401e1fac  mov r2,#0x4000
401e1fb8  mov r0,#0x3F000000
401e1fbc  blx memcpy                   ; memcpy(0x3F000000, [base+0x800], 0x4000)
401e1fdc  blx 0x401EB1EC               ; I-cache invalidate + blx r6
```

The disk-record op table (`0x400BD454`) maps op `0xA` → `0x400BD560` →
`0x400C72A4`; that function takes `instance(1)` (`0x400CBF18`) and dispatches through
`inst1+0x2C` (`0x400C72CC ldr r7,[r0,#0x2C]`; `0x400C733C blx r7`) at a block found by
`0x400CC154(unit+1, seed 0)`, 0x20 sectors.

Grade: device id 1, op 0xA, the dst offset, the memcpy and the branch are **DIRECT**;
`inst1+0x2C` is **INDIRECT-RESOLVED** at the field level; the **block address is a
runtime search** (`0x400CC154`) and its relation to any file's clusters is **UNKNOWN**.

---

## 6. Composability (question (d))

### 6.1 What overlaps

| | AMPFS write (op 12) | Boot-file command (F#42) | State-6 copy |
|---|---|---|---|
| Entry | `ampFsdWrite` | `boot` handler (UPD) | vendor `0x4F7` (APP) |
| Namespace | VFS `"<letter>:/…"` | VFS `path` | raw block, device 1 |
| Layer | `_write`→mount entry→FAT `Fat_write` | `vfsOpen/Read`→mount entry→FAT | disk-record op `0xA`→`inst1+0x2C` |
| Address mapping | volume `0x400CC00C` (LBA→phys) | volume mapping (same design) | `0x400CC154(unit+1, 0)` search |
| Media | instance(1) NAND | instance(1) NAND (if same volume) | instance(1) NAND |

* **File namespace:** the AMPFS letter strings *are* the VFS device-name strings, and
  the write is an ordinary FAT file write. A host that issues op-10/op-12 with
  `volume=1` and a path writes the file `A:/<path>` in the same filesystem that
  `vfsOpen("A:/…")` reads. **This is the composable link.**
* **Device:** `A:`→id 0→table28[0]→instance(1); the state-6 read is id 1→the id-1 disk
  record→instance(1). Same controller/medium, **different function slots and different
  address mappings**.
* **Block:** the write is volume-mapped; the state-6 read is a seeded search. The two
  mapping functions are distinct (`0x400CC00C` vs `0x400CC154`) and no static relation
  between their outputs exists in this slice. **Not established.**

### 6.2 Verdict

**COMPOSABLE — file-namespace level, for the boot-file command.**
A host → AMPFS op-10/op-12 → file on the camera's FAT volume → `boot <file>` read →
RAM execution chain **exists at code level**, with these named runtime gates:

1. **Ingress**: the host must be able to reach the AMPFS server (the validated PTP-IP
   and USB EUC lanes; not re-derived here).
2. **Mount state**: the target letter must be mounted FAT on the same mount table the
   AMPFS `_open` uses (runtime; a RAM mount could shadow a letter).
3. **UPD binding** (the one unproven link): the UPD image's `vfsOpen` must resolve the
   operator's letter to the **same on-media partition** the AMPFS write used. The UPD
   side is out of scope here; T-072 records the mapping as UNKNOWN. The APP-side code
   shows the design is `letter → vfsDev name → id → block device`, and the UPD's VFS
   contains `vfsDevIdGetByName` (Finding #30, DETECTED-supported), so the same design is
   likely — but "likely" is not DIRECT.
4. **The boot-file command must be reachable** (UPD running, console delivering lines;
   T-072's preconditions 1–6, all UNKNOWN for a cold device).

**The state-6 raw-block variant is INCONCLUSIVE**: same medium (PASS at the driver
level), same block UNKNOWN (T-048 T048-10). An AMPFS file write does not, on any static
evidence, land on the block that `0x400CC154` selects.

Own composability grade: **PROVISIONAL-strong** (all code links DIRECT/INDIRECT-RESOLVED;
gate 3 is the single missing static fact, and it is deliberately out of this task's
scope).

**Fork-label sensitivity (for the lead/validator).** If the fork requires the UPD-side
binding to be demonstrated before the word "COMPOSABLE" is used, the same evidence
supports **INCONCLUSIVE** with the precise missing fact named above (the UPD image's
`vfsOpen` letter→on-media-partition table). The finding that does *not* depend on that
choice is the negative on the state-6/raw-block variant and the positive identity of the
write path with the camera's ordinary FAT file write.

---

## 7. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No branch to the boot-read block scanner `0x400CC154` in the write chain | 2,230 scanned instruction words over `ampFsdWrite`, `posix_open`, `_write`, the FAT volume-mount/FAT write, `FsWriteFile_S`, `ReadOrWriteBuffer`, `0x400C83C0` | computed targets, `BX`/`BLX Rn`, out-of-range callees |
| N2 | No branch to the op-0xA boot read `0x400C72A4` in the same windows | same | same |
| N3 | The volume mapping and the boot scanner are different functions | exact addresses | — |
| N4 | `ampFsdMain` has no direct `BL` caller (thread entry only) — inherited from T-132, not re-scanned here | — | literal-loaded entries, indirect dispatch |
| N5 | Exact mtab field offsets for the letter string are only partially resolved (the letter branch compares `entry+0x10`; the mount code's strcpy target and the allocator's keys are at `+0`, `+0x10`, `+0x20`) | code, not data (mtab is BSS) | runtime mtab contents are not in the file; structural conclusion does not depend on the exact offset |

**Not investigated (deliberately):** the UPD image; the SD/MSDC mount path; the Linux
side; the on-media partition table/geometry; cache/flush behaviour; the physical
mailbox identity; the `word5` buffer-address convention.

---

## 8. Alternatives considered

1. **"AMPFS letters are a private namespace, not VFS drive letters."** Excluded: the
   prefix table entries for A:/B:/C:/D:/G: are the *same string objects* as the VFS
   device-name table, and the path formatter feeds the result straight into the VFS
   `_open` that all other file users call. A private namespace would need a separate
   resolver; none exists on this path.
2. **"The AMPFS write is RAM-backed / a private buffer."** Excluded for the mounted-FAT
   case: the dispatch target for op-12 is `Fat_write`, and the block path terminates in
   the NAND volume wrapper. Not excluded for an arbitrary runtime mount (see N5/§4).
3. **"The write lands on a different controller than the boot read."** Excluded at the
   controller level: both resolve `instance(1)` through `0x400CBF18`; the volume op block
   is a byte copy of `inst1+0x28…+0x53` (T-048, re-asserted here). Could they diverge at
   the *attach variant*? No — the attach variant is shared by the single instance
   (T-048 §4.4).
4. **"The state-6 read must be the same block as a file write because both are
   'device 1'."** Rejected: the state-6 read is a raw op-0xA read at a searched block,
   not a FAT file read; device-id equality does not imply address equality.
5. **"The boot-file command reads raw sectors, so it overlaps state-6."** Rejected by
   T-072: it is a VFS file read (`vfsOpen`/`vfsRead`), not a device read.

---

## 9. Function index (task-scoped; roles tentative unless stated)

| VA | container | size | tentative role | evidence | confidence |
|---|---|---:|---|---|---|
| `0x40023B34` | `0x9007854` | 0xF8 | `ampFsdWrite` (op 12) | self-name + `_write` call | PROVISIONAL (role), DIRECT (parser) |
| `0x40023E08` | `0x9007B28` | 0x1A4 | `ampFsdOpen` (op 10) | self-name + `_open` call | PROVISIONAL (role), DIRECT (parser) |
| `0x40023218` | `0x9006F38` | 0x40 | volume-prefix + peer path formatter | prefix table, 2-byte copy | DIRECT |
| `0x4002F878` | `0x9013598` | 0x188 | `_write` front-end | fd table, interface dispatch | DIRECT |
| `0x4001019C` | `0x8FF3EBC` | 0xEC | `_open` wrapper (flag translation) | calls `posix_open` | DIRECT |
| `0x4002ED9C` | `0x9012ABC` | 0x290 | `posix_open` | "posix_open", mount ops +0x38 | DIRECT |
| `0x4002D3E8` | `0x9011108` | 0x318 | `MtabLookupFromPath` | self-name, letter branch, mount-point build | DIRECT |
| `0x4002CCF4` | `0x9010A14` | 0x18 | drive letter → hex digit (`A`→`0`, `Z`→`p`) | arithmetic | DIRECT |
| `0x4002D9F0` | `0x9011710` | 0xBC | device name → {block-ops, extra} | table `0x40D64130` | DIRECT |
| `0x40031BE0` | `0x9015900` | 0x74 | device name → numeric id | table `0x40D6418C` | DIRECT |
| `0x40035DDC` | `0x9019AFC` | 0x5D8 | block write (table28 handle + `+0x18`) | two getters + `blx` | DIRECT |
| `0x40035A84` | `0x90197A4` | 0x30C | block read (table28 handle + `+0x08`) | two getters + `blx` | DIRECT |
| `0x4005A144` | `0x903DE64` | 0x2C0 | FAT volume-mount (name→id, disk object) | FAT12/16/32 compare, `0x4002D9F0` | PROVISIONAL (name), DIRECT (behaviour) |
| `0x4005A6BC` | `0x903E3DC` | 0x210 | Fat_mount probe | self-name, partitionInfo log | PROVISIONAL |
| `0x4005AF74` | `0x903EC94` | 0x4C | Fat_write | self-name, `FsWriteFile_S` | DIRECT (behaviour) |
| `0x400332C8` | `0x9016FE8` | 0x184 | `FsWriteFile_S` | self-name, volume/file lookup, buffer write | DIRECT |
| `0x4006844C` | `0x904C16C` | 0xC0C | `ReadOrWriteBuffer` (cluster/sector engine) | self-name, mode 0/1 copy | DIRECT |
| `0x40068258` | `0x904BF78` | 0xA8 | `SynchWriteBuf` | self-name, `DriverWriteSector_C` | DIRECT |
| `0x4005DE44` | `0x9041B64` | 0xEC | `DriverWriteSector_C` | block-ops `+0x0C` | DIRECT |
| `0x4005DF34` | `0x9041C54` | 0x1CC | `DriverReadSector_C` | block-ops `+0x10` | DIRECT |
| `0x400C83C0` | `0x90AC0E0` | 0xFC | NAND volume write wrapper (`table28+0x18`) | `0x400CC00C` map + write op | DIRECT |
| `0x400CC00C` | `0x90AFD2C` | 0x24 | volume LBA → physical map | T-048 | DIRECT (mechanism) |
| `0x400C84BC` | `0x90AC1DC` | 0x2E4 | `mountDevice(1)` | `0x400CBF18`, slot setters | DIRECT |
| `0x400C8D80` | `0x90ACAA0` | 0x2F0 | `mountVolume(id)` | op-block copy, slot setters | DIRECT |
| `0x400C72A4` | `0x90AAFC4` | 0x110 | disk-record op `0xA` raw read | `inst1+0x2C`, `0x400CC154` | DIRECT |
| `0x401E1F40` | `0x91C5C60` | 0xA0 | state-6 copy/handoff body | device 1, op `0xA`, memcpy, `blx` | DIRECT |

---

## 10. Remaining uncertainty, ranked

1. **The UPD-side letter → on-media-volume binding** (gate 3 of §6.2). This is the single
   missing static fact for a COMPOSABLE→demonstrated upgrade.
2. **Runtime mount state**: whether `A:` is mounted FAT on a given boot, and whether any
   RAM-backed mount shadows a letter.
3. **On-media geometry**: whether the volume-mapped write can ever reach the block that
   `0x400CC154` selects (T-048's open L6).
4. **The `word5` buffer-address convention** for op-12 (how the host's buffer address is
   made valid in ThreadX) — T-132 §6.2, unchanged.
5. **Persistence/flush** (FTL behaviour) — out of scope by charter.

## 11. Single best next experiment

**Read the UPD image's VFS device-name/mount table at its own link base and compare it
with the APP's `0x40D6418C` / `0x40D64130`.** Concretely: in
`firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, locate the UPD copy of
`vfsDevIdGetByName` (T-072 already DETECTED-supported it) and the letter table it walks,
then check whether `A:` maps to the same numeric device id / partition the APP maps to
id 0. That is a bounded read of one table plus one function in a 666 KiB image, needs no
hardware, and converts §6.2 gate 3 from UNKNOWN to DIRECT or refutes it (which would be
equally decisive: the two primitives would then be non-composable at the file level).
It requires a task-scoped permission to open the UPD slice, which this task did not have.

*Fallback if the UPD VFS is runtime-configured rather than table-driven:* an
owner-approved dump/inspection of the mount table on a running device (hardware gate),
or a filesystem-level read of the on-media partition table (a future approved read, per
T-048 §10).

---

## 12. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-154-ampfs-write-landing.md` |
| Assertions (253 checks) | `scripts/disassembly/t154_ampfs_landing.py` |

```sh
python3 scripts/disassembly/t154_ampfs_landing.py     # exit 0: 253 PASS, 0 FAIL
```

Nothing was written under `firmware/`; no file was executed; no Linear/Notion record was
modified; the UPD slice was not opened; the legacy `fujifilm-firmware-playground`
repository was not read.
