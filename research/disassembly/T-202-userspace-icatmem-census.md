# T-202 — Does held userspace use the `/dev/icatmem` peer window?

**Task:** T-202 (Linear `XHF-359`). **Agent:** `disassembly-analyst`. **Date:** 2026-11-23
(re-dispatch after a mid-flight session cancellation on 2026-11-22).
**Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`), plus the narrow
rootfs-decompression approval recorded on `XHF-359` (input = the hash-pinned SquashFS slice;
output = the pre-approved temp dir only; scope = read-only static census, no retained
materialisation, nothing executed). Offline, static, read-only. `firmware/` was not modified.
Nothing here is promoted — the research lead owns canonical grades.

**Question (one, falsifiable).** T-201 (sealed @ `658a02e`) proved the peer window exists and is
named: `spca6500_amp_map[0]` VA `0xA0000000` → PA `0x40000000`, length = `icatmem` (896 MB; ≥124 MB
under either role split); S2's peer VA `0xA138E5C4`; `/dev/icatmem` mmap remaps PA `0x40000000`.
T-201 found **no held kernel user**. The last held component is **userspace**:

- (a) decompress the approved SquashFS rootfs into the temp dir;
- (b) census userspace for `/dev/icatmem`, ioctl `0x8207`, `ipcIcatmemMap`, the S2 constants
  (`0x4138E5C4` / `0x0138E5C4` / `0xA138E5C4`) and any `base + const` arithmetic that could
  reach S2's offset from the mapping base;
- (c) apply the verdict fork.

---

## 0. Outcome

**(a) PASS. (b) PASS. (c) Verdict: `PASS-named-user`** — three held userspace components import
and **call** `ipcIcatmemMap`, and their offset arithmetic is identified. **The named arithmetic is
a load path, not a store path**, and it carries no S2-specific constant.

| Result | Value |
|---|---|
| Rootfs decompression | `unsquashfs` 4.7.5 (2026/03/01) → 594 files / 72 directories (incl. destination root) / 192 symlinks; 22,584,848 B of regular files. Temp only, never committed. |
| `I1` `/dev/icatmem` string | **1 file**: `lib/libipc_core.so` (`.rodata` file `0x1D44`). No script, no second binary. |
| `I2` ioctl `0x8207` (MOVW imm16) | `lib/libipc_core.so` `0x14E8` only. One coincidental hit in `bcmdhd.ko` `0x1CEC8`; that module contains **no** `icatmem` string and is not a user. |
| `I3` `ipcIcatmemMap` | **Defined** `lib/libipc_core.so` `0x14A0` (size 224). **Imported and BL-called** by `usr/sbin/ampfsd` `0x114A0`, `usr/sbin/ampmount` `0x11F9C`, `usr/lib/libdualosipc.so.1.0.0` `0x1638`. |
| Wrapper body | `open("/dev/icatmem", O_RDONLY)`; `ioctl(fd, 0x8207, &len)`; **`mmap(hint 0x40000000, len, PROT_READ, MAP_SHARED, fd, 0)`** — read-only, not RW (corrects T-125's table entry, §5). |
| Sibling window | `ipcSharememMap` (same library) maps the 4 MB sharemem window **PROT_READ\|PROT_WRITE** at `0x7FC00000` — the read-only choice for the 896 MB iCatos window is *per-window deliberate*, not a library-wide property. |
| `I4`/`I5`/`I6` S2 constants | **0** aligned 32-bit words, **0** MOVW/MOVT pairs, **0** textual occurrences in all 594 files. |
| `I7` offset arithmetic | Six sites of `base + (peer_phys − 0x40000000)` (ampfsd ×4, ampmount ×1, libdualosipc ×1). `peer_phys` comes from an IPC request/message field — **peer-supplied, never S2's offset**. |
| Direction of use | ampFsdWrite passes the translated pointer as the **source** of `write(2)`; ampmount reads an attribute struct at the translated address; libdualosipc hands the translated address to tunnel callbacks. No held userspace store through the mapping. |
| Kernel-module scope | 11 ARM `.ko` under `lib/modules/3.18.11`: **no** `icatmem` string; the only `movw #0x8207` is coincidental (`bcmdhd.ko`). Extends T-201's kernel negative to the module set (string/constant scope). |
| Driver prot | `icatmem_dev_mmap` (Thumb-2) does `ldr r2,[vma,#0x24]; str r2,[sp]` → `remap_pfn_range(..., prot=vma->vm_page_prot)`. The userspace `PROT_READ` is therefore the mapping's protection. |
| Fork verdict | **`PASS-named-user`** — the interface is exercised by three named held users with named arithmetic; the residual upgrades from "interface, no held user" to "interface with named **readers**", and remains **INCONCLUSIVE** for a producer of `S2+0x20`. |

**The disposition.** The last held component is now checked. The cross-core window is not merely
present — it is used at boot by `ampfsd` (a root daemon started from `/etc/init.d/ampfsd`) and by
`ampmount` (started from `/etc/preinit` for disks B/C/H). All six arithmetic sites translate a
**peer-supplied physical address** through the cached base, and the wrapper maps the whole 896 MB
**read-only**. That is coherent: the held Linux code *reads* buffers that ThreadX placed in iCatos
RAM (writes to disk, path/attribute reads, tunnel callbacks) and never writes into that RAM. The
writable peer channel is the separate 4 MB sharemem mapping at `0x7FC00000`.

The T-198/T-201 residual is therefore **scoped-exhausted offline**: the interface is real, it is
named, three held users exercise it, and none of them produces the `0x401` mailbox message or any
S2-targeting store. What remains is (i) runtime facts (mapping protection as observed, device
permissions) and (ii) unheld code.

---

## 1. Inputs, tools, provenance

| Item | Value |
|---|---|
| SquashFS slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` = container `[0x86C3D20, 0x8FD2820)`, **9,497,344 B** |
| Slice SHA-256 | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` — **recomputed by the script**; pinned identically in `research/disassembly/T-125-linux-ampfs-ingress.md` §1, `research/disassembly/T-139-ptpip-filename-origin.md`, `research/validation/T-140.md`, `research/firmware-format/linux-rootfs.md` §1. Hard exit (2) on mismatch. |
| Decompression tool | `/opt/homebrew/bin/unsquashfs`, **version 4.7.5 (2026/03/01)**; `unsquashfs -no-progress -d <tmp>/t202-rootfs/rootfs <slice>` |
| Tree summary | `created 594 files / 72 directories / 192 symlinks / 0 devices / 0 fifos / 0 sockets / 0 hardlinks`; walk: 594 regular files, 71 sub-directories, 192 symlinks, **22,584,848 B** (the 72nd directory is the destination root) |
| Tree composition | **126 ELF32 LSB `e_machine=40` (ARM)**, 369 text files, 99 other binaries (`ar` archives, table blobs) |
| **Cancelled-session tree** | The previous `…/T/opencode/t202-rootfs` was **deleted** (`rm -rf`, verified empty) and the tree **re-decompressed fresh**. Its contents were never read or trusted. |
| zImage (cross-check only) | `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, 2,084,976 B, SHA-256 `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118`; gzip at slice `0x3193` → 3,486,368 B Image, SHA-256 `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` (both re-verified) |
| Tools | Python **3.14.6** (stdlib only in the delivered script: `struct`, `hashlib`, `zlib`, `subprocess`); Capstone **5.0.7** used interactively for instruction-mode checks, not required by the script |
| Command | `python3 scripts/disassembly/t202_userspace_census.py` → **21 PASS, 0 FAIL, exit 0**; two fresh runs byte-identical |
| Script SHA-256 | `b075f6ed9e5a2f8c7fe8b92ae02af1c60ae44e0be6d6380dec5d66de165686af` |
| REA / Ghidra | Not used (Ghidra provider unconfigured, T-157/160/164/180/185/186/190). Bounded A32/Thumb-2 word decoders with explicit positive controls; recorded as the limitation. |
| Cited context | T-201 @ `658a02e` (window, device, constants); T-125 (AMPFS, `libipc_core` primitives, routine labels); T-130 (driver, `/dev/icatmem` node); `research/firmware-format/linux-rootfs.md` / T-124 (rootfs structure, boot path) |

**Address conventions.** ELF32 binaries: file offset → VA through the section table (`ampmount`/
`ampfsd` are ET_EXEC with the first `PT_LOAD` at `0x10000`, so **file offset = VA − 0x10000**;
`libipc_core.so` / `libdualosipc.so` are ET_DYN with `VA == file offset` inside the first
`PT_LOAD`). Kernel Image: **VA = 0x90008000 + file offset** (T-130/T-201). Every range is
end-exclusive.

---

## 2. Method

* **Decompress, never execute.** `unsquashfs` writes the tree under
  `<tmproot>/t202-rootfs/rootfs`; the script refuses any path that is not under
  `tempfile.gettempdir()`. No decompressed byte was executed, copied into the repo, or passed to
  an emulator. Only `open(...,'rb').read()` and `struct.unpack` touch the tree.
* **Check every interface byte-exactly.** Device path and symbol names by raw byte search; the
  ioctl by decoding **MOVW** immediates (`(w & 0x0FF00000) == 0x03000000`, `imm16 =
  imm4<<12 | imm12`); the S2 constants as aligned 32-bit words **and** as MOVW/MOVT pairs
  (`imm16 == 0xE5C4`, `MOVT ∈ {0x0138, 0x4138, 0xA138}`, same `Rd`, within 40 bytes); call sites by
  recomputing BL/BLX targets from the word (`target = pc + 8 + (sign_extend(imm24) << 2)`).
* **Resolve PLT stubs mechanically.** For each `.rel.plt` slot the stub at `plt + 20 + 12·i` is
  decoded (`add ip, pc, #imm`; `add ip, ip, #imm`; `ldr pc, [ip, #imm]!`) and the computed GOT
  address is compared with the relocation's `r_offset`. All 21/63/35 stubs of the three importers
  match; a mismatch fails the check.
* **Enumerate calls by aligned word scan, not by linear disassembly.** A Capstone linear sweep of
  `ampmount`'s `.text` reports only 11 call-like instructions where the aligned word scan finds
  **222**; the sweep desynchronises on in-text literal pools. Every call site quoted here comes
  from the word scan; Capstone is used only to render specific instructions whose start address is
  already established (and, for the kernel site, to confirm the instruction mode).
* **Positive and negative controls** (all asserted, `T202-X1…X5`): the MOVW/MOVT pair decoder must
  find `0xEF11/0xABCD` at `libdualosipc` `0x2044/0x2048`; the BL decoder must map `0xEBFFFE87`
  at `0x114A0` to `0x10EC4`; `add #0xC0000000` must decode from `e2833103`; MOVW must decode
  `e3081207` to `0x8207`; and the absent word `0x0BADF00D` must have 0 hits. In addition the
  census must *find* the known-present `/dev/icatmem` string, the `ipcIcatmemMap` definition and
  its three call sites.
* **What the script proves.** Each claim below is an assertion over raw words read from the
  hash-pinned slices. A green assertion count does not cover claims the checks do not test; §7
  names those gaps.

---

## 3. (a) The decompressed rootfs — provenance

| Field | Value |
|---|---|
| Input | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin`, 9,497,344 B, SHA-256 `8c8602a0…b113` (recomputed) |
| Tool | `unsquashfs` 4.7.5 (2026/03/01) |
| Output | `<tmp>/t202-rootfs/rootfs` — **temp only**, rebuilt on each run; nothing committed, nothing under `firmware/` |
| Result | 594 files, 72 directories (71 sub-directories + destination root), 192 symlinks, 22,584,848 B |
| Handling of the cancelled session | existing tree **deleted** and **re-decompressed**; not reused |

The tree matches the T-125/T-124 description of the shipped OpenWrt rootfs (uClibc 0.9.33.2,
busybox, `libipc_core.so`, `libdualosipc`, `ampmount`/`ampfsd`, Broadcom WiFi stack, 11 kernel
modules, no `upgrade` binary). Sizes/hashes of the three load-bearing binaries agree with T-125
§1: `ampmount` 18,436 B `6897708b…`, `ampfsd` 26,292 B `b8e661bc…`, `libdualosipc.so.1.0.0`
34,620 B `27b3b5b9…`, `libipc_core.so` 9,204 B `f8310ebf…`.

---

## 4. (b) The census

### 4.1 Per-interface table

| # | Interface | Searched forms | Held userspace hits | Verdict |
|---|---|---|---|---|
| **I1** | `/dev/icatmem` | exact bytes, all 594 files | `lib/libipc_core.so` (`.rodata` `0x1D44`) | **PASS — single opener** |
| **I2** | ioctl `0x8207` | A32 MOVW `imm16=0x8207`, all 126 ELFs | `lib/libipc_core.so` `0x14E8`; coincidental `bcmdhd.ko` `0x1CEC8` | **PASS — wrapper only** |
| **I3** | `ipcIcatmemMap` | dynsym (defined/undefined), JUMP_SLOT, PLT stub, BL/BLX sites | def `libipc_core.so` `0x14A0`; imports + calls: `ampfsd` `0x114A0`, `ampmount` `0x11F9C`, `libdualosipc` `0x1638` | **PASS — three users** |
| **I4** | `0x4138E5C4` | aligned word; MOVW `0xE5C4`+MOVT `0x4138` | none | **PASS — absent** |
| **I5** | `0x0138E5C4` | aligned word; MOVW `0xE5C4`+MOVT `0x0138` | none | **PASS — absent** |
| **I6** | `0xA138E5C4` | aligned word; MOVW `0xE5C4`+MOVT `0xA138` | none | **PASS — absent** |
| **I7** | `base + const` reaching S2's offset | `add rX,rY,#0xC0000000` / `sub rX,rY,#0x40000000` combined with the cached base; word/pair scans for `0x138E5C4` in any binary that maps the device | 6 sites, all `base + (peer_phys − 0x40000000)` with **peer-supplied** `peer_phys` | **PASS — no S2 arithmetic** |
| — | textual constants | `1138e5c4`-class strings in scripts/configs | none | **PASS — absent** |

**I2 note.** `bcmdhd.ko`'s `movw #0x8207` at file `0x1CEC8` is one of the module's own numeric
constants: the module has **no** `icatmem`/`icatos` string, no `/dev/icatmem`, no
`ipcIcatmemMap`, and no reference to the ioctl's device. It is recorded as a coincidence, not a
user — the same standard T-200/T-201 applied to isolated word hits.

### 4.2 The wrapper: `ipcIcatmemMap` (`lib/libipc_core.so`, code `0x14A0..0x1568`; dynsym size 224)

```
0x14ac  mov  r1, #0                 ; O_RDONLY
0x14b4  bl   open                   ; open("/dev/icatmem", 0)
0x14e8  movw r1, #0x8207            ; e3081207
0x14ec  add  r2, sp, #0xc           ; &len
0x14f0  bl   ioctl                  ; ioctl(fd, 0x8207, &len) -> len = icatos size
0x1520  ldr  r1, [sp, #0xc]         ; r1 = len
0x1524  mov  r2, #1                 ; e3a02001  PROT_READ
0x1528  stm  sp, {r5, r6}           ; e88d0060  [sp]=fd, [sp+4]=0  (offset)
0x152c  mov  r0, #0x40000000        ; e3a00101  address hint
0x1530  mov  r3, r2                 ; e1a03002  MAP_SHARED (1)
0x1534  bl   mmap                   ; mmap(0x40000000, len, PROT_READ, MAP_SHARED, fd, 0)
```

Every word above is asserted (`T202-C4`; `bl` targets resolved through the PLT-GOT comparison:
`0x8e8 → mmap`, `0x894 → ioctl`, `0x954 → open`).

**Two consequences.** (i) The mapping is **read-only** — a userspace store through it faults
unless protection is changed. (ii) `state` is *not* `MAP_FIXED`: `0x40000000` is a hint, which is
why the callers compute `base + (phys − 0x40000000)` instead of assuming identity.

**Sibling contrast (T202-C5b).** `ipcSharememMap` (`0x183C`) issues ioctl `0x820A`
(`movw r1,#0x820a` at `0x1884`) and maps with `mov r2,#3` (RW) at `0x18C4`, `mov r3,#1`
(MAP_SHARED) at `0x18CC`, hint literal `0x7FC00000` at `0x1918`. The 4 MB sharemem window is
writable; the 896 MB iCatos window is not. The read-only choice is deliberate and per-window.

### 4.3 The users and their offset arithmetic

| Component | Maps at | Cached base | Arithmetic sites | What the translated address is used for |
|---|---|---|---|---|
| `usr/sbin/ampfsd` | `0x114A0` | `[0x26238 + 0x454]` = `0x2668C` (`str r0,[r5,#0x454]` `0x114A4`) | `0x128D0`, `0x12EF8`, `0x13134`, `0x140F0` | `write(2)` source buffer (`0x13134`); a path-like consumer `0x119D8` that tests the first byte for `/` or `\` (`0x12EF8`, `0x140F0`); a `fcntl64` argument (`0x128D0`) |
| `usr/sbin/ampmount` | `0x11F9C` | context slot `+0x14` (`str r0,[r5,#0x14]` `0x11FA0`) | `0x12294` | loads a field at `[translated + 0x200]` and derives flag bits against `0x4049`/`0x8049` |
| `usr/lib/libdualosipc.so.1.0.0` | `0x1638` (inside `DualosTunnel_Phy2VirtMmap`, `0x160C`, size 156) | a module global, cached once behind a flag byte | `0x167C` | returns `arg + (base − 0x40000000)`; the block-mode receive path (`0x2034`) passes `[msg+0xc]` through it to a registered callback |

**ampFsdWrite (`0x13104`) is the clearest instance** (all words asserted, `T202-C7`/`C7b`):

```
0x13128  ldr r3, [r4, #0xc]      ; e594300c  peer-supplied physical address
0x1312c  ldr r1, [r2, #0x454]    ; e5921454  cached icatmem base (ctx = 0x26238)
0x13130  ldr r0, [r4, #4]        ; e5940004  fd
0x13134  add r3, r3, #0xc0000000 ; e2833103  phys - 0x40000000
0x13138  add r1, r1, r3          ; e0811003  base + (phys - 0x40000000)
0x1313c  ldr r2, [r4, #8]        ; e5942008  count
0x13140  bl  write               ; source = the translated pointer
```

`DualosTunnel_Phy2VirtMmap` (`0x160C`) is the same function as a reusable helper:

```
0x1638  bl ipcIcatmemMap         ; once, cached in a global, flag byte incremented
0x1678  ldr r3, [r3]             ; cached base
0x167c  add r3, r3, #0xc0000000  ; base - 0x40000000
0x1684  add r3, r2, r3           ; return arg + (base - 0x40000000)
```

The caller at `0x2034` loads the argument from `[msg+0xc]` and checks the message magic
`0xABCDEF11` (MOVW `0xEF11` / MOVT `0xABCD` at `0x2044/0x2048`) before invoking a registered
callback with the translated address.

**Consequence.** The mapping's content address is chosen by the *peer* (ThreadX), not by the held
Linux code: every one of the six sites translates a physical address taken from an IPC message or
request. No held userspace constant selects S2, and the held uses consume the mapping as a source.

### 4.4 Reachability and privilege

| Component | Started by | Privilege |
|---|---|---|
| `ampfsd` | `/etc/init.d/ampfsd` (`/etc/rc.common`, `START=30`) with `/etc/config/ampfsd` `option enabled 1` → `/usr/sbin/ampfsd -D` | root (init/procd context) |
| `ampmount` | `/etc/preinit` lines 57/60/63 → `ampmount -o direct_rw -o disk={C,B,H} /media/disk?`; also `/etc/init.d/ampmount` for configured disks | root (preinit is PID 1's script) |

The `/dev/icatmem` node is created by `device_create` with no mode; the devtmpfs default is
`0600 root` (T-130 §6.2; T-201 §4.4). Both consumers are root processes started at boot, which is
consistent with a root-only node. **Runtime permissions remain a runtime fact** (T-201 §7 N7).

---

## 5. Proposed correction to a validated report (not applied here)

`research/disassembly/T-125-linux-ampfs-ingress.md` §2 tabulates `ipcIcatmemMap()` as
`mmap(0x40000000, size, RW, SHARED, fd, 0)`. The instruction sequence at `0x1524`–`0x1534` encodes
`prot = 1` (`e3a02001`, `PROT_READ`) and `flags = 1` (`e1a03002`, `MAP_SHARED`); the fd is opened
`O_RDONLY` (`0x14ac`). **The mapping is read-only.** T-125's substantive claims (device, ioctl,
`0x40000000` base, `0x70`-byte messages, `ipcAlloc` handle) are unaffected. Proposed wording
correction for the lead to record as an F-note after validation; this report does not edit T-125.

Likewise, T-201 §4.4 quotes the mmap body as an eight-line listing that omits the `str r2,[sp]`
which forwards `vma->vm_page_prot` as the fifth argument. Decoded in Thumb-2 (the kernel's
instruction mode at this site — `push {r0,r1,r4,lr}` = `b513`), the sequence is
`push / mov r0,r1 / ldr r2,[r0,#0x24] / ldm r1,{r1,r3} / str r2,[sp] / subs r3,r3,r1 /
mov.w r2,#0x40000 / bl remap_pfn_range`. T-201's conclusion (prot = the vma's protection) is
**confirmed**, and now rests on an explicit instruction.

---

## 6. Claim index

| ID | Claim | Verdict |
|---|---|---|
| **T202-C0** | Provenance: slice hash/size re-verified; `unsquashfs` 4.7.5; tree 594/72/192, 22,584,848 B; cancelled-session tree deleted and re-decompressed; script deterministic; 21/21 checks | **PASS** |
| **T202-C1** | `I1`: `/dev/icatmem` appears only in `lib/libipc_core.so`; every non-wrapper `icatmem` occurrence is the symbol name `ipcIcatmemMap` | **PASS** |
| **T202-C2** | `I2`: MOVW `0x8207` exists only in the wrapper (`0x14E8`); one coincidental module hit without any icatmem reference | **PASS** |
| **T202-C3** | `I3`: `ipcIcatmemMap` defined at `0x14A0` (224 B) and imported+BL-called by `ampfsd` `0x114A0`, `ampmount` `0x11F9C`, `libdualosipc` `0x1638` | **PASS** |
| **T202-C4** | Wrapper body: `open(O_RDONLY)` → `ioctl 0x8207` → `mmap(hint 0x40000000, PROT_READ, MAP_SHARED, fd, 0)` | **PASS** |
| **T202-C5** | Sibling `ipcSharememMap` maps RW at `0x7FC00000`; the icatmem read-only choice is per-window | **PASS** |
| **T202-C6** | `I4`/`I5`/`I6`: S2 constants absent as aligned words, MOVW/MOVT pairs and text in all 594 files | **PASS (scoped negative)** |
| **T202-C7** | `I7`: six sites of `base + (peer_phys − 0x40000000)` in the three users; `peer_phys` is peer-supplied | **PASS** |
| **T202-C8** | Direction: ampFsdWrite uses the translated pointer as `write(2)`'s source; ampmount loads a field from it; libdualosipc forwards it to callbacks | **PASS (observed uses)** |
| **T202-C9** | No application in the tree imports `mprotect` (importers: `libefence`, `libpthread`, `libc` internals) | **PASS (scoped)** |
| **T202-C10** | Rootfs kernel modules (11) contain no `icatmem` reference; extends T-201's kernel negative to the module set | **PASS (scoped)** |
| **T202-C11** | Driver passes `vma->vm_page_prot` to `remap_pfn_range` (Thumb-2 cross-check of T-201's site) | **PASS** |
| **T202-C12** | Fork verdict: **`PASS-named-user`**; the named arithmetic is a load path; no held producer of `S2+0x20`; residual stays INCONCLUSIVE-with-interface | **PASS (verdict applied)** |

**Script-check map** (for the validator): `T202-P0`/`P1` → C0; `C1`/`C1b` → C1; `C2` → C2;
`C3` (definition) / `C4` (BL sites) / `C4b` (PLT-GOT) → C3; `C5` → C4; `C5b` → C5; `C6` → C6;
`C7` → C7; `C7b` → C8; `C9` → C9; `C10` → C10; `C11` → C11; `X1`–`X5` are the decoder controls.

---

## 7. (c) Verdict

**`PASS-named-user` — with the store-path reading refuted for held code.**

* **The interface is exercised.** Three held userspace components import and call
  `ipcIcatmemMap` (I3, four assertions: definition, JUMP_SLOT, PLT stub, BL site). This is not an
  unused API.
* **The arithmetic is named.** Six sites compute `base + (peer_phys − 0x40000000)` where
  `peer_phys` comes from an IPC request/message field. Any physical address in the iCatos range
  can therefore be addressed by the peer — **including S2** — but only because *the peer names it*,
  and only through a mapping the library created **read-only**.
* **No held component selects S2.** `0x4138E5C4`, `0x0138E5C4` and `0xA138E5C4` are absent from
  all 594 files as words, as MOVW/MOVT pairs, and as text. Nothing computes the offset by shift
  or arithmetic from a smaller constant within the scanned images (residual risk in §8).
* **The direction is load.** The wrapper maps `PROT_READ`; the driver honours the vma protection
  (C11); `ampFsdWrite` passes the translated pointer as `write(2)`'s source; `ampmount` reads an
  attribute struct; `libdualosipc` hands the address to tunnel callbacks. A store would fault, and
  no application imports `mprotect` to change that.

**Consequence for T-198/T-201.** The residual does **not** gain a store path and does **not**
close outright: the interface is real, named, and used by held code — as a *reader* of
peer-supplied buffers. The missing edge is unchanged in kind: no held image contains a producer of
`S2+0x20`. With APP (T-198), UPD (T-200), kernel (T-201) and now userspace (T-202) checked, the
residual is **scoped-exhausted offline for held components**; what remains is runtime fact and
unheld code.

**Why this is not `PASS-no-held-user`:** the interface has three named users. **Why it is not a
"store-path candidate":** the mapping is read-only and every held use consumes it as a source; the
writable peer window is the separate 4 MB sharemem mapping.

---

## 8. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | `/dev/icatmem` is opened by exactly one held component | all 594 files, exact byte search | a path built at runtime (e.g. `snprintf("%s/icatmem")`); `dlopen`ed code from the unheld overlay |
| N2 | ioctl `0x8207` is encoded only in the wrapper | all 126 ELFs, A32 MOVW `imm16` | Thumb-2 MOVW sites (see N6); a computed ioctl number |
| N3 | No S2 constant in any form | all 594 files: aligned words, A32 MOVW/MOVT pairs, text | values computed by arithmetic/shift from other data; Thumb-2 MOVW/MOVT; data tables assembled at runtime |
| N4 | No held userspace store through the mapping | six arithmetic sites + wrapper body + `mprotect` imports | a callback that stores (it would fault under `PROT_READ`, but the fault is a runtime claim); code loaded after boot |
| N5 | Kernel modules carry no icatmem reference | 11 `.ko`, byte search | relocations/relocatable offsets resolved only at load; `bcmdhd`'s coincidental `0x8207` is not a device reference |
| N6 | Instruction-level scans are **A32** | MOVW/MOVT, BL/BLX, `add #0xC0000000` | **Thumb-2 sites are not covered by N2/N3.** The three users' A32 call counts (222 / 417 / 297) show ARM-mode builds; the kernel, by contrast, is Thumb-2 at the sites decoded here. A mixed-mode userspace object would evade N2/N3. |
| N7 | Mapping protection is read-only *as requested and as forwarded* | wrapper body + driver call site | `mprotect`/`mmap` with a different prot by *other* (non-held, or future) code; the driver's `remap_pfn_range` implementation (`remap_pfn_range` may still set its own PTE flags — cited, not re-derived) |
| N8 | Device node permissions | static: `device_create` with no mode; devtmpfs 0600 root | runtime `/dev` policy, udev rules, SELinux/AppArmor, user-created nodes |

**Additional blind spots.** The `lib/*.a` archives and table blobs were scanned as raw bytes (so
N3 covers their contents) but not symbol-analysed. Code in the unheld overlay (`/overlay` upper is
a tmpfs; the persistent UBIFS branch is commented out — `research/firmware-format/linux-rootfs.md`
§4), in U-Boot/NAND (absent from `FPUPDATE.DAT`), or fetched at runtime is outside this census. The
peer's own request fields are runtime data; nothing here says which physical addresses ThreadX
actually names.

---

## 9. Alternatives considered

| Alternative | Assessment |
|---|---|
| **"`ipcIcatmemMap` is dead code; the imports are vestigial."** | Refuted: each of the three components has a resolvable PLT stub whose GOT slot matches the `R_ARM_JUMP_SLOT` relocation, and each has an aligned BL to that stub (`0x114A0`, `0x11F9C`, `0x1638`). The API is called. |
| **"The iCatos window is user-writable, so userspace could store into S2."** | Refuted for held code: `prot = PROT_READ` (`e3a02001`), fd is `O_RDONLY`, and the sibling sharemem mapping *is* RW — the read-only choice is deliberate. Writes would fault unless protection were changed, and no application imports `mprotect`. |
| **"The six sites are a `/dev/icatmem` store path with peer-chosen offsets."** | Half-true and precisely scoped: the *address* is peer-chosen, the *direction* is read. `ampFsdWrite` passes the translated pointer as `write(2)`'s second argument (source), not `read(2)`'s (destination). |
| **"`libdualosipc`'s translation means the base must be `0x40000000`."** | The helper is base-agnostic (`arg + (base − 0x40000000)`); its error string (`iCatMem start Vaddr 0x%x != 0x%x`) shows the design *expects* the hint to be honoured, but the arithmetic does not depend on it. |
| **"The measured `0x8207` hits in `bcmdhd.ko` indicate a module user."** | Rejected: no `icatmem`/`icatos` string, no `/dev/icatmem`, no `ipcIcatmemMap`; a single numeric constant collision, the same class of hit T-200 had to dismiss. |
| **"T-125's RW mapping means the library maps writable and my `PROT_READ` reading is an artefact."** | The three raw words (`e3a02001`, `e1a03002`, `e3a00101`) and the register assignment leave no alternative decode: `r2=1` is the `prot` argument, `r3=r2` is `flags`. T-125's prose is the artefact. The validator should re-read `0x1524`–`0x1534`. |

---

## 10. Single best next experiment

**Question:** is the read-only nature of the iCatos mapping an end-to-end property on the device —
i.e. does a running `ampfsd`/`ampmount` hold a `r--s` mapping at the icatmem window, and is
`/dev/icatmem` reachable only by root?

**Method (owner-gated, hardware — one short read-only session):**

1. `ls -l /dev/icatmem` → mode/owner (tests T-130/T-201's devtmpfs-0600 default).
2. `cat /proc/<ampfsd pid>/maps | grep -i icatmem` (or the `ampmount` pid) → the mapping's
   permission field must show `r--s` (shared, read-only) over the 896 MB window.
3. T-201's identity check in the same session: read ThreadX `L1[0x413]` (or the APP's physical
   load address) to convert `T201-C2`'s PROVISIONAL runtime qualifier to CONFIRMED.

**Why this and not more static work.** The static census is complete for every held component. The
two remaining uncertainties are runtime facts (mapping protection as installed, node permissions)
and they are the *only* ones that could still turn "held readers" into "held writer". A bounded
static alternative exists — trace the `DualosTunnel` callback registrations in `systemipcd` /
`AbilityWiFi` and confirm none stores through the translated pointer — but it would only restate
what `PROT_READ` already forbids.

**Stop condition:** the two runtime facts are observed (PASS), or the device is unavailable and the
residual stays INCONCLUSIVE-with-interface with all held components checked.

---

## 11. Reproduction

```sh
python3 scripts/disassembly/t202_userspace_census.py            # 21 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t202_userspace_census.py -v         # per-check evidence
python3 scripts/disassembly/t202_userspace_census.py --json     # machine-readable
python3 scripts/disassembly/t202_userspace_census.py --reuse    # reuse the temp tree
```

The script re-hashes the SquashFS slice (and the zImage for the C11 cross-check) before the first
query, decompresses into `<tmp>/t202-rootfs/rootfs` (refusing any non-temp path), writes nothing
else, and exits **2** on any input/tool failure and **1** on any failed assertion. Two fresh runs
are byte-identical.

**Script SHA-256:** `b075f6ed9e5a2f8c7fe8b92ae02af1c60ae44e0be6d6380dec5d66de165686af`
(re-check with `shasum -a 256 scripts/disassembly/t202_userspace_census.py`).

---

## 12. Explicit non-claims

This report does not establish: that `/dev/icatmem` is root-only on a running device or that the
mapping is installed with `r--s` (runtime); that no callback stores through a translated address
(only that a store would fault under the requested protection); that the peer ever names an address
in S2's page; that any ThreadX structure is read through these sites on a device; that the three
consumers run in the shipped boot (their init scripts are read, not executed); anything about the
UPD slice, DMA masters, cache coherency, or the unheld overlay/U-Boot. No canonical grade is
changed here — the lead promotes after independent validation.

---

## 13. Validator focus

1. Re-read `0x1524`–`0x1534` of `lib/libipc_core.so` (`e3a02001`, `e88d0060`, `e3a00101`,
   `e1a03002`, `ebfffceb`) and re-derive `prot = PROT_READ`, `flags = MAP_SHARED`, `addr =
   0x40000000`; confirm the open flags at `0x14ac` are zero.
2. Re-derive the three BL sites (`0x114A0 → 0x10EC4`, `0x11F9C → 0x10B0C`, `0x1638 → 0x1394`)
   and the PLT-stub/GOT-slot correspondence (`.rel.plt` `r_offset` vs the decoded stub).
3. Re-read the six `base + (phys − 0x40000000)` sites (`e2833103` + the following register add) and
   confirm the base operand is the cached mapping base (`[ctx+0x454]`, `[ctx+0x14]`, or the
   `libdualosipc` global), not an unrelated structure.
4. Re-run the S2 constant scan independently (words, MOVW/MOVT pairs, text) and confirm the
   absence; check the A32-only scope of the instruction scan against N6.
5. Re-decode the kernel site at `0x9001F898` in **Thumb-2** and confirm `str r2,[sp]` forwards
   `vma->vm_page_prot` to `remap_pfn_range`; note the difference from T-201's listing.
6. Check §8's scoping: runtime permissions, callback direction, unheld code and the A32/Thumb-2
   instruction-mode gap are not claimed.
