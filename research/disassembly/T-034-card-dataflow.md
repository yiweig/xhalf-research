# T-034 — Updater card-BRN route: RAM-only execution or persistent update?

Task-owned, clean-room, **offline static analysis only**. No firmware execution, emulation, extraction,
device/media/USB/SD action, flashing, or payload creation. No network. No legacy repository consulted.
Unique outputs: this report and `scripts/disassembly/t034_probe.py`, `scripts/disassembly/t034_verify.py`.

## 0. Verdict

**Overall: FAIL for the "RAM-only execution of replacement bytes" hypothesis on this route.**
The card-BRN operation starting at `0x40016F3C` is not a replacement-byte RAM executor. It:

1. opens the card path and reads the **entire file** into a heap buffer whose length is the file size;
2. parses it as a `SUNP`/`ICAT BURN FILE` update container (`HDR 1/2/3`, backup-file records);
3. verifies an additive checksum over the content; and
4. invokes the CardUpdate engine, which contains **write-shaped firmware/resource-image paths**
   (Firmware1, Firmware2, res files, disk image write/verify, backup directory/files).

No loaded-byte→control-transfer edge was found in the inspected route; the buffer is freed before
`0x40016F3C` returns. The exact persistent medium/driver (NAND / eMMC / eSD / SPI) is **UNKNOWN**:
the engine selects it through an indirect driver method and the destination storage object is not
statically resolved. Do **not** state "writes NAND" as fact from this report.

Cold recovery is out of scope and remains UNKNOWN.

## 1. Inputs, tools, provenance

| label | path | size | SHA-256 | original range |
|---|---|---|---|---|
| UPD | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 = `0xA2A00` | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | `[0x000200,0x0A2C00)` |
| APP | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 = `0xE38400` | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | `[0x8FE3D20,0x9E1C120)` |

Both hashes and sizes were recomputed from the extracted files and match the assignment. APP was not
needed for the decisive result; it was only hash-verified. `f` = slice offset; **UPD `orig = f + 0x200`**;
working `VA = 0x40000000 + f` (PROVISIONAL virtual/link mapping; physical mapping UNKNOWN).

Tools:
- Python 3.14.6; Capstone 5.0.7 (`CS_ARCH_ARM`, `CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN`, `detail=True`).
- REA MCP, Ghidra 12.1.4, raw-binary `format=raw-binary`, `architecture=arm`, `base_address=0x40000000`,
  `entry_point=0x40000000`, language `ARM:LE:32:v7`, ephemeral source-immutable import.
- `scripts/disassembly/t034_probe.py` SHA-256 `460b58c425dfbdd5838b51506b0970daefb3172857a110dfe1b479bb4efddb84`
- `scripts/disassembly/t034_verify.py` SHA-256 `a5e38c7cffd1bfec415529a96670d1d4227357f3d146ca71b493b3636fc563a9`
- `t034_verify.py` output: **42/42 checks passed, exit 0**.

## 2. Validated starting chain (reproduced, not re-litigated)

```
f=0x01048  word=0x083B00EB  bl 0x4000FC70              ; card path, after ".brn" check
f=0x0FC70  ...              b  0x400172AC              ; marker/path shim, tail branch
f=0x172AC  ...              ldrb r3,[r5,#4]; cmp #0x5A
f=0x17338  word=0xE2850008  add r0,r5,#8               ; r5=0x400A38AC -> path 0x400A38B4
f=0x1733C  word=0xEBFFFEFE  bl 0x40016F3C              ; orig [0x1753C,0x17540)
```

Branch arithmetic recomputed from the raw `imm24` without Capstone:
`VA+8 + sign_extend(0xFFFEFE)<<2 = 0x40017344 - 0x408 = 0x40016F3C`. Capstone agrees.
The manual B/BL scan over the whole UPD image finds **exactly one** B/BL to `0x40016F3C`, at `f=0x1733C`.
Method/blind spots: aligned little-endian words only, A32 B/BL/BLX-immediate targets plus literal-word
equality; blind to computed/indirect calls, Thumb/other instruction modes, unaligned data, and other
boot stages. The "one caller" result is bounded to that method, not a global impossibility proof.
Ghidra's call-reference attribution reports the containing tail-chain function `0x4000FC70` rather
than the BL site; this is a function-boundary/reference-attribution difference, not a second caller.

Negative controls in `t034_verify.py`: the preceding word `f=0x17338` is `add r0,r5,#8`, not a branch;
a big-endian reading of the four bytes `fe fe ff eb` is `0xFEFEFFEB`, not `0xEBFFFEFE`; a shifted-offset
decode does not reproduce `0x40016F3C`.

## 3. `0x40016F3C` — instruction-level dataflow

Function extent `[0x16F3C,0x17250)` (orig `[0x1713C,0x17450)`); prologue `0xE92D47F0`
`push {r4,r5,r6,r7,r8,sb,sl,lr}`, epilogue at `f=0x1724C` `0xE8BD87F0 pop {...,pc}`.

### 3.1 Open, size, allocation

```
f=0x16F3C  push {r4,r5,r6,r7,r8,sb,sl,lr}
f=0x16F40  mov  r6,r0                  ; r6 = path argument
f=0x16F48  mov  r1,r6
f=0x16F4C  ldr  r3,[pc,#0x2FC]         ; 0x4007AC04 (printf-shaped)
f=0x16F50  ldr  r0,[pc,#0x2FC]         ; 0x400946CC "filePath = %s\n"
f=0x16F54  blx  r3
f=0x16F58  mov  r1,#0; mov r2,#0x18
f=0x16F60  ldr  r3,[pc,#0x2F0]         ; 0x40088230 (memset)
f=0x16F64  add  r0,sp,#0x10            ; 24-byte descriptor
f=0x16F68  blx  r3
f=0x16F6C  mov  r0,r6; mov r1,#0x10; mov r2,#0
f=0x16F78  ldr  r3,[pc,#0x2DC]         ; 0x4004061C (open-shaped)
f=0x16F7C  blx  r3
f=0x16F80  subs r7,r0,#0               ; r7 = fd; 0 => return -1
f=0x16F88  ldr  r3,[pc,#0x2D0]         ; 0x4004151C (stat/size wrapper)
f=0x16F8C  str  r7,[sp,#0x10]          ; descriptor[0] = fd
f=0x16F90  blx  r3
f=0x16F94  ldr  r5,[pc,#0x2C8]         ; 0x4007F6DC (malloc)
f=0x16F98  str  r0,[sp,#0x14]          ; descriptor[1] = size
f=0x16F9C  mov  r4,r0                  ; r4 = size
f=0x16FA0  mov  r0,#0x200000           ; first attempt: 2 MiB
f=0x16FA4  blx  r5
f=0x16FA8  subs r8,r0,#0               ; r8 = 2 MiB scratch
f=0x16FAC  beq  0x40017064             ; alloc fail -> close/free/return
f=0x16FB8  mov  r0,r4                  ; r0 = file size
f=0x16FBC  blx  sb                     ; malloc(file size)
f=0x16FC0  subs r5,r0,#0               ; r5 = destination buffer
f=0x16FC4  bne  0x40016FEC             ; success -> free 2 MiB scratch
           ; else shrink loop: lsr/bic to 32 KiB units, retry while > 0xFFFFF
```

Literal pool `f=0x17250..0x172A8` (23 words) was verified word-for-word by `t034_verify.py`:
printf `0x4007AC04`, "filePath" `0x400946CC`, memset `0x40088230`, open `0x4004061C`,
stat `0x4004151C`, malloc `0x4007F6DC`, `0x000FFFFF`, free `0x4007F830`, "fileSize" `0x400946DB`,
read `0x4004073C`, close `0x400406FC`, getter `0x4001A20C`, token parser `0x400415E8`,
`0x4004169C`, `0x4001A21C`, "?:" `0x40094632`, memcpy `0x400881B4`, "backup drive" `0x400945E5`,
`0x4004241C`, "backup file store" `0x40094601`, **engine `0x4001831C`**, "[CardUpdate]err"
`0x4009461B`, mask `0x00100342`.

### 3.2 Full-file read and descriptor

```
f=0x17010  str  r5,[sp,#0x20]          ; descriptor[4] = buffer
f=0x17014  str  r4,[sp,#0x24]          ; descriptor[5] = size
f=0x17018  str  r8,[sp,#0x18]          ; 0
f=0x1701C  str  r4,[sp,#0x1C]          ; size
f=0x17024  mov  r0,r7                  ; fd
f=0x17028  mov  r1,r5                  ; destination buffer
f=0x1702C  mov  r2,r4                  ; length = file size
f=0x17030  ldr  r3,[pc,#0x23C]         ; 0x4004073C (read-shaped)
f=0x17034  blx  r3
f=0x17038  cmp  r0,r4                  ; short read => free/close/return -1
f=0x17050  mov  r0,r7; blx close       ; 0x400406FC
f=0x1705C  str  r8,[sp,#0x10]          ; descriptor[0] = 0 (fd cleared after close)
```

The descriptor passed to the parser is `{fd=0, size, 0, size, buffer, size}` at `sp+0x10`.
The read destination is therefore a **heap allocation of exactly the file size**, not a fixed link
address and not the 2 MiB scratch buffer. The 2 MiB scratch is freed at `f=0x16FEC` (`0x4007F830`).

Ghidra pseudocode for the same function confirms:
`iVar3 = open(path,0x10,0); local_60 = iVar3; uVar4 = stat(); iVar5 = malloc(0x200000);
iVar6 = malloc(uVar4); read(iVar3, iVar6, uVar4); ... FUN_40016758(&local_60);
uVar7 = DAT_400172a0(iVar6, iVar3);` where `DAT_400172a0 = 0x4001831C`.
(REA Evidence `ev_49ceac06bca47fe498122d3d5f72a3ff0da56798e7bf01aeeba4b438abddadd3`.)

### 3.3 Parser and engine calls

```
f=0x17234  add  r0,sp,#0x10
f=0x17238  word=0xEBFFFD46  bl 0x40016758      ; parser object
f=0x1723C  subs r7,r0,#0
f=0x17240  bne  0x400170AC                     ; parser success
f=0x17194  mov  r0,r5                          ; buffer
f=0x17198  mov  r1,r7                          ; parser handle
f=0x1719C  ldr  r3,[pc,#0xFC]                  ; 0x4001831C
f=0x171A0  word=0xE12FFF33  blx r3             ; CardUpdate engine
f=0x171A4  subs r4,r0,#0
...
f=0x171BC  mov  r0,r5; blx 0x4007F830          ; free(buffer)
f=0x171DC  mov  r0,r7; bl 0x40016718           ; destroy parser object
```

Branch arithmetic for `0x17238`: `0x40017240 - 0xAE8 = 0x40016758`. For `0x171E0`:
`0x400171E8 - 0xAD0 = 0x40016718`. Both verified by `t034_verify.py`.

**Actual CFG, not source order.** In `0x16F3C` the allocation fallback is a real backedge:
`f=0x16FC8..0x16FD8` halves/aligns `r4` and `bhi 0x40016FB8` retries `malloc` while the size is
`> 0xFFFFF`; `f=0x1723C..0x17240` is a backward branch to the post-parse block at `0x170AC` when the
parser returns nonzero (success); a zero parser return falls through to the free/return block at
`0x17088`; `f=0x17228` re-enters the close/free block at `0x17064` after a short read. The engine `0x1831C` likewise has the checksum loop backedge
`f=0x183F8 bne 0x40018344` and state-machine backedges (`0x18CAC→0x18C90`, etc.); its firmware write
decision is reached from the post-checksum path, not by fall-through from the checksum block.

Assumptions/limits: `0x4004061C`/`0x4004073C`/`0x400406FC` are called **open/read/close-shaped** from
their argument pattern, error logging and return-value use; they are not asserted to be a POSIX ABI.
`0x4004151C` allocates a 0x438-byte object, obtains a field at `+0x420`, and frees the object; the
subsequent `read(fd, buf, size)` and `cmp r0,size` establish that the returned value is the byte length
used for the read. Exact heap address, allocator base and physical mapping are UNKNOWN.

## 4. `0x40016758` — update-container parser (bounded)

Extent `[0x16758,0x16BF0)` (orig `[0x16958,0x16DF0)`). It allocates `0x280` bytes, copies the first
`0x200` bytes of the file into the object, copies the 24-byte descriptor to `object+0x268`, then
compares magic strings via a strcmp-shaped helper `0x40088324`:

```
f=0x167C0  mov  r0,r4                  ; object (file bytes 0..0x200)
f=0x167C4  ldr  r1,[0x16BFC]           ; 0x400944FC "SUNP BURN FILE"
f=0x167C8  ldr  r5,[0x16C00]           ; 0x40088324
f=0x167CC  blx  r5
f=0x167D0  cmp  r0,#0
f=0x167D4  bne  0x400167E8             ; else "ICAT BURN FILE" at 0x4009450B
...
f=0x1682C  add  r8,r4,#0x200
f=0x16830  ldr  r1,[0x16C08]           ; 0x4009451A "SUNP BURN HDR 1"
f=0x16834  ldr  r3,[0x16C00]           ; strcmp-shaped
f=0x16838  blx  r3
f=0x1683C  cmp  r0,#0
f=0x16840  bne  0x40016BC8             ; error path
...
f=0x16A14  ldr  r0,[0x16C30]           ; 0x4009458B "ICAT BURN HDR 3"
f=0x16A28  ldr  r1,[0x16C30]
f=0x16A30  blx  r7                     ; strncmp/strcmp-shaped
...
f=0x16A5C  ldr  r8,[r6,#0x10]          ; HDR3 record count
f=0x16A64  lsl  sl,r8,#7               ; count * 0x80
f=0x16A68  add  r7,sl,#0x20
f=0x16A88  mov  r0,r7
f=0x16A8C  ldr  r3,[0x16BF0]           ; 0x4007F6DC malloc
f=0x16A90  blx  r3                     ; backup-file record buffer
...
f=0x16B24  str  r0,[r4,#0x264]         ; parser->backup record array
```

The block at `0x16970..0x16A10` uses `[object+0x24]` (the container's HDR3 offset) and `[object+0x274]`
(size) to decide whether the HDR3 data is already inside the in-memory file buffer; if it is not, it
calls `0x17654` as a fallback. `0x17654` performs a seek-shaped call and a read-shaped call using
descriptor field 0 (which `0x16F3C` cleared to 0 after closing the fd), so the fallback is a
truncated-file guard, not the normal path. It is recorded as a data-flow detail, not a claimed
filesystem ABI.

**Interpretation grade:** the magic strings, offsets (`+0x10`, `+0x14`, `+0x18`, `+0x20`, `+0x24`,
`+0x274`, `+0x278`, `+0x27C`) and 0x70-byte record copying are CONFIRMED bytes/instruction facts.
"Parser for an update container" is a PROVISIONAL functional label supported by those bytes; it is not
derived from strings alone. Exact container contract/version semantics are UNKNOWN.

## 5. `0x4001831C` — CardUpdate engine and write-shaped paths

Extent `[0x1831C,0x1A20C)` (orig `[0x1851C,0x1A40C)`). It is called with `(buffer, parser_handle)`.
It begins with an additive checksum over the content:

```
f=0x1831C  push {r4-r8,sb,sl,fp,lr}; sub sp,#0x94
f=0x18330  ldr  r7,[r1,#0x10]          ; header content length
f=0x18338  add  sb,r1,#0x268           ; descriptor
f=0x1833C  ldr  sl,[0x19310]           ; 0x4006B130 additive checksum
f=0x18344  ...
f=0x183C4  blx  sl                     ; checksum(fp, len)
f=0x183E8  blx  sl
f=0x18400  cmp  r8,#0                  ; sum == 0 => valid
f=0x18404  beq  0x4001A1AC
f=0x18408  ldr  r0,[0x19314]           ; 0x4009482C "BRN file chksum err:%08x\n"
f=0x18418  mov  r5,#9                  ; return code 9
```

`0x4006B130` is an additive word checksum: `ldr r5,[ip],#4; add r0,r0,r5` plus a byte tail.
This matches the container's additive-checksum convention and is not a copy/decompressor.

After a valid checksum the engine runs the CardUpdate state machine. Verified string literals and
call sites (all literal addresses and instruction words checked by `t034_verify.py`):

| literal | string | use |
|---|---|---|
| `0x40094963` | `[CardUpdate]update Firmware1.` | `f=0x18AF8` |
| `0x40094982` | `[CardUpdate]keep original Firmware1.` | `f=0x18B2C` |
| `0x400949A8` | `[CardUpdate]update Firmware2.` | `f=0x18B48` |
| `0x400949C7` | `[CardUpdate]keep original Firmware2.` | `f=0x18B7C` |
| `0x400949ED` | `[CardUpdate]update res files.` | `f=0x18B84` |
| `0x40094A4F` | `----wr : %s,  0x%x, 0x%x` | write log |
| `0x40094A9F` | `\twr: 0x%x, 0x%x, %d` | write log |
| `0x40094AB4` | `[CardUpdate]write image err, expect: 0x%x, write: 0x%x` | `f=0x18DD4` |
| `0x40094B16` | `[CardUpdate]write %c completed.` | `f=0x18F24` |
| `0x40094B37` | `[CardUpdate]verify disk image %c OK.` | `f=0x18F50` |
| `0x4009487F` | `[CardUpdate]create backup dir failed.` | `f=0x18734` |
| `0x400948AC` | `save backup file %s failed.` | `f=0x187B4` |
| `0x400948C9` | `save backup file %s verify failed.` | `f=0x187EC` |
| `0x400948ED` | `backup file %s is not exist.` | `f=0x18800` |
| `0x40093E58/6B/7E/90` | `FLASH_NAND/eMMC/eSD/SPI Detect` | storage-type detection |

Concrete write-shaped calls:

```
; per-firmware worker (called for Firmware1 and Firmware2)
f=0x18B10  word=0xEBFFFAED  bl 0x400176CC     ; orig [0x18D10,0x18D14)
f=0x18B60  word=0xEBFFFAD9  bl 0x400176CC     ; orig [0x18D60,0x18D64)

; 0x400176CC: driver-object method +0x60
f=0x177C0  word=0xE592C060  ldr ip,[r2,#0x60]
f=0x177D0  word=0xE12FFF3C  blx ip            ; target UNKNOWN (slot address only)

; sector write/verify dispatch inside 0x1831C
f=0x18DB8  ldr  ip,[pc,#0x620]                ; 0x193E0 = 0x400433BC
f=0x18DC0  blx  ip                            ; (handle, src, sectors, offset)
f=0x18DC8  lsl  r1,ip,#9
f=0x18DCC  cmp  r0,r1                         ; expected sectors*512
f=0x18DD4  ldr  r0,[0x193E4]                  ; "write image err"
f=0x18E14  ldr  ip,[pc,#0x5CC]                ; 0x193E8 = 0x4004309C (verify read-shaped)

; filesystem write-shaped wrapper (backup files)
f=0x19264  ldr  r3,[pc,#0x1C8]                ; 0x19434 = 0x40040798
...
f=0x192C0  ldr  r3,[pc,#0x13C]                ; 0x19404 = 0x4004061C open-shaped
f=0x19214  ldr  r3,[pc,#0x230]                ; 0x1944C = 0x400406FC close-shaped
```

Ghidra pseudocode (0x4001831C) shows the same:
`uVar24 = FUN_400176cc(0,param_1,param_2,iVar21)` for Firmware1 and
`FUN_400176cc(1,...)` for Firmware2; and
`uVar24 = (*DAT_40019434)(iVar12,iVar4,uVar8)` (0x40040798) with `if ((uint)uVar24 != uVar8)`
error 0x12 for the backup-file write, plus the sector path
`iVar13 = (*DAT_400193e0)(iVar12,iVar4,uVar15, ...)`, `if (iVar13 != uVar15 * 0x200) ...`
using `DAT_400193e0 = 0x400433BC`.

**What this establishes:** the same call chain that reads the card BRN contains an update engine whose
code paths write firmware/resource/backup data to a storage destination and verify it. **What this
does not establish:** which physical medium (NAND/eMMC/eSD/SPI) is selected, the concrete driver
target behind `[...+0x60]`, whether every BRN triggers every write (the engine has "keep original
Firmware1/2" branches and section-presence conditions), or that the writes complete on a device.

**Persistence grade:** write-shaped code path **CONFIRMED**; persistent medium/driver target
**UNKNOWN**. Per the task rule, NAND writes are *not* asserted. The update-engine role is supported by
the instruction-level call/return checks and sector arithmetic above, not by the strings alone.

**Preparation state.** No cache/MMU/core/ABI preparation is associated with a control transfer:
there is no transfer into the buffer. `0x16F3C` and `0x1831C` execute in the updater's existing
context; the file buffer is data. Any DMA/cache maintenance performed by the storage driver behind
`[obj+0x60]` or `0x400433BC` is UNKNOWN and is not claimed.

## 6. Function index (bounded)

| VA (f) | tentative role | evidence | confidence | callers → callees |
|---|---|---|---|---|
| `0x40016F3C` (`0x16F3C`) | card-BRN read + engine invocation | open/stat/malloc/read/close; parser+engine calls; free/destroy | CONFIRMED bytes; purpose PROVISIONAL | `0x4000FC70` (tail chain) → `0x4004061C`, `0x4004151C`, `0x4007F6DC`, `0x4004073C`, `0x400406FC`, `0x40016758`, `0x4001831C`, `0x40016718` |
| `0x40016758` (`0x16758`) | update-container parser (magic/HDR1-3/records) | copied 0x200 header, strcmp magic, +0x24 HDR3, 0x70-byte records | CONFIRMED bytes; role PROVISIONAL | `0x16F3C`, `0x16CAC` → malloc/memset/memcpy/strcmp/read/seek/free |
| `0x40016718` (`0x16718`) | parser destructor | frees `+0x260`, `+0x264`, object | CONFIRMED bytes | `0x16F3C` |
| `0x4001831C` (`0x1831C`) | CardUpdate engine (checksum + update/write/verify) | additive checksum; Firmware1/2/res strings; 0x176CC; 0x400433BC; 0x40040798 | CONFIRMED bytes; role PROVISIONAL-strong | `0x16F3C`, `0x16CAC` → `0x4006B130`, `0x17654`, `0x176CC`, `0x400433BC`, `0x4004309C`, `0x40040798` |
| `0x400176CC` (`0x176CC`) | per-image streaming/worker | streams descriptor; driver method `[obj+0x60]` | CONFIRMED bytes; purpose PROVISIONAL | `0x1831C` (2 sites) → driver `[obj+0x60]`, `0x17654` |
| `0x4006B130` (`0x6B130`) | additive 32-bit checksum | `ldr r5,[ip],#4; add r0,r0,r5` + byte tail | CONFIRMED bytes | `0x1831C` |
| `0x400433BC` (`0x433BC`) | sector-transfer dispatcher (write-shaped) | arg pattern, `sectors<<9` compare, "write image err" caller | CONFIRMED call shape; medium UNKNOWN | `0x1831C` → indirect driver method |
| `0x400172AC` (`0x172AC`) | marker/token gate to `0x16F3C` | 0x5A check, token parser, call | CONFIRMED bytes | `0x4000FC70` (tail) → `0x40016F3C` |
| `0x4000FC70` (`0xFC70`) | path marker/path copy shim | `0x5A` store, path copy, `b 0x172AC` | CONFIRMED bytes | `f=0x1048` → `0x172AC` |

Ghidra `procedure_callers`: `0x40016F3C` ← `0x4000FC70`; `0x4001831C` ← `0x40016CAC`, `0x40016F3C`.
The `0x40016CAC` path is a **second, memory-buffer-based** wrapper that calls `0x16758` at `f=0x16CD8`
and the engine at `f=0x16E14`; it does not read a file. It is noted but not followed (outside this route).

## 7. Evidence graph (every consequential edge classified)

```
[D:\firmware.brn on card]  (data)
   │  path build + ".brn" guard, f=0x1048 BL 0xFC70
   ▼
0x4000FC70 ──B──▶ 0x400172AC ──BL──▶ 0x40016F3C
   │                                   │
   │                                   ├─ DIRECT: open(path,0x10,0)
   │                                   ├─ DIRECT: stat-shaped size
   │                                   ├─ DIRECT: malloc(size)  ──▶ heap buffer (dest)
   │                                   ├─ DIRECT: read(fd, buffer, size); cmp==size
   │                                   ├─ DIRECT: close(fd)
   │                                   ├─ DATA FLOW: 24-byte descriptor {0,size,0,size,buf,size}
   │                                   ├─ DIRECT: BL 0x40016758 (parser)
   │                                   │        └─ DATA FLOW: header/HDR1-3/0x70 records
   │                                   ├─ DIRECT: BLX 0x4001831C (engine)
   │                                   │        ├─ DATA FLOW: checksum(buffer, content_len)
   │                                   │        ├─ DIRECT: BL 0x400176CC (Firmware1/2)
   │                                   │        │        └─ INDIRECT UNRESOLVED: [obj+0x60]
   │                                   │        ├─ DIRECT: BLX 0x400433BC (sector transfer)
   │                                   │        │        └─ INDIRECT UNRESOLVED: driver method
   │                                   │        └─ DIRECT: BLX 0x40040798 (filesystem write)
   │                                   ├─ DIRECT: free(buffer)
   │                                   └─ DIRECT: BL 0x40016718 (destroy parser)
   │
   └─ loaded-byte → entry: UNKNOWN / not found (no edge)
```

- **DIRECT**: instruction/operand relation reproduced from bytes.
- **DATA FLOW**: pointer/length passed or stored, not a control transfer.
- **INDIRECT UNRESOLVED**: the *slot address* is known (`[obj+0x60]`, `0x400433BC`'s internal
  method), the runtime target is UNKNOWN. Do not call these "resolved targets".
- `0x40016F3C`'s own indirect calls are literal-resolved: `0x4007AC04`, `0x40088230`, `0x4004061C`,
  `0x4004151C`, `0x4007F6DC`, `0x4004073C`, `0x400406FC`, `0x4007F830`, `0x4001A20C`,
  `0x400415E8`, `0x4004169C`, `0x4001A21C`, `0x400881B4`, `0x4004241C`, `0x4001831C`,
  `0x40016718`, `0x40016758`.

## 8. Claim ledger

| ID | claim | verdict | grade |
|---|---|---|---|
| T034-C1 | Slice sizes/hashes match the assignment; UPD `orig=f+0x200` | **PASS** | CONFIRMED |
| T034-C2 | `f=0x1733C` `0xEBFFFEFE` is `BL 0x40016F3C`; only direct caller in UPD | **PASS** | CONFIRMED |
| T034-C3 | `0x16F3C` opens the path, obtains the byte size, mallocs a file-size buffer, reads the whole file, requires a full read | **PASS** | CONFIRMED (bytes); open/stat/read labels PROVISIONAL |
| T034-C4 | File destination is a heap buffer of length = file size; ownership is local; freed at `f=0x171C0` | **PASS** | CONFIRMED (bytes) |
| T034-C5 | `0x16758` validates `SUNP`/`ICAT BURN FILE`, `HDR 1/2/3`, and copies 0x70-byte HDR3 records | **PASS** | CONFIRMED (bytes); container role PROVISIONAL |
| T034-C6 | `0x1831C` is invoked with `(buffer, parser)` and verifies an additive content checksum | **PASS** | CONFIRMED |
| T034-C7 | The same route reaches firmware/resource/backup write-shaped code paths | **PASS** | CONFIRMED code path; medium/driver UNKNOWN |
| T034-C8 | No loaded-byte→entry edge in the inspected route | **PASS (bounded)** | CONFIRMED for direct/pc-transfer checks; computed dispatch outside these functions not excluded |
| T034-C9 | This route is a RAM-only replacement-byte execution mechanism | **FAIL** | positively contradicted: update/write engine, no handoff, buffer freed |
| T034-C10 | Exact persistent medium (NAND/eMMC/eSD/SPI) and driver target | **INCONCLUSIVE** | UNKNOWN; indirect `[obj+0x60]` / dispatcher |
| T034-C11 | Every invocation performs the same persistent writes | **INCONCLUSIVE** | branches on BRN section presence (`+0x1c`, `+0x234`, etc.) |
| T034-C12 | MMIO `0x1000003C = 1` after success is a reset/boot selector | **INCONCLUSIVE** | UNKNOWN; store is CONFIRMED at `f=0x106C` |
| T034-C13 | Post-reboot execution of the written image, or cold recovery | **UNKNOWN** | out of scope; no boot ROM/strap/partition evidence |

## 9. Persistent hazards (kept separate from the execution verdict)

1. **Firmware/resource writes.** `0x1831C` has `update Firmware1`, `update Firmware2`, `update res
   files`, `write image`, `verify disk image` paths, `0x176CC` workers, and a sector-transfer
   dispatcher `0x400433BC`. These are write-shaped and consistent with persistent update. The
   destination driver/medium is **UNKNOWN**.
2. **Filesystem writes.** The engine creates a backup directory and calls a filesystem-write-shaped
   path (`0x40040798`) to save/verify backup files (`?:/IBACKUP`, strings at
   `0x4009487F/AC/C9/ED`), using `0x4004061C/0x400406FC` for the open/close-shaped calls. The
   selected volume/drive and completion are UNKNOWN.
3. **MMIO side effect.** After `0xFC70` returns 0, the caller writes `1` to `0x1000003C`
   (`f=0x1064..0x106C`: `mov r2,#1; mov r3,#0x10000000; str r2,[r3,#0x3c]`), calls a delay-shaped
   helper with 3000 ms (`f=0x105C..0x1060`), then calls `0x75EA4`, `0x874E8`, `0x69374`. The register
   semantics are **UNKNOWN**; it is an MMIO write, not demonstrated persistent storage.
4. **No NAND claim.** No NAND address, partition table, or resolved flash-driver symbol was proven.
   The `FLASH_NAND`/`eMMC`/`eSD`/`SPI` strings describe detection branches; they do not establish
   which branch executed or that the write completed.

## 10. Competing interpretations and negative controls

**Alternative A — "0x16F3C is only a validator; the write strings are dead or belong to a different
mode."** This fails: the strings are loaded and used in the same function reachable after a valid
checksum, and `0x18B10/0x18B60` call `0x176CC` from the update decision block. The write dispatcher
return is compared to `sectors<<9` and a mismatch logs `write image err`. The path is not merely a
string reference.

**Alternative B — "The writes are SD-card backup files, not firmware storage."** Both exist: the
backup-file path uses `0x40040798`; the raw-image path uses `0x400433BC` and the `Firmware1/2`
messages. The medium for each is UNKNOWN. The existence of either is enough to contradict a
"RAM-only execution" claim, but neither is asserted as NAND.

**Alternative C — "The buffer is later executed after the engine returns."** The buffer is freed at
`f=0x171BC..0x171C4`, and the parser object is destroyed at `f=0x171DC..0x171E0`. No code path returns
the buffer pointer to the caller (`0x16F3C` returns only the mapped status in `r0`). The engine could
have written the bytes to storage, but that is persistent execution after reboot, not RAM execution.

Negative controls run by `t034_verify.py`:
- big-endian word differs (`0xFEFEFFEB`);
- the preceding word is `add`, not a branch;
- literal-pool swap would put the `filePath` string where the printf pointer is expected;
- only one B/BL to `0x40016F3C` in the whole UPD image;
- no `ldr pc,...`, no `bx/blx r5` after the buffer is established, and the only `pop {...,pc}` is the
  epilogue at `0x1724C`;
- function extent end is `0x17250`, whose word is a literal, not the epilogue.

## 11. Pre-handoff self-check

1. **Bytes/operands/ranges.** All quoted words were read little-endian; branch targets recomputed from
   raw `imm24` and cross-checked with Capstone. Ranges are end-exclusive (`[0x16F3C,0x17250)` etc.).
2. **Branch target / CFG.** `0x1733C→0x16F3C`, `0x17238→0x16758`, `0x171E0→0x16718`,
   `0x18B10/0x18B60→0x176CC` reproduced. The parser/engine are reached on the success path; error
   paths free/close and return negative codes.
3. **Source→destination/length.** File size is obtained by the stat-shaped wrapper, passed to
   `malloc`, used as the `read` length and compared to the read return. The buffer is passed to the
   parser and engine, then freed. Runtime pointer gaps: heap base/allocator, the parser object's
   internal allocations, the `[obj+0x60]` driver method and the `0x400433BC` internal method.
4. **Alternative interpretation.** Considered and addressed in §10 (validator-only, SD-backup-only,
   post-return execution). None changes the no-RAM-handoff conclusion.
5. **Label fit.** PASS is not claimed: there is no entry chain. FAIL is claimed only for the
   *RAM-only execution* hypothesis, with a positively demonstrated update/write path and no loaded-
   byte transfer. The medium/driver and per-input conditionality are INCONCLUSIVE/UNKNOWN, not FAIL.

## 12. What is not shown / precise blocker

- **Not shown:** the actual runtime destination of `0x400433BC` / `[obj+0x60]`, the selected storage
  medium, NAND/eMMC/eSD/SPI partition or address, whether the write completed, and what the MMIO
  `0x1000003C` write triggers. No calibration/settings/boot-metadata write was identified in the
  inspected windows; that is a bounded negative, not proof of absence.
- **Blocker for a persistence-severity claim:** the indirect driver object. At `0x177C0` the code
  loads `ip=[r2,#0x60]`; at `0x400433BC` the actual method is loaded at `[sp+0x14]` after device
  setup. The slot addresses are known; the runtime targets are UNKNOWN.
- **Blocker for cold recovery:** no ROM/strap/partition bytes in the two slices; this route is the
  updater's card update, not proof that the updater is selected when main firmware is broken.
- **Scope of the negative:** no `ldr pc,...` and no `bx/blx r5` after the buffer is established in
  `[0x16F3C,0x17250)`; no loaded-byte transfer found in the inspected parser/engine windows. A
  computed dispatch outside those windows, a later boot stage, or a different instruction mode is
  not excluded.

## 13. One best next experiment

**Resolve the storage driver target behind `[obj+0x60]` for the Firmware1/Firmware2 write path,
then identify whether it is NAND, eMMC, eSD or SPI and whether the write is to a firmware slot or a
file.**

Smallest bounded step:
1. Start from `0x400A39B4` (the global used by `0x176CC`) and find where its object/`+0x60` slot is
   populated. `0x40042D48/0x40042DE0/0x40042E70` (device setup in `0x400433BC`) and the corresponding
   `0x176CC` path are the candidates.
2. Confirm with primary bytes which method is installed for the detected `storageType` and whether
   its address range is NAND/eMMC/eSD/SPI.
3. PASS: the slot resolves to a storage driver and the write target is a known firmware/resource
   medium. FAIL: the slot resolves to a non-persistent or read-only target.
4. INCONCLUSIVE: the slot remains a runtime/global object; record the exact object/slot and stop.

No device, media, USB, RAM, SD, flashing, or payload action is proposed.

## 14. Reproduction

```sh
shasum -a 256 firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin \
               firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
python3 scripts/disassembly/t034_verify.py                     # 42/42 PASS, exit 0

python3 scripts/disassembly/t034_probe.py dis    upd 0x16F3C 0x314
python3 scripts/disassembly/t034_probe.py dis    upd 0x16758 0x498
python3 scripts/disassembly/t034_probe.py dis    upd 0x1831C 0x1EF0
python3 scripts/disassembly/t034_probe.py dis    upd 0x176CC 0x180
python3 scripts/disassembly/t034_probe.py words  upd 0x17250 0x24
python3 scripts/disassembly/t034_probe.py xref   upd 0x40016F3C
python3 scripts/disassembly/t034_probe.py xref   upd 0x4001831C
python3 scripts/disassembly/t034_probe.py xref   upd 0x40016758
python3 scripts/disassembly/t034_probe.py lits   upd 0x1831C 0x1EF0
python3 scripts/disassembly/t034_probe.py memop  upd 0x1831C 0x1EF0
```

## 15. REA session record and closure

- Opened the **approved extracted UPD slice only** as a raw binary, `architecture=arm`,
  `base_address=0x40000000`, `entry_point=0x40000000`, Ghidra 12.1.4, language `ARM:LE:32:v7`,
  ephemeral source-immutable import. Hash reported by REA:
  `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`.
- `procedure_pseudo_code` for `0x40016F3C` returned Evidence
  `ev_49ceac06bca47fe498122d3d5f72a3ff0da56798e7bf01aeeba4b438abddadd3`; its pseudocode corroborates
  the open/stat/malloc/read/parser/engine/free dataflow and the `DAT_400172a0 = 0x4001831C` call.
- `procedure_pseudo_code` for `0x4001831C` and `0x400176CC` corroborated the checksum and the
  `FUN_400176cc` / `[obj+0x60]` / `DAT_40019434` write-shaped calls.
- `procedure_callers`: `0x40016F3C ← 0x4000FC70`; `0x4001831C ← 0x40016CAC, 0x40016F3C`.
- **Target closed**: `close_binary` returned `null`; a follow-up `binary_session` reported
  `{"open":false,"cleanup_pending":false}`. No REA database was retained, no firmware was materialized,
  and no original or extracted binary was written.

No shared findings, task board, README, historical report/script, `hardware/fcc-notes.md`, or
`findings/validation.md` was edited. Only the two task-owned scripts and this report were written.
