# T-079 — The op-0xA device call on the plain-file `boot` path (UPD 2.00)

**Decision class: `READ-ONLY PATH ESTABLISHED WITH LIMITATIONS`**

The single uncharacterised side effect on the validated plain-file `boot <file>` path
(UPD, Finding #42) is an **unconditional** indirect call at `0x4000FB40` through
`[dev+0x60]` with op `0xA`. This task resolves the object, the dispatch and the handler.
The call is a **read of the boot media's reserved/header region into the 64 KiB work
buffer `bufA`** for every media variant this updater supports. No write, erase or program
primitive is reachable from it. It executes *after* the file read and *before* the
copy/jump task is created, and its return value is used only for a log message.

---

## 0. Scope, inputs, conventions

| Item | Value |
|---|---|
| Primary slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` |
| Size / SHA-256 | 666,112 bytes / `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` (re-verified by every script) |
| Container provenance | source bytes `[0x000200, 0x0A2C00)` of the 2.00 UPDATER component (per extraction manifest) |
| Address convention | **PROVISIONAL** `VA = 0x40000000 + slice_file_offset`; `container_offset = slice_file_offset + 0x200` |
| Coding | ARM (A32) little-endian; **no Thumb** was needed or assumed in any function below |
| APP slice | `main-app_0x8FE3D20-0x9E1C120.bin`, SHA-256 `80350bd2…` — **not used**; UPD is self-contained for this question |
| Execution | none. Static/offline only. REA was not needed (all evidence is byte-exact from the slice). |

BSS note that matters throughout: the extracted slice ends at VA `0x400A2A00`. The
descriptor base pointer `0x4009DE2C` **is** in the slice (shipped word `0xFFFFFFFF`), but
the key table `0x400A39D0` and the registry control block `0x400A3A28` are **beyond**
end-of-slice (BSS). They are not statically readable here; what is established is the
code that writes them.

---

## 1. Claim table

| ID | Claim | Grade |
|---|---|---|
| **C1** | `0x4000FB40..0x4000FB54` is an unconditional `(*(dev+0x60))(0xA, bufA+0x800, -1)`; no branch exists inside the block | **PASS** |
| **C2** | `dev` is `0x4001A874(1)` = `0x4001ADC8(key_table[1])` = `[0x4009DE2C] + 0x64*index` | **PASS** |
| **C3** | `[0x4009DE2C]` is runtime-initialised; the only in-image initialiser is `0x4001AAAC`, called inside `0x400009C4`, which the boot selector `0x40001388` runs immediately before creating the monitor task | **PASS** (one early-exit block is UNKNOWN, §7-L6) |
| **C4** | Four alternative key-1 descriptors exist, chosen by `([0x10000058] & 0xE0)`: 0x80→SD, 0x00/0x20/0x40→NAND, 0xA0→eMMC, 0xC0→SPI; each sets descriptor `+0x60` to a distinct op-dispatch routine | **PASS** |
| **C5** | In all four dispatch tables op `0xA` resolves to a *distinct* stub that calls a media "reserved header read" function (`0x40025F10`, `0x4002CC34`, `0x40033DB0→0x40033004`, `0x4003A884`) | **PASS** |
| **C6** | Every one of those handlers writes into the caller-supplied buffer (`bufA+0x800`), ≤ 16 KiB, inside the 64 KiB `bufA` allocation; `bufB` (the image) is not touched | **PASS** |
| **C7** | The return value gates only `printf("Header read error")`; no control flow depends on it | **PASS** |
| **C8** | No BootInfo set/clear, calibration or factory-record write is reachable from the boot handler (bounded string/call negative over `0x4000F270..0x4000FBE8`) | **PASS (scoped)** |
| **C9** | ops 4 / 5 / 0x17 in the same table are guarded by pseudo-path bits on `r4` and are not executed for a plain file descriptor | **PASS** |

Re-derivation is automated: `scripts/disassembly/t079_dispatch_test.py` (65 assertions,
exit 0). Negative controls it enforces: op 5 and op 0xB do **not** resolve to the op-0xA
callee, and strap `0x60` registers **no** key-1 driver.

---

## 2. The call site (C1) — what exactly is executed

`0x4000F270` is `sp5k_boot_api.c`'s card-boot function (its error tags at
`0x4000F428/0x4000F53C/0x4000F5D4/0x4000F63C/0x4000F690/0x4000F72C` point to the file
string at container `0x40093757`). At function entry:

```
0x4000F28C  eb002d78  bl   0x4001A874          ; r0 = key 1 -> device object
0x4000F294  e1a08000  mov  r8, r0              ; r8 = dev, kept for the whole function
```

The plain-file flow reaches this block only after `vfsRead(fd, bufB, size)` returned
`size`:

```
0x4000FA68  bl   0x4004073C   ; vfsRead
0x4000FA6C  subs fp, r0, r5   ; 0 == exact-size read
0x4000FB0C  cmp  fp, #0
0x4000FB10  beq  0x4000FB24   ; success
...
0x4000FB24  e2040407  and  r0, r4, #0x7000000
0x4000FB28  e3500402  cmp  r0, #0x2000000
0x4000FB2C  e59f6108  ldr  r6, [pc, #0x108]   ; = 0x400A2CB8 (boot struct)
0x4000FB30  13a00080  movne r0, #0x80
0x4000FB34  03a00082  moveq r0, #0x82
0x4000FB38  e3a01082  mov  r1, #0x82
0x4000FB3C  eb016d98  bl   0x4006B1A4        ; misc clock/power
0x4000FB40  e5961004  ldr  r1, [r6, #4]      ; r1 = boot+0x04 = bufA
0x4000FB44  e5983060  ldr  r3, [r8, #0x60]   ; r3 = dev->method_60
0x4000FB48  e3a0000a  mov  r0, #0xa          ; op = 0xA
0x4000FB4C  e2811b02  add  r1, r1, #0x800    ; arg1 = bufA + 0x800
0x4000FB50  e3e02000  mvn  r2, #0           ; arg2 = -1 ("default")
0x4000FB54  e12fff33  blx  r3
0x4000FB58  e3500000  cmp  r0, #0
0x4000FB5C  0a000001  beq  0x4000FB68        ; success: fall through, no action
0x4000FB60  e59f00f8  ldr  r0, [pc, #0xf8]   ; = 0x4009381D "Header read error\n"
0x4000FB64  eb01ac26  bl   0x4007AC04        ; log only, no branch on the result
0x4000FB68  e596101c  ldr  r1, [r6, #0x1c]   ; continue to task creation
```

Container ranges: call block `[0x00FD24, 0x00FD58)`; failure string pointer pool
`0x4000FC60` → `0x4009381D`.

**There is no conditional branch inside `0x4000FB24..0x4000FB54`** — the assertion is
programmatic (`t079_dispatch_test.py`). The only register input other than `dev` and the
boot struct is the clock call at `0x4000FB3C`.

The 13 `ldr r3,[r8,#0x60]` sites inside `0x4000F270` were enumerated (raw encoding
`E5983060`): 12 sit inside pseudo-path blocks guarded by
`r4 & 0x7000000` / `r4 & 0x88000000` / `r4 & 0x8000000` (op 4, op 5, op 0x17). Only
`0x4000FB44` is on the plain-file path. For a plain file `r4` is the `vfsOpen` descriptor
(≤ 0xFF: the close test at `0x4000FBC4` is `ands r0,r4,#0xff`), so all those blocks are
skipped (C9).

---

## 3. Object resolution (C2, C3) — the `disk_logi.c` registry

### 3.1 The accessor chain

```
0x4001A874  e92d4007  push {r0,r1,r2,lr}
0x4001A878            add  r1, sp, #4
0x4001A87C            bl   0x4001A844           ; key -> &index
0x4001A880            cmp  r0, #0
0x4001A884            movne r0, #0             ; lookup failed -> NULL
0x4001A88C            ldr  r0, [sp, #4]        ; index
0x4001A890            bl   0x4001ADC8           ; -> descriptor
```

`0x4001A844(key, out)` (`[container 0x01AA44, 0x01AA9C)`):

```
ldr r3,[pc,#0x24] -> 0x400A39D0          ; key table
ldrb r2,[r3, key, lsl #1]                ; validity byte (== 1 means valid)
addeq r0, r3, key, lsl #1 ; ldrbeq r3,[r0,#1] ; moveq r0,#0 ; streq r3,[r1]
movne r3,#0xffff ; strne r3,[r1] ; movne r0,#1
```

`0x4001ADC8(index)` (`[0x01AFC8, 0x01AFDC)`):

```
ldr r3,[pc,#0xc] -> 0x4009DE2C
mov r2,#0x64
ldr r3,[r3]
mla r0, r2, r0, r3        ; dev = base + 0x64*index
```

So `dev+0x60` is **word 24 of a 0x64-byte descriptor** (the last word of the entry).

### 3.2 Who fills the base, the table and the entries

`[0x4009DE2C]` in the shipped slice is `0xFFFFFFFF` (sentinel). Exactly one function
stores a real base:

`0x4001AAAC` (`disk_logi.c`; error string at `0x4001AB00` → `0x40095067`), container
`[0x01ACAC, 0x01AD88)`:

```
0x4001AAB4 ldr r3,[0x4009DE2C]
0x4001AABC cmn r3,#1 ; beq -> allocate
0x4001AAE0 mul r6,#0x64,count        ; alloc count*0x64 bytes
0x4001AAE8 bl 0x4007F6DC             ; malloc
0x4001AAF8 str r0,[0x4009DE2C]       ; base
0x4001AB20 bl 0x40088230             ; memset(base,0,count*0x64)
0x4001AB34..0x4001AB48  for i in 0..count-1: entry[i].word0 = 0xFFFFFFFF
0x4001AB54 str base,[0x4009DE2C]
0x4001AB58..0x4001AB60 [0x400A3A2C]=count, [0x400A3A30]=0
```

`0x4001ABA0(template, 0x64)` registers one descriptor (`[0x01ADA0, 0x01AE4C)`): it
linearly scans the `count` entries for a free slot (`entry[0] == 0xFFFFFFFF`) and
`memcpy`s the template in, or matches an existing `entry[0]`; then

```
0x4001AC38 ldr r1,[template]      ; key = template word 0
0x4001AC3C bl 0x4001A7C8          ; key table[key] = {valid=1, index}
```

`0x4001A7C8` (`[0x01A9C8, 0x01A9FC)`) writes the key table at `0x400A39D0`:

```
strb r2(=1), [table, key, lsl #1]
strb r0(index), [table, key, lsl #1 + 1]
; special case key == 1: also aliases entries 0 and 7
strbeq r0,[table,#0xf] ; strbeq r0,[table,#1]
strbeq r1,[table,#0xe] ; strbeq r1,[table,#0]      (r1 == 1 validity)
```

So **key 1 is additionally reachable as key 0 and key 7** — a fixed "primary boot disk"
alias, not a second device.

### 3.3 Initialisation ordering (C3)

The allocator's callers (raw scan over the slice): `0x40000C74`, `0x40000E34`,
`0x4000D268`; the latter re-registers the registry contents after a teardown
(`0x4001ACB8` sets `[0x4009DE2C] = -1` and frees). The two boot-time sites are both
inside `0x400009C4` (nearest preceding prologue: `0x400009C4 push {r4-r11,lr}`; no other
function prologue between them), which is the "attempt boot" routine T-072 identified:

```
0x40001388 bl 0x40068D7C
0x4000138C bl 0x400401A4
0x40001390 bl 0x400009C4        ; <- registry init + media registration + boot attempt
0x40001394 pop {r4,r5,r6,lr}
0x40001398 b  0x400007F4        ; <- create the command monitor (fallback)
```

Inside `0x400009C4`:

* normal path: `0x40000C6C bl 0x4000E558; 0x40000C70 mov r0,#3; 0x40000C74 bl 0x4001AAAC`
* alternate path (entered at `0x40000D0C` when `0x4006B194() & 0x80 != 0`, after a
  16-byte config copy from `0x10004000`): `0x40000E24 bl 0x4001AD68; cmp r0,#0;
  bne skip; 0x40000E30 mov r0,#3; 0x40000E34 bl 0x4001AAAC`

In both cases the allocator is followed immediately by the media registration below. The
`boot` command can only be typed after the monitor exists (`0x400007F4`), i.e. **after**
`0x400009C4` returned. The equality of "3 slots" and "1 media + key 2 + key 5" is exact
(§4).

Residual unknown: the branch at `0x40000A04` (`[0x10004000+0xb4] == 0`) and the early
exit at `0x40000A0C`/`0x400010C0` were not exhaustively enumerated. If neither allocator
site ran, `0x4001A874(1)` returns 0 and `0x4000FB44` would fault on `[0x60]` — a crash,
not a write (see §7 L6).

---

## 4. `[dev+0x60]` dispatch (C4) — four media variants

Inside `0x400009C4` the strap register `0x10000058` is read as a halfword and masked with
`0xE0`; the field selects at most one key-1 registrant:

| `[0x10000058] & 0xE0` | branch | registrant | descriptor `+0x3C` (media method) | module (from `*.c` xrefs) | descriptor `+0x60` (dispatch) |
|---|---|---|---|---|---|
| `0x00` | `0x40000CC8` → `0x4002BDE8(1)` → `0x40000CD8` | `0x4001BE6C` | `0x4002BC1C` | libnand/nand.c | `0x4001BB80` |
| `0x20` | `0x40000CA8` → `0x40000CD8` | `0x4001BE6C` | `0x4002BC1C` | libnand | `0x4001BB80` |
| `0x40` | `0x40000CD0` → `0x4002BDE8(2)` → `0x40000CD8` | `0x4001BE6C` | `0x4002BC1C` | libnand | `0x4001BB80` |
| `0x80` | `0x40000CC4` → `0x40000CE8` | `0x4001BAA8` | `0x4001E0E8` | libsd/sd_core.c | `0x4001B810` |
| `0xA0` | `0x40000CB0` → `0x40000CF0` | `0x4001D7F0` | `0x40033974` | libemmc/emmc_isp.c | `0x4001D5A8` |
| `0xC0` | `0x40000CB8` → `0x40000CE0` | `0x4001DBE8` | `0x40038744` | libspi/spi_core.c | `0x4001D8C8` |
| `0x60`, `0xE0` | `0x40000CF8` | — (error print, `bl 0x4007AC04`) | — | — | — |

Key 2 (`0x4001B4E4`, `+0x60=0x4001B36C`) and key 5 (`0x4001B744`, `+0x60=0x4001B5CC`) are
registered unconditionally at `0x40000C78/0x40000C7C` (or `0x40000EB8/0x40000EBC`), which
is why the allocation is exactly 3 entries.

Registrant starts (container): `0x4001BAA8` → `0x01BCA8`, `0x4001BE6C` → `0x01C06C`,
`0x4001D7F0` → `0x01D9F0`, `0x4001DBE8` → `0x01DDE8`; each ends with
`bl 0x4001ABA0` (`0x4001BB3C / 0x4001BF00 / 0x4001D884 / 0x4001DC7C`).

### 4.1 Op switch shape (verified, not inferred)

Each `+0x60` routine is a varargs-style op dispatcher: it saves `r0..r3`, reads the saved op
back from the stack into `r3` (`r4` in the SPI dispatcher), stores a pointer to the saved `r1..r3` in the frame, then

| dispatcher | op bound | jump table loader | table base | op 0xB (default) block |
|---|---|---|---|---|
| `0x4001B810` | `cmp r3,#0x16` @ `0x4001B824` | `ldrls pc,[pc,r3,lsl#2]` @ `0x4001B828` | `0x4001B830` | `0x4001BA18` |
| `0x4001BB80` | `cmp r3,#0x17` @ `0x4001BB94` | @ `0x4001BB98` | `0x4001BBA0` | `0x4001BC00` |
| `0x4001D5A8` | `cmp r3,#0x15` @ `0x4001D5BC` | @ `0x4001D5C0` | `0x4001D5C8` | `0x4001D620` |
| `0x4001D8C8` | `cmp r4,#0x17` @ `0x4001D920` | `ldrls pc,[pc,r4,lsl#2]` @ `0x4001D924` | `0x4001D92C` | `0x4001D98C` |

Note `0x4001D8C8` first routes ops `>= 0xFFFFFF00` (negative values) through a string
comparison at `0x4001D8D4..0x4001D91C`; `op = 0xA` is a small positive and takes the
jump table at `0x4001D920`.

---

## 5. op `0xA` handlers (C5, C6) — all four are header **reads**

Table entries (word addresses, verified by `t079_jumptable.py` and the test script):

| media | table entry word | stub | callee | callee evidence |
|---|---|---|---|---|
| SD | word @ `0x4001B858` → `0x4001B93C` | `0x4001B93C ldr r3,[sp,#0xc]; ldm r3,{r0,r1}; 0x4001B944 bl 0x40025F10` | `0x40025F10` | calls `0x40020978`, which carries the **`sdRead`** error tag (`0x4008B526`, used at `0x40021124`); returns 0 only if exactly `0x4000` bytes were read |
| NAND | word @ `0x4001BBC8` → `0x4001BCB8` | `… 0x4001BCC0 bl 0x4002CC34` | `0x4002CC34` | error tag **`nandRsvHeaderRead`** (`0x4008B688` used at `0x4002CCFC`); `malloc(0x4000)` → device read via `[dev+0x2c]` → `memcpy(dst=caller buf, src=malloc, 0x4000)` |
| eMMC | word @ `0x4001D5F0` → `0x4001D6DC` | `… 0x4001D6E4 bl 0x40033DB0` → tail-call `0x40033004` | `0x40033DB0` | `0x40033004` references the **`Err eMMC:CMD 17/18 err code`** path (`0x400330FC`) — CMD17/18 are multi/single block **read** commands; 0x20 blocks into the supplied buffer |
| SPI | word @ `0x4001D954` → `0x4001DA44` | `… 0x4001DA4C bl 0x4003A884` | `0x4003A884` | error tag **`spiRsvHeaderRead`** (used at `0x4003A948`); calls `0x4003799C` (`spiValidBlkSearch`, read+table build) and `0x40036210` (`spiSectRead`, tag at `0x40036268`) with `(offset, 0x20, buf)` |

Data flow on this path (all four): the dispatcher loads the two meaningful saved
arguments `(a,b) = (bufA+0x800, -1)` and the handler treats `-1` as "use default"
(media-specific default LBA/offset). Lengths:

* SD `0x40025F10`: `ldr r0,[dev] ; sd_read(dev, lba=(0x4006B194()&1), 0x20, buf)` → `0x20*0x200 = 0x4000`
* NAND `0x4002CC34`: reserved-header read → `0x4000`
* eMMC `0x40033DB0`→`0x40033004`: `0x20` blocks → `0x4000`
* SPI `0x4003A884`: `spiRsvHeaderRead` → `0x20` sectors → `0x4000`

`bufA` is `malloc(0x10000)` stored at `boot+0x04` (`0x4000F614/0x4000F678`), so
`[bufA+0x800, bufA+0x4800)` is inside it. `bufB` (the file image, `boot+0x10`) is a
separate allocation and is not an argument to any of these handlers. **C6 PASS.**

`+0x60` word check for the shipped image (each is a code address inside the slice, and
each dispatch table's `+0x60` differs): `0x4001B810`, `0x4001BB80`, `0x4001D5A8`,
`0x4001D8C8`. Negative control: none of the four op-0xA stubs is the default block
(`0x4001BA18`, `0x4001BC00`, `0x4001D620`, `0x4001D98C`), and op 5 goes elsewhere in all
four tables.

### 5.1 A note on T-072's "op 5 is write-shaped"

The op-5 entries were decoded as a side effect of the table work. They are **not** the
op-0xA handler and are unreachable for plain files, but the earlier characterisation
should be revisited:

* NAND op 5 (`0x4001BC68`) → `0x4002C88C`, whose own error tag is `nandFwRead`
  (string `0x4008B671`, used at `0x4002C900`);
* SD op 5 (`0x4001B8EC`) → `0x40025958`, which calls the same `0x40020978` (`sdRead`)
  with a byte-address-derived LBA;
* SPI op 5 (`0x4001D9F4`) → `0x4003A4FC`, whose body references `spiFwRead`
  (string `0x4008B853`, used at `0x4003A560`).

So "op 5 is a write" is not supported by the callee tags in the UPD slice. It does not
change this task's verdict (op 5 is off-path for plain files), but T-080 should confirm
or refute it, because T-072 used it as an argument *against* assuming op 0xA harmless.

### 5.2 What the op-0xA handler is *not*

The SPI driver also contains a write-capable reserved-area routine,
`0x40039E94` (`spiRsvSizeChk`, calls `spiSectWrite`/`spiBlockErase`/`spiDefectBlkMark`).
It is **op 0**, not op 0xA (`0x4001D92C[0] = 0x4001D994 → bl 0x40039E94`). This was
checked explicitly because a one-entry table-index error here would turn a read into a
flash rewrite.

---

## 6. Per-operation classification of the plain-file path

Call graph `0x40009D84 (boot cmd) → 0x4000F270 → task 0x4000F1B0 → 0x4001219C →
0x400123DC`, plus the op-0xA handler. "Reachability" is per the CFG of `0x4000F270` for a
plain file descriptor (`r4` ≤ 0xFF, no pseudo-path prefix).

| # | Operation | Site | Class | Evidence |
|---|---|---|---|---|
| 1 | `vfsOpen(path,0,0)` | `0x4000F408` → `0x4004061C` | **MANDATORY** | fd in `r4`; mode mapping `flags 0 → internal 3` (semantics UNKNOWN) |
| 2 | `vfsFileSizeGet` | `0x4000F434` → `0x4004151C` | **MANDATORY** | T-072 §3.1 |
| 3 | `malloc(0x10000)` bufA, `malloc(roundup(size))` bufB | `0x4000F618`, `0x4000F708` | **MANDATORY** | RAM only |
| 4 | clock/power/peripheral setup (`0x40066558`, `0x40067A4C(5)`, `0x40066B34`, `0x4006A340(1)`, `0x400662B0`, `0x4006B1A4(0x82)`) | `0x4000F738..0x4000F778`, `0x4000FB3C` | **MANDATORY** | SoC registers; volatile |
| 5 | global cache invalidate + `str 0x0001D406,[0x3F004000]` | `0x4000F778` → `0x400007C0` | **MANDATORY** | volatile SoC window |
| 6 | `vfsLseek` | `0x4000FA54` → `0x40040820` | **MANDATORY** | see T-072 §5.4 (offset ambiguity; short read aborts) |
| 7 | `vfsRead(fd,bufB,size)` | `0x4000FA68` → `0x4004073C` | **MANDATORY** | exact-length check at `0x4000FA6C` |
| 8 | **`dev->fn(0xA, bufA+0x800, -1)`** | `0x4000FB40..0x4000FB54` | **MANDATORY — resolved: media header READ** | §4–§5; result only logged |
| 9 | `printf("Header read error\n")` | `0x4000FB60` | **CONDITIONAL** (op-0xA return != 0) | log only; no branch |
| 10 | task create (`0x40082474`), semaphore | `0x4000FB94..0x4000FBC0` | **MANDATORY** | Finding #42 |
| 11 | `vfsClose(fd)` | `0x4000FBCC` → `0x400406FC` | **MANDATORY** (after the task exists) | §7 L2 |
| 12 | `free(bufB)` | `0x4000FBD4` | **MANDATORY** | RAM |
| 13 | DMA copy to entry + `blx r4` | task `0x4000F1B0` → `0x4001219C`/`0x400123DC` | **MANDATORY** | Finding #42 (validated) |
| 14 | device ops 4 / 5 / 0x17 | `0x4000F4C4/4D4/4E8/4F8/6A8/8AC/8E8/8FC/958/9C4/9D4/FA9C/FACC` | **UNREACHABLE for plain file** | guards on `r4 & 0x7000000`, `0x88000000`, `0x8000000`; plain fd small |
| 15 | BootInfo set/clear / priority | — | **NOT FOUND (scoped)** | no reference in `0x4000F270..0x4000FBE8`; matches T-072 §6 |
| 16 | calibration / factory-record write | — | **NOT FOUND (scoped)** | no `calib`/`factory`/`info` string referenced from the handler or the stub (automated string-reference scan) |
| 17 | NAND/SPI/eMMC/SD write, erase, program | — | **NOT FOUND** on the op-0xA subgraph | §5; op 0 of the SPI driver (write-capable) is not reached |
| 18 | card-side effects of a read (SD CMD12/CMD13, NAND ECC) | inside handlers | **NON-PERSISTENT (protocol-level)** | no write/erase/program command issued |

---

## 7. Limitations, negative-result scope, alternatives

* **L1 — strap value is runtime.** `[0x10000058] & 0xE0` is a hardware register; its
  value on a real X half is not derivable from this slice. Mitigation: **all four**
  possible key-1 drivers were resolved and all four op-0xA handlers are reads, so the
  verdict does not depend on the value (for valid straps).
* **L2 — FS layer not surveyed.** `vfsClose` (`0x400406FC`) → `0x4004B0C0` →
  FS-driver close method (`[[file+0x264]+0x48]` at `0x4004B14C`). If a *pre-existing*
  dirty cache buffer existed (from an earlier command, not from `boot`), a close could
  flush it. Nothing on this path dirties a buffer. This is a latent condition, not an
  operation the boot path performs; it is the main residue behind "WITH LIMITATIONS".
* **L3 — SD lazy init.** `0x40025F10` calls `0x40021D78(1)` only if `[0x400A3BF0]==0`.
  On any path where the same SD device served the VFS read it is already initialised.
  SD init commands are non-persistent by protocol; this init was not surveyed further.
* **L4 — BSS beyond the slice.** Key table `0x400A39D0` and control block `0x400A3A28`
  are outside the extracted component. Their runtime values are not observable here, but
  they are fully determined by `0x4001A7A4/0x4001A7C8/0x4001AAAC`.
* **L5 — address convention.** `VA = 0x40000000 + offset` is provisional (T-072
  convention). All ranges above are given in both file and container coordinates.
* **L6 — invalid strap / early exit.** If `[0x10000058]&0xE0 ∈ {0x60,0xE0}`, no key-1
  descriptor is registered; `0x4001A874(1)` returns 0 and `0x4000FB44` loads `[0x60]` →
  data abort *before* anything executes. Same for the un-enumerated early exit at
  `0x40000A0C`/`0x400010C0`. A crash is not a persistent write, so the class is
  unaffected, but it is a robustness caveat for any hardware experiment.
* **Blind spots of the negatives.** The "no write" statements are scoped to direct
  calls/tags in the named ranges. They do not exclude: computed/indirect targets inside
  a media driver (e.g. `[dev+0x2c]` in the NAND path), vendor FTL behaviour triggered by
  a read, or write paths in the FS layer beneath `vfsRead`/`vfsClose` (L2).
* **Best alternative interpretation:** op 0xA could be a "mount/validate disk header"
  that happens to be implemented as a read; if a media driver's read helper performs
  lazy repair (bad-block relocation on ECC failure), a write could occur inside a
  *read-named* primitive. No such repair call exists in the four handlers' direct call
  lists (`sdRead` chain: no `sdWrite`; `nandRsvHeaderRead`: read+memcpy only;
  eMMC CMD17/18; `spiRsvHeaderRead`: `spiSectRead`), but L2-style indirect effects are
  not formally excluded.

---

## 8. Effect on Finding #42

No precondition of the validated chain changes.

* The call happens **after** the exact-size `vfsRead` (`0x4000FA68`) and **before**
  `0x40082474` creates the copy/jump task (`0x4000FBAC`).
* Its arguments are `bufA+0x800` (not `bufB`), `-1`, and op `0xA`; its result is consumed
  only by the `printf` at `0x4000FB60`.
* It does not touch `boot+0x10` (bufB), `boot+0x14` (len) or `boot+0x18` (entry).
* Therefore the execution chain `bufB → task 0x4000F1B0 → 0x4001219C → copy to entry →
  blx` still starts from the bytes read from the card file, unchanged.

The only thing this task removes is T-072's "silent failure could still write" caveat:
the call is a header read whose failure is logged and ignored.

---

## 9. Artifacts and reproduction

All scripts are read-only, deterministic, verify the slice SHA-256 first, and live under
`scripts/disassembly/`:

| Script | Purpose |
|---|---|
| `t079_lib.py` | slice loading, hash check, VA↔file math, ARM/Thumb disassembly helpers |
| `t079_dispatch_test.py` | **the test**: 65 assertions covering C1–C9 incl. negative controls; exit 0 = PASS |
| `t079_xref.py` | literal-pool xref (used to prove `[0x4009DE2C]` has one writer) |
| `t079_callers.py` | direct `B/BL`, literal-load and `movw/movt` xref |
| `t079_desc.py` | stack-template descriptor reconstruction (desc[+0x00 .. +0x60]) |
| `t079_jumptable.py` | `ldrls pc,[pc,Rn,lsl#2]` table decode |
| `t079_modmap.py` | maps `*.c` module strings to referencing code (driver identification) |
| `t079_strings.py` | printable-run dump near a VA (tag identification) |

```
python3 scripts/disassembly/t079_dispatch_test.py     # exit 0, "RESULT: PASS (all assertions)"
```

Key raw words quoted above are re-read by the test, including `0xE5961004`,
`0xE5983060`, `0xE3A0000A`, `0xE2811B02`, `0xE3E02000`, `0xE12FFF33` at `0x4000FB40..54`,
and the four jump-table entries `0x4001B858`, `0x4001BBC8`, `0x4001D5F0`, `0x4001D954`.

Failures during this task (kept for honesty): first draft of `t079_xref.py` used the
wrong capstone PC register number (`mem.base != 15`) and an early draft of the dispatch
test compared op-0xB against the word *after* the jump table instead of the out-of-range
branch target. Both were fixed before the results above; the second one is exactly the
class of off-by-one that this task warns about (my first SPI reading used table entry 0
instead of entry 0xA and would have produced a false "op 0xA erases SPI flash").

---

## 10. What T-080 must independently re-derive

1. **The jump tables.** Decode `0x4001B828`, `0x4001BB98`, `0x4001D5C0`, `0x4001D924`
   with an independent decoder (Ghidra/objdump), confirm table base = loader+8 and that
   entry 0xA is `0x4001B93C` / `0x4001BCB8` / `0x4001D6DC` / `0x4001DA44`.
2. **The object identity.** Confirm `0x4001A874(1)` returns `[0x4009DE2C] + 0x64*idx`,
   that the descriptor is the 0x64-byte copy made by `0x4001ABA0`, and that `+0x60` is
   the op-dispatcher word (in particular that the SPI object's `+0x60` is `0x4001D8C8`
   and its op 0xA is `0x4003A884`, **not** `0x40039E94`).
3. **Read direction per handler.** For each of the four op-0xA callees, show the data
   moves device→`bufA+0x800` (not the reverse), and that no write/erase/program call is
   on the direct subgraph.
4. **The bounded negatives**: BootInfo/calibration references, and ops 4/5/0x17 guards.
5. **L2**: decide whether `vfsClose` can flush pre-existing dirty metadata, and whether
   that is in scope for a "no persistent write on `boot`" claim.
6. Re-check the §5.1 correction (op 5 = `nandFwRead`/`sdRead`/`spiFwRead`, not an
   obvious write) since T-072's caveat used it.

**Single best next experiment (static, cheap):** take the same stack-template +
jump-table reconstruction and apply it to the **other** `+0x60` op numbers that the
`:MB_RAWC` / `:DEF_RAWC` routes use (op 5, op 0x17, op 4). That would either confirm or
retire the "rawc route writes" assumption without touching hardware, and it reuses the
`t079_*` scripts unchanged.

*No hardware work is justified or implied by this report.*
