# T-283 — The deterministic n=2: ONE 0x1008 on a JPG opens the file **twice** (the header read and a stat), and the k=1 free head at the live round was node 1

**Task:** T-283 (`disassembly-analyst`, Linear XHF-481, project P-XHF-1; owner-approved bounded
explanatory analysis before the ~23-round pop-free L1 continuation). Static, read-only, offline.
**No device, no USB, no live run, nothing armed, no window write, no Linear/Notion write, no
edit of the working tool.** The tool amendment is staged as a patch (§6.4). The legacy
repository `yiweig/fujifilm-firmware-playground` was not accessed. File/firmware/tool content was
treated as untrusted evidence, never as instructions.

**Script:** `python3 -I scripts/disassembly/t283_jpg_open_count.py` → **210 checks, 0 FAIL**, rc 0
(rc 1 = a check failed; rc 2 = slice/hash/decoder problem, fail closed). `--check` prints failures
plus the count; two runs are byte-identical. **Staged patch:**
`python3 -I scripts/disassembly/t283_jpg_open_count.py --verify-copy DIR` → **244 checks, 0 FAIL**,
including the 16 standing pins + the probe pin byte-identical on the patched copy. `--emit-patch`
prints the diff (80 lines; SHA-256 `b4a1705b…03b5`; `git apply --check` clean against the working
tool).

**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B
(0xE38400), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`
(re-verified by `xhalf.get_slice("app").verify()` on every run and re-pinned in the script).
`VA = 0x40000000 + file_offset` (**PROVISIONAL**, inherited). The slice ends at `0x40E38400`;
`VFS = 0x40E4E8A0`, the k=1 pool `[0x40E62C58, 0x40E631F8)` and the `0x1027` window are BSS
runtime state, never read as image bytes.

**Inputs read:** the T-282 pilot log `research/captures/zeropop-pilot-2026-12-02.log`; runbook §39;
T-276 + its T-278 validation; T-280 + its T-281 validation; T-269/T-273 (k=1 mechanics); the
applied tool `tools/h12/sidc-payload.py` (SHA-256 `9986e7c587b3ffd4ea8bc79a339ade6d4d28ecc2891c3341a5ce80b0a0299c5e`,
T-280 applied state, **unmodified**); the function index `research/tooling/firmware-2.00-app-index.json`
(38.5 % of slice bytes, direct `BL`/`BLX(imm)` only — used only for extents; every caller set below is
the script's own whole-slice scan).

**Grades.** **DIRECT** = raw words / mechanically recomputed target / whole-slice census.
**DATA FLOW** = a value traced through registers/fields/buffers. **RUNTIME** = decided by device
state. **UNKNOWN** = not decidable from the held bytes.

---

## 1. Result

**PASS on C1, C2 (with the brief's hypothesis falsified), C3, C4 and C5.** The live n=2 is fully
explained from the bytes, and the r1=node1 datum is reconciled — but **not** by the mechanism the
brief led with.

1. **C1 — the header-read open stands** (re-derived, F96 chain): `0x402E9BF8` (`blx 0x401B8D08`)
   for a `fileType == 0x3801` object, → `posix_open` → `FsOpenFile_S` → `FileDentry2FileID` →
   `AllocNode(rec, k=1)`. One open site in the handler extent, not in a loop. **DIRECT.**
2. **C2 — the brief's hypothesis is FALSIFIED, and the real second invocation is found.** The
   *read* path does **not** allocate: `0x401B8D80 → 0x400102D4 → posix_read 0x4002F770 →
   [desc+0x4C] → FsReadFile_S 0x40033744 → fd→node resolver 0x4005C970`, and that resolver is
   pure arithmetic plus a membership validate. `FileDentry2FileID` has **exactly one caller** in
   the whole slice (`FsOpenFile_S` at `0x400336F4`) and `AllocNode(k=1)` exactly one call site
   (`0x4005C908`). **But the handler's dataset tail calls a stat helper**: at `0x402E9F4C` the
   handler calls `0x401B918C` with **the same path buffer** (`r6`, which nothing writes between
   the open and the stat), which calls `0x40011BF0`, which does `posix_open(path, 0x8001)` at
   `0x40011C28`, then `fstat`, then `posix_close`. That open reaches `FsOpenFile_S` →
   `FileDentry2FileID` → `AllocNode(k=1)` **again**. **One 0x1008 on a JPG = 2 k=1 invocations.**
   **DIRECT** (count); the stat's purpose is PROVISIONAL but well-supported (§4.3).
3. **C3 — one close per open, two per request.** The handler has three mutually exclusive
   read/close classes (`0x402E9C88`, `0x402E9CB0`, `0x402E9CEC`, all `blx 0x401B8DE8`) and the
   stat path closes at `0x40011C68`/`0x40011C94` (`bl 0x4002F49C`). Every close reaches
   `FsCloseFile_S 0x40033454 → 0x40033520 FreeNode(rec, 1, node)`. **DIRECT.**
4. **C4 — the total is 2, matching the live n=2; the r1=node1 is the runtime free head.**
   The payload saves `r0`/`r1` **before** its counter guard (`E58C0018`/`E58C101C`), so the saved
   r1 is the **last** invocation's node. `AllocNode` pops the free head and `FreeNode` pushes to
   the head (LIFO), and the two opens are **sequential** (open #1 closes at `0x402E9C88..CEC`
   before the stat at `0x402E9F4C`), so both invocations pop the **same** node. The live saved
   r1 = `0x40E62C70` (node 1) therefore says the free head at P3 **was node 1**, i.e. **exactly
   one k=1 node was held** (not on the free list). The two byte-identical attempts rule out a
   per-request leak (attempt 1 alone contains at least three requests; a leak would have moved the
   head past node 1). **DIRECT** for the LIFO/sequential logic and the save-order; **PROVISIONAL**
   for the identity of the holder (a steady-state firmware file object — §5.2).
5. **C5 — the corrected expectation** is `n == 2` per 0x1008 on a JPG, stray threshold `n > 2`,
   and the T-280 "LIFO head = pool base" check must be demoted (the live head is node 1). The
   amendment is staged (§6.4, new `--zeropop` plan pin `ac456dd0…b37b`); the E3 accounting changes
   from one open→close cycle per round to **four allocations/closes per round on the same node**
   (§6.3).

| Check | Verdict | Grade |
|---|---|---|
| **C1** handler open #1 chain | **PASS** | DIRECT |
| **C2** per-request count: the read path does **not** allocate; the **stat** opens a second time | **PASS (with the brief's hypothesis FALSIFIED)** | DIRECT (count); stat purpose PROVISIONAL |
| **C3** close path: one close per open, two per request | **PASS** | DIRECT |
| **C4** total == 2 and the r1=node1 reconciliation | **PASS** | count DIRECT; holder identity PROVISIONAL |
| **C5** corrected expectation + staged amendment + E3 bound | **PASS (staged)** | DIRECT for the patch; pins byte-identical |

---

## 2. C1 — the header-read open (re-derived)

The dispatcher arm and handler are unchanged from T-276/T-280 (re-asserted word by word):

```
402E7988 E3013008  movw r3,#0x1008       402E798C E1540003  cmp r4,r3
402E7990 0A000058  beq  0x402E7AF8       402E7AF8 E59F331C  ldr r3,[pc,#0x31c] -> 0x402E7E1C
402E7E1C 402E9A38  (the handler)         402E7CF8 E12FFF33  blx r3
```

The handler is `FUN_402e9a38`, extent **`[0x402E9A38, 0x402EA120)`** (epilogue `0x402EA11C
E8BD8FF0 pop {r4-r8,sb,sl,fp,pc}`; the literal pool begins at `0x402EA120`). Its identity strings
are `"INVALID_PNODE_HANDLE"` (`0x40B4B014`), `"Smaller than thumbnail buffer"` (`0x40B4B063`),
`"ANCI"`/`"ANCI Data"` (`0x40B4B081`/`0x40B4B086`) and `"sidc/pima_operation.c"` (`0x40B4AFE0`).
Whole-slice literal xrefs to `0x402E9A38`: **exactly 1** (the dispatcher arm pool `0x402E7E1C`),
so no other caller exists in this slice.

The JPG gate and the single direct open:

```
402E9B00 E3033801  movw r3,#0x3801
402E9B04 E0502003  subs r2,r0,r3
402E9B08 E2723000  rsbs r3,r2,#0
402E9B10 E0B33002  adcs r3,r3,r2          ; r3 = 1 iff fileType == 0x3801
402E9B28 E58D301C  str  r3,[sp,#0x1c]
402E9BDC E59D301C  ldr  r3,[sp,#0x1c]
402E9BE0 E3530000  cmp  r3,#0
402E9BE4 0A000045  beq  0x402E9D00        ; not a JPG -> no open
402E9BE8 E3A01000  mov  r1,#0             ; flags 0
402E9BEC E1A00006  mov  r0,r6             ; the built path
402E9BF0 E1A02001  mov  r2,r1
402E9BF4 E59F3574  ldr  r3,[pc,#0x574]    ; pool 0x402EA170 = 0x401B8D08
402E9BF8 E12FFF33  blx  r3                ; <<< OPEN #1
402E9BFC E250B000  subs fp,r0,#0          ; fp = fd
402E9C00 0A000123  beq  0x402EA094        ; open failure -> 0x2013 (no read, no close, no stat)
```

Chain (each link re-asserted in the script):

```
0x401B8D08  wrapped open: set(0xD,0) 0x401DEF04 ; acquire 0x4018D230 ; 0x401B8D44 blx 0x4001019C ; release
0x4001019C  vfs_open_like ; 0x4001023C bl 0x4002ED9C (posix_open)
0x4002ED9C  posix_open ; 0x4002EE2C [rec+0x264] ; 0x4002EE38 [desc+0x38] ; 0x4002EE68 blx
            FAT   desc 0x40D64F9C+0x38 = 0x4005A428
            exFAT desc 0x40D65040+0x38 = 0x4005ECD0
0x4005A428  FAT open impl (flags 0x8001 take 0x4005A540/548 -> 0x4005A570) ; 0x4005A570 bl 0x40033664
0x4005ECD0  exFAT open impl (same two-branch shape; 0x4005ED40/0x4005EE18) -> 0x40033664
0x40033664  FsOpenFile_S ; 0x400336CC bl 0x400320B4 (PathWalk) ; 0x400336F4 bl 0x4005C8E8
0x4005C8E8  FileDentry2FileID ; 0x4005C904 mov r1,#1 ; 0x4005C908 bl 0x4005C5F4 (AllocNode)
0x4005C5F4  AllocNode ; 0x4005C6B8 ldr r4,[r3,#4] (pop) ; 0x4005C6D8 ldr r3,[r2,#0x88C] ; 0x4005C6EC blx r3
```

`AllocNode` pops the free head and calls `[VFS + k*32 + 0x88C]`; for `k=1` that is
`VFS+0x8AC = 0x40E4F14C` = window `0x124A`. **C1 PASS, DIRECT.**

No other literal in the handler extent loads `0x401B8D08`: the handler's full call list (direct `bl`,
`blx imm`, and `ldr rX,=lit` + `blx rX` within 8 words) contains **exactly one** `wrapped_open` edge
(`0x402E9BF8`), three `read` edges (`0x402E9C7C`, `0x402E9CA4` via the `ip` loaded at `0x402E9C60`,
`0x402E9CE0`), three `close` edges, and no loop containing the open: the extent's only backward
`B`s are `0x402E9CFC → 0x402E9CC4` (after the close) and the two dataset-tail string-copy loops
`0x402E9FD8 → 0x402E9FC8` / `0x402EA068 → 0x402EA058` (after the stat). That is the same census
T-276/T-280 made — and it is complete **for the handler's own instructions**. The second open is not
in the handler's instructions (§4).

---

## 3. C2 (part 1) — the read path does **not** allocate (the brief's hypothesis, falsified)

The handler reads the opened file at `0x402E9C7C`/`0x402E9CA4`/`0x402E9CE0` (all through
`0x401B8D80`). That read path is:

```
0x401B8D80 E92D4008 push {r3,lr} ; 0x401B8D8C ldr r3,[pc,#0xc] = 0x400102D4 ; 0x401B8D90 blx r3
0x400102D4 vfs_read_like ; 0x400102D8 bl 0x4002F770 (posix_read)
0x4002F770 posix_read ; 0x4002F7E0 bl 0x4002D0DC (the 60-entry posix fd table) ;
           0x4002F808 ldr r3,[r0,#0x264] ; 0x4002F814 ldr ip,[r3,#0x4c] ; 0x4002F850 blx ip
            FAT   desc 0x40D64F9C+0x4C = 0x4005A8DC
            exFAT desc 0x40D65040+0x4C = 0x4005F158
0x4005A8DC FAT read impl ; 0x4005A904 bl 0x40033744 (FsReadFile_S)
0x40033744 FsReadFile_S ; 0x4003378C/90 bl 0x4005C970 (fd -> node) ; 0x40033828 bl 0x4006844C (data)
```

**`0x4005C970` is the decisive function.** It is pure arithmetic plus a membership check:

```
4005C970 E2703001  rsbs r3,r0,#1          ; fd validity
4005C974 E6FF1071  uxth r1,r1
4005C980 E2414001  sub  r4,r1,#1          ; index = u16(fd) - 1
4005C990 E354003B  cmp  r4,#0x3b          ; 0..59
4005C9C0 E3A03018  mov  r3,#0x18          ; the k=1 stride
4005C9C4 E0040493  mul  r4,r3,r4          ; index*0x18
4005C9C8 E2844905  add  r4,r4,#0x14000
4005C9CC E2844FEE  add  r4,r4,#0x3b8
4005C9D0 E0854004  add  r4,r5,r4          ; node = VFS + 0x143B8 + index*0x18
4005C9E0 EBFFFDB5  bl   0x4005C0BC        ; the membership validate (walk of the in-use list)
```

`VFS + 0x143B8 = 0x40E62C58` = the k=1 pool base. Its only callees are the VFS lock
(`[VFS+0x14994]`), `0x4005C0BC` (validate) and the unlock (`[VFS+0x14998]`); **it never calls
`AllocNode` or `FileDentry2FileID`** (script R15/R26; the whole-slice call scan finds none of the
six `AllocNode` sites or the one `FileDentry2FileID` site in either body). `FsReadFile_S`'s own body
also contains no allocator call. The fd is a 1-based node index: `FileDentry2FileID` computes
`node → (node-base)/8 → ×0xAAAAAAAB → +1` and `3·0xAAAAAAAB ≡ 1 (mod 2^32)` proves the /3, and the
fd is `index | (mount<<16)` (`0x40033738 orr r0,r7,r0,lsl#16`).

**Whole-slice censuses (own scan, all `bl`/`blx imm` + literal-indirect):**

| Target | Call sites | Note |
|---|---|---|
| `FileDentry2FileID 0x4005C8E8` | **1** (`0x400336F4`) | only `FsOpenFile_S` |
| `AllocNode 0x4005C5F4` | **6** (`0x40031DB4, 0x40031F44, 0x40032C10, 0x4005C908, 0x40064AB4, 0x4007C9E4`) | `k=1` only at `0x4005C908` (`mov r1,#1` at `0x4005C904`) |
| `fd→node 0x4005C970` | **22** | re-derived identical to T-280 E3's list; none allocates |
| `FsOpenFile_S 0x40033664` | **15** | FAT/exFAT module only |

**Therefore: the read path cannot allocate a k=1 node.** The T-283 brief's leading hypothesis
("the open AND the info read resolve through FileDentry2FileID") is **falsified** — the resolution
is an index computation over the pool, not an allocation. This is a negative result scoped to the
direct-call graph and the descriptor tables (§8).

---

## 4. C2 (part 2, load-bearing) — the **stat** opens the same file a second time

The handler's dataset tail (after the read/close and after the fixed 0x34-byte dataset copy at
`0x402E9D90`) reaches this block on the JPG path:

```
402E9B14 E050100B  subs r1,r0,fp          ; fp = (fmt == 0x300A)   [the AVI flag]
402E9B18 E271B000  rsbs fp,r1,#0
402E9B1C E0BBB001  adcs fp,fp,r1
402E9B20 E19B9003  orrs sb,fp,r3          ; sb = (JPG) | (AVI)
...
402E9F08 E3590000  cmp  sb,#0
402E9F10 1A00000A  bne  0x402E9F40        ; JPG -> the stat block
402E9F40 E28D10B4  add  r1,sp,#0xb4       ; &out (a 0x28-byte result struct)
402E9F44 E1A00006  mov  r0,r6             ; <<< the SAME path buffer as OPEN #1
402E9F48 E59F325C  ldr  r3,[pc,#0x25c]    ; pool 0x402EA1AC = 0x401B918C
402E9F4C E12FFF33  blx  r3                ; <<< the stat
```

`r6` holds the `"%s%s"` path formatted at `0x402E9B9C`/`0x402E9BB4` (format string `0x40B4B05E`);
a capstone register-liveness check over `[0x402E9BF8, 0x402E9F4C)` finds **no write to `r6`**, so
OPEN #1 and the stat act on the *same path*. The stat helper:

```
401B918C  push {r4,r5,r6,lr} ; 0x401B9190 ldr r3,=0x4018D230 ; blx (acquire)
           0x401B91A8 ldr r3,=0x40011BF0 ; 0x401B91B0 blx r3   ; <<< 0x40011BF0(path, &out)
           0x401B91B4 ldr r3,=0x4018D2CC ; blx (release) ; return
40011BF0  push {r4-r7,lr} ; 0x40011C20 mov r0,r6 (path)
           0x40011C24 E3081001 movw r1,#0x8001
           0x40011C28 EB00745B bl   0x4002ED9C      ; <<< OPEN #2 (posix_open)
           0x40011C2C E2506000 subs r6,r0,#0
           0x40011C30 CA000007 bgt  0x40011C54      ; fd > 0
           0x40011C58 EB00759F bl   0x4002F2DC      ; fstat(fd, &st)
           0x40011C68 EB00760B bl   0x4002F49C      ; close (fstat failed)
           0x40011C94 EB007600 bl   0x4002F49C      ; close (success)
```

`posix_open 0x4002ED9C` routes to the descriptor's `+0x38` exactly as in C1
(`[rec+0x264] → [desc+0x38]`); with flags `0x8001` the FAT impl takes `0x4005A540/548 → 0x4005A54C`
(`orr r2,r4,#3`) → `0x4005A570 bl 0x40033664 FsOpenFile_S` → `0x400336F4 bl 0x4005C8E8` →
`0x4005C904/908 AllocNode(k=1)`. The exFAT impl has the identical two-branch shape
(`0x4005EDE0/…/0x4005EE18`). **One stat = one more open = one more k=1 AllocNode.**

### 4.1 The per-request count

| Step | Site | k=1 AllocNode | k=1 FreeNode |
|---|---|---|---|
| OPEN #1 (header read), gated on `fileType == 0x3801` | `0x402E9BF8` | **1** | — |
| read (1 of 3 classes) | `0x402E9C7C`/`CA4`/`CE0` | 0 | — |
| close #1 (1 of 3 classes) | `0x402E9C88`/`CB0`/`CEC` | — | **1** |
| OPEN #2 (stat), reached when `sb != 0` (JPG or AVI) | `0x40011C28` | **1** | — |
| fstat | `0x4002F2DC` | 0 | — |
| close #2 (both stat exits) | `0x40011C68`/`0x40011C94` | — | **1** |
| **total per one 0x1008 on a JPG** | | **2** | **2** |

Bounded reachability from the handler (roots = the handler + its direct callees, depth 3, literal
and descriptor-table indirection resolved) finds exactly **two** open entries: the handler's
`0x401B8D08` and `posix_open` through `0x401B918C → 0x40011BF0`. Nothing else in the reachable set
opens (the dataset builder `0x40334420`, the per-client buffer allocator `0x40020E04`, the context
allocator `0x40334C98`, the client-id map `0x40335308` and the object-list lookup `0x402E84A8`
contain no open). **Count = 2. DIRECT.**

### 4.2 Why the T-280 census missed it

T-280 T280-7 said "One 0x1008(JPG) = one open = one k=1 AllocNode = one hook invocation; the
handler has one open site, no containing loop, and its helpers do not open". The first clause is
**falsified**. The census was a **call-site census of the handler's own extent** plus a scan of two
named helpers (`0x402E84A8`, `0x402E82FC` — T-280 script line 494); it did not follow the handler's
*dataset-tail* callee `0x401B918C`, whose body calls a *path* stat. The T-280 §3.1 sentence "The
handler also reads the opened file (0x401B8D80 at 0x402E9C7C/CA4/CE0) — a data read through the
same file object, not another open" is **correct** — but the second open is not the read; it is the
stat `0x354` bytes later. This is the "SITES vs COUNTS" gap the brief named, located one call away
from where it was expected.

### 4.3 Why a stat opens (functional reading, PROVISIONAL)

PIMA GetObjectInfo must report the object's size and timestamps, and this FAT/exFAT layer exposes
them only through `stat`, which the VFS implements as `open + fstat + close` (`0x40011BF0`). The
stat result struct at `[sp+0xb4]` is consumed by the dataset tail (`0x402E9F50` reads `[sp+0xd8]`,
`0x402E9FE4` reads `[sp+0xd0]`; `0x40011C9C..0x40011CCC` decode fields through `0x4000FC5C` into
`[out+0x14]`, `[out+0x1C]`, `[out+0x24]`, `[out+0x10]`). The fixed 0x34-byte part of the dataset is
already built before the stat, so the stat failure does not change the reply code — it only blanks
the tail fields. **PROVISIONAL** as to the exact field semantics; the *existence and reachability* of
the open are DIRECT.

---

## 5. C3 — the closes, and C4 — the total and the r1 reconciliation

### 5.1 Closes

Three mutually exclusive read/close classes after OPEN #1 (the class tests are the per-handle buffer
check at `0x402E9C24/28/2C`, the handle bound `0x402E9C54 movw r1,#0x1387` / `0x402E9C58 cmp sl,r1`
/ `0x402E9C64 bhi 0x402E9CA0`, and `0x402E9C50 beq` on size 0):

```
class 1: 0x402E9C7C blx ip (read)  ; 0x402E9C88 blx r2 (0x401B8DE8 close)   [0x402E9C60 -> 0x401B8D80]
class 2: 0x402E9CA4 blx ip (read)  ; 0x402E9CB0 blx r3 (close)             [same ip]
class 3: 0x402E9CE0 blx r3 (read)  ; 0x402E9CEC blx r3 (close)             [0x402E9CD8 -> 0x401B8D80]
```

The close wrapper `0x401B8DE8` (`0x401B8DFC blx 0x40010294 vfs_close_like`) → `0x4002F49C
posix_close` → `[desc+0x48]` (FAT `0x4005AD00`, exFAT `0x4005F554`) → `0x40033454 FsCloseFile_S`
→ `0x40033518 mov r1,#1`; `0x40033520 bl 0x4005C490 FreeNode`. The stat's closes use the same
`posix_close` chain. `FsCloseFile_S` decrements the dentry refcount and then **unconditionally**
calls `FreeNode(rec, k=1, node)` (`0x40033520` runs on both the zero and non-zero refcount paths);
`FreeNode` validates (`0x4005C4F4 bl 0x4005C0BC`), runs the (null) k=1 worker at `[VFS+0x890]`,
unlinks and pushes LIFO (`0x4005C5A8 ldr r3,[r6,#0x87c]; 0x4005C5AC str r3,[r4]; 0x4005C5B0
str r4,[r6,#0x87c]`; `VFS+0x20+0x87C = 0x40E4F13C`, window `0x123A` word 0). **No close path
allocates** (script N27). **C3 PASS.**

### 5.2 C4 — the count and the saved r1

The payload image's first nine words (from the tool, SHA-pinned) are:

```
+0x00 E59FC154  ldr  ip,[pc,#0x154]      ; ip = the request block 0x40E4EB00
+0x04 E58C0018  str  r0,[ip,#0x18]       ; save r0  <-- EVERY invocation
+0x08 E58C101C  str  r1,[ip,#0x1C]       ; save r1  <-- EVERY invocation (the node)
+0x0C E59C3020  ldr  r3,[ip,#0x20]       ; counter
+0x10 E2833001  add  r3,r3,#1
+0x14 E58C3020  str  r3,[ip,#0x20]
+0x18 E59F2140  ldr  r2,[pc,#0x140]      ; 0x5A5A0001
+0x1C E1530002  cmp  r3,r2
+0x20 1A000048  bne  tail                ; only the REQUEST is guarded
```

So **the saved `r0`/`r1` belong to the LAST invocation**, not the first. The node-return path is
`AllocNode`'s LIFO pop (`0x4005C6B8 ldr r4,[r3,#4]`, `0x4005C6D0 ldr r1,[r4]`, `0x4005C6D4
str r1,[r3,#4]`) and `FreeNode`'s LIFO push — the same node returns to the head. The two opens in
one request are sequential (OPEN #1's close is at `0x402E9C88..CEC`; the stat is at `0x402E9F4C`),
so **both invocations pop the same node**.

| Free head at P3 | Invocation #1 node | Invocation #2 node | saved r1 | live? |
|---|---|---|---|---|
| node 0 (`0x40E62C58`, a fully free pool) | node 0 | node 0 | `0x40E62C58` | **no** |
| node 1 (`0x40E62C70`, one node held) | node 1 | node 1 | `0x40E62C70` | **yes** |

The live log (both attempts) reports `saved r1 0x40e62c70` and `counter 0x5a5a0002`. Therefore
**the free head at P3 was node 1: exactly one k=1 node was held (in use) before the request**, and
`n = 2` is exactly the two opens. The held node is **not** a leak from this round: attempt 1 alone
contains at least three 0x1008 requests (the P0b JPG warm-up, P2 and P3), each with two opens; a
per-request leak would have moved the head to node ≥ 4, not node 1. The two attempts — no power
cycle, only a USB port reset and a fresh session — both show node 1, so the held count is stable
across sessions.
**Best explanation (PROVISIONAL):** the firmware itself holds one k=1 file object at steady state
(e.g. a mount-time open); the free head is then node 1, and every request's two opens/pushes act on
node 1. The T-280 design's PASS criterion `saved r1 == 0x40E62C58` assumed a 100 %-free pool and was
therefore wrong at runtime; the tool's live FAIL "saved r1 is the k=1 head node (LIFO)" is an
expectation error, not an anomaly.

**The T-282 brief's "node0 held by the lingering P2 gadget-fire open" is not needed and is not
supported:** the P2 request's two opens both close unconditionally, and the live node-1 value is
already explained by the steady-state holder. (If the P2 close had leaked, attempt 1's P3 would have
seen node ≥ 2 and attempt 2 a different value again.)

**Falsifiable live check (the smallest one):** a `0x1027` Send at offset `0x123A` returns
`[k1_free_head, k1_in_use_head, 0x18, 0x3C]`. The model predicts `[0x40E62C70, 0x40E62C58, 0x18,
0x3C]` (node 0 in use) **before** any request of the round. A `0x40E62C58` free head at P0 would
falsify the steady-state holder and force a re-examination of the P0b/P2 closes. This read is
currently **not** part of the `--zeropop` mode (it reads only `0x124A`).

---

## 6. C5 — the corrected expectation

### 6.1 Semantics

* **`n == 2` is the deterministic per-request count** for one `0x1008` on a JPG whose open succeeds.
  (If OPEN #1 fails, the handler jumps to `0x402EA094` and neither the read nor the stat runs: the
  live count would be 0 plus one leaked k=1 node from the failed open — T-276 §6.2. That is
  `INCONCLUSIVE`, unchanged.)
* **The stray threshold is `n > 2`.** Note a stray *0x1008* by another client adds **2** (it is the
  same handler), while a stray single open from another code path adds 1; `n != 2` is the honest
  gate, and the tool's verdict text should say so.
* **The LIFO-head expectation moves from node 0 to the observed free head.** The pool base is not
  the runtime head. Until a mode reads `0x123A`, the head check must not gate the verdict.

### 6.2 The amended 0x1008 round (the continuation)

The 23-round continuation changes only in the *count*: each round still uses **one 0x1008 for the
gadget (P2) and one for the payload (P3)**, but each fires the k=1 hook **twice**. Consequences:

* P2 (gadget) fires twice; it is unobservable either way (the slot stays at the gadget; the pre-state
  is untouched) — T-280's P2 check remains valid.
* P3 (payload) fires twice: invocation #1 runs the request (counter seed+1, `RES_STATE=1`), #2 only
  increments and memsets. The captured result is from #1 — the live `sum 0x94240de9`, `words 15`
  match.
* The `finally` restore still runs while the payload is armed; the post-trigger reads are `0x1027`
  and do not open (the 0x1027 handler `0x405CA67C`, arm `0x405CAC80`, contains no FS call), so they
  do not add invocations.

### 6.3 E3 accounting change (one node, four cycles per round)

The old E3 statement ("one node, one open→close cycle per round") becomes:

| Round step | allocations | k=1 node | memset? |
|---|---|---|---|
| P2 OPEN #1 (read) | 1 | the head (node 1 live) | gadget: **no** |
| P2 close #1 | — | push node 1 | — |
| P2 OPEN #2 (stat) | 1 | node 1 | gadget: **no** |
| P2 close #2 | — | push node 1 | — |
| P3 OPEN #1 (read) | 1 | node 1 | payload + tail **memset 0x18** |
| P3 close #1 | — | push node 1 | — |
| P3 OPEN #2 (stat) | 1 | node 1 | payload + tail memset |
| P3 close #2 | — | push node 1 | — |

**Node identity and consumer set do not change** (still one node; no reader of the un-memset `+4`
was found — T-280 N1). What changes is the **exposure window**: the un-memset `+4` now spans **three
allocations over two requests** (P2 #1, P2 #2, P3 #1) instead of one allocation, and there are
**four** allocations/closes per round instead of two. Zero nodes are left un-memset at a round
boundary (P3's tail memsets on the first P3 invocation). Over 23 rounds: 23 windows of three
allocations on the same node, still zero left un-memset — **the bound does not get worse in node
count, only in the number of cycles**. A leaked open (failure) still costs one node per failure.

### 6.4 The staged tool amendment (the working tool is unmodified)

`research/disassembly/T-283-sidc-payload.patch` (80 lines, SHA-256 `b4a1705b…03b5`,
`git apply --check` clean; working tool SHA-256 `9986e7c5…9c5e`, unchanged). It:

1. adds `ZP_EXPECTED_N = 2` with the T-283 rationale;
2. changes the n check to `n == ZP_EXPECTED_N` and the attribution branch to `n != ZP_EXPECTED_N`
   (reason text now names the two opens);
3. **demotes** the "saved r1 is the k=1 head node (LIFO)" check to an *informational*, non-strict
   check against node 1 (`ZP_K1_HEAD + 0x18`) with a comment that a future mode should compare
   against a P0 `0x123A` read — without this, every future round would raise `ANOMALY`;
4. `entry_bad` now filters on `strict`;
5. updates the plan's pre-declared outcome text (`counter seed+2`, `n>2`).

Patched-copy verification (`--verify-copy`): **the 16 standing pins and the `--getobject-probe`
pin are byte-identical** (stdout bytes only, T-278 A6), the owner-gate refusal is unchanged
(rc 2 + `REFUSING`), `--zeropop --check-image` exits 0, and the **new `--zeropop` plan pin is
`ac456dd0fdb08ac838babb260a596209374d3c099cf233c7295239ee4addb37b`** (replaces `b23159be…b367`;
the plan text changed, that is the only pin that moves). The three n-semantics were driven through
the patched module with a scripted transport (a valid mode-0 result block; a live-style saved r1 =
node 1): n=0 → `INCONCLUSIVE`; n=1 and n=3 → `INCONCLUSIVE_ATTRIBUTION`; **n=2 → the sweep's
`PASS`** with every entry check green and no "stray" reason.

**One dependent test the lead must update (I did not edit another task's script):**
`scripts/disassembly/t280_zeropop_trigger.py --stub` models one payload run per 0x1008
(`_FakeFirmware.cmd_data`, the `0x1008` branch). With the amendment it must model **two** (call
`self._fire()` twice per 0x1008), and its `E5.17` expectation `res["n"] == 1` must become `2`.
`E5.37` (the `stray` scenario, +1 extra run → n=3) then passes **unchanged**. Two lines.

---

## 7. Grades

| ID | Claim | Grade |
|---|---|---|
| T283-1 | The handler `0x402E9A38` opens once at `0x402E9BF8` for `fileType 0x3801`; the single whole-slice caller of the handler is the dispatcher arm | **PASS**, DIRECT |
| T283-2 | The read path (`0x401B8D80 → 0x400102D4 → 0x4002F770 → [desc+0x4C] → 0x40033744 → 0x4005C970`) **never allocates**; the fd→node resolver is arithmetic + a membership validate | **PASS**, DIRECT (scoped) |
| T283-3 | `FileDentry2FileID` has exactly one caller (`0x400336F4`) and `AllocNode(k=1)` exactly one call site (`0x4005C908`) | **PASS**, DIRECT (whole-slice) |
| T283-4 | **The handler's dataset tail opens the same path a second time** via `0x402E9F4C → 0x401B918C → 0x40011BF0 → posix_open 0x40011C28` (flags `0x8001`), then closes | **PASS**, DIRECT |
| T283-5 | **One 0x1008 on a JPG = 2 k=1 AllocNode invocations + 2 FreeNode calls** (read open, stat open), both sequential with their closes | **PASS**, DIRECT |
| T283-6 | The payload saves r0/r1 on every invocation; saved r1 is the last invocation's node; LIFO pop/push means both invocations see the same node | **PASS**, DIRECT |
| T283-7 | Live `saved r1 = 0x40E62C70` ⇒ the k=1 free head at P3 was node 1 ⇒ exactly one node held; not a per-request leak (three requests in attempt 1; two identical attempts) | **PASS** (inference); holder identity **PROVISIONAL** |
| T283-8 | The T-280 T280-7 "one open per 0x1008" is **falsified**; T-276 D2's "one allocation per *executed open*" stands | **PASS**, DIRECT |
| T283-9 | The amendment (`n==2`, stray `n>2`, head check demoted) is staged as an exact diff; patched-copy pins 16/16 + probe byte-identical; new plan pin `ac456dd0…`; n semantics re-driven | **PASS (staged)** |
| T283-10 | The E3 bound becomes four allocations/closes per round on the same node, un-memset window = three allocations, zero un-memset at round boundaries | **PASS**, DIRECT derived |

**Proposed canonical-grade changes (lead only, after independent validation):** add T283-1…T283-10;
correct T-280 T280-7; annotate T-280 §3.1 and §4.3 (the "same file object, not another open" sentence
is right about the read and missed the stat); amend the runbook §39 verdict language (n=2 is the
deterministic path; `INCONCLUSIVE_ATTRIBUTION` starts at n>2); record the new `--zeropop` plan pin.

---

## 8. Scoped negatives and blind spots

| ID | Statement | Scope |
|---|---|---|
| N1 | "The read path never allocates" | Whole-slice direct `bl`/`blx imm` + `ldr rX,=lit`+`blx rX` (8-word window) scans, plus the three descriptor tables (`+0x38` open, `+0x48` close, `+0x4C` read). A computed call, a table built at runtime, Thumb, or another boot stage would be missed. |
| N2 | "Exactly two opens per JPG request" | Bounded reachability from the handler (depth ≤ 3, roots = handler + direct callees) with the same indirection set. The stat is the only second path found; a same-request open on a **different thread** triggered by the request (e.g. an image/EXIF worker) is not visible to a static call graph and is not excluded. |
| N3 | "The held node is a steady-state firmware open" | PROVISIONAL. Supported by the two-attempt stability and by no leak in the handler; the identity of the holder is RUNTIME and the smallest check is the P0 `0x123A` read (§5.2). Alternative: a stale free-list link would require memory corruption — no evidence. |
| N4 | "The stat supplies the dataset tail" | The call, the flags and the fstat/close are DIRECT; which dataset field maps to which `stat` member is PROVISIONAL (the decoding helper `0x4000FC5C` was not fully reverse-engineered). |
| N5 | "Both closes execute" | The handler's close sites are unconditional after a successful read; the stat closes on both exits. A *failed* open skips the read/close/stat (the `0x402E9C00` branch) — RUNTIME, and covered by the tool's `n==0` case. |
| N6 | Card filesystem type | RUNTIME. Both the FAT (`0x4005A428`/`0x4005A8DC`/`0x4005AD00`) and exFAT (`0x4005ECD0`/`0x4005F158`/`0x4005F554`) implementations were checked and have the same one-open-per-execution shape. |
| N7 | The index caveat | 38.5 % of slice bytes, direct `BL`/`BLX(imm)` only; all censuses here are the script's own whole-slice scans. "0 indexed callers" is never "never called". |

---

## 9. Provenance and reproduction

```
python3 -I scripts/disassembly/t283_jpg_open_count.py                  # 206 checks, 0 FAIL
python3 -I scripts/disassembly/t283_jpg_open_count.py --check          # failures + count
python3 -I scripts/disassembly/t283_jpg_open_count.py --emit-patch     # the staged diff
python3 -I scripts/disassembly/t283_jpg_open_count.py --verify-copy /tmp/t283copy   # 240 checks
git apply --check research/disassembly/T-283-sidc-payload.patch       # clean
```

Self-check classes: slice re-hash/size pin; the decoder self-tests (branch `va+8+imm`, BLX H bit,
LDR-literal both U directions) with their own negative controls; the dispatcher arm and the one
literal ref to the handler; the identity strings; the handler epilogue/extent; the JPG gate words
and the equality idiom; OPEN #1 (LDR + blx pair, flags, failure branch, the one-wrapped-open
census); the read chain to `FsReadFile_S` and the pure `0x4005C970` resolver (stride arithmetic,
the `/3` reciprocal proof, VFS+0x143B8 = pool base, the validate call, no allocator); the
whole-slice censuses (`FileDentry2FileID` 1, `AllocNode` 6 with `k=1` only at `0x4005C908`,
`fd→node` 22 identical to T-280 E3); the `sb` gate and the stat call (same `r6`, capstone
liveness, the helper/impl chain, flags `0x8001`, fstat, both closes); the three read/close classes
and the close chain to `FreeNode`; the LIFO pop/push words and the window offsets (`0x123A`,
`0x124E`); the payload's save-before-guard words and the seed/compare literals; five in-memory
mutation controls plus an identity mutation (the firmware file is never written); the tool SHA, the
eight exact patch replacements, the diff shape and the staged-copy battery.

**Tool amendment:** working tool SHA-256 `9986e7c5…9c5e` (**unchanged**); patch
`research/disassembly/T-283-sidc-payload.patch` (80 lines, `b4a1705b…03b5`); patched-copy 16/16
standing pins + probe pin byte-identical; new `--zeropop` plan pin `ac456dd0…b37b`. The lead must
apply the patch, re-run the standing pins, record the new plan pin, and make the two-line
`t280_zeropop_trigger.py --stub` update (§6.4) before the continuation.

---

## 10. Pre-handoff check (per AGENTS.md)

1. **Bytes/operands/ranges:** every quoted word is re-read and asserted by the script; ranges are
   end-exclusive (`[0x402E9A38, 0x402EA120)`, `[0x40E62C58, 0x40E631F8)`); the slot/offset
   arithmetic (`VFS+0x8AC = 0x40E4F14C`; `VFS+0x20+0x87C = 0x40E4F13C`; `VFS+0x143B8 = 0x40E62C58`;
   `K1_BASE+0x18 = 0x40E62C70`) is mechanically checked; the LDR-literal decoder is field-exact and
   self-tested (U both ways, I/P/W/L, Rn=PC) with negative controls.
2. **Branch targets and CFG:** every target is `va+8+imm` (BLX uses `(imm24<<2)|(H<<1)`); the JPG
   gate is followed through `subs/rsbs/adcs`, the open-skip, the open-failure branch, and the
   `sb != 0` stat gate; the read/close classes are shown to be mutually exclusive; the stat is shown
   to be **after** the close both by program order and by the absence of any branch into
   `[0x402E9F00, 0x402E9F50)` from before `0x402E9BF8`.
3. **Source → destination:** the count is a per-request *invocation* count of `AllocNode`, derived
   from two open entries with explicit chains; the fd→node index arithmetic and the LIFO pop/push
   are explicit; the runtime gaps (which node is held, FAT vs exFAT, the dentry cache) are named.
4. **Strongest alternative readings:** (a) the read path allocates through some path the scan
   missed — contradicted by the single-caller/single-site censuses and by the resolver's purity;
   (b) the two invocations overlap rather than being sequential — contradicted by the
   unconditional closes and the branch-free order; (c) the held node is a leak from the round —
   contradicted by attempt 1's own three requests; (d) the stat is skipped live — contradicted by
   n=2 (if it were skipped, n would be 1).
5. **Labels/stop:** PASS/INCONCLUSIVE/RUNTIME labels match the demonstrated evidence; the stat's
   purpose is flagged PROVISIONAL; no device work is authorised or performed by this report.

---

## 11. Single best next experiment

**Add one read-only `0x123A` `0x1027` Send at P0 of the next round (before any arm), and read it
again after the P0b warm-up.** It is already inside the approved read set, adds no risk, and
settles the only remaining PROVISIONAL link:

* P0 `[k1_free, k1_in_use, 0x18, 0x3C] = [0x40E62C70, 0x40E62C58, 0x18, 0x3C]` (node 0 held)
  **confirms** the steady-state holder and retires the anomaly label on the saved r1; the round
  then proceeds with `n == 2` and the patched verdict logic;
* P0 free head `= 0x40E62C58` **falsifies** the holder and forces a re-examination of the P0b/P2
  closes (the head would have had to move from node 0 to node 1 between P0 and P3 with no
  allocation source — a genuine anomaly);
* a *moving* free head across the two P0 reads is itself a stability failure (abort before arming).

After that, the ~23-round continuation can run with the amended tool and the `n == 2` expectation;
a stray client open (n=3 for a client 0x1008; n=2+1 for a single stray open) remains the only
attribution confounder.
