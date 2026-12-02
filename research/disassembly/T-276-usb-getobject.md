# T-276 — Which USB handler serves GetObject (0x1009), and does it allocate exactly one k=1 node?

**Task:** T-276 (`disassembly-analyst`, Linear XHF-470; Brief D, owner-directed 2026-12-02). Static, read-only, offline. No device, no USB, no firmware write, no extraction, no live run, nothing armed, no Linear/Notion writes. The live probe in §5 is a **proposal**; it returns to the owner as its own approval request.
**Script:** `python3 -I scripts/disassembly/t276_usb_getobject.py` → **301 checks, 0 FAIL**, exit 0 (exit 1 = a self-check failed; exit 2 = slice hash/size or `xhalf` problem). `--check` prints failures + count. Two runs byte-identical.
**Stub test:** `python3 -I tests/t276-usb-getobject-stub.py` → **78 checks, 0 FAIL**, exit 0. It stages the tool amendment into a temp patched copy, re-hashes all 16 standing pins, and drives the probe logic with a scripted transport. Two runs byte-identical.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified by `xhalf.get_slice("app").verify()` on every run and re-pinned in the script). `VA = 0x40000000 + file_offset` (**PROVISIONAL**). The slice ends at `0x40E38400`; the VFS object `0x40E4E8A0`, both pools and the 0x1027 window are **above** it — runtime state, never read as image bytes.
**Index:** `research/tooling/firmware-2.00-app-index.json` (27,683 records, 38.5 % of slice bytes, direct `BL`/`BLX(imm)` only), used only for names/extents; every caller set below is re-computed by the script's own whole-slice branch scan.

**Grades.** **DIRECT** = raw words / mechanically recomputed target / whole-slice census. **DATA FLOW** = a value traced through registers/fields/buffers. **INDIRECT TARGET RESOLVED** = a `blx`/`ldr pc` whose target set is pinned through a static table. **RUNTIME** = decided by device state. **UNKNOWN** = not decidable from the held bytes.

---

## 1. Result

**PASS (static) on D1, D2, D3 and D5; D4 is a staged, stub-proven tool mode whose honest scope is narrower than the brief assumed.** The four results that matter:

1. **The USB standard ops are served by a built-in switch, not by the 0x405E6868 service table.** The SIDC/pima command dispatcher `0x402E778C` has static arms `0x1008 → 0x402E9A38`, `0x1009 → 0x402EAE10`, `0x100A → 0x402EA1D0`, each loading its handler address from the literal pool (`0x402E7E1C/E28/E20`). The dispatcher is entered from the SIDC command handler `0x402E5034` (`"sidc/pima_sidc.c"`, `"Not a command block"`, `"PtpEvtSem"`), registered as a callback at `0x402E6510`. **N2 is closed for the static path**: the 25 `BL 0x405E6868` sites contain exactly seven code-0x100 registrations, and they are the vendor ops `0x1021..0x1027` — no `0x1008`/`0x1009`/`0x100A`.

2. **A correction to the T-269-era reading (and to my own first pass): `0x402EA6F4` is not the 0x1009 handler.** It is the `0x9602`/`0x9812` vendor-read arm (open → `vfs_read_like` → close). The 0x1009 arm is `0x402EAE10`; its one open is in the helper `0x402EAB4C` (call site `0x402EAE90`, wrapped-open site `0x402EAC00`) and its matching close is `0x402EADB4` (wrapped-close site `0x402EADE4`, reached from the post-op hook `0x402EAFB8`). The open is guarded by `[obj+0x11C] & 4` (a prepared-buffer flag): on the normal photo path the guard is clear and the open runs (see §3.1).

3. **Per executed open, `AllocNode(k=1)` is exactly once** (`FsOpenFile_S → FileDentry2FileID → bl AllocNode(rec,1)`), and per executed close `FreeNode(rec,1,node)` is exactly once (`FsCloseFile_S 0x40033520`). But the k=1 pool is **LIFO pop + LIFO push of the same node**, so a clean GetObject leaves the k=1 heads **unchanged at the request boundary**. The k=1 nodes live at `[0x40E62C58, 0x40E631F8)`, **above the 0x1027 window end `0x40E5DF12`** — so a 0x1027 Send can read the k=1 *heads* but cannot walk the k=1 list. **This is the decisive correction to D3/D4**: the brief's "k=1 pool lists and heads readable by 0x1027 Send; the bounded walk" is only half true. The probe can falsify the net-zero model and observe a permanent k=0 dentry insertion; it cannot count k=1 allocations.

4. **A k=1-armed image is mechanically simpler than a C4 image** (the installed worker `0x4005B8C4` is a pure 0x18-byte memset, no tree surgery), but it is **deterministically consumed by every successful open by any PTP client**, so an armed window must be exclusive. The write is one 16-byte RMW at offset `0x124A` with dwords 1–3 `[0, 0, 0x40E4F158]`; the tail literal must be `0x4005B8C4`.

| Check | Verdict | Grade |
|---|---|---|
| **D1** USB `0x1008`/`0x1009`/`0x100A` handler resolution and the chain to `posix_open` | **PASS** | handler + arm + chain **DIRECT**; the "this is the USB transport's command entry" step **PROVISIONAL** (module identity + registration words; the RTOS binding is unresolved) |
| **D2** per-request allocation counts, k=0, FreeNode | **PASS (static)** | chain **DIRECT**; the 0x1009 open guard and the k=0 dentry miss **RUNTIME** |
| **D3** k=1 lists/heads as 0x1027 addresses, bounded walk, predicted deltas | **PASS, with correction** | arithmetic **DIRECT**; k=1 nodes **not readable**; predicted k=1 delta **zero** |
| **D4** read-only probe mode, stub-proven, pins identical | **PASS (staged)** | the mode is written and stub-proven; the amendment is a diff because `tools/` is not writable from this session |
| **D5** k=1 armed-trigger feasibility (design only) | **PASS (design)** | block + contract **DIRECT**; the client-interaction analysis **PROVISIONAL** |

---

## 2. D1 — the USB standard-op handler (N2 closed)

### 2.1 The SIDC command dispatcher and how it is entered

`0x402E778C` is the SIDC/pima command dispatcher. Its prologue stores the request into the pima context `0x4136B650` (`+0x6C4/+0x6C8/+0x6CC/+0x6D0`), looks up table A (`0x402E75E8`), then table B (`0x402E7744`, an opcode-alias table), and only then falls into the built-in switch:

```
402E778C E92D45F0  push {r4,r5,r6,r7,r8,sl,lr}
402E779C E59F062C  ldr  r0,=0x4136B650          ; pima context
402E77B4 E58086C4  str  r8,[r0,#0x6C4]           ; arg4
402E77B8 E58056C8  str  r5,[r0,#0x6C8]           ; arg5
402E77BC E5801020  str  r1,[r0,#0x20]
402E77C0 E58076CC  str  r7,[r0,#0x6CC]
402E77C4 E58036D0  str  r3,[r0,#0x6D0]
402E7800 EBFFFF78  bl   0x402E75E8                ; table-A lookup (+0x3C handler)
402E785C EBFFFFB8  bl   0x402E7744                ; table-B alias lookup
402E786C 16FF4070  uxthne r4,r0                   ; alias -> canonical opcode
402E7888 E59F3558  ldr  r3,=0x402ED66C           ; support predicate
```

The switch (the exact words are asserted by the script):

```
402E7978 movw r3,#0x100A ; cmp r4,r3 ; 402E7980 beq 0x402E7B00   ; 0x100A
402E7988 movw r3,#0x1008 ; cmp r4,r3 ; 402E7990 beq 0x402E7AF8   ; 0x1008
402E7994 add  r3,r3,#1  ; cmp r4,r3 ; 402E799C bne 0x402E7D2C   ; else unsupported
402E79A0 b    0x402E7B10                                         ; 0x1009
```

Each arm loads the handler address from the literal pool and `blx`es it:

| Opcode | Arm | Literal | Handler | Handler role |
|---|---|---|---|---|
| `0x1008` | `0x402E7AF8` | `0x402E7E1C = 0x402E9A38` | `0x402E9A38` | GetObjectInfo (PROVISIONAL: strings `"ANCI"`, `"ANCI Data"`, `"INVALID_PNODE_HANDLE"`, `"Smaller than thumbnail buffer"`) |
| `0x1009` | `0x402E7B10` (`add r0,sp,#0xb`; `ldr r3,[pc,#0x30c]`) | `0x402E7E28 = 0x402EAE10` | `0x402EAE10` | GetObject arm: object-record lookup → guarded open → data-send state |
| `0x100A` | `0x402E7B00` | `0x402E7E20 = 0x402EA1D0` | `0x402EA1D0` | GetThumb (PROVISIONAL: strings `"FilePathName allocate Fail"`, `"preadBuf allocate Fail"`) |

**Correction.** The `0x9602` arm (`0x402E79C0 beq 0x402E7B08`) loads `0x402E7E24 = 0x402EA6F4`. That function is the vendor *read* handler: it builds a path, opens with flags `0x10`, allocates `0x60000`, calls `vfs_read_like` and closes (open `0x402EA7C4`, close `0x402EA93C`). It is **not** the `0x1009` handler; a prior shorthand that equated the two would mis-attribute the open site. The script asserts the disjunction (`0x402EA6F4 != HANDLERS[0x1009]`).

### 2.2 How the dispatcher is entered (USB lane)

`0x402E5034` is the SIDC command handler. It parses a command block (`type == 1`, opcode at `+6`, length at `+8`), builds the reply block, and calls `0x402E778C`:

```
402E52BC ldrh r0,[sp,#0x46]        ; opcode
402E52D8 ldr  ip,=0x402E778C       ; the dispatcher
402E52FC blx  ip
```

Its identity is image bytes: `"PtpEvtSem"` (`0x40B4AC73`), `"ptpHandlerMutex"` (`0x40B4AC7D`), `"sidc/pima_sidc.c"` (`0x40B4AC9A`), `"Not a command block"` (`0x40B4ACD7`), `"CmdHandle Err - %x"` (`0x40B4ACEB`). It is registered as a callback by `FUN_402E6544`:

```
402E64FC movw r3,#0x1EA0 ; 402E6500 str r3,[sp]    ; size/arg
402E650C mov  r1,#0xF
402E6510 ldr  r2,=0x402E5034                       ; the callback
402E6514 ldr  ip,=0x4000C420                       ; the RTOS registration primitive
402E6518 blx  ip
```

`FUN_402E6544` is called from `0x402E6B28` / `0x402E71A8` / `0x402E7294` (all `"sidc/pima.c"`), i.e. the pima driver's setup path. **Grade:** the registration words are DIRECT; "this callback is the USB transport's command entry" is **PROVISIONAL** (module identity `sidc/pima_sidc.c` + the `0x402E0000..0x40300000` USB SIDC module attribution; the RTOS object `0x4000C420`/`0x4136B484` was not resolved). The IP/Wi-Fi lane's standard-op engine is a *different* dispatcher (`0x405802A0`, T-269 §3.2), so this is the USB-lane answer the T-269 N2 negative could not give.

### 2.3 N2 closed: no standard op is registered through the service table

Whole-slice `BL 0x405E6868` census: **25 sites**. Decoding the service code (nearest preceding `movw r0` / `mov r0`):

```
codes      = 0x100 x7, 0x101 x2, 0x203, 0x206 x2, 0x208, 0x209, 0x20C x2, 0x20E x3, 0x20F x2
0x100 sites= 0x405CA468 47C 490 4A4 4B8 4CC 4E0   ; register(op, 1, handler)
             ops = 0x1021 0x1022 0x1023 0x1024 0x1025 0x1026 0x1027
```

The registration helpers `0x402E753C` / `0x402E75A0` / `0x402E76A8` / `0x402E76F8` have **exactly one caller each: `0x405E6868`**. So the only static route into table A is service code `0x100`, and its seven sites are the vendor ops. There is **no static registration of `0x1008`/`0x1009`/`0x100A`**, and no table-A entry can override the switch for them. Blind spots: a computed/indirect store into `0x4136B650` (not reached by the 25-site census) and a Thumb/`ldm`-built registration; the switch itself is the static implementation.

### 2.4 Each handler's chain to `posix_open`

The three handlers differ in where the open lives, but every open goes through the same wrapped open:

```
0x401B8D08  = lock(0x401DEF04) ; acquire(0x4018D230) ; fd = vfs_open_like(path, flags, 0) ; release
0x401B8D40  ldr r3,=0x4001019C ; 0x401B8D44 blx r3     ; vfs_open_like
0x4001019C  vfs_open_like: maps flags, then 0x4001023C bl 0x4002ED9C   ; posix_open
0x4002ED9C  posix_open: r2 = mount record ; [r2+0x264] -> [desc+0x38] -> blx r3
            FAT  desc 0x40D64F9C +0x38 = 0x4005A428
            exFAT desc 0x40D65040 +0x38 = 0x4005ECD0
0x4005A498  bl 0x40033664   ; FsOpenFile_S (FAT)
0x4005ED40  bl 0x40033664   ; FsOpenFile_S (exFAT)
0x400336CC  bl 0x400320B4   ; PathWalk
0x400336D4  mvneq r0,#0x88  ; walk failure
0x400336F4  bl 0x4005C8E8   ; FileDentry2FileID (straight line after a successful walk)
0x4005C904  mov r1,#1 ; 0x4005C908 bl 0x4005C5F4   ; AllocNode(rec, k=1)
0x4005C6D8  ldr r3,[r2,#0x88C]  ; r2 = VFS+32k  -> 0x40E4F14C for k=1
0x4005C6EC  blx r3
```

| Op | Handler | Open sites | Open flags | Close sites |
|---|---|---|---|---|
| `0x1008` | `0x402E9A38` | **1**: `0x402E9BF8` (`r1=0`, `r2=0`) | 0 | `0x402E9C88`, `0x402E9CB0`, `0x402E9CEC` (one per exit class) |
| `0x1009` | `0x402EAE10` | **1**: `0x402EAE90 bl 0x402EAB4C`; the helper's open at `0x402EAC00` | 0 | `0x402EADB4` → `0x402EADE4 blx 0x401B8DE8`, reached from the post-op hook `0x402EAFB8` |
| `0x100A` | `0x402EA1D0` | **1**: `0x402EA3B4` (`r1=0`, `r2=0`) | 0 | `0x402EA400` |

No open site is inside a loop (no backward branch in the handler extent targets at or before the open site), so each invocation opens at most once. The `0x1009` open is guarded by `[obj+0x11C] & 4` (§3.1); the other two are unconditional.

---

## 3. D2 — per-request allocation counts

### 3.1 `0x1009`: guarded one open, matching one close

```
402EAE74 ldrb r3,[r4,#0x11C]   ; object flags
402EAE78 and  r3,r3,#4         ; prepared-buffer bit
402EAE80 cmp  r3,#0
402EAE84 bne  0x402EAEA4       ; bit set -> send the cached buffer, NO open
402EAE88 add  r1,sp,#0xC
402EAE8C add  r2,sp,#0xA
402EAE90 bl   0x402EAB4C       ; the one open + length
402EAE94 mov  r3,#2
402EAE9C str  r3,[r6]
402EAEA0 b    0x402EAF4C       ; response 0x2001, no data params
```

`0x402EAB4C` allocates two 0x100-byte buffers, formats `"%s%s"` (the `[obj+0x1C]` base + `[obj+0x10]` component), calls the wrapped open at `0x402EAC00`, stores the fd in the pima global `0x4136C79C+8`, and returns the object length in `[sp+0xC]`. The matching close is `0x402EADB4`: it reads that fd, calls `0x401B8DE8` (wrapped close → `vfs_close_like 0x40010294` → `posix_close 0x4002F49C` → `[desc+0x48]` → `FsCloseFile_S 0x40033454`), then clears the fd and the accumulator. The close is reached from the post-op hook `0x402EAFB8`, which runs for opcode `0x1009` (mapped by `0x402E7490`), when bit 2 is clear.

**Writers of the prepared bit.** A whole-slice scan for `orr rX,rX,#4` immediately followed by `strb rX,[rY,#0x11C]` finds exactly two sites: `0x402EC364` (inside the FPUPDATE/vendor object handler `0x402EC23C`, strings `"D:\FPUPDATE.DAT"`, `"No storage mounted"`) and `0x4032FB00` (`FUN_4032FA94`, `"sidc/pima_if.c"`, `"No storage"`). Neither is an ordinary-photo GetObject handler, so on the ordinary photo path the guard is expected clear and the open runs (PROVISIONAL: the runtime value of the flag is device state; a prepared object would take the no-open branch).

### 3.2 `AllocNode(k=1)` exactly once per open

`FsOpenFile_S` calls `FileDentry2FileID` straight-line after a successful `PathWalk`, and `FileDentry2FileID` contains exactly one `AllocNode(rec, 1)` (`0x4005C904/908`). Whole-slice `AllocNode` census: **6 direct callers** — `0x40031DB4` (k=0), `0x40031F44` (k=0), `0x40032C10` (k=0, FAT mount), `0x4005C908` (**k=1**), `0x40064AB4` (k=0, dentry scan), `0x4007C9E4` (k=0, exFAT mount). `k=1` occurs at exactly one call site, and `AllocNode` itself is the sole loader of `[VFS+32k+0x88C]`.

### 3.3 `FreeNode(rec,1,node)` exactly once per close

`FsCloseFile_S 0x40033454` decrements the dentry's refcount (`[dentry+0x88]`) and then does `mov r1,#1` (`0x40033518`) + `bl 0x4005C490` (`0x40033520`). `FreeNode` reads `[VFS+32k+0x890]` (`0x4005C514`) — for `k=1` that is `0x40E4F150`, which the initializer sets to **0** (`0x4005BE88 str r5,[r4,#0x8B0]` with `r5=0`) — so no worker runs there, then validates the node, unlinks it from the k=1 in-use list and pushes it onto the k=1 free list (`0x4005C5A8/AC/B0`). Whole-slice `FreeNode` census: **16 direct callers**; the `k=1` sites are exactly `0x40033520`, `0x40033D48`, `0x400354EC`, `0x4005D27C`. On the GetObject path only `0x40033520` runs.

### 3.4 `k=0`: dentry-miss only, and the armed +0x890 risk

`PathWalk → 0x40031FF4` tries the in-memory dentry tree; on a miss it calls `FindChildInDentryDir 0x40064804`, whose insert branch allocates a `k=0` node at `0x40064AB4`. Per request this is **0 or more, RUNTIME** (dentry-cache state). The same scan can free a `k=0` node at `0x40064F38` (`FreeNode(rec,k=0,node)`), which reads the armed `+0x890` slot `0x40E4F130`; that is the T-269 §5.1(a) exposure, unchanged. The **close path does not** run a `k=0` FreeNode: `FsCloseFile_S` only calls `0x40063BA0` (a tree callback, no direct callees) and `FreeNode(rec,1,...)`.

### 3.5 The net pool state (the design consequence)

Both the k=1 pop (`0x4005C6B8–D4`) and the k=1 push (`0x4005C5A8–B0`) are LIFO on the same node. A clean GetObject therefore restores `F1` and `U1` exactly, while the **k=1 node content** (`+8..+0x17`: dentry pointer, length) is rewritten — and the k=1 node is **outside the 0x1027 window**. The only persistent pool delta is a `k=0` dentry insertion.

---

## 4. D3 — the 0x1027-readable pool state and the predicted deltas

### 4.1 The four control blocks

With `REC_BASE = 0x40E4DF02`, `VFS = 0x40E4E8A0`:

| Block (offset) | VA range | Words |
|---|---|---|
| `0x121A` | `0x40E4F11C..0x40E4F12B` | k0 free head `+0x87C`, k0 in-use head `+0x880`, stride `0x2A0`, capacity `0x78` |
| `0x122A` | `0x40E4F12C..0x40E4F13B` | k0 AllocNode hook `0x4005B8E4`, k0 `+0x890` `0x4005B90C`, k0 finder `0x4005B72C`, k1 pool base `0x40E62C58` |
| `0x123A` | `0x40E4F13C..0x40E4F14B` | k1 free head `+0x89C`, k1 in-use head `+0x8A0`, stride `0x18`, capacity `0x3C` |
| `0x124A` | `0x40E4F14C..0x40E4F15B` | k1 AllocNode hook `0x4005B8C4`, k1 `+0x890` `0`, k1 finder `0`, k0 pool base `0x40E4F158` |

`0x121A`/`0x122A` cover slot 0; `0x123A`/`0x124A` cover slot 1. Each 16-byte Send is one command; no alignment is required (the tool's existing reads use `0x121A`, `0x9FE`, `0x3F0`).

### 4.2 What is not readable: the k=1 nodes

The initializer (`FUN_4005BC7C`) installs:

```
slot0: base 0x40E4F158, stride 0x2A0, capacity 0x78  (120 nodes)
slot1: base 0x40E62C58, stride 0x18,  capacity 0x3C  ( 60 nodes)
```

The two pools are contiguous: `0x40E4F158 + 120*0x2A0 = 0x40E62C58`, and `0x40E62C58 + 60*0x18 = 0x40E631F8`. The window ends at `0x40E5DF12`, so:

* **every k=1 node is above the window** (`0x40E62C58 > 0x40E5DF12`), so a k=1 list walk is impossible with 0x1027;
* **91 k=0 nodes** (indices 0..90) have their 16-byte block inside the window (`0x40E4F158 + 90*0x2A0 + 16 = 0x40E5DDA8 <= 0x40E5DF12`); node 91 is out. A k=0 walk must stop at the window edge and report INCONCLUSIVE if the list is longer (it usually is: the free list starts at 120 nodes).
* The k=1 *heads* (`0x123A`) and the k=1 *hook* (`0x124A`) are readable; the k=1 node bodies are not.

### 4.3 Predicted before/after deltas for one GetObject

| Word | Predicted delta | Why |
|---|---|---|
| `F0` (`0x121A` w0), `U0` (`0x121A` w1) | **0 or a dentry insertion** (RUNTIME) | `PathWalk` only allocates on a tree miss; the dentry persists |
| k0 stride/capacity, k0 hook/worker/finder | **0** | installed at boot; no request writes them |
| `F1` (`0x123A` w0) | **0** | pop then push of the same node (LIFO) |
| `U1` (`0x123A` w1) | **0** | append then unlink of the same node |
| k1 stride/capacity, k1 hook/0/0/k0 base | **0** | installed at boot |
| k1 node body (`+8..+0x17`) | changes | not readable through 0x1027 |

A nonzero `F1`/`U1` delta **falsifies** the one-alloc/one-free closure model (a skipped close, a second allocation, or concurrent k=1 activity).

---

## 5. D4 — the read-only probe mode

### 5.1 Sequence

`--getobject-probe` (dry-run default) / `--run --i-understand-this-is-owner-gated`:

1. `OpenSession(1)`.
2. four `0x1027` **Send** reads at `0x121A`, `0x122A`, `0x123A`, `0x124A`; then the same four again (stability).
3. `GetObjectHandles 0x1007` with `[0x00010001, 0, 0]`; the data phase is drained and parsed as `u32 count + count × u32`, and the **smallest handle** is chosen (the handle list carries no size; choosing a "smallest object" by size would need `0x1008`, which itself opens a file — the probe deliberately does not add that open).
4. four pre-request block reads.
5. **one** `GetObject 0x1009` for the min handle; the data phase is drained and discarded (cap 128 MiB); the response code is recorded.
6. four post-request block reads; if the k0 in-use head is nonzero, a bounded walk (`<= 91` nodes, one Send per node, plus one at `+0x80` for the refcount/flag bytes) records `(va, next, ref, flag)`.
7. `CloseSession`.

Guards in the mode: it refuses any op other than `0x1007`/`0x1009` in the data layer; every 0x1027 access is the Send arm (`p1 < 0x10000`); it never writes the window and never installs a hook. It aborts **before** the GetObject if the baseline layout is wrong, the baseline is unstable, or the handle list is empty/failed — so a framing surprise costs nothing risky.

### 5.2 Decision table

| Observation | Verdict |
|---|---|
| baseline block ≠ installed family | `INCONCLUSIVE` (abort, no command) |
| baseline moves between two reads | `INCONCLUSIVE` |
| `0x1007` fails / empty | `INCONCLUSIVE` |
| post-request block ≠ installed family | `ANOMALY` |
| `F1`/`U1` moved | `K1_HEADS_MOVED` (model falsified or concurrent k=1 activity) |
| `F0`/`U0` moved | `K0_ACTIVITY` (dentry insertion observed; the walk shows the node and its refcount) |
| `GetObject` code ≠ `0x2001` | `INCONCLUSIVE` |
| none of the above | `K1_STABLE` (model-consistent; **the k=1 count is not proven**) |

### 5.3 Tool amendment state: **staged** (the working tool is unmodified)

The session's file-edit policy denies `tools/`, so the one new mode is shipped as an exact unified diff, not applied:

* working tool: SHA-256 `ad70b7e38fc555abc5ec5fd8713d73103b176c11085e8b669be8d6bf3eea09a3` (**unchanged**, T-271 state);
* amendment source: `scripts/disassembly/t276_probe_block.txt` (the exact block);
* diff: `python3 -I scripts/disassembly/t276_usb_getobject.py --emit-patch` → 326 lines, 2 hunks (`a/tools/h12/sidc-payload.py` → `b/...`); also committed at `research/disassembly/T-276-sidc-payload.patch`;
* patched copy verification: `python3 -I scripts/disassembly/t276_usb_getobject.py --verify-copy DIR` writes `DIR/sidc-payload.py` and re-runs the battery: **16/16 pins byte-identical**, the owner-gate refusal is `rc 2` + `REFUSING`, **17/17**.

| Pin | Expected (and observed on the patched copy) |
|---|---|
| `--plan` | `649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300` |
| `--plan --merged` | `b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a` |
| `--plan --readout` | `48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074` |
| `--plan --memread` | `57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408` |
| `--plan --memread-b` | `ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199` |
| `--plan --memread-l1` | `a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab` |
| `--plan --memread-c --src 0x3f000b34 --len 0x160` | `160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c` |
| `--plan --memread-c --src 0x3f000000 --len 0x160` | `e86394dee44cc24780b22d74fd96874ef5bec7459c42079be8e0a99aceab298b` |
| `--check-image` | `a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157` |
| `--check-image --memread` | `b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7` |
| `--check-image --memread-b` | `61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629` |
| `--check-image --memread-l1` | `066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a` |
| `--check-image --memread-c --src 0x3f000b34 --len 0x160` | `4f234fc2558e17372b5b91b2eaa78b330f9212ceee4982f5d361d4fbbbed8e19` |
| `--plan --memread-l1s --resume 0` | `9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f` |
| `--plan --memread-l1s --resume 1024` | `a9544ae376f564fec9a961caa1f5fe6f82f01e675b3d89a22cf6ccce2252b8fa` |
| `--check-image --memread-l1s` | `ab7eeb118608530f9ea55c7c6ff74bb7d500de4bbf4407a1f7fb06be9308eed8` |

New-mode plan hash (a new pin the lead may adopt): `--getobject-probe` = `6cb08cb1ab69cf00d0565e51911634b4a32f37597aeb286ebf83939cbfb8a225`.

**Stub test:** `tests/t276-usb-getobject-stub.py` (committed) stages the patch into a temp copy, asserts the 16 pins + gate refusal + the plan hash, imports the patched copy, and drives `go_probe_run` through eight scripted transports: happy path (min handle 3, data discarded), `K0_ACTIVITY` (walk + refcount), `K1_HEADS_MOVED`, bad baseline (no command sent), handles failure (no GetObject), GetObject failure, the data-phase framing (data then response, unexpected type aborts, byte cap aborts), and the no-write assertions. **78 checks, 0 FAIL.**

### 5.4 What the probe cannot do (stated before it is run)

It cannot count k=1 allocations: both the nodes (outside the window) and the request-boundary state (net zero) are unobservable. A `K1_STABLE` outcome is **not** evidence that the k=1 hooks fired; it is evidence that the model is not contradicted. The positive k=1 observation needs the armed operation in §6.

---

## 6. D5 — k=1 armed-trigger feasibility (design only; nothing armed, no live run)

### 6.1 The block and the read-modify-write

Arm at window offset **`0x124A`** (the k=1 AllocNode hook), not `0x122A`/`0x122E`:

```
pre-read  0x124A..0x1259 = [0x4005B8C4, 0x00000000, 0x00000000, 0x40E4F158]
write     0x124A..0x1259 = [<payload entry>, 0x00000000, 0x00000000, 0x40E4F158]
```

Dwords 1–3 must be written back verbatim from the pre-read (a RMW), and the tool must abort if the pre-read is not the installed family. The existing `hook_block(target)` cannot be reused: it replaces dword **1** of the `0x122A` block. A k=1 round needs a new `hook_block_k1(target) = [target, 0, 0, 0x40E4F158]` and a new baseline guard. The payload placement (`0x9FE`, VA `0x40E4E900`, counter `+0x1C`) and the restore-before-reseat discipline are unchanged.

### 6.2 The contract at the k=1 hook

`AllocNode` reaches C4 with `r0 = rec` (the FS instance pointer), `r1 = node` (a **0x18-byte** file object), `r2 = VFS+32k`, `r4 = node`, `r5 = rec`, `r6 = 1`, `lr = 0x4005C6F0`, and the **VFS lock held**. Only `r0 == 0` vs `!= 0` is consumed:

* non-zero → success: `node[0] = 0`, append to the k=1 in-use list, return the node;
* zero → `AllocNode` logs, unlocks, returns 0 → `FileDentry2FileID` returns `< 0` → `FsOpenFile_S` returns `-0x89` → the open fails. **One pool node leaks per failure** (the pop is not undone).

AAPCS: preserve `r4–r11`, keep `sp` 8-byte aligned; the hook runs under the VFS lock, so it must not re-enter `AllocNode`/`FreeNode` or the same lock. The installed worker `0x4005B8C4` is `memset(node,0,0x18); return node` — a substitute must either do that memset or accept stale `+4..+7` (the only fields not overwritten by AllocNode's `node[0]=0` and FileDentry2FileID's `+8/+0xC/+0x10/+0x14`). The **tail literal must be `0x4005B8C4`**, not the family's `0x4005B90C` (the k=0 +0x890 worker, which does tree surgery). T-273's C4 corrections (tree unlink via stale links) **do not carry** to the k=1 hook: this worker has no tree side effects.

### 6.3 Consumption per request and the counter

Every successful open — by any client — consumes the k=1 slot once. The family shim increments its counter on every invocation and tail-branches (the RO image snapshots the first 8), so an armed k=1 window is advanced by the *first* open after arming, whether or not the owner intended it. The matching `FreeNode(k=1)` reads `0x124E` (installed 0), so the close does not consume or interfere with the k=0 family's `0x122E` slot; the two slots can in principle be armed together, but that doubles the blast radius and is not recommended.

### 6.4 Interaction with other PTP clients

The k=1 slot is a **deterministic** ordinary-traffic consumer (straight-line in `AllocNode`), stronger than the intermittent C4/k=0 dentry-miss case. While armed:

* macOS Image Capture (or any client) may open files without an owner action (enumerating, previewing, thumbnailing) and will fire the shim;
* `GetObjectInfo 0x1008` and `GetThumb 0x100A` open unconditionally, so either is a deterministic trigger;
* `GetObjectHandles 0x1007` does **not** open (no wrapped-open site in `0x402E93BC`), so the probe's first step is safe while armed;
* the firmware's own file opens (COLDDATA save, logs) can also fire it.

Mitigations: quit all PTP clients before arming; arm only immediately before the intended single request; restore immediately after; use the counter to detect an unintended first hit (the payload cannot identify which node it saw). An armed window with a client attached is at best INCONCLUSIVE — the same discipline as T-269 §5.5, now with a concrete deterministic path.

### 6.5 What would falsify the design

* If the shim counter advances without the intended request (a client or the firmware opened a file), the node described is unknown → INCONCLUSIVE.
* If restoring `[0x4005B8C4, 0, 0, 0x40E4F158]` is not byte-identical on read-back, stop and do not reseat.
* If any open fails while the payload is installed, one k=1 node leaks per failure; the k=1 pool is 60 nodes, so repeated failures are bounded but not free.

---

## 7. Grades, scoped negatives, blind spots

| ID | Claim | Grade |
|---|---|---|
| T276-1 | The SIDC dispatcher `0x402E778C` is entered from the command handler `0x402E5034` (registered at `0x402E6510`) | DIRECT (words); the RTOS binding is PROVISIONAL |
| T276-2 | `0x1008 → 0x402E9A38`, `0x1009 → 0x402EAE10`, `0x100A → 0x402EA1D0` via the static switch arms and literals | **PASS**, DIRECT |
| T276-3 | `0x402EA6F4` is the `0x9602`/`0x9812` vendor-read arm, not `0x1009` | **PASS**, DIRECT |
| T276-4 | No static registration of `0x1008`/`0x1009`/`0x100A` through `0x405E6868`; the seven code-0x100 registrations are `0x1021..0x1027` | **PASS**, DIRECT (scoped) |
| T276-5 | Each handler reaches `posix_open` (one open site; `0x1009` via `0x402EAB4C`), and an executed open reaches `AllocNode(rec,1)` exactly once | **PASS**, DIRECT; the `0x1009` guard is RUNTIME |
| T276-6 | A close reaches `FreeNode(rec,1,node)` exactly once; the k=1 `+0x890` slot is 0 | **PASS**, DIRECT |
| T276-7 | k=0 allocations occur only on a dentry-tree miss; the scan's `FreeNode(k=0)` at `0x40064F38` can consume the armed k=0 `+0x890` | **PASS** (reachability); per-request occurrence RUNTIME |
| T276-8 | k=1 heads are readable at `0x123A`; k=1 nodes are **not** (above the window); the k=0 prefix is 91 nodes | **PASS**, DIRECT (arithmetic) |
| T276-9 | One clean GetObject predicts **zero** net delta on the k=1 heads | **PASS** (model from the LIFO pop/push); the prediction is falsifiable by the probe |
| T276-10 | The probe mode is staged as an exact diff; a patched copy keeps all 16 pins byte-identical; the mode is stub-proven | **PASS** |
| T276-11 | A k=1-armed image needs the `0x124A` RMW with dwords `[0,0,0x40E4F158]` and tail `0x4005B8C4`; every open consumes it | **PASS** (design); client interaction PROVISIONAL |

**Scoped negatives / blind spots**

| ID | Statement | Scope |
|---|---|---|
| N1 | "No static registration of a standard op" | Whole-slice `BL 0x405E6868` census (25 sites), code/op decoded from `movw/mov` immediates within 40 words; a computed/indirect store into `0x4136B650`, a Thumb install, or a `ldm`-built registration would be missed. |
| N2 | "The USB handler is the SIDC responder" | Module identity + `sidc/pima_sidc.c` strings + the registration words; the RTOS object `0x4000C420`/`0x4136B484` and the transport binding were not resolved. The IP lane's `0x405802A0` engine is separate. |
| N3 | "`0x1009` opens once" | The `[obj+0x11C] & 4` guard is RUNTIME; two static writers of bit 2 were found (`0x402EC364`, `0x4032FB00`), neither an ordinary-photo handler. The exact data-phase read/close ordering is UNKNOWN. |
| N4 | "The k=1 nodes are unreadable" | 0x1027 `uxth(P1)` arithmetic only; a different read primitive (0x1021–0x1026, a hook, a debug path) is out of scope and not authorised. |
| N5 | "One clean GetObject nets zero on the k=1 heads" | Static model of the LIFO pop/push; concurrent k=1 activity, a skipped close, or a failed open changes it (the probe would see `K1_HEADS_MOVED`). |
| N6 | The index caveat | 38.5 % of slice bytes, direct `BL`/`BLX(imm)` only; all caller sets here are the script's own whole-slice scans. "0 indexed callers" is never "never called". |

---

## 8. Reproduction

```
python3 -I scripts/disassembly/t276_usb_getobject.py                 # 301 checks
python3 -I scripts/disassembly/t276_usb_getobject.py --check         # failures + count
python3 -I scripts/disassembly/t276_usb_getobject.py --emit-patch    # the exact tool diff
python3 -I scripts/disassembly/t276_usb_getobject.py --verify-copy /tmp/t276copy
python3 -I tests/t276-usb-getobject-stub.py                          # 78 checks (staged)
```

Self-check classes: slice re-hash/size pin; the dispatcher prologue/context/lookup/alias words; the switch arms and the three handler literals; the responder registration words and the identity strings; the per-handler open/close sites and loop containment; the open chain (`0x401B8D08 → 0x4001019C → 0x4002ED9C → descriptor +0x38 → 0x40033664 → PathWalk → FileDentry2FileID → AllocNode(k=1)`); the `AllocNode` 6-caller k map; the close chain (`0x402EADB4 → 0x401B8DE8 → 0x40010294 → 0x4002F49C → descriptor +0x48 → 0x40033454 → FreeNode(1)`); the initializer's 16 slot fields and the builder's stride/capacity use; the four window blocks and the pool arithmetic (91 readable k=0 nodes, 0 readable k=1 nodes); the `FreeNode` 16-caller census and the k=1 set; the 25-site service census; four in-memory mutations + a negative control; and a capstone cross-check of the pinned branch targets.

**Tool amendment:** working tool SHA-256 `ad70b7e3…09a3` (unchanged); diff 326 lines / 2 hunks; patched-copy battery 16/16 pins + gate refusal; new plan hash `6cb08cb1…a225`. The lead must apply `research/disassembly/T-276-sidc-payload.patch` (or `--emit-patch`) and re-run the whole battery before accepting; the live T-274/T-272 rounds are unaffected while the tool is unmodified.

---

## 9. Pre-handoff check (per AGENTS.md)

1. **Bytes/operands/ranges:** every quoted word is re-read and asserted by the script; the ranges are end-exclusive; the slot/offset arithmetic (`0x40E4F14C = VFS+0x20+0x88C = VFS+0x8AC`; `0x40E4F150 = VFS+0x8B0`; the `0x124A` block) is mechanically checked; the literal resolver is field-exact (I=0, P=1, W=0, L=1, Rn=PC) and was corrected against a known word after a first-pass mask error.
2. **Branch targets and CFG:** every target is `va+8+imm` and capstone-cross-checked; the handler open sites are shown not to be inside a loop by a whole-extent backward-branch scan; the `0x1009` guard is followed through `ldrb/and/cmp/bne`.
3. **Source → destination:** the chain is explicit (command block → opcode → arm literal → handler → wrapped open → vfs → posix_open → descriptor → FsOpenFile_S → AllocNode(1) → slot `0x40E4F14C`; close → `0x402EADB4` → FsCloseFile_S → FreeNode(1) → slot `0x40E4F150`), with the runtime gaps (the prepared flag, the dentry cache, the data-phase read ordering) named rather than elided.
4. **Strongest alternative readings:** (a) `0x402EAE10` may be a "probe/check object" arm rather than the data-transfer arm, with the data phase driven by the transport from the fd — the one-open/one-close code is DIRECT, the read ordering is UNKNOWN; (b) the k=1 pool may be non-full at the boundary if the firmware holds file objects, in which case the heads still net zero but the *values* differ; (c) a runtime table-A registration could override the switch (N1).
5. **Labels/stop:** PASS/INCONCLUSIVE/RUNTIME labels match the demonstrated evidence; the probe is not run; no device work is authorised by this report.

---

## 10. Single best next experiment

**Apply the staged diff, then run the D4 probe as its own owner-approved read-only round** (one `GetObjectHandles`, one `GetObject` on the min handle, four block reads before/after). It is the smallest on-device step that can falsify the net-zero k=1 model and confirm the USB open path without arming anything; a `K1_STABLE` + `K0_ACTIVITY` outcome clears the way for the k=1-armed round in §6, which is the following step and the one that directly answers "does an ordinary USB GetObject allocate exactly one k=1 node?" with the shim counter.

---

**Validation addendum (lead, 2026-12-02, after T-278 — PASS, V1–V6 re-derive; no grade
changes; citation-precision amendments only; `research/validation/T-278.md` +
`tests/t278-usb-getobject-validation.py` @ `ff41181`, 378/378, re-run by the lead):**

1. **The 0x1009 open call pair:** the handler address is loaded at `0x402EABFC` (LDR) and
   called via `blx` at `0x402EAC00` — cite the pair, not one site.
2. **The PathWalk family shorthand:** `0x40032080 → 0x40064804` is a DIRECT edge — cite it
   explicitly rather than as family prose.
3. **`vfs_read_like` is a name shorthand:** the read wrapper is `0x401B8D80`.
4. **The `orr Rd,Rd` scan encoding uses `Rn`, not `Rm`** — quote the exact operand.
5. **The pin count:** 16 plan/check-image pins plus the new probe pin (17 invocations) —
   state the counting convention when citing "16/16".
6. **Pin hashing uses stdout bytes only, not `2>&1`** — stderr is normally empty, but the
   hash contract is stdout.

Also recorded from the validator: the `0x1007` literal `0x402E7E18`; the vendor-read read
wrapper/order; the `r5=0` null-slot completion at `0x4005BE88`; the scan-guard immediacy;
the patch/applied-diff identity (the patch's `+` lines byte-identical to the applied
change); and the five-mutation sensitivity battery (all detected). The validator's own
scope-check comment bug was fixed pre-seal and disclosed in its report §11.

