# T-269 — Does an ordinary PTP file request reach AllocNode/C4 (a zero-pop trigger)?

**Task:** T-269 (`disassembly-analyst`, Linear XHF-460). Static, read-only, offline. No device, no USB, no network, no firmware write, no extraction, nothing executed, no Linear/Notion writes. The live proposal in §6.2 is a **proposal**, not an authorised procedure; the owner gates stand.
**Script:** `python3 -I scripts/disassembly/t269_ptp_allocnode_reach.py` → **166 checks, 0 FAIL**, exit 0 (exit 1 = a self-check failed; exit 2 = slice hash/size or `xhalf` problem). `--check` prints failures plus the count. Two runs byte-identical.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified by `xhalf.get_slice("app").verify()` on every run and re-pinned in the script). `VA = 0x40000000 + file_offset` (**PROVISIONAL**). The slice ends at `0x40E38400`; the VFS object, the node pools and the 0x1027 window are **above** it — runtime state, never read as image bytes.
**Index:** `research/tooling/firmware-2.00-app-index.json` (27,683 records, 38.5 % of slice bytes, **direct `BL`/`BLX(imm)` edges only**), used only for names/extents; every caller set below is re-computed by the script's own whole-slice branch scan.
**Decoder:** own field masks (B/BL/BLX(imm) with the H<<1 term, LDR-literal pools, MOVW/MOVT); every word quoted is asserted against the raw little-endian word; every branch target is recomputed as `va + 8 + imm`.

**Grades.** **DIRECT** = raw words / mechanically recomputed target / whole-slice census. **DATA FLOW** = a value traced through registers, fields or buffers. **INDIRECT TARGET RESOLVED** = a `blx`/`ldr pc` whose target set is pinned through a static table. **RUNTIME** = decided by device state. **UNKNOWN** = not decidable from the held bytes.

---

## 1. Result

**PASS (static) on the reachability question, with one decisive qualification.**

An ordinary PTP file request **does** reach `AllocNode`, and therefore the `blx` at C4 — but **two different slots**, and only one of them is deterministic:

| Consumer | Slot | Off in the 0x1027 window | Armed worker | Deterministic per ordinary file open? |
|---|---|---|---|---|
| `FileDentry2FileID` → `bl AllocNode(rec, 1)` @ `0x4005C908` | `[VFS+0x20+0x88C]` = **`0x40E4F14C`** (also `VFS+0x8AC`) | **`0x124A`** | `0x4005B8C4` (`memset 0x18`, returns node) | **YES** — straight-line in `FsOpenFile_S` after a successful `PathWalk` |
| `PathWalk` → `0x40031FF4` → `FindChildInDentryDir` → `bl AllocNode(rec, 0)` @ `0x40064AB4` (and `CreateNodeIntoTree` @ `0x40031DB4`) | `[VFS+0x88C]` = **`0x40E4F12C`** = **`REC+0x122A`** | **`0x122A`** (= C4) | `0x4005B8E4` (`memset 0x9D`, returns node) | **CONDITIONAL** — only when the in-memory dentry lookup misses and the on-disk scan inserts a node |

So the owner's question — *does an ordinary PTP file request reach **C4: the `blx r3` at `0x4005C6EC`**, where `r3 = [slot+0x88C]`?* — is **YES, by a demonstrated code path, but not on every request**: the k=0 C4 slot is consumed only on the dentry-cache-miss branch. The **k=1** slot (`0x124A`, a *different* 16-byte grain) is consumed on **every** file open.

Three consequences that decide the "zero-pop" reading:

1. **A zero-pop trigger exists for the C4 slot, but it is intermittent.** No card pop and no 0x1025 are required: `0x1008 GetObjectInfo` resolves an object handle to a path and opens it (`posix_open`), and the first open of an uncached directory path falls into the disk scan that allocates k=0 nodes. Whether it fires on a given request is RUNTIME (dentry cache state), not static.
2. **The existing payload family does not satisfy the C4 contract unmodified.** The T-236/T-258/T-261/T-268 images tail-branch to the literal `0x4005B90C` (the **+0x890 FreeNode** worker). Installed at C4 they would run FreeNode's unlink/push logic on a node AllocNode has just popped, and then AllocNode's success path would zero `node[0]` and append the same node to the in-use list — the node ends on both lists and the pool-accounting invariant (`free + in_use == 120`) breaks. The correct C4 tail is `0x4005B8E4`. Return value is *not* the problem (1 is accepted at C4; `0xE3`/`0x2000` would be too).
3. **During an armed +0x890 window, ordinary PTP traffic already is a consumption source.** `FindChildInDentryDir` calls `FreeNode(rec, 0, node)` at `0x40064F38` — k=0, i.e. the **armed +0x890 slot** — and that function is on the ordinary open path. So the T-236 A3 residual ("the `== 1` caller is only a concurrent delete") is too narrow: an ordinary open/scan can reach that caller. The family's tail-branch to `0x4005B90C` returns the installed worker's `1`, so the `==1` caller is satisfied — but the **first-invocation request** (the counter guard) can be burned on an ordinary request instead of the intended card pop.

---

## 2. C1 — C4 pinned, the +0x88C consumer census, and AllocNode's callers

### 2.1 C4 in raw words (`AllocNode 0x4005C5F4`)

```
4005C5F4 E92D40F8  push {r3,r4,r5,r6,r7,lr}
4005C5F8 E2505000  subs r5,r0,#0            ; r5 = rec      (arg0)
4005C5FC E1A06001  mov  r6,r1               ; r6 = k        (arg1)
4005C61C E59F4168  ldr  r4,=0x40E4E8A0      ; VFS
4005C620 E59F3168  ldr  r3,=0x00014994
4005C624 E594000C  ldr  r0,[r4,#0xC]        ; lock object
4005C634 E12FFF33  blx  r3                  ; LOCK (held across the hook)
4005C630 E0844286  add  r4,r4,r6,lsl #5     ; slot k
4005C638 E594387C  ldr  r3,[r4,#0x87C]      ; free head
4005C6A8 E59F20DC  ldr  r2,=0x40E4E8A0      ; VFS (second base)
4005C6AC E0822286  add  r2,r2,r6,lsl #5     ; r2 = VFS + 32k
4005C6B0 E2823E87  add  r3,r2,#0x870
4005C6B4 E2833008  add  r3,r3,#8
4005C6B8 E5934004  ldr  r4,[r3,#4]          ; POP: node = [slot+0x87C]
4005C6D0 E5941000  ldr  r1,[r4]             ; node->next
4005C6D4 E5831004  str  r1,[r3,#4]          ; head = node->next   (the pop)
4005C6D8 E592388C  ldr  r3,[r2,#0x88C]      ; <<< the hook slot
4005C6DC E3530000  cmp  r3,#0
4005C6E0 0A00000A  beq  0x4005C710          ; null slot -> success path
4005C6E4 E1A00005  mov  r0,r5               ; arg0 = rec
4005C6E8 E1A01004  mov  r1,r4               ; arg1 = node
4005C6EC E12FFF33  blx  r3                  ; <<< C4
4005C6F0 E2507000  subs r7,r0,#0
4005C6F4 1A000005  bne  0x4005C710          ; NON-ZERO -> success
4005C6F8 ...                                 ; ZERO -> log, r4 = 0, unlock, return 0
4005C710 E59F2074  ldr  r2,=0x40E4E8A0      ; SUCCESS
4005C71C E5843000  str  r3,[r4]             ; node->next = 0
4005C720 E7923281  ldr  r3,[r2,r1,lsl #5]   ; per-slot in-use head
4005C744 E5834000  str  r4,[r3]             ; append node to the in-use list
4005C74C 0584506C  streq r5,[r4,#0x6C]      ; k == 0 -> node->rec = rec
4005C780 E1A00004  mov  r0,r4               ; return the NODE
```

**Correction to T-221 §5 (C4 row).** T-221 records C4's `r2` as "not set (stale)". On this path `r2` is the slot base: `0x4005C6A8`/`0x4005C6AC` set `r2 = VFS + 32k`, and the slot load at `0x4005C6D8` is `[r2,#0x88C]`. The report is another agent's file; I only note the slip.

### 2.2 The +0x88C consumer census

Whole-slice, aligned, A32 `LDR`-immediate with `imm12 == 0x88C`, `P=1`, `W=0`, `L=1`, `Rn != PC`: **17 base-register sites** (a further 52 literal-pool loads with `Rn = PC` are not base accesses and are excluded). Resolving each base through an `add Rn,Rn,Rm,lsl #5` whose `Rm` was loaded with the VFS literal (`0x40E4E8A0`) — a 24-word lookback — leaves exactly **one** site:

```
0x4005C6D8  ldr r3,[r2,#0x88C]   ; r2 = VFS + 32·k   -> the C4 slot
```

The other 16 sites use unrelated objects (`0x401B13EC` r4, `0x401E8974` r4, `0x4020ED30` r4, `0x4049DDDC` r4, `0x4049E144/16C/18C` r6/r3, `0x40621528/B8/F8/6CC/76C` negative offsets, `0x407AADBC/E00` fp, `0x40AAA0E0` r6, `0x40DE1D54` r2). **There is no second consumer of the VFS k-slot in this slice** (scoped: A32 only, immediate-offset form, base resolved through the literal+`lsl #5` idiom; a computed pointer into the VFS record array is a blind spot, §6.1).

### 2.3 AllocNode's direct callers, and the k each passes

Whole-slice `BL` census to `0x4005C5F4`: **exactly 6 sites**. The `k` is the last `mov r1,#imm` within 8 words before the `BL`:

| Site | Enclosing function | `k` | Role |
|---|---|---|---|
| `0x40031DB4` | `CreateNodeIntoTree 0x40031D78` | **0** (`0x40031DB0 E3A01000`) | file-tree node creation |
| `0x40031F44` | unindexed (`0x40031E9C`-region) | **0** (`0x40031F40 E3A01000`) | tree insert/relink |
| `0x40032C10` | FAT mount (`0x40032B30`) | **0** (`0x40032C04`) | the 0x1025 mount chain (T-223 P4) |
| `0x4005C908` | `FileDentry2FileID 0x4005C8E8` | **1** (`0x4005C904 E3A01001`) | open / handle resolution |
| `0x40064AB4` | `FindChildInDentryDir 0x40064804` | **0** (`0x40064AB0 E3A01000`) | on-disk dentry scan / cache insert |
| `0x4007C9E4` | exFAT mount (`0x4007C904`) | **0** (`0x4007C9D8`) | the 0x1025 mount chain |

**Correction to the brief's phrasing.** `CreateNodeIntoTree` and the k=0 allocator `0x40064AB4` do **not** load `[slot+0x88C]` themselves; they call `AllocNode`, which is the sole loader. The DIRECT evidence is the `BL` pair above plus §2.2.

### 2.4 The k=1 slot is armed, and it is the *same address* as record 0's `+0x8AC`

`AllocNode`'s k=1 slot is `VFS + 0x20 + 0x88C = 0x40E4F14C`. The one-shot initializer (`FUN_4005BC7C`, sole caller `posix_initialization`) writes both hooks:

```
4005BE34 E59F3080  ldr r3,=0x4005B8E4
4005BE3C E584388C  str r3,[r4,#0x88C]   ; record 0's C4 (k = 0)   -> 0x40E4F12C
4005BE40 E59F3078  ldr r3,=0x4005B90C
4005BE48 E5843890  str r3,[r4,#0x890]
4005BE78 E59F304C  ldr r3,=0x4005B8C4
4005BE84 E58438AC  str r3,[r4,#0x8AC]   ; VFS+0x8AC = 0x40E4F14C  (k = 1)
```

`0x40E4F14C` is simultaneously **record 0's `+0x8AC`** and **record 1's `+0x88C`** (records are 0x20 apart). The installed k=1 worker is `0x4005B8C4`:

```
4005B8C4 push {r4,lr} ; mov r0,r1 ; mov r4,r1 ; mov r2,#0x18 ; mov r1,#0
4005B8D8 bl 0x4000CDF0 (memset) ; mov r0,r4 ; pop {r4,pc}     ; returns the node
```

So **both** slots are non-null and armed from boot, and `AllocNode(k)` consults them with only a null test. §2.5 shows that an ordinary open hits k=1 unconditionally.

---

## 3. C2 — The ordinary-PTP-file-request trace

### 3.1 The FS layer: `posix_open → [desc+0x38] → FsOpenFile_S → PathWalk → AllocNode(k=0)` / `FileDentry2FileID → AllocNode(k=1)`

| # | Link | Raw words | Grade |
|---|---|---|---|
| F1 | `posix_open 0x4002ED9C` loads the mount record's FS descriptor and its `+0x38` open entry, then `blx`es it | `4002EE2C E5923264 ldr r3,[r2,#0x264]`; `4002EE38 E5933038 ldr r3,[r3,#0x38]`; `4002EE3C E3530000`; `4002EE40 1A000005`; `4002EE5C E5920260 ldr r0,[r2,#0x260]`; `4002EE60 E59D1000 ldr r1,[sp]` (path); `4002EE64 E1A02006` (flags); `4002EE68 E12FFF33 blx r3` | DIRECT (words) / INDIRECT TARGET RESOLVED (descriptor) |
| F2 | The static descriptors: FAT `0x40D64F9C +0x38 = 0x4005A428`; exFAT `0x40D65040 +0x38 = 0x4005ECD0` | `W(0x40D64FD4)=0x4005A428`, `W(0x40D65078)=0x4005ECD0` (script) | INDIRECT TARGET RESOLVED |
| F3 | The FAT open entry calls `FsOpenFile_S` with flags `r4|1` | `4005A470 E1A02004`; `4005A498 EBFF6719 -> 0x40033664`; a second site `4005A570 EBFF643B -> 0x40033664` | DIRECT |
| F4 | `FsOpenFile_S 0x40033664`: `PathWalk 0x400320B4`, then (after a successful walk) `FileDentry2FileID 0x4005C8E8` | `400336CC EBFFFA78 bl PathWalk`; `400336D4 03E00088` (walk failure → −0x88); `400336E4 E595341C`; `400336F4 EB00A47B bl FileDentry2FileID` | DIRECT |
| F5 | `FileDentry2FileID` = `AllocNode(rec, 1)` | `4005C904 E3A01001`; `4005C908 EBFFFF39 -> 0x4005C5F4` | DIRECT |
| F6 | `PathWalk` resolves each path component through `0x40031FF4` | `4003239C EBFFFF14 -> 0x40031FF4` | DIRECT |
| F7 | `0x40031FF4` tries the in-memory tree (`0x40031CBC`); **on a miss** calls `FindChildInDentryDir 0x40064804` | `4003205C EBFFFF16 -> 0x40031CBC`; `40032060 E3500000`; `40032068 E5850000`; `4003206C 1A00000E` (hit → skip); `40032070 E58D5000`; `4003207C E896000C`; `40032080 EB00C9DF -> 0x40064804` | DIRECT |
| F8 | `FindChildInDentryDir` allocates a k=0 node on the insert branch (`0x40064A74`), after `0x4006398C` fills the node from the located on-disk entry | `40064A94 EBFFFBBC bl 0x4006398C`; `40064A9C E5C43070`; `40064AB0 E3A01000`; `40064AB4 EBFFDECE -> 0x4005C5F4` | DIRECT (code path); the *semantics* of the branch (find-and-insert vs create) are PROVISIONAL |
| F9 | `PathWalk` also has a create branch: `CreateNodeIntoTree 0x40031D78` → `AllocNode(rec, 0)` | `4003255C E88D1400`; `40032570 EBFFFE00 -> 0x40031D78`; `40031DB0 E3A01000`; `40031DB4 EB00AA0E` | DIRECT |
| F10 | `AllocNode` consumes the slot at C4 | §2.1 | DIRECT |

**What "conditional" means, precisely.** F7's `bne 0x400320AC` skips `FindChildInDentryDir` when `0x40031CBC` returns non-zero, i.e. when the component is already in the in-memory dentry tree. A cold tree (after boot, or for a directory not yet scanned) takes the scan. F8 is the scan's own insert branch, whose conditions (`r6`/`r8`/`ip` range compares at `0x40064A38`–`0x40064A74`) are interior state, not constant. So the k=0 allocation is **reachable but not guaranteed** per request. F5 (k=1) is straight-line after a successful walk and **is** guaranteed per open.

### 3.2 Ingress A — `0x1008 GetObjectInfo` in the PTP packet engine (`0x405802A0`)

The engine at `0x405802A0` (index name `ptp_packet_engine`, validated/usb, registered as IPC handler type 4) carries the ordinary session ops. Its `0x1008` arm resolves a **PTP object handle to a file path** and probes that path:

```
40580848 ldr r8,=0x40E0F540
4058084C ldr r3,[r8]
40580850 ldrh r2,[r3,#0xe] ; cmp r2,#1 ; bne      ; session/state gate (RUNTIME)
4058085C ldrh r1,[r5,#6]                          ; opcode
40580860 movw r2,#0x1008 ; cmp r1,r2 ; bne        ; <<< the 0x1008 arm
405807E0 movw r0,#0x202 ; ldr r1,[r6,#0x194]      ; handle
405807EC bl 0x405E6A18                            ; handle -> buffer (sp+0xCC)
4058088C mov r0,#0x204 ; ldr r1,[r6,#0x194]
40580898 bl 0x405E6A18                            ; second service
405808B0 bl 0x405AD608                            ; "does this path open?"  (r0 = sp+0xCC)
405809E8 bl 0x405AD608                            ; second state variant (r0 = sp+0x154)
```

The same block logs `"** g_PTPCurObjHandle=0x%X, szFilePath=[%s] dwImgIndex=%d"`
(string `0x40BDAD1E`, pool word at `0x40581230`), and the next line logs
`"** fileInfo.fileType=0x%04x FilePath=[%s]"` (`0x40BDAD58`, pool `0x40581234`) — the firmware's own label for the buffer handed to `0x405AD608`.

The probe is a 20-byte wrapper over the vfs open:

```
405AD608 push {r3,lr}
405AD60C bl 0x4001122C            ; path in r0
4001122C ...
4001125C mov  r0,r5               ; path
40011260 movw r1,#0x8003          ; open flags
40011264 bl   0x4002ED9C          ; posix_open
40011294 bl   0x4002F2DC          ; posix_fstat
400112A4 bl   0x4002F49C          ; posix_close
```

Chain: **`0x1008` → handle→path (0x202/0x204 services) → `0x405AD608` → `0x4001122C` → `posix_open(path, 0x8003)` → F1–F10 → C4.**

Grades: the arm selection, the two `0x405AD608` calls, the wrapper, `posix_open(0x8003)`, and F1–F10 are **DIRECT**; the `0x202`/`0x204` service targets are **UNKNOWN** (the service table behind `0x405E6A18` is runtime; the *buffer identity* is DATA FLOW, corroborated by the firmware's `szFilePath` log); the descriptor dispatch (F2) is **INDIRECT TARGET RESOLVED**; the dentry-miss/insert conditions are **RUNTIME**.

### 3.3 Ingress B — the USB SIDC/pima module (`0x402E0000`–`0x40300000`)

The USB SIDC personality (the module that registers `0x1021..0x1027` into the pima table, T-214) contains code that opens files through the same vfs/FS chain: a whole-range branch census finds **23 direct branches to the file API** in `[0x402E0000, 0x40300000)` — 17 to `vfs_open_like 0x4001019C` (which itself `bl`s `posix_open` at `0x4001023C`) and 6 to `0x4013F4AC` (the file-open wrapper that leads to `posix_open`). So the **module** reaches C4 through the same F1–F10 chain.

What is **not** established: which ordinary PTP opcode on the **USB** path enters those handlers. The whole `BL 0x405E6868` (the pima `REG` wrapper) census yields no registration of a standard op (`0x1002`, `0x1008`, `0x1009`, …) — only the vendor ops `0x1021..0x1027` (handler `0x405CA67C`), the config/property entries `0x100C/0x100D/0x100F/0x300A/0xB982/0x206`, and the `0x405B99xx`/`0x4052xxxx` service entries. The pima dispatcher `0x402E778C` looks up `0x402E75E8`; a miss falls to `0x402E7744` / `0x402ED66C` (an "is this op supported" predicate over the lists at `0x40DF7908` and `0x40B4AF7C`) and then to a `0x2005` reply. **So the USB standard-op handler is UNKNOWN** (scoped negative, §6.1).

This matters for the owner's live session (USB), but not for the existence question: the ordinary ingress is demonstrated on the IP/Wi-Fi lane (§3.2), whose `0x1008` arm was live-validated by T-206.

### 3.4 Distinction from the 0x1025 mount chain (T-223/T-224)

| | 0x1025 mount chain | Ordinary file request (this task) |
|---|---|---|
| AllocNode caller | FAT `0x40032C10` / exFAT `0x4007C9E4` (mount) | `FileDentry2FileID 0x4005C908` (k=1) and `FindChildInDentryDir 0x40064AB4` (k=0) |
| Ingress | `0x1025 → MountMedia → 0x4004B9DC → vfsUnmount/vfsMount → posix_mount → [desc+0x68]/[desc+0x5C]` | `0x1008 → handle→path → posix_open → [desc+0x38] → PathWalk` |
| k | 0 (always) | 1 (always) + 0 (conditional) |
| Host action needed | a card pop / 0x1025 | one ordinary PTP request |

The two chains share only the `AllocNode` consumer and the VFS object. **A mount is not required for the ordinary path**: `posix_open` needs a mounted FS, but the FS is mounted at boot/card-IN and stays mounted; no 0x1025 is involved.

---

## 4. C3 — The zero-pop verdict

**4.1 The arming write.** The only host write that touches C4 is the `0x1027` 16-byte block at window offset `0x122A`:
`[0x122A] = dword 0 = [VFS+0x88C]`, `[0x122E] = +0x890`, `[0x1232] = +0x894`, `[0x1236] = +0x898`. Arming C4 = write dword 0 and copy dwords 1–3 verbatim from the pre-read (the family `[.., 0x4005B90C, 0x4005B72C, 0x40E62C58]`), aborting on any pre-read mismatch. That is the same read-modify-write family the existing tool uses; **only the target dword changes** (`HOOK_OFF` dword 0 instead of dword 1).

**4.2 Consumption count per ordinary request.**
* k=1 slot (`0x40E4F14C`): **exactly 1** per successful file open (`FsOpenFile_S` → `FileDentry2FileID`), straight-line. The `0x1008` probe opens once, so 1.
* k=0 slot (`0x40E4F12C`, C4): **0 or more** — one per path component whose dentry lookup misses and whose scan inserts (F7/F8), plus one per created node if the create mode bit were set (not on a read-only open).
* The 0x1027 Send/Write arms themselves never call `AllocNode` (T-214/T-221), so host reads do not consume either slot.

**4.3 Entry state at C4 on the ordinary path.**

| Register | Value | Why |
|---|---|---|
| `r0` | the FS instance record pointer (`[mountrec+0x260]`, non-zero) | `posix_open 0x4002EE5C` → FS entry → `FsOpenFile_S` → `PathWalk`/`FindChildInDentryDir`; `AllocNode`'s own `subs r5,r0,#0; bne` gate |
| `r1` | the popped node (a pool address inside the F79 window) | `0x4005C6E8` |
| `r2` | the slot base `VFS + 32k` | `0x4005C6A8`/`0x4005C6AC` |
| `r3` | the slot value (the target) | `0x4005C6D8` |
| `r4` | the node (callee-saved) | `0x4005C6B8` |
| `r5`, `r6` | rec, k | prologue |
| `lr` | `0x4005C6F0` | the `blx` |
| `sp` | `AllocNode`'s frame (6 saved registers, 24 B, 8-byte aligned) | prologue |
| lock | **VFS lock held** (`[VFS+0x14994]` on `[VFS+0xC]`, released at `0x4005C760`) | `0x4005C634` |

**4.4 The return contract.** Only `r0 == 0` vs `!= 0` is consumed (`0x4005C6F0 E2507000` / `0x4005C6F4 1A000005`); the value is discarded and `AllocNode` returns the node.
* **Non-zero** → success: `node[0] = 0`, the node is appended to the slot's in-use list, and for k=0 `node->rec = rec`. A payload returning `1`, `0xE3` or `0x2000` is accepted.
* **Zero** on the ordinary path → `AllocNode` logs, unlocks, returns 0 → `FindChildInDentryDir`'s `subs r5,r0,#0; beq` error branch → `PathWalk` fails → `FsOpenFile_S` returns `-0x88` (`0x400336D4 mvneq r0,#0x88`) → `posix_open` returns negative → `0x4001122C` returns 1 → the `0x1008` arm logs and sets its error flag (`[0x413DA514+0x325]`). **One pool node leaks per failure** (the pop at `0x4005C6D0/D4` is not undone).

**4.5 AAPCS obligations.** Preserve `r4–r11`, keep `sp` 8-byte aligned; `r0–r3`, `r12`, `lr` are free. The hook runs **under the VFS lock**, so a target must not re-enter `AllocNode`/`FreeNode` or the same lock. `posix_open`'s callers keep `r4` (the node), `r5` (rec), `r6` (k) — all callee-saved, so any compiler-generated function satisfies the frame rule.

**4.6 Does the existing image family satisfy the C4 contract unmodified? No.**

The T-236/T-249/T-258/T-261/T-268 images are built for **`+0x890`** (`tools/h12/sidc-payload.py`: `HOOK_OFF = 0x122A`, "dword 1 = [VFS+0x890]") and end with the hard-coded tail literal **`0x4005B90C`** — the FreeNode worker. Installed at C4 (`+0x88C`) the same bytes would:

1. run FreeNode's body with `r0 = rec`, `r1 = node` (the same `(rec, node)` convention, so the code executes);
2. `FreeNode` unlinks the node from `[VFS+32k+0x880]` — an in-use list the node is **not** on, because AllocNode has just popped it from the free list — walking `[prev]` until `prev->next == node`; the walk can only stop at the list terminator;
3. push the node onto the **free** list (`[node] = free_head; free_head = node`) and return 1 (`>= 0`, and `== 1` for the k=0 caller — so no error surfaces);
4. then AllocNode's success path stores `node[0] = 0` and **also** appends the same node to the in-use list.

Net: one node on both lists, its `next` word zeroed, and the free head pointing at it → the next `AllocNode` pops it and sets the head to 0 (apparent "empty pool"), taking the grow/evict path. The `free + in_use == 120` invariant that T-230 §6.2 uses as an observable would break. So a C4 round needs a **rebuilt image with the tail literal `0x4005B8E4`** (and, if it wants the C4 semantics preserved, no other change); it is a one-literal delta, but it is a delta. The *return value* is not a blocker: `1` is accepted at C4.

---

## 5. C4 — Armed-window safety

**5.1 During an armed +0x890 window, can an armed slot be consumed by ordinary PTP traffic? Yes — and by two independent mechanisms.**

(a) **The +0x890 slot itself is consumed by ordinary file traffic.** `FindChildInDentryDir` (`0x40064804`) frees k=0 nodes inside its scan loop:

```
40064F1C E5D91088  ldrb r1,[sb,#0x88]
40064F20 E5C98089  strb r8,[sb,#0x89]
40064F24 E3510000  cmp  r1,#0
40064F28 15C98088  strbne r8,[sb,#0x88]
40064F2C 1A00000A  bne  0x40064F5C          ; non-zero counter -> skip the free
40064F30 E1A00007  mov  r0,r7               ; rec
40064F34 E1A02009  mov  r2,sb               ; node
40064F38 EBFFDD54  bl   0x4005C490          ; FreeNode(rec, k=r1=0, node)
40064F3C E3500001  cmp  r0,#1               ; <<< the == 1 caller
40064F40 0A000005  beq  0x40064F5C
40064F44 ...                                 ; log + r5 = -1
```

The call is reached **only when `r1 == 0`** (the `cmp`/`bne` guard), so `k = 0` by construction: the armed `+0x890` slot is read. And this function is on the ordinary open path (§3.1 F7/F8) — not only on a delete. So an ordinary PTP open whose dentry scan evicts a node **consumes the armed +0x890 slot**.

(b) **The first-invocation request can be burned.** The family's images run their request only on the first consumption after arming (counter `SEED+1`; every later invocation increments and tail-branches). If the armed window is entered and the owner has not yet popped the card, an ordinary PTP file request that reaches (a) performs the payload's one-shot request **on a dentry-scan node** — different node fields from the FS root the round was designed around — and the intended card pop then finds the counter already advanced. The declared outcome would be at best INCONCLUSIVE and the payload's output window would describe the wrong node.

**5.2 The `== 1` caller is satisfied by the family (not by a naive payload).** The family's tail branch to `0x4005B90C` propagates the installed worker's `1`, satisfying `0x40064F3C`. A C4-family payload tail-branching to `0x4005B8E4` would propagate the **node pointer** (never 1) → the `==1` caller fails and the ordinary open returns −1. That is another reason a C4 round must keep the *C4* tail and cannot reuse the +0x890 image.

**5.3 C4 during a +0x890 window.** C4's dword 0 is rewritten verbatim from the pre-read by the 16-byte write (guard: pre-read must equal the family), and nothing else writes it (§2.2, one load site, one store site). So during a +0x890 window the C4 slot still holds `0x4005B8E4` and ordinary traffic cannot fire a C4 payload. The exposure in §5.1 is to the **armed** slot only.

**5.4 The k=1 slot is a deterministic ordinary-traffic consumer.** `0x40E4F14C` (off `0x124A`) is armed with `0x4005B8C4` and is consumed on **every** successful file open. It is outside the `0x122A` 16-byte grain (the write covers `[0x40E4F12C, 0x40E4F13C)`), so no round so far has armed it. If a future round arms it (one 16-byte write at `0x124A`), an ordinary file request is a **deterministic zero-pop trigger** for that slot — stronger than the C4 case, and a different safety question (the k=1 worker memsets only `0x18` bytes; a substitute changes record-1 node initialisation).

**5.5 Mitigations that already exist / that a round would need.**
* Install the hook only immediately before the intended trigger and restore it immediately after (the tool's restore-before-reseat rule) — this bounds (b) to the arming interval.
* Make no host file request during an armed window (the T-236 A3 mitigation) — now supported by a concrete path, not a hypothetical.
* If a C4 round is ever proposed: rebuild the image with the `0x4005B8E4` tail, and expect the consumption to be *intermittent* (dentry-cache dependent), so a "counter unchanged" outcome is **INCONCLUSIVE**, not FAIL — the same shape as the cache-geometry residual in T-236 A5.

---

## 6. C5 — Grades, scoped negatives, and the next experiment

### 6.1 Grades and scoped negatives

| ID | Claim | Grade |
|---|---|---|
| T269-1 | C4 is `0x4005C6D8 ldr r3,[r2,#0x88C]; 0x4005C6EC blx r3`; entry `r0 = rec`, `r1 = node`, `r2 = VFS+32k`, under the VFS lock; only `r0 == 0` vs `!= 0` is consumed; non-zero = success; zero = log + leak + `AllocNode` returns 0 | **PASS**, DIRECT |
| T269-2 | `AllocNode` is the **only** consumer of the VFS k-slot in the slice (17 base-register `#0x88C` loads; one VFS-derived) | **PASS**, DIRECT (scoped) |
| T269-3 | `AllocNode` has exactly 6 direct callers; k=0 at `CreateNodeIntoTree`, `0x40031F44`, both mounts and `FindChildInDentryDir`; k=1 at `FileDentry2FileID` | **PASS**, DIRECT |
| T269-4 | The k=1 slot `0x40E4F14C` is the same address as `VFS+0x8AC` and is armed with `0x4005B8C4` | **PASS**, DIRECT |
| T269-5 | `posix_open` dispatches through `[descriptor+0x38]` to the FS open entry (FAT `0x4005A428`, exFAT `0x4005ECD0`) → `FsOpenFile_S` → `PathWalk` + `FileDentry2FileID` | **PASS**, DIRECT + INDIRECT TARGET RESOLVED |
| T269-6 | A file open allocates **k=1 exactly once** (straight-line) and **k=0 only on a dentry-tree miss + scan insert** | **PASS** (code); the k=0 trigger is **RUNTIME** |
| T269-7 | The `0x1008` arm resolves an object handle to a path (services `0x202`/`0x204`, buffer logged as `szFilePath`) and opens it (`0x405AD608 → 0x4001122C → posix_open(path, 0x8003)`) | **PASS**, DIRECT (arm, calls, flags); the service targets are **UNKNOWN**; the buffer identity is DATA FLOW |
| T269-8 | Therefore an ordinary PTP file request **can** reach C4 (k=0) with no card pop and no 0x1025 | **PASS** (code path); the per-request occurrence is **RUNTIME** |
| T269-9 | The USB SIDC module contains 23 file-API branches into the same chain, but no ordinary-op handler registration was found for it | **PASS** (census) / **UNKNOWN** (handler identity) |
| T269-10 | 0x1004/0x1005/0x1006/0x1007 dispatch to a reply-less generic arm (no file access) | **PASS**, DIRECT (agrees with T-206 §13.3) |
| T269-11 | The existing image family does **not** satisfy C4 unmodified: its tail literal is `0x4005B90C` (FreeNode), not `0x4005B8E4`; installing it at C4 corrupts the pool lists | **PASS**, DIRECT |
| T269-12 | An armed +0x890 slot can be consumed by an ordinary open's dentry scan: `FindChildInDentryDir` calls `FreeNode(rec, k=0, node)` at `0x40064F38`, and the call site is on the ordinary path | **PASS**, DIRECT (site + k); the scan's eviction condition is RUNTIME |
| T269-13 | The `==1` caller at `0x40064F3C` is reachable from ordinary traffic, not only from a concurrent delete | **PASS**, DIRECT |
| T269-14 | T-221 §5's C4 `r2 =` "not set (stale)" is wrong: `r2 = VFS+32k` | **PASS**, DIRECT (correction, not applied to T-221) |

**Scoped negatives and blind spots**

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | "One consumer of the VFS k-slot" | A32 only; `LDR`-immediate with `imm12 = 0x88C` and `Rn != PC`; base resolved through a VFS literal + `add …,lsl #5` within 24 words. A computed base (e.g. `VFS + 0x20·k + 0x88C` built by two adds), a `ldm`, a `memcpy` over the record array, or Thumb code would be missed. The runtime freshness read (`0x1027` Send at `0x122A`) remains the operational guard. |
| N2 | "The USB standard-op handler is not registered in the pima table" | Whole-slice `BL 0x405E6868` census (30 sites), decoding `movw r1,#op` and the handler literal; computed registrations, a table-driven init loop, or a handler installed by an indirect call would be missed. This is the weakest link in the USB lane. |
| N3 | "The k=0 allocation fires on an ordinary open" | The dentry-tree miss (`0x40031CBC` → 0) and the scan insert branch (`0x40064A38`–`0x40064A74`) are interior/runtime state; the static claim is *reachability*, not per-request occurrence. A warm dentry cache can make a whole session allocate k=0 zero times. |
| N4 | "The handle→path services (`0x202`/`0x204`) yield a filesystem path" | The target of `0x405E6A18` is a runtime service table; the evidence is the firmware's own `szFilePath=[%s]` log at the same block plus the fact that the buffer is handed to `posix_open`. Not a resolution of the service functions. |
| N5 | "The scan insert is a find-cache-fill, not a create" | The branch conditions at `0x40064A38`–`0x40064A74` were read but not proven to be taken on a successful find rather than only on a create; the report therefore grades the *reach* only. |
| N6 | The 0x1025 file path also reaches `posix_open` | Forward direct-BL closure from `0x4015B928` reaches `posix_open` (`0x40011838` → `0x4002ED9C`), i.e. the save/load path's own file work consumes nodes too — but 0x1025 is outside this task's ingress definition and is not claimed as the ordinary trigger. |
| N7 | The index caveat | 38.5 % of slice bytes, direct `BL`/`BLX(imm)` only. All caller sets here are the script's own whole-slice scans; computed/table calls, `ldr pc` tables and Thumb remain blind spots. "No indexed caller" is never "never called". |

### 6.2 The single best next experiment

**Primary (static, cheap, decisive for the USB lane):** resolve the two UNKNOWNs that stand between the demonstrated chain and the owner's USB session —
1. the pima default path for `0x1008`/`0x1009`: disassemble `0x402E7744` and the `0x402ED66C` predicate's caller chain to see whether the USB personality implements `GetObjectInfo` at all (if it does, the handler is the USB ingress; if it returns `0x2005`, the ordinary ingress is IP-lane only); and
2. the `0x202`/`0x204` services behind `0x405E6A18`, to upgrade the handle→path step from DATA FLOW to a resolved target.

**Optional live proposal (owner-gated, read-only, nothing armed, not run here):** with `EnablePTPAP.txt` present and the 0x1027 Send arm available, read the slot-0 pool block at `0x121A` (`0x1027` Send, 5 params `[0, F, U0, 0x2A0, 0x78]`) and walk the two lists (count `free + in_use`) **before and after one ordinary `0x1008` request with a known object handle**. Prediction under this report: the free head moves and `in_use` grows by ≥1 (the k=1 allocation) — deterministic evidence; and if the requested object's directory is not yet cached, by ≥2 (k=1 + a k=0 scan insert). No write, no mount, no card pop, no payload. The transport caveat is real: `0x1027` is USB-only (pima) while `0x1008` was live-validated on the IP lane (T-206), so this probe needs either a USB `0x1008` handler (§6.2 primary) or a two-transport session; if neither is available, the probe is not well-posed and the static step stands alone.

---

## 7. Reproduction

```
python3 -I scripts/disassembly/t269_ptp_allocnode_reach.py           # full report, 166 checks
python3 -I scripts/disassembly/t269_ptp_allocnode_reach.py --check   # failures + summary
```

Self-check classes: slice re-hash/size pin; the AllocNode prologue/lock/pop/hook/return/success/unlock words; every quoted branch target recomputed from `va+8+imm`; the 17-site `#0x88C` base-load census with the VFS-literal + `lsl #5` resolver and the single-site assertion; the 6 AllocNode `BL` sites with each `k`; the initializer's four hook stores and both worker bodies; the k=1 address identity (`VFS+0x20+0x88C == VFS+0x8AC`); `posix_open`'s `+0x264`/`+0x38`/`blx`; both descriptor `+0x38` and `+0x5C` words; the FAT open entry's two `FsOpenFile_S` calls; `FsOpenFile_S`'s `PathWalk`/`FileDentry2FileID` calls and its `-0x88` failure; `PathWalk`'s `0x40031FF4` and `CreateNodeIntoTree` calls; the tree-lookup miss gate; `FindChildInDentryDir`'s `AllocNode` and `FreeNode` sites with the `==1` check; the `0x1008` arm gate and both `0x405AD608` calls; `0x405AD608` → `0x4001122C` → `posix_open(0x8003)` → `fstat` → `close`; the 23-hit USB SIDC file-API census; the `0x1004`–`0x1007` `bhs` to the reply-less generic arm with a store census over `[0x40582AC8, 0x40582BD4)`.

**Pre-handoff check (per AGENTS.md):** (1) every byte/operand above is re-read and re-asserted by the script, ranges are end-exclusive, and the slot/offset arithmetic (`0x40E4F12C = REC+0x122A`, `0x40E4F14C = VFS+0x20+0x88C = VFS+0x8AC`) is mechanically checked; (2) the CFG is followed through the actual `ldr/cmp/beq/blx/subs/bne` words — the `0x1008` arm gate, the `PathWalk` miss gate, the scan insert branch and the C4 return test; (3) the source→destination/value flow is explicit (handle → path buffer → `posix_open` → descriptor → `AllocNode`'s popped node → `r1` at C4), with the runtime gaps (dentry cache, service table, scan branch) named rather than elided; (4) the strongest alternative reading is stated — *the k=0 consumption may be rare or never in a warm session, in which case the ordinary request is only the deterministic k=1 consumer*; (5) the PASS/RUNTIME/UNKNOWN labels match what was demonstrated, and no device work is authorised by this report.

---

## 8. Single best next experiment (one line)

**Static:** resolve the pima default path for `0x1008` (does the USB personality implement it?) and the `0x202`/`0x204` services behind `0x405E6A18` — together they decide whether the owner's USB session has the ordinary→C4 ingress at all, without touching the device.

---

**Validation correction (lead, 2026-12-01, after T-273 — reach PASS; the V3 MECHANISM is
corrected per the validator's falsification; `research/validation/T-273.md` +
`tests/t273-ptp-allocnode-validation.py` @ `d31df70`, 384/384, re-run by the lead;
Failure F93 carries the ledger; no other grade changes):**

1. **§4.6 steps 2–3 and §1's consequence-2 phrasing — the pool mechanism is WITHDRAWN.** The
   family tail `0x4005B90C` is the installed **+0x890 worker** (T-234 §2.3), entered directly
   by the payload's `ldr pc,[pc,#0]` — it never enters `FreeNode (0x4005C490)`. Its body
   `[0x4005B90C, 0x4005B9F4)` has **no `#0x87C` access and no VFS literal** (the validator's
   full store scan): three tree-link stores (`0x4005B9A4 streq [parent+8]`, `0x4005B9E8
   str [prev+4]`, the callee's `[node+0x24]=0` + the conditional `[node+0x20]` flush);
   success `mov r0,#1`; assertion `mvn r0,#0` (−1). The pool push lives in FreeNode AFTER
   the worker (`0x4005C5A8/AC/B0`) and does not run at C4. **"Node on both lists /
   `free+in_use==120` broken" does not follow — withdrawn.**
2. **The corrected C4 incompatibility (the verdict stands — the family still fails C4
   unmodified):** installed at C4, `0x4005B90C` would (a) **not memset** the popped node
   (AllocNode relies on its hook to initialise it; stale free-list fields remain), (b) attempt
   a **tree unlink through the popped node's stale `[node+0xC]` parent / `[node+4]` sibling
   links** (the root fast path `0x4005B940–94C` is unlikely for a free-pool node), and (c) on
   its assertion paths return **−1, which C4 accepts as success** (`bne`), silently appending
   a node whose tree surgery failed. For the RO/MR images the problem is larger than one
   literal: they snapshot *live* node fields at the +0x890 site, whereas at C4 the fields
   are stale (the memset happens in the worker *after* the payload). **The rebuild conclusion
   stands** (the base shim needs its tail literal rebuilt to `0x4005B8E4`); "the return value
   is not the blocker" stands.
3. **§3.2 citation fix:** the word at `0x405807E4` is `add r1,sp,#0x154` (not
   `ldr r1,[r6,#0x194]`); the chain is unaffected (T-273 V2 PASS).
4. **§6.1 N2:** the REG census is **25** (all BL), not 30; the `movw r0` service forms
   (`0x206/0x20E/0x20F`) were omitted. The no-`0x1008/0x1009` conclusion is unchanged.
5. **§3.2/§6.1 N4:** the `0x202/0x204` **dispatcher is a static jump table**
   (`0x202→0x405E6A50`, `0x204→0x405E6A74` — resolved addresses); the callee semantics
   remain UNKNOWN.
6. **§5.1(b) phrasing:** "first-invocation one-shot" overstates the base shim — it is a
   per-invocation `ctr++` + tail (the RO image snapshots the first 8). The material point
   stands: ordinary traffic advancing the counter / consuming snapshot slots before the
   intended pop confounds the declared outcome (at best INCONCLUSIVE, the wrong node
   described). Say **"counter/snapshot advance"**.
7. **The validator's new evidence recorded:** the exact USB file-API census is
   **23 = 17 BL + 5 BL + 1 B** (`0x402F271C` — the census must count B alongside BL); the
   exFAT open call pinned `0x4005ED40 bl 0x40033664`; `FsOpenFile_S`'s record call
   `0x4003368C bl 0x4005BED0`; the `0x1004` generic-arm target
   `0x40580410 bhs 0x40582AC8`.

