# T-280 — The zero-pop trigger design: the k=1 slot armed and fired by one ordinary PTP file open

**Task:** T-280 (`disassembly-analyst`, Linear XHF-478, project P-XHF-1; owner-directed
2026-12-02: *"46 card pops is a lot … make sure we properly investigate a route to minimize
our reliance on it"*). Static, read-only, offline. **No device, no USB, no live run, nothing
armed, no window write, no linear/Notion write.** The pilot round in §7 is a **proposal**; it
returns to the owner as its own approval request.

**Script:** `python3 -I scripts/disassembly/t280_zeropop_trigger.py` → **340 checks, 0 FAIL**,
rc 0 (rc 1 = a check failed; rc 2 = slice/hash or import problem, fail closed). `--check`
prints failures plus the count; two runs are byte-identical (checked). Sub-commands:
`--emit-patch`, `--verify-copy DIR`, `--stub`.

**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B,
SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified by
`xhalf.get_slice("app").verify()` on every run and re-pinned). `VA = 0x40000000 + file_offset`
(**PROVISIONAL**). The slice ends at `0x40E38400`; `VFS = 0x40E4E8A0`, the pools,
`0x40E4F14C` and the window are **above it** — runtime state, never read as image bytes.

**Tool under amendment:** `tools/h12/sidc-payload.py`, SHA-256
`e51e9e0dc370f285cb6794267765589208bc9d233ac8c0d5c5ad315d75c765a3` (T-279 v5), **unchanged**.
The amendment is staged as `research/disassembly/T-280-sidc-payload.patch` (501 diff lines,
472 added; SHA-256 `050d91af790d05e1073c6c5d0deabe1b1081b9a63f872864c6b67e72a82cec13`).

**Grades.** **DIRECT** = raw words / mechanically recomputed target / whole-slice census.
**DATA FLOW** = a value traced through registers/fields/buffers. **INDIRECT TARGET RESOLVED**
= a `blx`/`ldr pc` pinned through a static table. **RUNTIME** = decided by device state.
**UNKNOWN** = not decidable from the held bytes.

---

## 1. Result

**PASS (static design) — with one correction that changes the trigger and one bounded FS
hazard.**

1. **The zero-pop route is sound, but the trigger is narrower than the brief assumed.** The
   k=1 slot `0x40E4F14C` (window `0x124A`, installed worker `0x4005B8C4`) is consumed exactly
   once per successful file open (F96, re-derived). However the USB `0x1008` handler's open at
   `0x402E9BF8` is **not unconditional**: it runs only when the object's *extension-mapped*
   `fileType` is **`0x3801` (JPG/jpg)**. The words: `0x402E9B00 movw r3,#0x3801` … the
   `subs/rsbs/adcs` equality idiom at `0x402E9B04–0x402E9B10` yields 1 iff the format is
   0x3801, the result is stored at `[sp+0x1c]` (`0x402E9B28`), and `0x402E9BDC–0x402E9BE4`
   skips the open (`beq 0x402E9D00`) when it is 0. The same value is the reply's `u16` at
   dataset offset 4 (`0x402E9DC0 strb r7,[r4,#4]`, `0x402E9DC8 ubfx r3,r7,#8,#0x10`), i.e.
   exactly the field the existing probe parses as `odata[4:6]`. **Consequence: the pilot must
   select a JPG handle and refuse if none exists.** This is a correction to T-276 §6.4's
   "GetObjectInfo 0x1008 opens unconditionally" and to the brief's phrasing.
2. **A vetted payload needs exactly two image deltas to run at the k=1 slot:** the tail
   literal `0x4005B90C → 0x4005B8C4` (one word; new SHA) and the arm-RMW identity
   (`0x122A` dword 1 → `0x124A` dword 0). The contract (entry state, non-zero return, AAPCS,
   counter guard) is otherwise unchanged; the mode-3 (sparse L1) image is the cleanest base
   for the continuation, and the mode-0 skeleton for the first pilot.
3. **E3 — the load-bearing check — is bounded, not a blocker.** The merged gadget
   `0x40002740` does no memset, so the k=1 node popped at the gadget fire spends one
   open→close cycle with **one** un-initialised word (`+4`). Nothing in the inspected
   open/close/read/write path reads `+4`; `FileDentry2FileID` is strictly write-before-read
   (`+8/+0xC/+0x10/+0x14`, never a load); AllocNode writes `+0`; FreeNode's
   validate/unlink/push and the 22 fd→node resolver call sites consume `+0` and `+0x14`
   only. The next k=1 allocation is the **P3 payload fire**, which pops the **same LIFO head
   node0 (`0x40E62C58`)** and whose tail worker memsets all `0x18` bytes. **Per round: one
   node, one cycle; over 23 rounds: 23 one-cycle windows on the same node0, zero nodes left
   un-memset at a round boundary.** Recommended: accept-and-quantify (§5).
4. **F98 extends from "do not hardcode dword 3" to "re-read dword 3 before *every* write".**
   The `0x124A` grain's fourth word is the **k0 pool's node-0 link word**: its address
   `0x40E4F158` is `K0_BASE`, the initializer never writes it (`[0x4005BE00,0x4005BE94)`
   has no `#0x8B8` store), and the 0x18 pool builder `0x4005B6D0` sets
   `node[i][0] = node[i+1]` (measured `0x40E4F3F8 = K0_BASE+0x2A0` = node1). Because the
   16-byte flush is the transport's fixed granularity (`write16` asserts four words), **every**
   `0x124A` write is an RMW whose dword 3 comes from the read immediately before it — the
   baseline value must not be reused after the P2 trigger (which may move the k0 list), and
   the restore takes a fresh value too.
5. **Design:** arm `0x40002740` at `0x124A` (one RMW) → one `0x1008` on the JPG handle fires it
   → arm the k=1-tail payload (one RMW) → one `0x1008` fires it → capture the output region →
   RMW-restore `0x4005B8C4`. Zero card pops, zero card events, no `0x1009`. Every existing pin
   is byte-identical; the mode is stub-proven (§6).

---

## 2. E1 — the k=1 image contract

### 2.1 The slot, the grain and the entry state

AllocNode `0x4005C5F4` (words re-read and capstone-cross-checked):

```
4005C5F4 E92D40F8 push {r3,r4,r5,r6,r7,lr}
4005C5F8 E2505000 subs r5,r0,#0            ; r5 = rec
4005C5FC E1A06001 mov  r6,r1               ; r6 = k
4005C61C E59F4168 ldr  r4,=0x40E4E8A0      ; VFS  (pool word at 0x4005C78C)
4005C630 E0844286 add  r4,r4,r6,lsl #5     ; slot k
4005C638 E594387C ldr  r3,[r4,#0x87C]      ; free head
4005C6A8 E59F20DC ldr  r2,=0x40E4E8A0      ; VFS (second base)
4005C6AC E0822286 add  r2,r2,r6,lsl #5     ; r2 = VFS + 32k
4005C6B0 E2823E87 add  r3,r2,#0x870
4005C6B4 E2833008 add  r3,r3,#8
4005C6B8 E5934004 ldr  r4,[r3,#4]          ; POP: node = [slot+0x87C]
4005C6D0 E5941000 ldr  r1,[r4]             ; node->next
4005C6D4 E5831004 str  r1,[r3,#4]          ; head = node->next
4005C6D8 E592388C ldr  r3,[r2,#0x88C]      ; <<< the k-slot hook
4005C6DC E3530000 cmp  r3,#0
4005C6E0 0A00000A beq  0x4005C710          ; null slot -> success
4005C6E4 E1A00005 mov  r0,r5               ; arg0 = rec
4005C6E8 E1A01004 mov  r1,r4               ; arg1 = node
4005C6EC E12FFF33 blx  r3                  ; <<< the hook (lr = 0x4005C6F0)
4005C6F0 E2507000 subs r7,r0,#0
4005C6F4 1A000005 bne  0x4005C710          ; NON-ZERO -> success
4005C710 E59F2074 ldr  r2,=0x40E4E8A0      ; success
4005C714 E3A03000 mov  r3,#0
4005C71C E5843000 str  r3,[r4]             ; node->next = 0
4005C718 E2861044 add  r1,r6,#0x44
4005C720 E7923281 ldr  r3,[r2,r1,lsl #5]   ; in-use head
4005C744 E5834000 str  r4,[r3]             ; append to the in-use list
4005C748 E3560000 cmp  r6,#0
4005C74C 0584506C streq r5,[r4,#0x6C]      ; k == 0 only
4005C780 E1A00004 mov  r0,r4               ; return the node
```

**k = 1 concretely.** `VFS+0x20+0x88C = 0x40E4F14C = VFS+0x8AC = REC+0x124A`. At the hook:
`r0 = rec`, `r1 = r4 = node`, `r2 = VFS+32 = 0x40E4E8C0`, `r4 = node`, `r5 = rec`, `r6 = 1`,
`lr = 0x4005C6F0`, and the **VFS lock is held** (`[VFS+0x14994]` on `[VFS+0xC]`, released at
`0x4005C760`). Only `r0 == 0` vs `!= 0` is consumed; the value is discarded and the node is
returned. `r4/r5/r6` are used after the hook (`0x4005C71C/74C/748`), so a target must preserve
them (AAPCS). `sp` is AllocNode's frame (6 registers, 24 B, 8-byte aligned).

**Geometry (initializer `FUN_4005BC7C`).** k=1 stores: `0x4005BE64 [VFS+0x898]=base`,
`0x4005BE68/6C [VFS+0x8A4]=0x18`, `0x4005BE70/74 [VFS+0x8A8]=0x3C`, `0x4005BE7C [VFS+0x89C]=0`
(free head), `0x4005BE80 [VFS+0x8A0]=0` (in-use), `0x4005BE84 [VFS+0x8AC]=0x4005B8C4` (hook),
`0x4005BE88 [VFS+0x8B0]=0` (k=1 FreeNode worker = NULL), `0x4005BE8C [VFS+0x8B4]=0`
(k=1 finder = NULL). The builder `0x4005B6D0` then sets `[slot+0x87C] = base`
(`0x4005B6E8`), `node[i][0] = node[i+1]` (`0x4005B700`), last `= 0` (`0x4005B71C`). So the
k=1 free head is **node0 = `0x40E62C58`**, LIFO or not, every allocation pops node0 and the
close pushes it back. The pool is `[0x40E62C58, 0x40E631F8)` (60 × 0x18).

**The worker.** `0x4005B8C4 push {r4,lr}; mov r0,r1; mov r4,r1; mov r2,#0x18; mov r1,#0;
bl 0x4000CDF0 (memset); mov r0,r4; pop {r4,pc}` → memsets exactly 0x18 B and returns the
node (non-zero). This is the tail the k=1 image needs.

### 2.2 The payload base and the two deltas

The cleanest base is the **T-268 mode-3 sparse-L1 image** (`S1S_IMAGE_WORDS`, 104 words,
416 B, SHA-256 `b139e2f1…27f41`): it is the L1 continuation's payload, it is the most recently
exercised (`T-272` round 1), and its request/result block is the validated layout-B pair. The
mode-0 skeleton (`MR_IMAGE_WORDS`, 93 words, 372 B, SHA `10ef7121…9542`) is the alternative
for the first pilot because its request (CP15 snapshot, 15 words) is the smallest and its
values are boot-stable.

Both share the same tail idiom and the same counter guard:

```
+0x00 E59FC174 ldr ip,[pc,#0x174]     ; ip = the request block (0x40E4EB00)
+0x04 E58C0018 str r0,[ip,#0x18]      ; save r0
+0x08 E58C101C str r1,[ip,#0x1C]      ; save r1 = node
+0x0C E59C3020 ldr r3,[ip,#0x20]      ; counter
+0x10 E2833001 add r3,r3,#1
+0x14 E58C3020 str r3,[ip,#0x20]
+0x18 E59F2160 ldr r2,[pc,#0x160]     ; the compare literal
+0x1C E1530002 cmp  r3,r2
+0x20 1A000050 bne  tail              ; not seed+1 -> tail only
...
tail:  E59C0018 ldr r0,[ip,#0x18]     ; restore r0
       E59C101C ldr r1,[ip,#0x1C]     ; restore r1 (the worker needs it)
       E59FF000 ldr pc,[pc,#0]
       E320F000 nop
       0x4005B90C                     ; <<< the ONLY change: 0x4005B8C4
       0x40E4EB00                     ; the request-block literal
```

The compare literal is `0x5A5A0001` (index 96 of the S1S image): the P1 pre-state seeds the
counter with `0x5A5A0000`, so the **first** invocation after the pre-state write runs the
request and every later invocation only increments + tails. The request is therefore
guarded, and the per-round pre-state write re-seeds it (the round is repeatable).

**Deltas for the k=1 slot:**

| # | Delta | Value |
|---|---|---|
| 1 | tail literal (index 94 in the S1S image, VA `0x40E4F088`; index 86 in the mode-0 image) | `0x4005B90C` → **`0x4005B8C4`** |
| 2 | arm slot | `0x122A` dword 1 (`[VFS+0x890]`) → **`0x124A` dword 0 (`[VFS+0x8AC]`)** |
| 3 | image SHA pin | S1S k1 `19f6b7e7713d8b41e93f05f5fe37ed202ebd59ba9638f73cf305e7885ba48bc4`; mode-0 k1 `4fef39e609f42f0943320d35d2ed14ee2933e4195e967da712d7409afbe9fcd5` |

**AAPCS/frame.** The images touch only `r0–r3, ip` (decoded instruction by instruction;
the only apparent `r4/r5` reads are the two pool words, which the decoder skips). `sp` is
never touched, `lr` is never written except by the tail's `ldr pc`. The saved/restored `r0/r1`
are handed back to the worker. **The payload's own reads/writes are confined exactly as
today**: the code at `MR_A_OFF` (layout B, `0x100E`–`0x11BE`), the request/output region
`[0x0BFE,0x0D9E)`, no VFS field writes.

**Layout B is mandatory.** Layout A (`0x9FE`, VA `0x40E4E900`) lies **inside object 0's
0x200-byte long-name buffer** `[0x40E4E8B8,0x40E4EAB8)` (T-255: an unbounded long-name copy
can reach it on an exFAT card). The zero-pop mode therefore forces `use_memread_layout_b()`
(VA `0x40E4EF10`), whose 0x1B0 span ends at `0x40E4F0C0` — 0x5C B below the `0x121A` block and
0x8C B below the `0x124A` grain. The check asserts this.

---

## 3. E2 — the trigger

### 3.1 The 0x1008 chain, and the gate that matters

```
402E7988 movw r3,#0x1008 ; 402E7990 beq 0x402E7AF8   ; the dispatcher arm
402E7AF8 ldr r3,[pc,#0x31c]                          ; literal 0x402E7E1C = 0x402E9A38
402E7AFC b 0x402E7CF8                                ; the common blx
```

The handler `0x402E9A38` resolves the object record and calls the **extension mapper
`0x402E88A8`**, which returns `0x3001` for a directory (`[obj+0x11C]&1`, `0x402E88B8–C0`) and
otherwise looks the name at `[obj+0x1C]` up in the table at **`0x40B4AEC4`**:

| extension | fileType | extension | fileType |
|---|---|---|---|
| `JPG` / `jpg` | **0x3801** | `MOV` / `mov` | 0x300D |
| `MP4` | 0xB982 | `AVI` | 0x300A |
| `WAV` | 0x3008 | `MPG` | 0x300B |
| `MP3` | 0x3009 | `DPS` | 0x3002 |
| `MRK` | 0x3006 | (directory) | 0x3001 |

The gate (all words asserted):

```
402E9B00 E3013380 movw r3,#0x3801
402E9B04 E0502003 subs r2,r0,r3
402E9B08 E2723000 rsbs r3,r2,#0
402E9B10 E0B33002 adcs r3,r3,r2        ; r3 = 1 iff fmt == 0x3801
402E9B28 E58D301C str  r3,[sp,#0x1c]
...
402E9BDC E59D301C ldr  r3,[sp,#0x1c]
402E9BE0 E3530000 cmp  r3,#0
402E9BE4 0A000045 beq  0x402E9D00      ; not 0x3801 -> no open
402E9BE8 E3A01000 mov  r1,#0           ; flags 0
402E9BEC E1A00006 mov  r0,r6           ; the formatted path
402E9BF0 E1A02001 mov  r2,r1
402E9BF4 E59F3574 ldr  r3,[pc,#0x574]  ; = 0x401B8D08 (wrapped open)
402E9BF8 E12FFF33 blx  r3              ; <<< the one open
```

Independently emulated: the `sums/rsbs/adcs` idiom gives 1 for `x == 0x3801` and 0 for
`0x3800`/`0x3802` (the script's S0.11–13). **The handler opens only a JPG.** One open site,
not inside a loop (a backward-`B` scan over `[0x402E9A38,0x402E9E00)` finds no loop containing
the site; the only backward `B` is `0x402E9CFC → 0x402E9CC4`, after the open). The two helper
callees `0x402E84A8` / `0x402E82FC` contain no open-like literal or BL in a 0x800-byte
window (scoped). The handler also *reads* the opened file (`0x401B8D80` at `0x402E9C7C/CA4/CE0`)
— a data read through the same file object, not another open.

**The reply carries the gate value.** At `0x402E9D90` the handler builds the 0x34-byte
object-info dataset; `0x402E9DC0 strb r7,[r4,#4]` and `0x402E9DC8 ubfx r3,r7,#8,#0x10`
write the gate's `r7` as the `u16` at dataset offset 4. The probe's `odata[4:6]` parse is
therefore **exactly the gate value** — the P0b selection is the gate test, not a proxy.

### 3.2 The chain to AllocNode(k=1)

```
0x402E9BF8 -> 0x401B8D08 (wrapped open)
  0x401B8D40 ldr r3,=0x4001019C ; 0x401B8D44 blx r3
  0x4001019C vfs_open_like     ; 0x4001023C bl 0x4002ED9C
  0x4002ED9C posix_open        ; 0x4002EE2C [mountrec+0x264] -> 0x4002EE38 [desc+0x38] -> 0x4002EE68 blx
    FAT   descriptor 0x40D64F9C +0x38 = 0x4005A428 ; 0x4005A498 bl 0x40033664
    exFAT descriptor 0x40D65040 +0x38 = 0x4005ECD0 ; 0x4005ED40 bl 0x40033664
  0x40033664 FsOpenFile_S      ; 0x400336CC bl 0x400320B4 (PathWalk)
                               ; 0x400336F4 bl 0x4005C8E8 (FileDentry2FileID)
  0x4005C8E8 FileDentry2FileID ; 0x4005C904 mov r1,#1 ; 0x4005C908 bl 0x4005C5F4
                               ; 0x4005C6D8 [r2,#0x88C] -> the k=1 slot -> the hook
```

The close is `FsCloseFile_S 0x40033454 → 0x40033520 bl FreeNode(rec,1,node)`; FreeNode reads
`[VFS+32+0x890]` (`0x4005C514`) — for k=1 that is `VFS+0x8B0`, installed **0** — so the close
never invokes a worker. The k=1 pop/push is net-zero at the request boundary (T-276 D3), and
the nodes are outside the 0x1027 window.

### 3.3 The 0x1008-vs-0x1009 wedge scoping

The T-279 wedge (Failure F98 item 1) hit the **`0x1009` GetObject data phase** (a desynced
packet, type `0x2020`, after the sweep). The T-279 attempt-6 sweep's `0x1008` calls **all
completed**, and the k0 control blocks moved somewhere across the sweep (the lead's v5 reading:
the sweep's own opens warmed the dentry cache). The design uses **only `0x1007` and
`0x1008`**; it never sends `0x1009` and never enters a bulk data phase. The `[obj+0x11C]&4`
prepared-buffer guard belongs to the **0x1009 handler**
(`0x402EAE74 ldrb/0x402EAE78 and #4/0x402EAE80 cmp/0x402EAE84 bne 0x402EAEA4`) and has no
counterpart on the 0x1008 path — the 0x1008 gate is the fileType, above. The `0x1007`
GetObjectHandles handler (`0x402E93BC`) has no open-like literal or BL in its extent, so the
handles query is safe while the slot is armed.

**Live corroboration, correctly scoped.** The T-279 attempt-6 sweep selected the first
non-association handle (handle 3) and the k0 control blocks moved between the baseline and
the post-sweep reference. Under the static gate, that is consistent with handle 3 having been
a JPG (the open ran) — but the capture does not record the formats, so it neither confirms
nor refutes the gate. **The pilot's P0b records the format**, which turns the pilot into a
live check of `0x3801`-only opening as a side effect.

---

## 4. E3 — the load-bearing check: one un-memset node, bounded

### 4.1 What the merged gadget leaves behind

`0x40002740`: `mov r3,lr` (`E1A0300E`); `bl 0x40002660` (`EBFFFFC5`); `mov lr,r3`
(`E1A0E003`); `b 0x40002720` (`EAFFFFF3`). `0x40002660` is **DCCSW** (`mcr p15,0,r0,c7,c10,2`,
set/way) + DSB, emulated exit `r0 = 0x2000`; `0x40002720` is **ICIALLU**
(`mcr p15,0,r0,c7,c5,0`) + DSB + ISB. It reads/writes only `r3`/`lr`, uses no stack, and has
**0 direct `B`/`BL`/`BLX(imm)` callers** (the T-241 unreferenced-code risk). It does **no
memset** — that is the T-273 incompatibility class, moved to the k=1 slot.

The node that the P2 open pops is **node0 = `0x40E62C58`**. After the hook and the success
path only `+0` is written by AllocNode; `FileDentry2FileID` then writes `+8/+0xC` (strd),
`+0x14` and `+0x10`. **`+4` is the only un-initialised word.** The P2 close's `FreeNode`
validates membership (`0x4005C0BC`: pool arithmetic on the base/stride/capacity at
`[VFS+0x878]`/`[ip+4]`/`[VFS+0x888]`, then an in-use list walk via `[r3]`), unlinks
(`0x4005C570–59C`, reading `[node]`), and pushes (`0x4005C5A8/AC/B0`, writing `[node]`);
none reads `+4`.

### 4.2 Every node consumer in the path, by raw word

| Path | Node access | Grade |
|---|---|---|
| AllocNode success (`0x4005C710–744`) | `str #0 [r4]` (+0), in-use append via the list head `[r3]`; k=1 skips `[r4,#0x6C]` (`0x4005C748/74C`) | DIRECT — no `+4` |
| FileDentry2FileID (`0x4005C92C–940`) | `strd r2,r3,[r0,#8]`; `str r4,[r0,#0x14]`; `str r3,[r0,#0x10]`; **no load from the node** (capstone operand census over `[0x4005C8E8,0x4005C960)`) | DIRECT — write-before-read |
| FreeNode validate (`0x4005C0BC`) | `[r4+0x878]`, `[ip+4]`, `[r4+0x888]`, list walk `[r3]` | DIRECT — no `+4` |
| FreeNode unlink/push (`0x4005C548–5B0`) | `cmp r3,r4`; `ldreq r1,[r4]`; `ldr r2,[r3]`; `ldreq r2,[r4]`; `str r3,[r4]`; `str r4,[r6,#0x87C]` | DIRECT — word 0 only |
| FsCloseFile_S (`0x40033454`) | `FreeNode(rec,1,node)` at `0x40033520`; the k=1 FreeNode slot is 0 | DIRECT |
| FsReadFile_S (`0x40033744`) | `ldrd r4,r5,[r8,#8]`; `ldr r2,[r8,#0x10]`; `ldr r1,[r8,#0x14]`; restores `strd …, [r8,#8]`, `str …, [r8,#0x10]` | DIRECT — no `+4` |
| FsWriteFile_S (`0x400332C8`) | `ldrd r4,r5,[r6,#8]`; `ldr r3,[r6,#0x10]`; `strd …, [r6,#8]`; `str …, [r6,#0x10]`; `ldr r1,[r6,#0x14]` | DIRECT — no `+4` |
| the 22 fd→node resolver (`0x4005C970`) call sites | every first node dereference is `[node+0x14]` (20 sites); the other 2 (`0x4003510C`, `0x4003511C`) only compare the fd and never dereference | DIRECT — no `+4` |

**The incoherence window is exact:** P2's `AllocNode` pop → the P2 close's push (one
open→close cycle; the node sits on the free list with `+4` stale) → the P3 `AllocNode` pop of
the same node0 → the payload runs (it records `r0/r1`, not node fields) → the tail
`0x4005B8C4` memsets `[node, node+0x18)` → zero. **Per round: one node, one cycle.** Across
the 23-round L1 continuation: 23 one-cycle windows on the same node0, **zero nodes left
un-memset at any round boundary** (assuming the round completes its P3 fire; if P3 aborts,
the un-memset node0 is still the free head and the *next* k=1 allocation — by anything —
memsets it via the restored worker; and the slot is restored to the worker in the finally).

### 4.3 The alternatives, bounded

**(i) Use the k=0 C4 slot (`0x122A` dword 0) for the gadget.** The C4 path is reached only on
a dentry-tree miss (`0x4003205C bl 0x40031CBC; 0x40032060 cmp; 0x4003206C bne 0x400320AC`
skips `0x40032080 bl FindChildInDentryDir`) — **RUNTIME** (F94). Worse, the C4 worker
`0x4005B8E4` memsets **0x9D** bytes and sets `[node+0x70]=1`; the merged gadget would leave a
k=0 node with 0x9D un-initialised bytes in the *dentry-tree* path, which is not the same
bounded object. **Rejected.**

**(ii) A resident maintenance+memset trampoline.** None exists in the inspected slice:
- no memset caller (`0x4000CDF0`, 5077 direct call sites) also calls a maintenance routine
  (`0x40002618/0x40002660/0x40002720/0x40002740`) within the enclosing function (nearest-push
  boundary, ±0x120);
- no inline `mcr p15,c7` appears within 0x40 B before a memset call;
- the only 0x18-memset wrapper that returns the node is the installed worker `0x4005B8C4`,
  which does no maintenance;
- `0x40002740` has 0 callers; `0x40002660` has exactly 2 internal callers (`0x40002714`,
  `0x40002744`); `0x40002720` has 2 (`0x40001168`, `0x4000274C`).
Scoped negative (BL-based; nearest-push boundary heuristic; computed calls, `ldr pc` tables,
Thumb and an unindexed routine are blind spots). **Not available.**

**(iii) Accept and quantify.** Recommended. The hazard is exactly one word (`+4`) of exactly
one node (node0) for exactly one open→close cycle per round, with no consumer in the
inspected paths and an automatic re-memset at the next allocation. The residual risk is an
*unseen* consumer of `+4` (a scoped negative, not a proof of absence). The pilot can bound
even that: the P3 payload's `saved_r1` must be `0x40E62C58`, and the FS behaviour of the P2
open is observable through the 0x1008 reply and the post-P2 reads (the open must not fail; a
failed open leaks a k1 node and moves the free head — visible at 0x123A if it recurs).

**Mitigation that reduces the k0 race too:** the P0b warm-up (the chosen JPG's own 0x1008)
inserts the dentry; the P2/P3 opens then hit the in-memory tree, so they allocate **no k0
node** and the dynamic 0x124A dword3 does not move between the arm read and the trigger. That
is the T-279-attempt-6 dentry persistence, used deliberately.

---

## 5. E4 — the safety envelope

### 5.1 The F98-corrected RMW

The `0x124A` grain in window terms is `[0x40E4F14C, 0x40E4F15C)`:

| offset | VA | meaning | installed |
|---|---|---|---|
| `0x124A` | `0x40E4F14C` | k=1 AllocNode hook | `0x4005B8C4` |
| `0x124E` | `0x40E4F150` | k=1 FreeNode worker | `0` |
| `0x1252` | `0x40E4F154` | k=1 finder | `0` |
| `0x1256` | `0x40E4F158` | **k0 pool node0 `next`** (address == `K0_BASE`) | a live link word |

`write16` sends exactly four words (`assert len(words) == 4`), so a 16-byte block is the
minimum write. There is no 4-byte write arm. **Rules the mode enforces:**
1. every write at `0x124A` is preceded by a **fresh** read and copies dwords 1–3 from it;
2. the arm refuses unless dword0 is the expected target-to-replace and dwords 1–2 are 0;
3. the restore writes `[0x4005B8C4, 0, 0, fresh_dword3]` and verifies all four words;
4. the baseline is a stability double-read; a moving dword3 aborts before any write;
5. the tool writes **no other window offset** (the IO adapter refuses), and never below
   `0x400`, and never `0x1025`/`0x1021…0x1026`.

The block does not overlap the `0x122A` family grain `[0x40E4F12C,0x40E4F13C)` nor the k1
heads `[0x40E4F13C,0x40E4F14C)`.

### 5.2 Exclusive-client discipline

**Any successful file open by any client fires the armed slot.** The armed windows are P2 and
P3 only (each one command round-trip). The tool itself sends only `0x1007`/`0x1008` (the
deliberate triggers) and `0x1027` Send/Write; the Send/Write arms are vendor-window ops and
do not open files (inherited T-214/T-221, scoped). The owner precondition is therefore
**load-bearing in a new way**: icdd/PTP clients and the OS image apps must be closed for the
duration; `0x1008` from any client (including the firmware's own listing) would fire the
armed payload. The tool cannot enforce this; the plan prints it and the runbook must record
the client state.

### 5.3 Abort paths and the failure-state walk

| Event | What is armed | State and recovery |
|---|---|---|
| P0/P0b refuse (bad baseline, no JPG, no handles) | nothing | the camera is untouched; the tool exits rc 1; **REFUSED** |
| P1 write/verify fails | nothing | the payload bytes may sit in layout B (harmless scratch; the next round overwrites); the slot is the worker |
| P2 arm write/read-back fails | possibly the gadget | the finally RMW-restores `0x4005B8C4`; if that fails → **FAIL_RESTORE**: do NOT reseat; power-cycle (RAM-only slot) |
| P2 trigger reply non-0x2001 | the gadget | restore in the finally; **INCONCLUSIVE**; a failed open may have leaked one k1 node (the free head moves; observable at `0x123A` on later rounds) |
| P2 pre-state moved (payload ran) | impossible if the slot held the gadget | **ANOMALY**; restore; stop |
| P3 arm fails | the gadget | restore; **ANOMALY/FAIL_RESTORE** |
| P3 trigger reply non-0x2001 | the payload | restore; **INCONCLUSIVE** |
| P3 ran (n=1) | the payload | capture; restore; sweep classification |
| a stray open fired the payload (n≥2) | the payload | restore; **INCONCLUSIVE_ATTRIBUTION** (the data may be usable; the trigger is not attributed) |
| camera hang (the T-279 wedge class) | either | owner battery pull; stock reboot; the slot is reinitialised at boot; **FAIL**, no blind retries |

If the restore cannot be verified, the slot may keep a host target. The **gadget** left armed
is the less bad case (every subsequent open does maintenance and un-memsets node0's `+4`, FS
coherent); the **payload** left armed would run its request once on the next open (counter),
then only memset. Neither is safe to ignore: `FAIL_RESTORE` is a stop-the-round state.

---

## 6. E5 — the tool mode, the patch, the pins, the stub

### 6.1 The mode

`--zeropop` (with the existing `--memread*` selectors; default mode 0 = the CP15 snapshot):

* refuses `--merged/--readout/--restore/--getobject-probe`;
* forces **layout B** (T-255 safe span) whenever the caller did not already select it;
* `--plan/--check-image` print/verify; `--run` needs
  `--i-understand-this-is-owner-gated`;
* P0 baseline double-reads (0x124A + 26 request blocks); P0b handles + the `0x3801` sweep;
  P1 image + pre-state writes with read-back; P2 the gadget RMW + one `0x1008`; P3 the payload
  RMW + one `0x1008` + capture; P4 the restore RMW + verify; the restore also runs in the
  `finally` on every abort path;
* **the order matters:** P1 (the payload and request bytes) must precede the P2 gadget fire.
  The brief's telegraphic "arm the gadget → fire → arm the payload → fire" is compressed; a
  maintenance call before the host has written the bytes it is meant to make visible would be
  a no-op for those bytes. The skimmer's sequence is P1 (write) → P2 (maintain, hook = gadget)
  → P3 (execute, hook = payload).
* the `_ZpLinkIO` adapter allows only `0x1007`/`0x1008` data ops and only the image/request
  regions + `0x124A` for writes.

### 6.2 The staged patch and the pins

`research/disassembly/T-280-sidc-payload.patch` is the exact unified diff against the working
T-279 v5 tool (SHA `e51e9e0d…65a3`); `git apply --check` passes. The patched copy re-runs the
**17 standing invocations byte-identically**:

| pin | value |
|---|---|
| `--plan` | `649ba660…1300` |
| `--plan --merged` | `b7cea08b…cf3a` |
| `--plan --readout` | `48ed1b55…7074` |
| `--plan --memread` | `57cd29a0…9408` |
| `--plan --memread-b` | `ab236587…d199` |
| `--plan --memread-l1` | `a90068b0…ecab` |
| `--plan --memread-c --src 0x3f000b34 --len 0x160` | `160502a2…0963c` |
| `--plan --memread-c --src 0x3f000000 --len 0x160` | `e86394de…298b` |
| `--check-image` | `a375d2e7…0157` |
| `--check-image --memread` | `b577f0d5…c6c7` |
| `--check-image --memread-b` | `61d3bafe…629` |
| `--check-image --memread-l1` | `066f4ae6…175a` |
| `--check-image --memread-c --src 0x3f000b34 --len 0x160` | `4f234fc2…8e19` |
| `--plan --memread-l1s --resume 0` | `9319d56e…9c0f` |
| `--plan --memread-l1s --resume 1024` | `a9544ae3…b8fa` |
| `--check-image --memread-l1s` | `ab7eeb11…eed8` |
| `--getobject-probe` (v5) | `b4017ea8…9f9b` |

New pin for the lead: **`--zeropop` plan = `b23159be000fa4980f8382271e41092f4d776d0163d2816929e6e72c7663b367`**
(stdout bytes only). `--zeropop --run` without the gate → rc 2 + `REFUSING`.
`--zeropop --check-image` prints the source SHA and the k1 SHA and exits 0.

### 6.3 The stub battery

`--stub` writes the patched copy to a temp dir, imports it and drives `go_zeropop_run` through
a scripted camera model (checks E5.12–E5.45). The stub lives in this task script rather than
`tests/` because this session's edit policy allows only `research/disassembly/*` and
`scripts/disassembly/*`; the lead may copy the `--stub` body to `tests/t280-zeropop-stub.py`
unchanged if a separate file is wanted. The checks: happy path (handle 3 chosen, n=1, the slot
restored, exactly three `0x124A` writes to gadget/payload/worker); bad baseline and unstable
baseline (refused before any write); no-JPG (refused; the reason names 0x3801); a failed
gadget trigger and a failed payload trigger (INCONCLUSIVE + restore); a pre-state moved at P2
(ANOMALY + restore); n=0 (INCONCLUSIVE); n=2 (INCONCLUSIVE_ATTRIBUTION); a saved-r1 outside
the k1 pool (ANOMALY); an unverified restore (FAIL_RESTORE); the **dword3-freshness** case
(the payload arm uses the post-trigger 0x40E4F698, not the baseline 0x40E4F3F8); a mode-3
request routed to the sparse sweep; the plan's command classes and outcome table. **All pass.

Lead action:** apply the patch verbatim, re-run
`python3 -I tools/h12/sidc-payload.py` pins and
`python3 -I scripts/disassembly/t280_zeropop_trigger.py`, record the new hash of the patched
`tools/h12/sidc-payload.py` in the runbook, and hand the pilot to the owner as its own
approval request.

---

## 7. E6 — the pilot round (a proposal, owner-gated)

**Preconditions (all of them):** stock 2.00 boot; USB connected; **no PTP client** (icdd
quit, Image Capture/Photos closed, no Finder preview); the card mounted with at least one
**JPG**; the patched tool hash recorded; the plan pin `b23159be…` matched.

**The run** (`--zeropop` = mode-0 CP15 snapshot; layout B; no `--memread` variant):

1. `--zeropop --plan` → record the pin; confirm it equals `b23159be…`.
2. `--zeropop --run --i-understand-this-is-owner-gated`:
   P0 double-reads → P0b handles + `0x1008` sweep (prints every handle's code/format; stops at
   the first `0x3801`) → P1 image+pre-state → P2 gadget + one `0x1008` → P3 payload + one
   `0x1008` → capture → P4 restore.
3. **PASS** = restore verified **and** `n == 1` **and** `RES_STATE == 1` **and**
   `saved_r1 == 0x40E62C58` **and** the sweep's hard checks pass (`RES_MAGIC`,
   `RES_COUNT = 15`, `RES_SUM`, the echoes, CPSR mode `0x1F`) **and** the CP15 values are
   plausible (compared informationally to the T-249 capture).
4. **INCONCLUSIVE** = no `0x3801` handle (the route is unavailable on this card), the trigger
   reply ≠ `0x2001`, or `n == 0` — no retry is authorised; re-plan.
5. **INCONCLUSIVE_ATTRIBUTION** = `n > 1` (a stray open fired the payload); the data may be
   usable but the trigger claim is not.
6. **ANOMALY** = the pre-state moved at P2, a `saved_r1` outside the k1 pool, or the slot did
   not stay at the written target; stop.
7. **FAIL / FAIL_RESTORE** = a camera hang (battery pull; stock reboot) or an unverified
   restore (**do not reseat; power-cycle**).
8. **REFUSED** = any precondition (baseline, stability, handles, client state) — the camera is
   untouched.

**Then the continuation (the customer):** `--zeropop --memread-l1s --resume 0x426` — the first
un-emitted non-zero index from T-272 (round 1's `RES_NEXT`). Each round is now one 0x1008 for
the gadget and one for the payload: **zero pops per round**, so the remaining ~22 rounds need
~44 fewer pops (the ~46-pop estimate collapses to 0 card events; the vetting cost is the
per-round restore and the exclusive-client discipline).

---

## 8. Grades

| ID | Claim | Grade |
|---|---|---|
| T280-1 | The k=1 slot `0x40E4F14C` (0x124A, worker `0x4005B8C4`) is consumed exactly once per successful open; entry `r0=rec, r1=node, r2=VFS+0x20, lr=0x4005C6F0`, lock held; non-zero = success | **PASS**, DIRECT |
| T280-2 | The k=1 pool's free head is node0 `0x40E62C58`; the open/close is LIFO on node0 | **PASS**, DIRECT |
| T280-3 | The installed worker is `memset(node,0,0x18); return node` | **PASS**, DIRECT |
| T280-4 | The mode-3 (and mode-0) images satisfy the k=1 contract after **two** deltas: tail `0x4005B8C4`, arm at 0x124A; new SHAs `19f6b7e7…` / `4fef39e6…` | **PASS**, DIRECT |
| T280-5 | The payload preserves r4–r11/sp and saves/restores r0/r1 for the tail; the counter guard runs the request only on the first invocation after the pre-state seed | **PASS**, DIRECT |
| T280-6 | The 0x1008 handler opens **only** for fileType 0x3801 (JPG) — the `subs/rsbs/adcs` equality gate and the same value in the reply at dataset offset 4 | **PASS**, DIRECT (emulated idiom) |
| T280-7 | One 0x1008(JPG) = one open = one k=1 AllocNode = one hook invocation; the handler has one open site, no containing loop, and its helpers do not open | **PASS** (handler); scoped for the helpers |
| T280-8 | The 0x1007 handles query does not open; 0x1009 is not used (its `[obj+0x11C]&4` guard is irrelevant here) | **PASS**, DIRECT |
| T280-9 | **E3:** the gadget fire leaves exactly one word (`+4`) of one node0 un-initialised for one open→close cycle; FileDentry2FileID is write-before-read; no consumer in the inspected path reads `+4`; the P3 allocation re-memsets 0x18 | **PASS** (bounded); the "no unseen consumer" part is a **scoped negative** |
| T280-10 | No resident maintenance+memset trampoline exists for the k1 node | **INCONCLUSIVE** (scoped negative: BL-based; no routine found) |
| T280-11 | The 0x124A RMW must take dword3 from the fresh read; dword3's address is K0_BASE and its content is the k0 node0 link (F98) | **PASS**, DIRECT |
| T280-12 | Layout B is mandatory (layout A is inside object 0's long-name buffer) | **PASS**, DIRECT (T-255) |
| T280-13 | The staged tool mode keeps every standing pin byte-identical and is stub-proven | **PASS** (patched-copy pins 17/17 + probe) |

**Scoped negatives / blind spots**

| ID | Statement | Scope |
|---|---|---|
| N1 | "Nothing reads node `+4`" | The named FS functions (open/close/read/write/validate/unlink/push) and the 22 fd→node call sites' first dereference; a computed node pointer, an `ldm`-built base, Thumb, an indirect call into an unexamined function, or a consumer in the unindexed 61.5 % of the slice is a blind spot. The pilot's FS behaviour is the live guard. |
| N2 | "0x1008 opens only for 0x3801" | The static gate is decisive; the *live* mapping of a given card's objects to 0x3801 is RUNTIME. The T-279 capture does not record the formats. The pilot's P0b records them. |
| N3 | "The gadget fire is observable" | It is not directly observable at the k=1 slot (open/close is net-zero; the nodes are outside the window). Its occurrence is the 0x2001 open + the read-back slot; its effect is the P3 payload's successful execution. |
| N4 | "No resident trampoline" | Whole-slice BL to memset + a nearest-push function boundary ±0x120; inline `mcr p15,c7` within 0x40 B before a memset; computed calls/tables/Thumb blind. |
| N5 | "The warm-up prevents k0 movement at P2/P3" | Dentries persist (T-279 attempt 6); if the dentry is evicted, the trigger open may allocate a k0 node — the fresh-read RMW covers the write and the P3 fresh read covers the restore. |
| N6 | The index caveat | 38.5 % of slice bytes, direct `BL`/`BLX(imm)` only; "0 callers" is never "never called". |

---

## 9. Provenance and reproduction

```
python3 -I scripts/disassembly/t280_zeropop_trigger.py            # 340 checks
python3 -I scripts/disassembly/t280_zeropop_trigger.py --check    # failures + count
python3 -I scripts/disassembly/t280_zeropop_trigger.py --emit-patch > research/disassembly/T-280-sidc-payload.patch
python3 -I scripts/disassembly/t280_zeropop_trigger.py --verify-copy DIR
python3 -I scripts/disassembly/t280_zeropop_trigger.py --stub
```

Self-check classes: slice re-hash/size pin; decoder self-tests (branch `va+8+imm`, LDR-literal
pool, MOVW, the equality idiom, negative controls); AllocNode prologue/pop/hook/entry/return/
success words; the slot/offset arithmetic (`0x40E4F14C = VFS+0x20+0x88C = VFS+0x8AC =
REC+0x124A`; `0x40E4F158 = VFS+0x8B8 = K0_BASE`); the initializer's k=1 stores and the
absence of a `+0x8B8` store; the k=1 builder's head/chain; the worker words; the image's tail
index/sequence/guard/save-restore and the no-callee-saved-register decode; the one-word delta
and both k1 SHAs; the dispatcher arm, the mapper table, the gate words and the emulated
idiom, the single open site, the no-loop scan, the helper no-open scans, the reply's `r7`
store; the 0x1007 no-open scan; the 0x1009 guard words; the open/close chain words; the
FileDentry2FileID write census; FreeNode validate/unlink/push; FsRead/FsWrite node offsets;
the 22-site first-dereference census; the merged gadget's words/register set/emulated return;
the trampoline scans; the dentry-miss gate; the 16-byte write and the transport's Send/Write
arms; the single VFS-derived `#0x88C` consumer; the 17 pins + probe pin; the patched-copy
battery; the 34 stub checks (E5.12–E5.45).

**Pre-handoff check (per AGENTS.md):** (1) every byte/operand above is re-read and re-asserted
by the script; ranges are end-exclusive; the slot arithmetic and layout-B span are checked;
(2) the CFG follows the actual `ldr/cmp/beq/blx/subs/bne` words — the format gate, the open
site and its no-loop property, the PathWalk miss gate, the C4 return test; (3) the
source→destination flow is explicit (handle → path → `posix_open` → descriptor → `FsOpenFile_S`
→ `AllocNode` pop → node in `r1` → the hook), with the RUNTIME gaps (the card's object
formats, the dentry persistence, the k0 link) named; (4) the strongest alternative readings
are stated — *the un-memset `+4` may have an unseen consumer*, *no JPG may exist on the card*,
*the gadget fire is inferred, not directly observed*; (5) the PASS/INCONCLUSIVE labels match
what was demonstrated, and no device work is authorised by this report.

---

## 10. Single best next experiment

**The pilot zero-pop round as its own owner-approved request — mode 0 (CP15 snapshot,
layout B), one `0x1008` gadget fire and one `0x1008` payload fire, no card events.** It is the
smallest on-device step that can prove the trigger (restore verified, `n = 1`,
`saved_r1 = 0x40E62C58`, the sweep PASS) and it simultaneously live-checks the `0x3801`-only
open gate by recording every handle's format. If it passes, run the L1 continuation round at
`--resume 0x426` with the same mode; the ~46 pops become zero card events.

---

**Validation addendum (lead, 2026-12-02, after T-281 — PASS, V1–V6 re-derived; the sealed
report `research/validation/T-281.md` + `tests/t281-zeropop-validation.py` (143/143, the
lead re-ran) @ `613bf27`; three record-level amendments, no design change):**

1. **(A) The §3.1 gate word is a print typo:** the report prints `E3013380` (which decodes
   to 0x1380); the actual word at `0x402E9B00` is **`E3033801` (`movw r3,#0x3801`)** — the
   script and the value were always correct; the prose hex was transcribed wrong.
2. **(B) The pre-declared outcome table aligned to the code (the load-bearing alignment
   before the pilot):** the HOST-side pre-arm refusals (the baseline stability mismatch,
   the no-JPG case) return verdict **INCONCLUSIVE** in the implementation — and that is
   the correct semantics per the standing precedent (the T-279 probe's decision table: the
   baseline/stability/handles failures → INCONCLUSIVE, aborting before anything fires),
   with **REFUSED reserved for the PAYLOAD's own in-image precondition refusals** (the
   T-261 0xE0–0xE3 class). The §7 prose's use of REFUSED for the pre-arm branches is
   superseded by this alignment.
3. **(C) The stub-bypass honesty note (per the validator's V5):** the t280 stub bypasses
   `_ZpLinkIO` — the same structural shape as the T-279 self-consistency trap — BUT the
   bypassed adapter's `read16` is verbatim the nine-round-live-proven `params[1:5]` slice
   (the validator tested it against the raw `[pad, w0..w3]` form), and the validator's own
   independent fake drives the applied module directly, with a **mutated-framing fake
   (the format at [6:8]) refused** — the trap's lesson checked and closed. Recorded here so
   future readers see the structure and its mitigation.

