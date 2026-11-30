# T-230 — Ranking host-chosen existing-code targets for the C4 hook

**Task:** T-230 (`disassembly-analyst`, Linear XHF-400). Static, read-only, offline. No device, no firmware writes, no extraction, nothing executed, no Linear/Notion writes. **This task builds no payload beyond the 16-byte redirect values discussed in §8; the value is a reset-to-stock code pointer or the address of an existing function.**
**Script:** `python3 -I scripts/disassembly/t230_composition_target.py` → **239 PASS, 0 FAIL**, exit 0 (exit 1 = a self-check failed, exit 2 = slice hash/size mismatch or missing `xhalf`). Two runs byte-identical. `--check` prints only failures plus the count.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified by `xhalf.load_slice("app")` on every run, re-pinned in the script). `VA = 0x40000000 + file_offset` (**PROVISIONAL**). The slice ends at `0x40E38400`; every address discussed below that is BSS is **runtime state**, never read from the slice.
**Inputs used:** T-221 §4–§5 (C4 entry state, the pool), T-222 (V1, AllocNode C4/A1), T-223 §2 C4/A1/A2, §5 (gates), T-224 (validation of the C4 chain), T-225 (DisMount precedence), T-226/T-227 (memory type / no cache maintenance), T-228/T-229 and `research/runbooks/h12-live-session-log.md` §17–§18 (the live slot value, the idempotent round).

**Grades:** DIRECT = raw words, a mechanically recomputed target, or a whole-slice pattern census. DATA FLOW = a value traced through registers/fields. EXTERNAL-RULE = an ARM/AAPCS rule not held in this repository. RUNTIME = depends on device state. UNKNOWN = not decidable from the held bytes.

---

## 1. Result

**PASS (static).** The ranking is unambiguous: the **zero-return stub `0x40059634`** is the only candidate whose C4 redirect exercises a *designed* downstream error path, and the only one with an **unconditional, pre-definable, readable discriminator** (the VFS node accounting). A **non-zero** redirect is mechanically easy but *not safe first*: every existing function that returns non-zero leaves the popped node un-initialised, and both FS mount functions read `[node+0x38]` **before** writing it, using it to derive cluster geometry — a silent-corruption hazard on a writable card. The "benign readable side-effect" class (c) is **empty**: no existing function both returns non-zero and re-establishes the node-zero invariant, and the fixed-address setters in the window would be called with `r0` = a heap pointer.

| Rank | Target class | Concrete target | Expected C4 branch | Distinguishing readable observable | Risk |
|---|---|---|---|---|---|
| **1 (recommended)** | zero-return stub | **`0x40059634`** `mov r0,#0; bx lr` | ZERO → `0x4005C6F8` error/log → `AllocNode` returns 0 → FAT/exFAT mount return −1 → `posix_mount` advances → RAM declines → `-0xF3` → `vfsMount`/SD `+0x3C`/`MountMedia` all return negative → 0x1025 still replies `0x2001` | **slot-0 node accounting drops by the number of failed `AllocNode` calls**; the anchor root node's first word stays non-zero and it is absent from the in-use list | LOW–MEDIUM |
| 2 | bare non-zero stub | `0x4006802C` / `0x4007C804` (`mov r0,#1; bx lr`) | NON-ZERO → `0x4005C710` success → node appended to the in-use list, `node[0]=0` → mount proceeds on an **un-zeroed** node | `node[0]==0` + the anchor node back in the list (unconditional); the *memset* delta is only readable if the pre-read shows stale bytes in mount-untouched fields (conditional) | **HIGH** |
| 3 | "benign readable side effect" | none found | — | — | — |

---

## 2. The C4 contract, in raw words

`AllocNode(rec, k)` — `0x4005C5F4`, extent 0x194 (index: `FUN_4005c5f4`, 404 B, string "AllocNode").

```
4005C5F8 E2505000  subs r5,r0,#0            ; r5 = rec   (arg0)
4005C5FC E1A06001  mov  r6,r1               ; r6 = k     (arg1)
4005C61C E59F4168  ldr  r4,=0x40E4E8A0      ; the fixed VFS object
4005C630 E0844286  add  r4,r4,r6,lsl #5     ; slot k = VFS + 32k
4005C638 E594387C  ldr  r3,[r4,#0x87C]      ; free-list head
4005C6B0 E2823E87  add  r3,r2,#0x870        ; r2 = VFS + 32k  (set at C6A8/C6AC)
4005C6B4 E2833008  add  r3,r3,#8            ; r3 = &slot+0x878
4005C6B8 E5934004  ldr  r4,[r3,#4]          ; POP: node = [slot+0x87C]
4005C6BC E3540000  cmp  r4,#0               ; empty -> grow/finder path
4005C6D0 E5941000  ldr  r1,[r4]             ; node->next
4005C6D4 E5831004  str  r1,[r3,#4]          ; head = node->next   (the pop itself)
4005C6D8 E592388C  ldr  r3,[r2,#0x88C]      ; the hook slot
4005C6E0 0A00000A  beq  0x4005C710          ; null hook -> success path
4005C6E4 E1A00005  mov  r0,r5               ; arg0 = rec
4005C6E8 E1A01004  mov  r1,r4               ; arg1 = the popped node
4005C6EC E12FFF33  blx  r3                  ; <<< C4 (A32, cond AL)
4005C6F0 E2507000  subs r7,r0,#0
4005C6F4 1A000005  bne  0x4005C710          ; NON-ZERO -> success path
4005C6F8 E59F1088  ldr  r1,=log-string
4005C6FC E2400FE6  sub  r0,r0,#0x398         ; r0 == 0 here
4005C700 E3002545  movw r2,#0x545
4005C704 EBFF41E4  bl   0x4002CE9C          ; log/assert helper
4005C708 E1A04007  mov  r4,r7               ; r4 = 0
4005C70C EA00000F  b    0x4005C750          ; unlock, return 0
4005C710 E59F2074  ldr  r2,=0x40E4E8A0       ; SUCCESS
4005C714 E3A03000  mov  r3,#0
4005C71C E5843000  str  r3,[r4]             ; node->next = 0
4005C748 E3560000  cmp  r6,#0
4005C74C 0584506C  streq r5,[r4,#0x6C]      ; k == 0 -> node->rec = rec
4005C780 E1A00004  mov  r0,r4               ; return the NODE (not the hook's r0)
```
The listing shows the non-empty-head path; the empty-head branch (`0x4005C6BC`–`0x4005C6CC`, finder/grow) is elided. Every word above is pinned by the script.

Three mechanical consequences that decide the ranking:

1. **The hook's return *value* is discarded.** Only `r0 == 0` vs `r0 != 0` is used (`subs`/`bne`). `0x4006802C` and `0x4007C804` return 1, `0x4005B8E4` returns a node pointer — indistinguishable to the caller. *An existing function needs only to return non-zero.*
2. **The pop happens before the hook** (`C6D0/C6D4`), so the free head advances on *both* branches. Head movement alone does not discriminate.
3. **Only the success branch writes `node[0] = 0` and links the node into the slot-0 in-use list** (`C71C`, `C710`–`C748`). This is the basis of the discriminator in §8.

**Frame safety of existing-code targets (EXTERNAL-RULE, AAPCS).** The C4 caller keeps `r4` = node, `r5` = rec and uses both after the call; a payload must preserve `r4`–`r11` and keep `sp` 8-aligned (T-221 §5(d)). Every compiler-generated AAPCS function preserves `r4`–`r11` and `sp` by construction, so **existing-code targets satisfy the frame rule automatically** — that is a real advantage over host bytes, independent of the cache question. **Cache:** the slot is read as *data* (`ldr r3,[r2,#0x88C]`) on the APP's data path, and round 1 proved that path coherent (write → byte-identical read-back). The T-226 caveat concerns *fetching host-written instruction bytes*; existing image code needs no i-cache maintenance. So "redirect to existing code" removes both the frame and the i-cache unknowns from the round.

Note the argument semantics precisely: **`r0` is not a small record id — it is the caller's `rec` pointer** (FAT: `0x40032C0C mov r0,r4`, where `r4` is the `AllocResource` record; exFAT: `0x4007C9E0`). It is non-zero by construction (AllocNode's own `subs r5,r0,#0; bne` gate), but any target that uses `r0` as a pointer will write to that record. Only argument-ignoring targets are safe.

---

## 3. What the installed worker does — the delta a substitute would leave absent

Slot 0's hook `0x4005B8E4` (index `FUN_4005b8e4`, 40 B):

```
4005B8E4 E92D4010 push {r4,lr}
4005B8E8 E1A00001 mov  r0,r1
4005B8EC E1A04001 mov  r4,r1
4005B8F0 E3A0209D mov  r2,#0x9D      ; <-- the node-init length
4005B8F4 E3A01000 mov  r1,#0
4005B8F8 EBFEC53C bl   0x4000CDF0   ; memset(node, 0, 0x9D)
4005B8FC E3A03001 mov  r3,#1
4005B900 E5C43070 strb r3,[r4,#0x70] ; byte[node+0x70] = 1
4005B904 E1A00004 mov  r0,r4        ; return node  (non-zero)
4005B908 E8BD8010 pop  {r4,pc}
```

Slot 1's hook `0x4005B8C4` is the same shape with `mov r2,#0x18` and **no** `+0x70` store: the firmware itself uses the hook slot as a *per-record node initialiser*, and the two installed workers differ exactly in how much of the node they zero.

**The delta is `memset(node,0,0x9D)` + `byte[node+0x70]=1` + `return node`.** The `0x9D` initialiser is unique in the slice: there are six `mov r2,#0x9D` immediates, and only `0x4005B8F0` forms the `mov r2,#0x9D ; mov r1,#0 ; bl 0x4000CDF0` triple. The other five sit in unrelated code (four call `0x40004064`, the log/printf-family helper; none calls `0x4000CDF0`). So no second function exists that could stand in for it.

**Is the delta readable after the round?** The node body lives in the F79 window (pool `[0x40E4F158, 0x40E62C58)` → window offsets `0x1256…`), so every byte is readable with the `0x1027` Send arm. **But** the mount immediately overwrites the fields it uses and *resets* `+0x70` to 0 (`0x40032D5C` FAT / `0x4007CA94` exFAT), and it never touches `+0x18…+0x37`. So the *post-round* node does not retain a `+0x70 == 1` signature, and the memset delta is only visible in mount-untouched fields **if those fields held non-zero stale bytes before the round**. That condition is what makes class (a)'s observable conditional (§5).

---

## 4. Why a non-zero return is not safe first: both mounts read `[node+0x38]` before writing it

FAT `FsMountFileSystem_S` (`0x40032B30`, 800 B, string "FAT32 but size less than 2GB!!") and exFAT `ExFAT_MountFileSystem_S` (`0x4007C904`, 704 B) do the same thing with the node they just allocated:

```
40032BE0 ldr  r3,[r4,#0x2A0]   ; root node (or 0)
40032C0C mov  r0,r4            ; rec
40032C10 bl   0x4005C5F4       ; AllocNode(rec, 0)        <- C4
40032C14 cmp  r0,#0
40032C1C str  r0,[r4,#0x2A0]   ; store the node (0 on failure)
40032CEC ldr  r2,[r3,#0x38]    ; READ node+0x38  (nothing has written it)
40032CF0 str  r3,[r3,#0xC]
40032CF4 str  r2,[r3,#0x50]    ; node+0x50 = node+0x38
40032CFC strb r2(=1),[r3,#0x71]
40032D08 strh r1(0xFF),[r3,#0x80]
40032D34 ldr  r2,[r3,#0x38]    ; READ again
40032D3C cmp  r2,#0
40032D40 ldrne r1,[r4,#0x27C]  ; node+0x54 = ((node+0x38 - [rec+0x27C]) >> [rec+0x268]) + 2
40032D54 str  r2,[r3,#0x54]    ; <-- cluster-geometry word
40032D5C strb r2(=0),[r3,#0x70] ; resets the worker's +0x70 = 1
```

exFAT is identical at `0x4007CA2C`/`0x4007CA34`/`0x4007CA88`/`0x4007CA94`. The node is fresh from the free list, so `+0x38` can only come from memory; **the only writer of `+0x38` in this path is the worker's memset**, i.e. the firmware relies on `memset(node,0,0x9D)` for `+0x50 == 0` and `+0x54 == 0`. With any non-zero-return substitute the node keeps whatever `+0x38` held from its previous life and that stale value is promoted into `+0x50`/`+0x54`.

`+0x54` is used as cluster geometry downstream. On a **writable, mounted** card that is a wrong-offset hazard: reads go to the wrong clusters, and any FS write (directory update, file data) can land at a computed wrong offset. `FreeNode` (`0x4005C490`) does **not** zero the node on free (it only rewrites `node[0]` and re-links), so recycled nodes really do carry old values. The consequence is silent (no error path), delayed (after the round), and not undone by restoring the slot. Also note that the same slot-0 hook serves `CreateNodeIntoTree 0x40031D78` and the k=0 allocator at `0x40064AB4`, i.e. ordinary file-tree allocation — a non-zero stub removes the zero invariant from those paths too.

**Grade:** the read-before-write and the memset-only-source are **PASS, DIRECT**. The "corruption actually happens / is observable" part is **RUNTIME/UNKNOWN** — which is exactly why this candidate is a poor *first* round: it is a real hazard whose effect we cannot bound, for an observable that is conditional.

---

## 5. Candidate A — bare non-zero-return stubs

**Census (scoped, lower bound).** Whole-slice aligned pattern scan, `mov r0,#imm ; bx lr` (cond AL) plus `mvn r0,#0 ; bx lr`: **1433 + 49 = 1482** 8-byte patterns, of which **667** have a non-zero immediate. Restricting to *indexed function entries of exactly 8 bytes* (the only way to know a pattern is a real standalone function without a call graph) leaves **58**. Two exemplars in the FS neighbourhood:

```
4006802C E3A00001 mov r0,#1     ; FAT-area predicate stub
40068030 E12FFF1E bx  lr
4007C804 E3A00001 mov r0,#1     ; exFAT-area stub (also 0x4007C80C, 0x4007C814)
4007C808 E12FFF1E bx  lr
```

Blind spots, stated: the index covers 38.5 % of slice bytes and records direct `BL`/`BLX(imm)` edges only, so a real stub absent from the index is not counted — **`0x40059634` itself is such a case** (script check: not an indexed entry), and so is the slot-1 worker `0x4005B8C4`. Computed call targets, Thumb, and stubs of length ≠ 8 are not covered. The 58 is a lower bound, not a census of all stubs; the ranking does not depend on the count.

**Chain:** `blx 0x4006802C` → returns 1 → `subs r7,r0,#0` non-zero → `bne 0x4005C710` → `str 0,[node]`, `node->rec = rec` (k=0), append to the slot-0 in-use list, unlock, **return the node** → FAT mount stores it at `[rec+0x2A0]`, continues with `+0x38` stale → mount completes (success path returns the entry `r0`, a pointer, at `0x40032DB8`, which `posix_mount` treats as "> 0 = mounted").

**Observable (defined before any run):**
* *Unconditional:* `node[0] == 0` post-round and the anchor node present in the slot-0 in-use list, while the free head still advanced. Proves "the hook returned non-zero", i.e. the redirect worked.
* *Conditional (the memset delta):* read the anchor node's `+0x18…+0x37` **before** the round. If any byte is non-zero, then post-round `== 0` proves the **installed worker** ran while unchanged bytes prove the **stub** ran. If the pre-read is all zero, this candidate cannot distinguish its own target from the installed worker and is **INCONCLUSIVE by design**.
* Wire: 0x1025 replies `0x2001` either way (§7) — not discriminating.

**Risk: HIGH.** The mount succeeds on an un-zeroed node (§4); silent FS corruption possible; the round turns a bounded, self-recovering state into a mounted FS with unknown stale state. **Not recommended first.**

---

## 6. Candidate B — the zero-return stub `0x40059634`

`0x40059634` is not an arbitrary `mov r0,#0`: it is the **RAM filesystem's own mount probe**, registered in the RAM descriptor template `0x40D64EF8` ("RAM") at `+0x5C`, with its umount twin `0x4005963C` at `+0x68` (`mov r0,#0 ; bx lr` twice). Its normal meaning is exactly "this FS is not here" — `posix_mount` treats a zero as *decline* (`0x4002FDC4..D4`: `movne r3,#0` / `moveq r3,#1`, then `and r3,#1` when `fsname == 0` → `bne` advance).

```
40059634 E3A00000 mov r0,#0
40059638 E12FFF1E bx  lr
4005963C E3A00000 mov r0,#0
40059640 E12FFF1E bx  lr
```
`0x40D64EF8 +0x5C = 0x40059634`, `+0x68 = 0x4005963C`, `+0x00 = 0x004D4152` ("RAM"), `+0x10 = 0x03FFFFFF` (drive letters).

### 6.1 The downstream of a zero, link by link

| # | Link | Raw evidence | Grade |
|---|---|---|---|
| Z1 | `blx 0x40059634` returns 0 → `AllocNode` logs and returns **0** (`r4 = r7 = 0`) | `4005C6F0 E2507000`, `4005C6F4 1A000005`, `4005C6F8 E59F1088`, `4005C700 E3002545`, `4005C708 E1A04007`, `4005C780 E1A00004` | DIRECT |
| Z2 | FAT mount: `AllocNode == 0` → `mvneq r0,#0x69`, stores 0 at `[rec+0x2A0]`, skips `FreeNode`, calls `FreeResource`, returns **−1** | `40032C14 E3500000`, `40032C20 03E00069`, `40032C1C E58402A0`, `40032DC0 E59422A0`, `40032E2C EB00A8E3` → `0x4005D1C0`, `40032E48 E3E00000` | DIRECT |
| Z3 | exFAT: the same protocol and the same failure | `4007C9E4 EBFF7F02`, `4007C9F4 03E00069`, `4007C9F0 E58402A0` | DIRECT |
| Z4 | `posix_mount` advances on a negative result (`blt`, `fsname == 0`) to `[desc+0xA0]`; the descriptor templates' `+0xA0` is 0, the links are built on runtime copies (`FindFsByName` returns `[0x40E4B3C4+0x5C8]` and walks `+0xA0`) | `4002FDC0 BA000007`, `4002FDE4 E3570000`, `4002FDEC..F4`, `4002CFF4..` | DIRECT (template `+0xA0 = 0` is DIRECT; the runtime list is DATA FLOW) |
| Z5 | RAM probe returns 0 → decline → next is 0 → `-0xF3`: `0x4002D728` memsets the mount record (`0x274`) and frees it | `4002FD78 E1A00004`, `4002FD80 E3E000F3`, `4002D75C E3A02F9D` | DIRECT |
| Z6 | `vfsMount`: posix_mount < 0 → logs, `orr r4,r4,#0x80000000`, returns negative | `4000FF24 EB007F4F`, `4000FF3C 0AFFFFDD`, `4000FEE0 E3844102`, `4000FF70 E1A00004` | DIRECT |
| Z7 | SD driver `+0x3C = 0x4004B9DC`: `vfsUnmount(2)` then `vfsMount(2,0)`; negative → log, return the negative code | `4004B9E4 E5934058`, `4004BA18 EBFF1161`, `4004BA24 EBFF10FE`, `4004BA28 E2504000`, `4004BA2C AA000005`, `4004BA48 E1A00004` | DIRECT |
| Z8 | `0x400C671C`: `blx [dev+0x3C]`; negative → log, return negative (MountMedia's core) | `400C67CC E595303C`, `400C67F4 E12FFF33`, `400C67F8 E2504000`, `400C67FC AA000006` | DIRECT |
| Z9 | `MountMedia 0x40535FBC` stores the negative result at `[0x40F129A8]` and sets the media-error flag `[0x40F129A2] = 1` (T-225 §3) | T-225 §3 writer census | DATA FLOW (T-225, not re-derived) |
| Z10 | The 0x1025 handler **ignores** the result and replies `0x2001` with 0 params | `405CABE4 EBFDACF4`, `405CABE8 E59F4270`, `405CAD64 E3020001`, `405CAD68 E3A01000`, `405CAD6C` | DIRECT |

**Does it fail cleanly?** Yes, by construction: the zero return drives the *same* failure outcome the FS already uses when `AllocNode` fails in normal life (pool exhaustion with no evictable victim — the finder `0x4005B72C` returning 0 drives `0x4005C648..C680` to the same `AllocNode == 0` return). The mount record is zeroed and freed (`0x4002D728`), the FS resource record is freed and its table slot cleared (`0x4005D1C0`, T-223 U4), and the card's on-disk FS is untouched (the failure is before any FS write; the mount only reads the boot sector). What is **not** clean is a bounded, benign resource leak: each failed `AllocNode` pops a node and never re-links it (`C6D0/C6D4` pop, no `C71C`), so the node leaves both lists. Nodes are reclaimed later by the finder path (`0x4005B72C` eviction → `FreeNode`), so the leak is self-healing and capped by the pool's 120 nodes.

### 6.2 The observable (freeze before the round)

All values below are read with the `0x1027` Send arm (offset = VA − `0x40E4DF02`). Each Send returns `0x2001` and **5 params `[0, w0, w1, w2, w3]`** (the 16 bytes as four little-endian words; the first param is the zeroed length word — `0x405CAD04..0x405CAD2C`).

Slot-0 pool fields (fixed layout, script-verified):

| Field | VA | Window off | Meaning |
|---|---|---|---|
| `+0x878` | `0x40E4F118` | `0x1216` | pool base (`0x40E4F158`) |
| `+0x87C` | `0x40E4F11C` | **`0x121A`** | **free-list head** |
| `+0x880` | `0x40E4F120` | **`0x121E`** | **slot-0 in-use list head** |
| `+0x884` | `0x40E4F124` | `0x1222` | stride (`0x2A0`) |
| `+0x888` | `0x40E4F128` | `0x1226` | capacity (`0x78` = 120) |
| `+0x88C` | `0x40E4F12C` | **`0x122A`** | **the hook slot** |
| `+0x890` | `0x40E4F130` | `0x122E` | free-worker (`0x4005B90C`) |
| `+0x894` | `0x40E4F134` | `0x1232` | finder (`0x4005B72C`) |
| `+0x898` | `0x40E4F138` | `0x1236` | slot-1 pool base (`0x40E62C58`) |
| `+0x89C`/`+0x8A0` | `0x40E4F13C`/`..140` | `0x123A`/`0x123E` | slot-1 free / in-use head |

**Mechanical correction to the task brief (and T-221's neighbour phrasing):** with `VFS = 0x40E4E8A0`, `rec+0x87C` is **`0x40E4F11C`**, window offset **`0x121A`**. `0x40E4F118`/`0x1216` is `rec+0x878`, the **pool base**, not the head. (Script check `free head is +0x87C -> off 0x121A`; the write tool already uses `0x122A`, so no live procedure depended on the slip.)

**Primary observable O1 — node accounting (unconditional).** Every pool node is at all times on exactly one list: the slot's free list or its in-use list (builder `0x4005B6D0` links all 120 and terminates with 0; `AllocNode` pops; `FreeNode 0x4005C490` re-pushes). Walk the slot-0 free list from `0x121A` and the slot-0 in-use list from `0x121E` (each node's first word = next, 0 = end; 1 Send per node; cap the walk at 130 nodes and abort as INCONCLUSIVE on a cycle). Then

```
count(free) + count(in_use) == 120     -> no leak -> the hook returned NON-ZERO
count(free) + count(in_use) == 120 - L -> L leaked nodes -> the hook returned ZERO
```

*Pre-round the equality also validates the model*: if it fails before the round, the observation is INCONCLUSIVE (do not read the round).
**L is a quantitative fingerprint of the blast radius**, because every failed `AllocNode(rec, k=0)` leaks exactly one node:

| L | Meaning |
|---|---|
| 0 | the hook returned non-zero (write did not take, or the target is not the zero stub) |
| 1 | one failed slot-0 allocation (e.g. only one of FAT/exFAT reached `AllocNode`) |
| 2 | FAT **and** exFAT each reached `AllocNode` and failed — the mount-only model |
| > 2 | other slot-0 allocators ran under the redirect (the COLDDATA save's file path, or drive 1's mount) — a *measured* blast radius |

**Secondary observable O2 — anchor node (cheap, 6 Sends).** Let `H0 = w(0x121E)` (the pre-round slot-0 in-use head; PROVISIONAL premise: it is the drive-2 root — the mount allocates the root first and the unmount tears the FS down before the remount). Read `H0[0]` and `H0+0x70/+0x71/+0x80/+0xC` before and after. Decision:

| post state of `H0` | reading |
|---|---|
| reachable from `0x121E` post **and** `H0[0] == 0` | success path (non-zero return) |
| **not** reachable **and** `H0[0] != 0` | zero path (node leaked with its link intact) |
| reachable but `H0[0] != 0`, or unreachable but `H0[0] == 0` | **CONFOUNDED** — no verdict; fall back to O1 |

O2 is cheap but rests on the free order; **O1 is the primary** and does not, which is why both are specified.

**Tertiary observable O3 — the COLDDATA checksum at `+0x3FE` (`0x40E4E300`, Send at off `0x3FE`).** The 0x1025 handler saves the record before the card tests (`0x405CAB48 bl 0x40125E4C`); that routine re-sums bytes `[0,0x3FE)` and stores the u16 at `+0x3FE` **before** writing the file (T-211 S3 / T-061 B5, DIRECT words). Round 1 observed this signature change (`0x32 → 0x4D`, runbook §18). §18 calls it "byte 14"; the field the save re-sums is the u16 at `+0x3FE`, so that is the value to compare (offset `0x3FE`). If "byte 14" referred to a different location, that read is not the save signature and should be re-checked against the round-1 log before the round.
* checksum **changed** → the save reached its re-sum, i.e. the file path worked under the redirect (narrow blast radius);
* checksum **unchanged** → the save aborted before the re-sum (its file path hit the zero allocator) — corroborates L > 2.

**Non-observables, stated as negatives.** The **0x1025 reply is `0x2001` with 0 params in every case** (Z10): it is *not* the round's evidence. The **SD store's presence in `0x1004` GetStorageIDs is UNKNOWN as a discriminator**: the storage descriptor is a device-level object (the live session saw one store, `0x10001`, before any mount-dependent op) and no static trace in this task connects the USB PTP storage enumeration to the vfs mount table; if the PTP stack answers `0x1004/0x1007` from the mounted FS the answer would change, but that is not established. Treat a change there as corroboration only.

### 6.3 Risk and recovery

**Risk: LOW–MEDIUM.**
* *Bounded and designed:* the zero return is the FS's own "this FS is not here / allocation failed" signal; every downstream function has an error return for it and the records are torn down (§6.1).
* *No on-disk write from the failed mount* (the failure precedes any FS write).
* *Residual 1:* the trigger's own COLDDATA save runs **first, under the redirect**; if its path allocates a slot-0 node it fails. A failed save leaves the previous `A:\RO_RES\COLDDATA.BIN` in place or partially rewritten (UNKNOWN — that path was not traced; it is T-223's N6 blind spot). The file is regenerated on the next successful save.
* *Residual 2:* if the save's error handling dereferences a NULL node the handler could fault before the mount; the 0x1025 reply may then not arrive. A camera reboot (power-cycle) restores the slot to the installed worker and remounts by itself, and a USB reset clears the link — both self-recovering, but the round would carry no evidence.
* *Residual 3:* the camera is left with **D: unmounted** until a successful mount. Playback/save/storage-dependent UI may show a card error. The redirect persists across the round (nothing re-installs the slot: 13-site `0x88C` store census, only `0x4005BE3C` resolves to the VFS object; live-confirmed in round 1).

**Recovery (in order, all read-only or already-approved writes):**
1. **Restore the slot** with one `0x1027` Write at `0x122A` of the pre-read family (`[0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]`), verified by a Send. The 0x1027 arm is FS-independent, so it works while D: is unmounted.
2. **Trigger a mount**: `0x1025 P1=1` again (re-runs the whole chain; now every allocation succeeds), then confirm O1 returns to 120 and the slot-0 in-use head is non-zero. The checksum should change again (save works).
3. If the in-use list stays empty, the drive-2 vfs device record may have been cleared by the failed cycle (runtime, not established): **reseat the SD card** (K1 card-IN arm → `MountStoreMemory(1)` → `MountMedia(2)`, T-223 K1) or **unplug/re-plug the USB cable** (K2 attach arm, T-223 K2), or power-cycle (which also resets the slot to the installed worker).
4. No step requires a firmware write.

---

## 7. Candidate C — benign readable side effects: none found

The class asked for is "an existing function whose call via C4 leaves a distinguishable, readable trace without FS corruption". Three independent reasons it is empty:

1. **The ABI forbids it for writers.** `r0` is the caller's FS record **pointer**, `r1` is the node. A scan of indexed functions ≤ 0x60 B that load a literal inside the window and contain a store found 34 candidates; the setters among them store their **incoming argument**: e.g. `0x4004B8E0 ldr r3,=0x40E4E3E0 ; str r0,[r3,#0x14] ; bx lr` writes `r0` over the **SD callback slot**; `0x4004B8F0` writes it over the `+0x18` flags word that gates C2. Those are direct corruption of the F79 machinery, not benign traces.
2. **The only function that writes the node correctly is the installed worker.** No other function zeroes the node (§3: the `0x9D` triple is unique, and no non-zero-return variant exists). So "non-zero return **and** node left valid" has exactly one member, `0x4005B8E4` itself — the idempotent round already run (T-229).
3. **The worker's delta is not durably readable.** `memset` + `+0x70 = 1`; the mount resets `+0x70` to 0 and rewrites every field it uses, so the delta survives only in mount-untouched bytes (`+0x18…+0x37`) that were non-zero before the round — conditional by nature (§5).

The readable-trace class that *does* exist is not an injected marker but the **framework's own bookkeeping**: the free head, the in-use lists, the node link words. That is what O1/O2 in §6.2 use, and it is what distinguishes "our target ran" from "the installed one ran" for every candidate. **Grade: INCONCLUSIVE for class (c) as a *redirect target*; the fallback evidence class is the VFS pool state, which is what §8 relies on.** If a marker-style observable is wanted, it requires host bytes (a next-phase item, not this round).

---

## 8. Recommended first-composition round

**Target:** `0x40059634` (zero), written over the slot-0 hook only.

**The 16-byte write cannot change one word.** At `off = 0x122A` the 16 bytes are `[hook, +0x890, +0x894, +0x898]` = `[0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]`. Words 2–4 must be written back **verbatim from the pre-read** (a read-modify-write); overwriting `+0x890`/`+0x894` would break `FreeNode`'s worker and `AllocNode`'s finder, and `+0x898` is slot 1's pool base. Script-verified span `[0x40E4F12C, 0x40E4F13C)`.

**Write words (little-endian P2..P5):**

```
P2 = 0x40059634        (the new hook)
P3 = <pre w1>          (expect 0x4005B90C)  -- from the pre-read, never hardcoded
P4 = <pre w2>          (expect 0x4005B72C)
P5 = <pre w3>          (expect 0x40E62C58)
```

**Abort before writing if the pre-read family ≠ `[0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]`** (the same guard round 1 used), or if the slot-0 accounting pre-read ≠ 120.

### 8.1 Sequence and predicted wire transcript

| # | Command | Expected reply | Notes |
|---|---|---|---|
| 1 | `0x1002` OpenSession(1) | `0x2001`, 0 params | `0x201E` → USB reset (proven recovery), retry |
| 2 | `0x1027` Send off `0x121A` | `0x2001`, 5 params `[0, F, U0, 0x2A0, 0x78]` | F = free head, U0 = in-use head |
| 3 | `0x1027` Send off `0x122A` | `0x2001`, `[0, 0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]` | the guard + the RMW source |
| 4 | `0x1027` Send off `0x3FE` | `0x2001`, `[0, c0..c3]` | checksum snapshot |
| 5 | walk free list from F, in-use list from U0 | one `0x2001` per node | accounting pre-check; expect 120 |
| 6 | `0x1027` Send at `H0 = U0` (+`0x50`,`0x68`,`0x80`) | `0x2001` each | anchor snapshot, if O2 is used |
| 7 | `0x1027` **Write** off `0x122A`, params `[0x0001122A, P2, P3, P4, P5]` | `0x2001`, 0 params | the redirect |
| 8 | `0x1027` Send off `0x122A` | `0x2001`, `[0, 0x40059634, P3, P4, P5]` | write landed |
| 9 | `0x1025` P1=1 (one 32-bit param) | `0x2001`, 0 params, after ~2 s | the chain; reply is fixed (§6.1 Z10) |
| 10 | `0x1027` Send off `0x122A` | `0x2001`, unchanged | nothing re-installs the slot |
| 11 | `0x1027` Send off `0x121A` | `0x2001`, `[0, F', U0', 0x2A0, 0x78]` | post heads |
| 12 | walk both lists again | one reply per node | **O1: expect 120 − L** |
| 13 | `0x1027` Send at `H0` (+ fields) | `0x2001` each | **O2** |
| 14 | `0x1027` Send off `0x3FE` | `0x2001` | **O3** |
| 15 | `0x1027` **Write** off `0x122A`, params `[0x0001122A, 0x4005B8E4, P3, P4, P5]` | `0x2001`, 0 params | **restore** |
| 16 | `0x1027` Send off `0x122A` | `0x2001`, original family | verify restore |
| 17 | `0x1025` P1=1 | `0x2001`, 0 params | remount |
| 18 | `0x1027` Send off `0x121A` + walk | `0x2001` | expect 120, `U0' != 0`; recovery confirmed |
| 19 | `0x1027` Send off `0x3FE` | `0x2001` | checksum re-summed again |

Optional secondary (declare before running, corroboration only): `0x1004` GetStorageIDs and `0x1007` GetObjectHandles(0x00010001) before and after; the 0x1025 reply is *not* evidence.

### 8.2 Verdict rule (freeze this)

* **RUN-PROVEN (zero path executed):** `w(0x122A) == 0x40059634` after the write (necessary), **and** O1 gives `120 − L` with `L ≥ 1`.
* **Redirect FAILED (non-zero path ran):** O1 gives 120 and `H0[0] == 0` (O2 agrees) — the hook was not the zero stub, or the write did not take. Record and stop.
* **INCONCLUSIVE:** pre-round accounting ≠ 120 (model wrong), or the post-read cannot be taken (session lost), or O1 and O2 disagree.
* **Blast radius:** report `L` and O3 together (§6.2 table).

**Alternative, lower-blast-radius trigger** (if the lead judges the save-path exposure unacceptable): after step 8, **unplug/re-plug the USB cable** instead of `0x1025`, re-open the session, verify the slot still holds `0x40059634`, then run the same post-reads. The attach path calls `MountStoreMemory(1)`/`MountMedia(2)` without the COLDDATA save (T-223 K2); the same mounts and the same O1 apply. Recovery after the restore can use the same replug.

---

## 9. Claims

| ID | Claim | Proposed grade |
|---|---|---|
| T230-1 | C4 is `fn(rec_ptr, node)`; only `r0 == 0` vs `!= 0` is consumed; the return *value* is discarded and `node` is returned | PASS, DIRECT |
| T230-2 | The pop precedes the hook; only the success branch writes `node[0] = 0` and links the node into the slot-0 in-use list | PASS, DIRECT |
| T230-3 | Slot 0's worker memsets `0x9D` bytes, sets `byte[node+0x70]=1` and returns the node; slot 1's memsets `0x18` and has no `+0x70` store | PASS, DIRECT |
| T230-4 | The `0x9D` node initialiser triple is unique in the slice; no non-zero-return variant exists | PASS, DIRECT (scoped pattern) |
| T230-5 | FAT and exFAT mounts read `[node+0x38]` before any write to it and promote it into `+0x50`/`+0x54` | PASS, DIRECT |
| T230-6 | `FreeNode` does not zero the node (recycled nodes carry stale bytes) | PASS, DIRECT |
| T230-7 | `0x40059634` is the RAM FS mount probe (`mov r0,#0; bx lr`, descriptor `+0x5C`); zero = "decline" in `posix_mount` | PASS, DIRECT |
| T230-8 | A zero at C4 drives the FS's own allocation-failure path: −1 → advance → `-0xF3` → negative `vfsMount`/driver/`MountMedia`; records torn down; no on-disk write | PASS, DIRECT (Z1–Z8), DATA FLOW (Z9) |
| T230-9 | Each failed `AllocNode` leaks exactly one node; the leak is recoverable by the finder path; capacity 120 | PASS, DIRECT |
| T230-10 | The 0x1025 reply is `0x2001`/0 params regardless of the mount result (not discriminating) | PASS, DIRECT |
| T230-11 | No existing function both returns non-zero and preserves the node-zero invariant | PASS (argued from T230-3/4; not an exhaustive function-semantics census) |
| T230-12 | The brief's free-head offset is `0x121A`; `0x1216` is the pool base `+0x878` | PASS, DIRECT (arithmetic) |
| T230-13 | Node accounting distinguishes the two branches on a live round | **PROVISIONAL** — mechanism DIRECT; the live list state is RUNTIME |
| T230-14 | The unmount frees the drive-2 root and the remount re-uses it (the O2 anchor premise) | **PROVISIONAL** — teardown exists (`0x40062A4C`, `0x40066884`), free order not established |
| T230-15 | The COLDDATA save allocates a slot-0 node (would make L > 2) | **UNKNOWN** — T-223 N6, path not traced |
| T230-16 | A failed mount changes GetStorageIDs/GetStorageInfo/GetObjectHandles | **UNKNOWN** — not traced; corroboration only |

---

## 10. Reproduction

```
python3 -I scripts/disassembly/t230_composition_target.py           # 239 PASS, 0 FAIL, exit 0
python3 -I scripts/disassembly/t230_composition_target.py --check   # failures only + count
```

Self-check classes: slice re-hash/size pin; 165 pinned instruction words across AllocNode, both workers, both FS mounts, `posix_mount`, `vfsMount`, `0x4004B9DC`, `0x400C671C`, the 0x1025 body and reply, both 0x1027 arms; all branch targets recomputed from `va+8`; the descriptor templates and their `+0x5C`/`+0x68` words; the installer and free-list builder words; window offset arithmetic (slot `0x122A`, free head `0x121A`, in-use heads `0x121E`/`0x123E`, the 16-byte span and its exclusion from `[0x40E4DF02,0x40E4E302)`); the 13-site `0x88C` store census with the 40-word literal lookback; a CP15-absence scan over the handler block; the `mov r0,#imm; bx lr` / `mvn r0,#0; bx lr` census with the indexed-entry filter; the `0x9D` triple uniqueness; and the negative controls (mid-function stubs excluded, `0x40059634` absent from the index, five non-memset `0x9D` sites).

## 11. Single best next experiment

**Run §8.** It is the smallest round that (i) proves a *host-chosen, non-installed* code address was consumed by the C4 `blx`, (ii) uses a downstream path the firmware itself defines, (iii) yields a quantitative, window-readable, pre-declared observable (`L`) that also measures the redirect's blast radius, and (iv) has a wire-only restore. If the lead wants the save-path exposure removed first, run the same design with the **cable-replug trigger** (§8.2) — same target, same observables, one less unproven edge.
