# T-245 — The read-out payload (menu item 2b): first exfiltration round, static design

**Task:** T-245 (Linear `XHF-422`). **Status:** static, read-only, offline; **the live round is not authorised by this task**. Nothing here is a promotion; the lead owns canonical grades.
**Script:** `python3 -I scripts/disassembly/t245_readout_payload.py` → **66/66 checks PASS**, exit 0 (exit 1 = a self-check failed; exit 2 = slice/index/dependency). `--check` prints failures plus the summary. Two runs are byte-identical. Script SHA-256 `84f9cb795e86b2383a2eaaff8de4ef55191848b6f841408427b3bb5688d60e1f`.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified every run). `VA = 0x40000000 + file offset` (**PROVISIONAL**). The slice ends at `0x40E38400`; the window and its objects are above it (BSS/runtime state).
**Index:** `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (38.5 % of slice bytes, direct `BL`/`BLX(imm)` edges only).
**Inputs:** F83 (`0x5A5A0000 → 0x5A5A0001`, three-pop round), F84 (`0x5A5A0000 → 0x5A5A0003`, merged two-pop round, three free-list pushes), T-236 (payload round Phase A, the A-checklist, the placement), T-234 (the +0x890 contract and node structure), T-241 (the merged gadget), T-216 (the window census), T-221/T-230 (node fields, C4 worker, mount), T-233 (pool heads), T-223 (C4).
**Bounds kept:** no tool edit (the encoding into `tools/h12/sidc-payload.py` is a later step, after T-244 lands); no test-suite edit; no Linear/Notion write; no live/USB/camera operation; no `0x1025` or `0x1021–0x1026`; no write below window offset `0x400`.

---

## 0. Answer in one paragraph

The payload is a 280-byte A32 shim at `0x40E4E900` (window offset `0x9FE`) that, at every k=0 `FreeNode` invocation, increments a counter, records the node pointer, and copies an 11-word snapshot of the freed node — its own address, the in-use `next`, the three tree links, the two hook-managed pending fields, the cluster, the record back-pointer, the flag word, and **the free head the continuation is about to write into `[node]`** — into one of 8 × 44-byte slots at `0x40E4EB00` (offset `0xBFE`, 64-byte aligned, inside the T-216 census-free gap). On its first invocation it also captures a 14-word trailer: the pool's free and in-use heads, the stride and capacity, the hook's `r0` (the FS record object — **not** the VFS base, see §2.1), the record's root and current-directory nodes, the mount's FS-type discriminator and descriptor word, a magic word, the counter, a saturating index, and the last freed node. The cap is 8; invocation 9+ keeps counting and keeps updating the last-node word but writes no slot, so the counter always equals `seed + n` while the index saturates at 8. Because the hook runs *before* FreeNode's unlink/push, each slot's `[node+0]` is the **pre-push in-use next** and its free-head word is the **post-push** value; together with the trailer's F0/U0 the snapshot block closes both rings itself (`slot[i].next == node[i+1]`, `slot[i].free_head == node[i-1]`, `slot[0].free_head == F0`), and the host's post-pop free-list walk must agree. The round shape is the F84-proven merged recipe: pop 1 under `0x40002740` (DCCSW + ICIALLU), pop 2 under the read-out payload, then the read-back sweep of §7.3. The image is byte-identical from a hand encoder and `clang -target armv7-none-eabi` (SHA-256 `66e37acf…cc43`); the T-236 A-checklist passes on this payload with the placement, clobber, re-entrancy, tail-branch and literal-arithmetic checks re-run, and four mutations prove the checks can fail.

---

## 1. Grades

| Req | Check | Grade | One line |
|---|---|---|---|
| **D1** | Target words | **PASS** | 11 node words + 14 trailer words, every offset pinned to a firmware instruction (§3); `[node+0]`, `[node+0x20]`, `[node+0x24]` present; `[node+0x28]` (free head) is the added self-corroboration word. |
| **D2** | Output region | **PASS** (scoped) | `[0x40E4EB00, 0x40E4ECA0)`, offset `[0xBFE,0xD9E)`, inside the gap, 64-B aligned, disjoint from the code; T-216 census re-run over the exact extent: 0 accesses/chases/indirects/call-args and the 5 computed entries resolved to the record-table loads at `0x40E631FC+8k` (outside the window) (§4.3). |
| **D3** | The code | **PASS** | A32, aligned; 63 instructions + 7 literals, 0x118 B; 18 × 16-B install blocks; only `r2/r3/r12` written; `r0/r1/lr/sp` preserved; re-entrant by literal reload; cap behaviour explicit; tail `ldr pc,[pc,#0]` to `0x4005B90C` (§5). |
| **D4** | Counter stays | **PASS** | `0x5A5A0000 + n` on every invocation, including beyond the cap; the F83/F84 evidence class unchanged (§6). |
| **D5** | Round shape | **PASS** | merged pop 1 (`0x40002740`) + payload pop 2; 46-write install plan; 53-read back list, all within the window, only op `0x1027` (§7). |
| **D6** | Outcomes | **PASS** (declared) | PASS / INCONCLUSIVE / FAIL / ANOMALY frozen in §8, including the n>cap and sparse-run variants; the walk-model simulation reproduces all of them for n = 0,1,3,sparse,12 (§10). |
| **D7** | Image | **PASS** | dual encoder byte-identical; SHA-256 `66e37acf45f10e2806c3623204b3c139868c5b92e7ec78a61266553c655acc43`; A-checklist re-run; 4 mutations caught (§9). |

No FAIL. The two scoped results are D2 (census method limits, §4.3/§11) and the runtime meaning of the snapshot contents (§12).

---

## 2. Corrections to the task brief (mechanical, from the bytes)

### 2.1 The hook's `r0` is the FS **record object**, not the VFS base `0x40E4E8A0`

The brief says "`r0` = the VFS record base (`0x40E4E8A0`)". The bytes say otherwise:

* `FsMountFileSystem_S` calls `0x4005D420` (`0x40032BC8`); that routine allocates the record with `movw r0,#0x14c8 ; blx r4` (`0x4005D578/7C`, where `r4 = [VFS+0x14988]`), memsets `0x14C8` bytes (`0x4005D5B8`), and returns the block in `r0` (`0x4005D6A8`).
* `FreeResource 0x4005D1C0` looks the record up (`bl 0x4005BED0`), keeps it in `r4` (`0x4005D1D4`), and each `FreeNode(rec,0,node)` passes it as `r0` (`0x4005D2A8`). FreeNode forwards that same pointer to the hook (`0x4005C520`).
* The installed hook dereferences it: `[r5+0x2A0]` root (`0x4005B940`), `[r3+0x2B0]` current dir (`0x4005B988`). The mount writes those (`0x40032C1C`, `0x40032D1C`).

**Consequence:** reads from `r0` are record fields (root, cwd, `+0x29C`, `+0x38`); the pool heads at `+0x87C/+0x880/+0x884/+0x888` are **not** reachable through `r0` — they are fields of the VFS object `0x40E4E8A0`. The payload therefore reads the four pool words from the VFS literal and the four record words from `r0`. This is correct under the verified reading, and it is also correct under the brief's reading (the same `+0x2A0/+0x2B0` field names would apply); a conflation of the two objects can no longer corrupt the chain, because the chain's base is a constant.

### 2.2 The snapshot's `[node+0]` is the **pre-push** in-use next

The hook runs at `0x4005C528`, **before** FreeNode unlinks and pushes (`0x4005C548–0x4005C5B0`: in-use head at `+0x880`, then `[node] = [VFS+0x87C]`, `[VFS+0x87C] = node`). So at snapshot time `[node]` is the node's **in-use** successor, and the value FreeNode will write is the **current free head**. The brief's "the snapshots' next-pointers chain exactly like the walk-pair" therefore splits into two checks, and the payload captures both:

* `slot[i].next` (`[node_i+0]`) = the next in-use node = `node_{i+1}` when the run is contiguous;
* `slot[i].free_head` (`[VFS+0x87C]` at invocation `i`) = the value FreeNode writes = `node_{i-1}` (and `F0` at `i = 0`).

### 2.3 The T-236 A1 check did not cover the census's other classes

T-236 asserted that no **constant-address access** intersects the placement. The T-216 census also records `computed` (base + runtime index), `chases` (slot content dereferenced), `indirects` (control transfer through a slot) and call **arguments** carrying window addresses. This task re-runs all of them over the new extent. Five `computed` entries do land inside it *by their recorded folded base* `0x40E4E9FC`; §4.3 shows from the raw words that they are the record-table loads at `VFS + 0x14800 + 0x15C + 8k` (`0x40E631FC + 8k`), far outside the window, and that the recorded base is a dataflow artefact.

---

## 3. D1 — What is captured, and why each word is decision-enabling

### 3.1 The state at the hook (all DIRECT, pinned by the script)

| Fact | Evidence |
|---|---|
| `r0 = rec` (the FS record object), `r1 = node`, `lr = 0x4005C52C`, VFS lock held | `0x4005C520/524/528`; `0x4005C4E4` lock, `0x4005C5CC` unlock |
| both pointers are non-null (the null guards return before the lock) | `0x4005C494/4A0/4AC` (rec), `0x4005C4B0/4C4/4C8` (node) |
| the hook fires once per k=0 free, before the unlink/push | `0x4005C510` (`add r7,r7,r6,lsl#5`), `0x4005C528`, continuation `0x4005C548+` |
| k=1 frees cannot reach this hook (slot `[VFS+0x8B0] = 0`) | initializer `0x4005BE88/BE8C`; T-234 §2.1 |
| the pool heads are `[VFS+0x87C]` (free) and `[VFS+0x880]` (in-use) | `0x4005C54C` (in-use via `[sl,r2,lsl#5]`, `r2 = r6+0x44`), `0x4005C5A8/B0` (free head) |

### 3.2 The 11 slot words (44 B per slot)

| Slot | Source | Why it is decision-enabling | Evidence |
|---|---|---|---|
| `+0x00` | `r1` | Ties the slot to a node: without it no chain can be checked. Also the primary "which nodes were freed" datum. | the hook's `r1 = node` |
| `+0x04` | `[node+0x00]` | The in-use walk chain FreeNode is about to relink; identifies the free-run order and whether it was contiguous. | `0x4005C5A8/AC` show the same word is replaced after the hook |
| `+0x08` | `[node+0x04]` | Sibling link — one of the two tree-unlink fields the installed hook uses. | `0x4005B9A0/04`, `0x4005B9E4/E8` |
| `+0x0C` | `[node+0x08]` | First child — tells whether the node was a directory with children (the installed hook's first-child unlink). | `0x4005B998–0x4005B9A4` |
| `+0x10` | `[node+0x0C]` | Parent — tree position; the mount sets the root's parent to itself (`[root+0xC] = root`). | `0x4005B944`, `0x40032CF0` |
| `+0x14` | `[node+0x20]` | The pending-buffer chain head the installed hook flushes; captured **pre-hook**, so it answers T-234 N7 ("what pending buffers exist on the root of a read-only mount") — previously UNKNOWN and unobservable. | `0x40063BAC`, `0x40063BE0` |
| `+0x18` | `[node+0x24]` | The word the installed hook clears unconditionally; the pre-value is the conditional discriminator T-234 §4.3 could not get when the pre-read was 0. | `0x40063BA8` |
| `+0x1C` | `[node+0x38]` | The cluster the mount reads **before writing** and promotes into `+0x50`/`+0x54`; ties the node to on-card data. | `0x40032CEC/F4`, `0x40032D34–D54` |
| `+0x20` | `[node+0x6C]` | The k=0 record back-pointer (C4 writes it); must equal the trailer's `rec` — a per-slot ownership proof. | `0x4005C74C`, `0x4005B984` |
| `+0x24` | `[node+0x70]` | Word holding byte `+0x70` (C4 sets 1; the mount clears to 0) and byte `+0x71` (directory flag; the installed hook branches on it) — tells whether the node was allocated-but-unmounted and whether it was a directory. | `0x4005B900`, `0x40032CFC`, `0x40032D5C`, `0x4005B950` |
| `+0x28` | `[VFS+0x87C]` | The free head at this invocation = the word FreeNode will write into `[node]`; closes the post-push ring without relying only on the host's walk. | `0x4005C5A8/AC` |

Not captured, deliberately: the node's **name** is not at a proven offset (the 0x9D allocation memset covers `+0..+0x9C`; `+0x74..+0x9C` has no established semantics), so no word is claimed as a name. `+0x50/+0x54` are derived from `+0x38` at mount time and add nothing this round.

### 3.3 The 14 trailer words (captured once, at invocation 1)

| Off | Source | Why | Evidence |
|---|---|---|---|
| `+0x00` | `[VFS+0x87C]` | F0, the free head before any unlink. Compared with the host's pre-pop baseline and used by the ring. | `0x4005C5A8` |
| `+0x04` | `[VFS+0x880]` | U0, the in-use head before any unlink; the first freed node is U0 iff U0's record matches. | `0x4005C54C` |
| `+0x08` | `[VFS+0x884]` | Pool stride at runtime (expect `0x2A0`) — corroborates the address model. | `0x4005BE28` |
| `+0x0C` | `[VFS+0x888]` | Pool capacity (expect `0x78` = 120). | `0x4005BE30` |
| `+0x10` | `r0` | The record object pointer: the check target for every `[node+0x6C]`, and the correction in §2.1. | the hook's `r0` |
| `+0x14` | `[rec+0x2A0]` | The record root node — the installed hook's root test; directly answers "was the freed node the FS root?". | `0x4005B940`, `0x40032C1C` |
| `+0x18` | `[rec+0x2B0]` | The current-directory node at unmount (the installed hook's fix-up field). | `0x4005B988`, `0x40032D1C` |
| `+0x1C` | `[rec+0x29C]` | The mount's FS-type branch discriminator (`ldrb ; cmp #3 ; strbne`), captured as a word with its neighbours. | `0x40032D0C–14` |
| `+0x20` | `[rec+0x38]` | Descriptor word 0 captured at record creation (`ldr r3,[desc] ; str r3,[rec+0x38]`) — which FS implementation the record is. | `0x4005D654/58` |
| `+0x24` | literal | `0x52454144` ("READ") once the payload has run — the stale-data discriminator. | this design |
| `+0x28` | literal | The counter, seed `0x5A5A0000` (D4). | F83/F84 |
| `+0x2C` | literal | The saturating snapshot index (0…8). | this design |
| `+0x30` | literal | The last freed node pointer, updated on every invocation including beyond the cap. | this design |
| `+0x34` | — | Alignment pad. | — |

Only `r0`, `r1` and constants are read; nothing in the record or the VFS is written.

### 3.4 What the snapshot cannot say

The interpretation of the captured words — which file or directory a cluster belongs to, whether `[rec+0x29C] == 3` means FAT or exFAT, what the pending words were for — is FS-domain work on the returned data. This round returns the bytes; it does not name the objects. That is the honest scope of "what were the three nodes": the payload proves identity (addresses, links, record, root/cwd relation, flags) and leaves the naming to the host-side analysis.

---

## 4. D2 — The output region

### 4.1 Layout

| Item | VA | Window offset | Size |
|---|---|---|---|
| code | `[0x40E4E900, 0x40E4EA18)` | `[0x9FE, 0xB16)` | `0x118` B |
| code install blocks | `[0x40E4E900, 0x40E4EA20)` | `[0x9FE, 0xB1E)` | 18 × 16 B |
| output | `[0x40E4EB00, 0x40E4ECA0)` | `[0xBFE, 0xD9E)` | `0x1A0` B |
| slot *i* | `0x40E4EB00 + 44·i` | `0xBFE + 44·i` | 44 B |
| trailer | `0x40E4EC60` | `0xD5E` | `0x38` B |

Slot offsets: `0xBFE, 0xC2A, 0xC56, 0xC82, 0xCAE, 0xCDA, 0xD06, 0xD32`. The output starts on a fresh 64-byte line (`0x40E4EB00 mod 64 = 0`), disjoint from the code's last line. It ends at `0x40E4ECA0`, which is 0x478 bytes below the gap end `0x40E4F118` and 0x4B8 below the pool base `0x40E4F158` — well inside the gap `[0x40E4E8B4, 0x40E4F118)`.

### 4.2 Cap and slot assignment

`CAP = 8`. Justification: the largest n observed live is 3 (F84); 8 is 2.7× that headroom, keeps the output at 416 B (26 × 16-B read commands) and keeps the per-invocation work at 11 stores. The assignment is `slot = OUT + 44·idx` with `idx` from a saturating index word; the cap behaviour is stated in §5.3.

An unbounded region was rejected: the whole gap is 2,148 B, so a runaway n could overwrite the record array at `0x40E4F118` below the pool; the cap makes the maximum footprint a constant that the census covers.

### 4.3 The census re-run (T-216 method, exact extent)

The script instantiates the T-216 `WindowMap` and checks the extent `[0x40E4E900, 0x40E4ECA0)`:

| Class | Hits in the extent |
|---|---|
| constant-address accesses | **0** |
| chases (slot content dereferenced) | **0** |
| indirect targets (branch through a slot) | **0** |
| call arguments carrying a window address | **0** |
| `computed` entries | 5, at 3 sites, all resolved below |
| aligned literal words anywhere in the slice equal to an address in the extent | **0** |

The five `computed` entries are the record-table loads `ldr r0,[rN,#0x15C]` after `add rN,rX,#0x2900 ; add rN,VFS,rN,lsl#3` (sites `0x4005BF70`, `0x4005C028`, `0x4005D34C`, with the loop bound `cmp r4,#5` at `0x4005BF1C`). Their **true** address is `VFS + 0x14800 + 0x15C + 8k = 0x40E631FC + 8k` for `k = 0..4` — above the window end `0x40E5DF11`. The census's recorded base `0x40E4E9FC` (= `VFS + 0x15C`) is a folding artefact of that dataflow, not a real base; the raw words are pinned in the script, and the script asserts the true range.

**Positive controls** (the census is not dead): it still reports the hook slot `0x40E4F130` and the free head `0x40E4F11C`, and it still produces the T-216 gap `[0x40E4E8B4, 0x40E4F118)`.

**Scope of the negative** (repeated in §11): the census resolves constant addresses and a bounded provenance dataflow. It cannot see a pointer-argument write (a function that receives `VFS` or `rec` and writes anywhere in `+0x260…`), a base computed by a caller, Thumb-only code, or the 61.5 % of bytes without index records.

### 4.4 A scoped note: the output spans `VFS+0x260 … VFS+0x3FF`

The VFS object is `0x40E4E8A0`; the output covers its bytes `+0x260…+0x3FF`. Within that span, `VFS+0x2A0` (= `0x40E4EB40`) falls inside slot 1. The firmware's root-node field is on the **record** object (§2.1), not on the VFS object, and the census records **no** reference to `VFS+0x2A0` or any other address in the span. The initializer `FUN_4005BC7C` memsets only `VFS+0..+0x27` and writes `+0x878..+0x8B4`. So the span is unowned in this image — the same argument class as the T-236 placement at `VFS+0x60`, one object deeper. If a future build or an unindexed path reads `VFS+0x2A0` as a pointer, the snapshot would corrupt it; the live guard is the pre/post stability read of the output block (§7.3), which detects a writer but cannot prevent a read.

### 4.5 Stability double-read

Before any write, read the first and last code blocks (`0x9FE`, `0xB0E`) twice, separated by the hook-block read; abort on any difference. After the install and after every pop, re-read and compare. The same read of the output block is taken after the reseat (§7.2), because the mount's `AllocNode`/C4/`FreeNode` path is the one live writer class the census cannot rule out for the pool — and the observed mount does not touch the gap.

---

## 5. D3 — The code

### 5.1 Disassembly (A = `0x40E4E900`; window offset in the first column)

```
09FE  E59F20F8  ldr   r2,[pc,#0xf8]      ; &COUNTER
0A02  E5923000  ldr   r3,[r2]
0A06  E2833001  add   r3,r3,#1
0A0A  E5823000  str   r3,[r2]            ; COUNTER++
0A0E  E59F20F0  ldr   r2,[pc,#0xf0]      ; &LAST
0A12  E5821000  str   r1,[r2]            ; LAST = node
0A16  E59F20E4  ldr   r2,[pc,#0xe4]      ; &INDEX
0A1A  E5923000  ldr   r3,[r2]
0A1E  E3530008  cmp   r3,#8
0A22  2A000032  bhs   0x40E4E9F4         ; idx >= cap -> tail
0A26  E283C001  add   r12,r3,#1
0A2A  E582C000  str   r12,[r2]           ; INDEX = idx+1
0A2E  E083C183  add   r12,r3,r3,lsl#3    ; 9*idx
0A32  E08CC083  add   r12,r12,r3,lsl#1   ; 11*idx
0A36  E1A0C10C  lsl   r12,r12,#2         ; 44*idx
0A3A  E59F30C8  ldr   r3,[pc,#0xc8]      ; OUT
0A3E  E083C00C  add   r12,r3,r12         ; dst
0A42  E15C0003  cmp   r12,r3
0A46  1A000013  bne   0x40E4E99C         ; not the first invocation
0A4A  E59F30BC  ldr   r3,[pc,#0xbc]      ; VFS
0A4E  E593287C  ldr   r2,[r3,#0x87c]     ; F0
0A52  E58C2160  str   r2,[r12,#0x160]
0A56  E5932880  ldr   r2,[r3,#0x880]     ; U0
0A5A  E58C2164  str   r2,[r12,#0x164]
0A5E  E5932884  ldr   r2,[r3,#0x884]     ; stride
0A62  E58C2168  str   r2,[r12,#0x168]
0A66  E5932888  ldr   r2,[r3,#0x888]     ; capacity
0A6A  E58C216C  str   r2,[r12,#0x16c]
0A6E  E58C0170  str   r0,[r12,#0x170]   ; rec
0A72  E59022A0  ldr   r2,[r0,#0x2a0]     ; root
0A76  E58C2174  str   r2,[r12,#0x174]
0A7A  E59022B0  ldr   r2,[r0,#0x2b0]     ; cwd
0A7E  E58C2178  str   r2,[r12,#0x178]
0A82  E590229C  ldr   r2,[r0,#0x29c]     ; mount discriminator
0A86  E58C217C  str   r2,[r12,#0x17c]
0A8A  E5902038  ldr   r2,[r0,#0x38]      ; descriptor word
0A8E  E58C2180  str   r2,[r12,#0x180]
0A92  E59F2078  ldr   r2,[pc,#0x78]      ; MAGIC
0A96  E58C2184  str   r2,[r12,#0x184]
0A9A  E58C1000  str   r1,[r12]           ; slot+0x00 = node
0A9E  E5913000  ldr   r3,[r1]            ; +0x00 next
0AA2  E58C3004  str   r3,[r12,#4]
0AA6  E5913004  ldr   r3,[r1,#4]          ; +0x04 sibling
0AAA  E58C3008  str   r3,[r12,#8]
0AAE  E5913008  ldr   r3,[r1,#8]          ; +0x08 first child
0AB2  E58C300C  str   r3,[r12,#0xc]
0AB6  E591300C  ldr   r3,[r1,#0xc]        ; +0x0c parent
0ABA  E58C3010  str   r3,[r12,#0x10]
0ABE  E5913020  ldr   r3,[r1,#0x20]       ; +0x20 pending head
0AC2  E58C3014  str   r3,[r12,#0x14]
0AC6  E5913024  ldr   r3,[r1,#0x24]       ; +0x24 pending count
0ACA  E58C3018  str   r3,[r12,#0x18]
0ACE  E5913038  ldr   r3,[r1,#0x38]       ; +0x38 cluster
0AD2  E58C301C  str   r3,[r12,#0x1c]
0AD6  E591306C  ldr   r3,[r1,#0x6c]       ; +0x6c rec
0ADA  E58C3020  str   r3,[r12,#0x20]
0ADE  E5913070  ldr   r3,[r1,#0x70]       ; +0x70 flags
0AE2  E58C3024  str   r3,[r12,#0x24]
0AE6  E59F3020  ldr   r3,[pc,#0x20]       ; VFS
0AEA  E593387C  ldr   r3,[r3,#0x87c]      ; free head now
0AEE  E58C3028  str   r3,[r12,#0x28]
0AF2  E59FF000  ldr   pc,[pc,#0]          ; tail-branch
0AF6  E320F000  nop                       ; unreachable
0AFA             .word 0x4005B90C  tail
0AFE             .word 0x40E4EC88  &COUNTER
0B02             .word 0x40E4EC8C  &INDEX
0B06             .word 0x40E4EC90  &LAST
0B0A             .word 0x40E4EB00  OUT
0B0E             .word 0x40E4E8A0  VFS
0B12             .word 0x52454144  MAGIC
```

63 instructions + 7 literals = 70 words = `0x118` bytes. The literals are consumed by `ldr rX,[pc,#imm]` with the A32 `PC = instruction + 8` rule; the script recomputes every one and asserts the value at the computed address.

### 5.2 Clobber discipline

* Written registers: **`r2`, `r3`, `r12` only** (decoded and asserted). `r0`/`r1` are only read (including `str r0`/`str r1`, which store their values); `lr` is never written; `sp` is never touched; no `push`/`pop`/`ldm`/`stm`/`mrs`/`msr`.
* Flags are clobbered (AAPCS allows it).
* The tail `ldr pc,[pc,#0]` performs no link, so `lr = 0x4005C52C` reaches the installed hook exactly as FreeNode's `blx` left it, and the installed hook's `bx lr` returns to FreeNode.

### 5.3 Re-entrancy and cap behaviour

Every invocation reloads all pointers from the literal pool and re-reads the index; no register state is carried between invocations, and the simulator runs each invocation with a fresh register file. The only shared state is the output block itself, written by one core under the VFS lock (T-236 A7).

**Cap behaviour, stated explicitly.** Invocation `i` with `i < 8` increments the counter, writes LAST, increments INDEX and fills slot `i`. Invocation `i ≥ 8` still increments the counter and still writes LAST, but **writes no slot**: INDEX stays 8 and its value is therefore `min(n, 8)`, the number of valid slots. This is chosen over "stop both" because the counter is the primary proof class (F83/F84) and must keep counting, and over "keep incrementing the index" because an index beyond the region could compute a destination past the output block; the extra LAST store is bounded and inside the trailer.

### 5.4 The tail-branch and the `==1` immunity

`ldr pc,[pc,#0]` reads the literal at `0x40E4E9FC` = `0x4005B90C`, bit 0 = 0 → A32. The installed hook sees `(r0 = rec, r1 = node, lr = 0x4005C52C)` and returns 1 on its success paths, so the one caller that demands exactly 1 (`0x40064F3C`, T-234 T-3) is satisfied whenever the installed hook itself would have satisfied it. The payload cannot improve or worsen that caller's outcome; it adds no new failure mode on the return path.

### 5.5 No write outside the output block

Every store's destination is either `r12 + imm` with `imm ∈ [0, 0x28]` (`r12 = OUT + 44·idx`, `idx < 8`) or a literal address in the trailer (`&COUNTER`, `&INDEX`, `&LAST`). The script enumerates all 24 stores of one invocation and asserts every address is in `[OUT, OUT+0x1A0)`; the bases are only `r2` and `r12`.

---

## 6. D4 — The counter stays the primary marker

The counter sits in the trailer block (`OUT+0x188`), seeded `0x5A5A0000` by the host, and incremented on every invocation. It is the same evidence class as F83 (`+1` per free) and F84 (`+3` for three pushes), read back through the same `0x1027` Send arm that saw those values. The snapshot block is additional evidence, not a replacement: if the snapshots are unreadable but the counter moved, the outcome is INCONCLUSIVE, not PASS.

---

## 7. D5 — The round shape

### 7.1 The install plan (16-B blocks; `P1 = 0x10000 | offset`)

**Code — 18 blocks at `0x9FE + 16i`:**

```
0x09FE  E59F20F8 E5923000 E2833001 E5823000
0x0A0E  E59F20F0 E5821000 E59F20E4 E5923000
0x0A1E  E3530008 2A000032 E283C001 E582C000
0x0A2E  E083C183 E08CC083 E1A0C10C E59F30C8
0x0A3E  E083C00C E15C0003 1A000013 E59F30BC
0x0A4E  E593287C E58C2160 E5932880 E58C2164
0x0A5E  E5932884 E58C2168 E5932888 E58C216C
0x0A6E  E58C0170 E59022A0 E58C2174 E59022B0
0x0A7E  E58C2178 E590229C E58C217C E5902038
0x0A8E  E58C2180 E59F2078 E58C2184 E58C1000
0x0A9E  E5913000 E58C3004 E5913004 E58C3008
0x0AAE  E5913008 E58C300C E591300C E58C3010
0x0ABE  E5913020 E58C3014 E5913024 E58C3018
0x0ACE  E5913038 E58C301C E591306C E58C3020
0x0ADE  E5913070 E58C3024 E59F3020 E593387C
0x0AEE  E58C3028 E59FF000 E320F000 4005B90C
0x0AFE  40E4EC88 40E4EC8C 40E4EC90 40E4EB00
0x0B0E  40E4E8A0 52454144 00000000 00000000
```

**Output pre-state — 26 blocks at `0xBFE + 16i`:** blocks 0–23 are `00000000 × 4`; block 24 (`0xD7E`) is `00000000 00000000 5A5A0000 00000000` (descriptor word, magic, counter seed, index); block 25 (`0xD8E`) is `00000000 × 4`. This makes the pre-round state unambiguous: MAGIC = 0 and INDEX = 0 are the "the payload has not run" markers, and the counter seed is in place.

**Hook — 1 block at `0x122A`:** `4005B8E4 40E4E900 4005B72C 40E62C58` (dword 1 = the payload). **Restore — 1 block at `0x122A`:** `4005B8E4 4005B90C 4005B72C 40E62C58` (the family; the neighbours are always re-written from the pre-read).

Total: 46 write commands. Every block is fixed offset + fixed value, verified by read-back; a mismatch aborts before the next pop.

### 7.2 The order

```
P0  baseline: hook block == family; heads 0x121A; code stability double-read (0x9FE/0xB0E);
    COLDDATA tail 0x3F0; output block all-zero check
P1  write the 18 code blocks + the 26 output blocks; verify both by read-back
P2  pop 1 under 0x40002740 (the merged gadget)
      pre: heads; install the hook block; verify; freshness re-read
      OWNER card-OUT -> unmount -> FreeNode -> DCCSW+ICIALLU per free
      post: heads MUST move; COUNTER MUST still be the seed; MAGIC MUST still be 0;
            slots MUST still be zero; code unchanged
      restore the family + verify BEFORE the reseat  (abort otherwise)
      OWNER card-IN; re-read the 26 output blocks (must be unchanged)
P3  pop 2 under 0x40E4E900 (the payload)
      pre: heads; install the hook block; verify; freshness re-read
      OWNER card-OUT
      post: COUNTER, INDEX, LAST, MAGIC, the 26 output blocks, the free/in-use heads
      restore the family + verify BEFORE the reseat
      OWNER card-IN; re-read the 26 output blocks (must equal the post-pop capture)
P4  final: counter, hook block, heads, COLDDATA tail, camera health; apply §8
```

The pop-1 "heads must move" and "counter unchanged / magic 0" invariants are T-241's, extended with the output block: they prove the cache pop ran and the payload did not. The post-reseat re-read is new: any change in the output block after the mount is an ANOMALY (§8), because the census says nothing writes there.

### 7.3 The read-back list (all 16-B reads, op `0x1027`, `P1 = offset`)

| Phase | Offsets | Purpose |
|---|---|---|
| P0 baseline | `0x122A`; `0x121A`; `0x9FE`, `0xB0E` twice, separated; `0x3F0` | hook family; free/in-use heads, stride, capacity; code stability; COLDDATA tail (byte-14 health) |
| P1 verify | `0x9FE + 16i`, i = 0..17; `0xBFE + 16i`, i = 0..25 | code == the image; output pre-state == zeros except the seed |
| P2 / P3 post | `0xBFE + 16i`, i = 0..25; `0xD86`; `0x122A`; `0x121A`; `0x3F0` | output capture; COUNTER/INDEX/LAST/pad; hook; heads; tail |
| P4 final | `0xD86`; `0x122A`; `0x121A`; `0x3F0` | marker; hook restored; heads; tail; health |

**48 distinct offsets** (18 code + 26 output + `0x122A`, `0x121A`, `0x3F0`, `0xD86`); the script's plan has **53 read entries** (5 baseline + 18 + 26 + 4), the extra entries being the repeated stability read and the P2/P3 repeats. The state read at `0xD86` returns `[COUNTER, INDEX, LAST, pad]` in one 16-byte reply and is the quick marker check; the 26-block sweep is the authoritative capture.

### 7.4 Coherence of the read-back

The payload's stores are ordinary data stores by the boot core; the `0x1027` Send arm reads the same bytes with a CPU `memcpy` on the same core (T-236 §7.4: the ThreadX app runs on the boot core; CPU1 is given to Linux). A same-core load after store needs no maintenance and sees the store. This is not a new argument: F83/F84 already read back a payload-written counter through the same path. The rule the round must keep: **no cache maintenance may run between the payload pop and the read-back** (none does; the restore is a `0x1027` write). The code fetch is covered by the merged gadget exactly as in T-241, with the inherited 32 KB L1-D premise and its 64 KB residual.

---

## 8. D6 — The pre-declared outcomes (freeze before running)

Let `n` = the number of k=0 free-list pushes observed by the host's own walk (the `0x121A`/free-list delta), `SD[n]` = the snapshot set, `T` = the trailer.

* **PASS** — all of:
  1. `COUNTER = 0x5A5A0000 + n`, `n ≥ 1`;
  2. `INDEX = min(n, 8)`, `LAST = SD[min(n,8)-1].node`;
  3. `MAGIC = 0x52454144`;
  4. `T.rec == SD[i].rec` for every `i`;
  5. the host's post-pop free-list walk from the new head yields `SD[min(n,8)-1].node, …, SD[0].node` in that order, and `SD[0].node == T.U0` when U0 was freed first;
  6. for `i < min(n,8)-1`: `SD[i].next == SD[i+1].node`, and `SD[i].free_head == (i == 0 ? T.F0 : SD[i-1].node)`;
  7. `T.F0/T.U0` equal the host's pre-pop baseline heads (`0x121A` read at P0).
  The exfiltrated data self-corroborates: the snapshot's own two chain words reproduce the walk-pair without the host having to trust its own walk.
* **INCONCLUSIVE** — `COUNTER` moved (the payload ran) but any of 2–7 fails in a *structural* way: MAGIC still 0, slots all zero, trailer fields zero, or the free-head ring absent. The code executed; the data path (or the record/VFS read) did not produce a usable capture. Re-plan; do not retry blindly.
* **FAIL** — hang or crash at either pop. Power-cycle (the state is volatile); check the SD filesystem; check the COLDDATA tail and byte-14 at the next session. The hook block is restored before every reseat by construction, so a power cycle re-runs the initializer.
* **ANOMALY** — any inconsistency with the walk: `COUNTER ≠ seed + n`; the free-list walk does not contain the snapshot nodes; `SD[i].rec ≠ T.rec`; `INDEX ≠ min(n,8)`; `T.F0/T.U0` differ from the baseline; the output block changes after the reseat. Stop, capture the numbers, and do not run another pop.

Special cases, declared now:
* **n > cap:** the PASS checks 1–3 and 5–7 hold; check 4 is limited to the 8 slots; `SD[7].next` must equal the 9th freed node (visible in the host walk). `LAST` must be the n-th node.
* **n = 0:** `COUNTER = seed`, `INDEX = 0`, `MAGIC = 0`, the block untouched (except the seed) → the event did not reach `FreeResource` (gate/latch) or the hook was not reached → INCONCLUSIVE (same class as T-234/ T-241's no-free outcome).
* **Sparse run** (a skipped node between freed ones): `SD[i].next` points at the first survivor, not at `SD[i+1]`; `free_head` still closes the ring, and check 5 still holds. This is a PASS pattern, not an ANOMALY — but it must be *reported* as sparse, because it means the freed set is not a contiguous in-use run.

---

## 9. D7 — The image and the A-checklist

**Bytes (70 words, `0x118`):**

```
f8209fe5 003092e5 013083e2 003082e5 f0209fe5 001082e5 e4209fe5 003092e5
080053e3 3200002a 01c083e2 00c082e5 83c183e0 83c08ce0 0cc1a0e1 c8309fe5
0cc083e0 03005ce1 1300001a bc309fe5 7c2893e5 60218ce5 802893e5 64218ce5
842893e5 68218ce5 882893e5 6c218ce5 70018ce5 a02290e5 74218ce5 b02290e5
78218ce5 9c2290e5 7c218ce5 382090e5 80218ce5 78209fe5 84218ce5 00108ce5
003091e5 04308ce5 043091e5 08308ce5 083091e5 0c308ce5 0c3091e5 10308ce5
203091e5 14308ce5 243091e5 18308ce5 383091e5 1c308ce5 6c3091e5 20308ce5
703091e5 24308ce5 20309fe5 7c3893e5 28308ce5 00f09fe5 00f020e3 0cb90540
88ece440 8cece440 90ece440 00ebe440 a0e8e440 44414552
```

SHA-256 `66e37acf45f10e2806c3623204b3c139868c5b92e7ec78a61266553c655acc43`.

**Dual encoder:** the script's hand encoder and `clang -target armv7-none-eabi -c` produce byte-identical `.text` (the `.text` size is checked equal to `0x118`, so a silent padding/relocation difference fails). A previous draft of this check compared bytes while emitting the branch words as `.word`; the branch encodings were therefore never exercised. That is fixed: the clang source now emits real `bhs`/`bne` with section-relative targets, and the branch words in the image are `0x2A000032`/`0x1A000013` (base `0x0A000000`, cond in bits 31–28), verified against an independent two-instruction clang control.

**T-236 A-checklist applied to this payload:**

| Item | Result |
|---|---|
| A1 placement | `0x40E4E900` (offset `0x9FE`), A32-aligned, inside the gap, outside record and pool; census re-run over the exact extent including computed/chase/indirect/call classes; scoped residual §11. |
| A2 clobbers | `r2/r3/r12` only; `r0/r1/lr/sp` preserved; no stack; no status-register access. |
| A3 re-entrancy | all pointers reloaded per invocation; only the output block is shared; the VFS lock serialises invocations (T-236 A7). |
| A4 the `==1` caller | the tail-branch enters `0x4005B90C`; the return value is the installed hook's own. |
| A5 literal arithmetic | every `ldr` target recomputed from `PC+8`; every literal value asserted; the tail target `0x4005B90C` has bit 0 = 0. |
| A6 counter | seed and increment verified by simulation for n = 0…12. |
| A7 mutations | 4 mutations (cap, slot-address shift, lr clobber, tail bit) are each caught by the named check(s). |

---

## 10. What the script proves (and how)

Beyond the structural checks, the script contains a bounded interpreter for the payload's instruction subset and a model of `FreeResource`'s k=0 walk (read the in-use head, save `[node]`, call the hook only when `[node+0x6C] == rec`, then unlink and push). It runs five configurations (n = 0, 1, 3, a sparse 3, 12) and asserts:

* the counter is `seed + n` in every configuration, including n = 12 > cap;
* INDEX is `min(n, 8)`, LAST is the n-th node, MAGIC is present iff n ≥ 1;
* each slot equals the 11-word pre-push snapshot, including `[node+0]` (in-use next) and the free head;
* the free list after the walk is the snapshot nodes in reverse order, and each node's post-push `[node]` is the previous snapshot node (F0 for the first);
* for n = 0 the output block is untouched except the host-written seed.

`D6.1` reports all five configurations in one check; a mismatch names the configuration and the slot. This is what makes the PASS criterion of §8 checkable rather than aspirational.

---

## 11. Scoped negatives and blind spots

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | "No code reads or writes the output extent" | The T-216 census (constant addresses + bounded provenance dataflow) over the exact extent, plus an independent aligned-literal scan of the whole slice. Blind: pointer-argument writes, computed bases outside the recorded folds, Thumb-only code, the 61.5 % of bytes without index records, another boot stage/overlay. The live stability reads are the operational guard. |
| N2 | "The five computed entries are harmless" | Resolved from the raw words to `0x40E631FC + 8k` (record-table loads, above the window). The census's recorded base `0x40E4E9FC` is a dataflow artefact; a different fold in a different tool could resolve differently, which is why the words are pinned. |
| N3 | "The hook fires only for k=0 frees" | Slot `[VFS+0x8B0]` is initialised to 0 (T-234 §2.1); no other writer is known. If a k=1 hook existed, our payload would still not fire (we install only `0x40E4F130`). |
| N4 | "The snapshot's `[node+0]` is the in-use next" | Follows from the hook's position before `0x4005C548`; verified by words and by the simulation. If a future firmware moved the hook after the push, the meaning would change — the image is hash-pinned. |
| N5 | "The record fields hold the mount-time values at hook time" | The record teardown follows `FreeResource` (T-234 §2.6); the fields are written at mount. Runtime state, not proven by this task. |
| N6 | "The FS-type/descriptor words identify FAT vs exFAT" | The offsets and the writes are DIRECT; the *semantics* of the values are not established here. |
| N7 | "The payload's stores are visible to the host read-back" | Same-core store→load, proven for the counter by F83/F84; the 8 slots are the same class. The merged pop's DCCSW covers a 32 KB L1 D; a 64 KB configuration would under-cover set 164 (T-236 §7.5, T-241 §7.4) — the F83/F84 PASSes are the empirical counter-evidence. |
| N8 | "46 writes are safe" | Every write is a fixed offset + fixed value into the gap, verified; the count is higher than previous rounds (8), so the tool must abort on the first mismatch and must not interleave host file operations. |

---

## 12. What only a live round can confirm

1. That the merged recipe publishes a **280-byte** payload (five 64-byte D-lines and nine 32-byte I-lines at 32 KB) — F84 proved it for 32 bytes; the geometry covers the rest under the same premise.
2. The runtime FS state: which nodes are freed, whether the record's root/cwd/discriminator hold the expected values, whether n is 1, 3, or something else.
3. That the read path sees the payload's stores for the slot/trailer lines (proven class: the counter).
4. The meaning of the captured words — naming the objects is host-side FS work, not a property of the payload.
5. Whether the mount that follows the reseat leaves the output block untouched (predicted by the census; the post-reseat re-read tests it).

---

## 13. Reproduction

```sh
python3 -I scripts/disassembly/t245_readout_payload.py            # 66 checks, full report
python3 -I scripts/disassembly/t245_readout_payload.py --check    # failures + summary
python3 -I scripts/disassembly/t245_readout_payload.py --no-clang # if clang is unavailable
```

The script fails closed on the slice SHA-256/size and the index SHA-256; it runs the T-216 `WindowMap` itself, so the census numbers above are recomputed on every run. Determinism: two runs are byte-identical.

Byte-level re-derivation of the firmware pins (read-only, shared library):

```sh
python3 -I - <<'PY'
import sys, struct; sys.path.insert(0, 'scripts/analysis'); import xhalf
s = xhalf.load_slice('app')
for va in (0x4005C514, 0x4005C528, 0x4005C52C, 0x4005B940, 0x4005B950,
           0x4005C5A8, 0x4005C5B0, 0x4005D578, 0x4005D658, 0x40002740):
    print(hex(va), "%08X" % s.read_u32(s.va_to_off(va)))
PY
```

---

## 14. Single best next experiment

**Encode this image and plan into `tools/h12/sidc-payload.py` as a third round variant (menu 2b), after T-244's edit lands, then run the owner-gated two-pop round of §7.** It is the smallest experiment that converts the F83/F84 "host bytes execute" result into "host bytes return camera state": one install phase, one merged cache pop, one payload pop, and the read-back sweep of §7.3. The pre-declared outcomes already separate "the payload ran and the data is coherent" (PASS) from "the payload ran but the data path did not" (INCONCLUSIVE) and from "the payload or the mount failed" (FAIL/ANOMALY). Do not add a second host-write stage, a trigger op, or a concurrent file operation to the round; the placement stability, the `== 1` caller and the 46-write install are the operational hazards, and each has an explicit guard.
