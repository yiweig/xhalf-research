# T-234 — The +0x890 (FreeNode) consumer: contract, safe-target ranking and the round

**Task:** T-234 (`disassembly-analyst`, Linear XHF-404). Static, read-only, offline. No device, no firmware writes, no extraction, nothing executed, no Linear/Notion writes. **Status:** investigative, **pending independent validation**; the lead owns canonical grades. The round in §4 is a design, not an executed procedure; the owner approval gates stand.
**Script:** `python3 -I scripts/disassembly/t234_freenode_hook.py` → **561 PASS, 0 FAIL**, exit 0 (exit 1 = a self-check failed; exit 2 = slice/hash or library problem). Two runs are byte-identical; `--check` prints failures plus the result line. Script SHA-256 `80e817fbe7310cf4fe78239f8a8b2b35a78bfb98e217ec26097e7ba754befef7`.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified by `xhalf.load_slice("app")` and re-pinned on every run). `VA = 0x40000000 + file offset` (**PROVISIONAL**). The slice ends at `0x40E38400`; the VFS object `0x40E4E8A0`, the node pools and the 0x1027 window are **above** it — runtime state, never read as image bytes.
**Decoder:** `xhalf` A32 field decoders (branch targets recomputed from imm24/H) + Capstone 5.0.7 for the class-(c) scan. Every word quoted below is pinned in the script.
**Inputs:** T-233 @ `4ca838b` (the card-event chain, the unmount-only fingerprint, the +0x890 discovery), T-221 @ `b93a27d` (§4–§5: the pool, the entry-state method, the `(rec, node)` convention), T-230 @ `a157a6c` (the C4 ranking methodology and its honest negatives), T-216/T-217 (the window map), T-214/T-215 (the 0x1027 arms), T-226/T-227 (memory type / no cache maintenance on this path). The live slot family is the lead's all-reads value `4005b8e4 4005b90c 4005b72c 40e62c58`.
**Not used:** Linux rootfs / AbilityWiFi binaries, `research/calibration/`, the legacy repository, web, device, Linear/Notion writes.

Grades: **DIRECT** = raw words, a mechanically recomputed target, or a whole-slice pattern census. **DATA FLOW** = a value traced through registers/fields. **EXTERNAL-RULE** = an AAPCS/ARM rule not held in this repository. **RUNTIME** = decided by device state, not gradable PASS. **UNKNOWN** = not decidable from the held bytes.

---

## 1. Answers in brief

| Item | Answer | Grade |
|---|---|---|
| (a) The +0x890 call site | `FreeNode 0x4005C490` loads `r3 = [VFS + 32k + 0x890]` at `0x4005C514`, skips a null slot, and executes `blx r3` at **`0x4005C528`** with **`r0 = rec`**, **`r1 = node`** | **PASS**, DIRECT |
| (a) Entry state | `r4 = node`, `r5` = the pre-free validator's return, `r6 = k`, `r7 = sl = VFS`; the **VFS lock is held** (taken at `0x4005C4E4`, released at `0x4005C5CC`); `r2 = node` incidentally; `lr = 0x4005C52C` | **PASS**, DIRECT |
| (a) **The return contract** | `subs r5, r0, #0; bge` → **signed `r0 >= 0`**. Zero passes. The value is propagated as FreeNode's return (`r5`), and **one of the 16 direct callers requires exactly 1** (`0x40064F3C cmp r0,#1`). The installed hook returns 1. **This is the key difference from C4**, where zero took the error path | **PASS**, DIRECT |
| (a) The installed body | `0x4005B90C` clears `[node+0x24]` and conditionally flushes a `[node+0x20]` chain (via `0x40063BA0`), then **returns 1 immediately for the FS root**; for a non-root it unlinks the node from a parent/sibling tree list; the shared assertion path returns −1 | **PASS**, DIRECT; the flush's runtime precondition is **RUNTIME** |
| (b) Rank 1 | **`0x4006802C`** (`mov r0,#1; bx lr`, indexed 8-byte entry): returns 1, ignores both args, writes nothing, preserves `r4–r11`/`sp`. It satisfies the `>=0` test **and** the `==1` caller | **PASS**, DIRECT |
| (b) Rank 2 | `0x40059634` (`mov r0,#0; bx lr`): passes FreeNode's own `>=0` gate but makes FreeNode return 0, failing the `==1` caller. Strictly dominated by returning 1 | **PASS**, DIRECT |
| (b) Rank 3 / class (c) | `0x40063BA0` (the installed first stage) is the most faithful **root-case** substitute but can return −1 and can invoke a driver callback. A benign **readable-marker** class is **empty** in the indexed set | **INCONCLUSIVE for a unique marker**; fallback = the slot verify + accounting fingerprint |
| (c) The block | 16 bytes at off **`0x122A`** = `[0x4005B8E4, 0x4006802C, 0x4005B72C, 0x40E62C58]` (dword 1 is the only change; C4 and the neighbours are rewritten verbatim from the pre-read) | **PASS**, DIRECT (arithmetic) |
| (c) The fingerprint | One-free case: post free head **`= U0`** (the pre-event in-use head, i.e. the freed root `R`) and post **`[R] = F0`** (the pre-event free head); free count +1, in-use count −1 | **PASS** (mechanics); the one-free premise is **PROVISIONAL / RUNTIME** |

---

## 2. (a) The consumer's contract

### 2.1 The call site, in raw words

`FreeNode 0x4005C490` (index: `FUN_4005c490`, 328 B, ending at the literal pool `0x4005C5D8`). Signature from its callers: **`FreeNode(rec, k, node)`** — `r0 = rec`, `r1 = k` (the record slot index, 0 for the FS record), `r2 = node`. The body, annotated:

```
4005C490 E92D45F8  push {r3,r4,r5,r6,r7,r8,sl,lr}
4005C494 E2508000  subs r8,r0,#0            ; r8 = rec
4005C498 E1A06001  mov  r6,r1               ; r6 = k
4005C49C E1A04002  mov  r4,r2               ; r4 = node
4005C4A0 03E00FE6  mvneq r0,#0x398          ; rec==0 assert
4005C4B0 E3520000  cmp  r2,#0               ; node==0 assert
4005C4D0 E59F7108  ldr  r7,=0x40E4E8A0      ; VFS
4005C4D4 E59F3108  ldr  r3,=0x14994         ; lock function slot
4005C4DC E7973003  ldr  r3,[r7,r3]          ; [VFS+0x14994]
4005C4E0 E597000C  ldr  r0,[r7,#0xC]        ; lock object
4005C4E4 E12FFF33  blx  r3                  ; <<< LOCK
4005C4E8 E1A00008  mov  r0,r8
4005C4EC E1A01006  mov  r1,r6
4005C4F0 E1A02004  mov  r2,r4
4005C4F4 EBFFFEF0  bl   0x4005C0BC         ; membership validator (rec,k,node)
4005C4F8 E2505000  subs r5,r0,#0
4005C4FC E1A0A007  mov  sl,r7               ; sl = VFS
4005C50C BA00000B  blt  0x4005C540         ; validator < 0 -> error
4005C510 E0877286  add  r7,r7,r6,lsl #5     ; r7 = VFS + 32k
4005C514 E5973890  ldr  r3,[r7,#0x890]      ; <<< the +0x890 slot
4005C518 E3530000  cmp  r3,#0
4005C51C 0A000009  beq  0x4005C548         ; null slot -> skip the hook
4005C520 E1A00008  mov  r0,r8               ; arg0 = rec
4005C524 E1A01004  mov  r1,r4               ; arg1 = node
4005C528 E12FFF33  blx  r3                  ; <<< +0x890 CONSUMER
4005C52C E2505000  subs r5,r0,#0            ; <<< return tested
4005C530 AA000004  bge  0x4005C548         ; signed >= 0 -> continue
4005C534 E59F00B0  ldr  r0,=log-string      ; error path
4005C538 E59F1098  ldr  r1,=source-file
4005C53C E30025A8  movw r2,#0x5A8
4005C540 EBFF4255  bl   0x4002CE9C
4005C544 EA00001C  b    0x4005C5BC         ; unlock, return r5 (no unlink/push)
```

`k` selects the record slot: `VFS + 32k`; `k = 0` (the FS record) uses **`[VFS+0x890]`**; `k = 1` would use `[VFS+0x8B0]`, which the initializer writes to **0** (`0x4005BE88/BE8C`), so only the k=0 frees call a slot at all.

### 2.2 Entry state at `0x4005C52C`

| Register | Value at the `blx` | Why |
|---|---|---|
| `r0` | **`rec`** (the FS record pointer, `r8`) | `0x4005C520` |
| `r1` | **`node`** (the freed node, `r4`) | `0x4005C524` |
| `r2` | `node` (incidental) | preserved by the validator; **not** part of the contract |
| `r3` | the slot value (the target) | `0x4005C514` |
| `r4` | `node` | FreeNode callee-saved |
| `r5` | the validator's return (1) | overwritten by the hook's `r0` at `0x4005C52C` |
| `r6` | `k` | callee-saved |
| `r7`, `sl` | `VFS + 32k` / `VFS` | callee-saved |
| `r8` | `rec` | callee-saved |
| `lr` | **`0x4005C52C`** | the `blx` |
| `sp` | FreeNode's frame (8 saved registers, 32 B) | entry push |

**Callee-saved obligations (AAPCS, EXTERNAL-RULE):** the target must preserve `r4–r11` and keep `sp` 8-byte aligned; `r0–r3`, `r12` and `lr` are free. FreeNode uses `r4` (node), `r6` (k), `sl`/`r7`/`r8` (VFS/rec) after the call. **The VFS lock is held across the call**: a target that re-enters `AllocNode`/`FreeNode` (or the same lock) risks deadlock; a target that only returns a constant cannot.

### 2.3 What the installed `0x4005B90C` does

Index: `FUN_4005b90c`, 232 B (body ends at `0x4005B9F4`, literal pool). Annotated:

```
4005B90C push {r3,r4,r5,lr}
4005B910 subs r5,r0,#0 ; mov r4,r1        ; rec, node
4005B918/2C  null asserts -> 0x4005B9D8   ; rec==0 or node==0 -> -1
4005B93C bl 0x40063BA0                   ; (rec, node): clears [node+0x24];
                                          ;  if [node+0x20]!=0, flushes it via
                                          ;  [[rec+0x3C]+0xC]; return IGNORED
4005B940 ldr r3,[r5,#0x2A0]              ; the FS root node
4005B944 ldr r2,[r4,#0x0C]               ; parent pointer
4005B948 cmp r4,r3
4005B94C beq 0x4005B9EC                  ; ROOT -> return 1
4005B950 ldrb r3,[r4,#0x71] ; cmp #1
4005B958 bne 0x4005B998                  ; not a directory flag -> sibling only
4005B95C..B980  parent checks -> 0x4005B9D8   ; parent null/self/no child -> -1
4005B984 ldr r3,[r4,#0x6C]               ; node->rec
4005B988 ldr r1,[r3,#0x2B0] ; cmp r1,r4
4005B990/94  streq [rec+0x2B0] = [rec+0x2A0]  ; current-dir fix-up
4005B998 ldr r3,[r2,#8] ; cmp r3,r4
4005B9A0/04  streq [parent+8] = [node+4]      ; first-child unlink
4005B9AC..B9C8  sibling-chain walk -> 0x4005B9E4
4005B9E4 ldr r2,[r4,#4] ; str r2,[r3,#4]      ; sibling unlink
4005B9EC mov r0,#1 ; pop {r3,r4,r5,pc}        ; SUCCESS = 1
4005B9DC mvn r0,#0 ; pop ...                  ; shared failure = -1
```

**Two cases, and the measured event is the first one.**

| Node class | Installed side effect | Return |
|---|---|---|
| **FS root** (`node == [rec+0x2A0]`) | only `0x40063BA0(rec,node)`: `[node+0x24] = 0`; if `[node+0x20] != 0`, a driver callback loop via `[[rec+0x3C]+0xC]` until `[node+0x20] == 0` | **1** |
| **Non-root** | the same first stage, then unlink from the parent/sibling tree (`parent = [node+0xC]`, sibling via `[node+4]`, first child at `[parent+8]`) | **1** |
| Any assertion path | shared log at `0x4005B9D8` | **−1** |

T-233 §3/§4D establish that a session that only did 0x1027 reads frees the **root alone**; for that node the installed hook's entire delta is `[node+0x24] = 0` plus the **conditional** `[node+0x20]` flush. A fresh root has `[node+0x24] = [node+0x20] = 0` (the C4 worker memsets `0x9D` bytes at allocation, T-230 §3), so in the ordinary case the installed root path has **no durable effect at all** before returning 1.

### 2.4 The return value: what the caller does with it

**FreeNode:** `subs r5,r0,#0` (`0x4005C52C`) then **`bge 0x4005C548`** (`0x4005C530`). The test is **signed `r0 >= 0`**, not `r0 != 0`. `r5` is not written again until the epilogue (`0x4005C5D0 mov r0,r5`), so **FreeNode returns the hook's own `r0`**. When the slot is null, the validator's return (1) is propagated instead. A **negative** return skips the unlink and the push and returns the negative value.

**The 16 direct `FreeNode` callers** (recomputed BL census; the class is derived from the words at `site+4..+12`):

| Caller | Test after the call | Class |
|---|---|---|
| `0x40033520`, `0x40033C1C`, `0x40033D04`, `0x40033D48`, `0x40034A44`, `0x400354D4`, `0x400354EC`, `0x40035838`, `0x4005C690` | `cmp r0,#0` + `bge`/`blt`/`movge` | **`>= 0`** |
| **`0x40064F38`** | **`cmp r0,#1; beq 0x40064F5C`**; otherwise log + `r5 = -1` | **`== 1`** |
| `0x40031E8C`, `0x40032DD4`, `0x4003567C`, `0x4005D27C`, `0x4005D2B0`, `0x4007CB38` | return overwritten/unused (error cleanup or next-loop) | **ignored** |

**Consequence.** A substitute must return a value that satisfies **both** the `>= 0` sites and the single `== 1` site; the only value that does so unconditionally is **1**. This is exactly what the installed hook returns on every success path. The C4 analogy inverts twice: at C4, **zero** took the error path; here **zero passes FreeNode** but **fails the one `== 1` caller**, and a **negative** return is the only value FreeNode itself rejects.

### 2.5 What FreeNode does after the hook returns (the real risk)

On `r0 >= 0` (`0x4005C548`–`0x4005C5B4`):

1. `r3 = [VFS + 32k + 0x880]` — the pool's in-use head; a null head is an assert failure (`0x4005C558`).
2. Unlink the node: if `node == head`, `head = [node]`; else walk `[prev]` until `prev->next == node` and store `[node]` there (`0x4005C570`–`0x4005C59C`).
3. Push: `[node] = free_head; free_head = node` (`0x4005C5A0`–`0x4005C5B0`).
4. Unlock (`0x4005C5BC`–`0x4005C5CC`), `mov r0,r5`, return.

**The node body is otherwise untouched** — FreeNode does not zero it. So after the event the freed root `R` retains its fields, with exactly one new word: `[R] = F0` (the pre-event free head). That is a second, independent post-read observable (§4.3).

On `r0 < 0`: the log at `0x4005C540`, then `b 0x4005C5BC` — unlock and return the negative value; **the node stays on the in-use list and is not pushed**. The caller sees the negative value.

### 2.6 What the callers do with FreeNode's return

**`FreeResource 0x4005D1C0`** (the card-OUT consumer) frees nodes in two walks: the record-1 list (`[VFS+0x8A0]`) with `FreeNode(rec,1,node)` (`0x4005D27C`) and the record-0 list (`[VFS+0x880]`) with `FreeNode(rec,0,node)` (`0x4005D2B0`). **Immediately after each call the return is ignored** (`0x4005D280/D2B4: mov r2,r6` — the saved next pointer). It then decrements the record refcount, runs the record's teardown callback, clears the node-table slot (`0x4005D38C`) and returns. So on the card-OUT path a negative hook return **aborts that one node's free but does not stop FreeResource** — the record is freed and its table slot cleared, leaving the node on the in-use list with a back-pointer to a freed record. That is the hazard that makes a negative-return target unsuitable for the first round.

The other `>= 0` callers are ordinary file/tree operations; `0x40064F38` is inside `FUN_40064804` (1992 B), a delete/unlink loop, and is the only site that demands exactly 1.

**The unmount order.** `FsUnMountFileSystem_S 0x40032E68` (FAT) and `0x4007CBDC` (exFAT, called from descriptor `+0x68` = `0x4005F740` → `0x4007CBDC`) both run the FS-specific pre-teardown `0x40062A4C` **before** `FreeResource` (`0x40032ED8` / `0x4007CC5C`). The pre-teardown walks the in-use list and calls `0x40062950` for nodes with `[node+0x71] == 0` and `[node+0x6C] == rec`; it does **not** call `FreeNode`. The node frees happen in `FreeResource`. So the +0x890 hook fires **inside** `FreeResource`, after the record's pre-teardown, with the tree (if any) still linked.

### 2.7 Constraints summary

| Constraint | Requirement | Source |
|---|---|---|
| Return | signed `>= 0`; **1** to satisfy `0x40064F3C` | `0x4005C52C–530`, `0x40064F3C` |
| Frame | preserve `r4–r11`, `sp` 8-aligned | AAPCS; FreeNode's uses of `r4/r6/r7/r8/sl` |
| Lock | the VFS lock is **held**; no re-entry into the VFS allocator | `0x4005C4E4`, `0x4005C5CC` |
| Args | `r0 = rec` and `r1 = node` are **pointers**; an argument-using target writes camera state | `0x4005C520/524` |
| Mode | ARM (the slot is `blx`-ed without a mode bit) | `0x4005C528`; T-221 §3 |
| Timing | fires on **every** `FreeNode` for k=0 during the window, not only on the card event | `0x4005C510–528` |

---

## 3. (b) The safe-target ranking

### 3.1 Method (T-230's, adapted)

The C4 ranking asked "does the target's return drive a designed downstream path with a readable discriminator?". Here the hook sits on the **unmount** side and its return does not branch the FS teardown; the discriminator is the **pool accounting** (§4.3), and the ranking question becomes: *which existing function satisfies the return/frame/lock contract with the smallest uncontrolled side effect, and what does its call do to FreeNode's continuation?* Candidates are ranked by (i) return contract fit, (ii) side effects on `(rec, node)`, (iii) the effect of skipping the installed body.

### 3.2 Rank 1 — `0x4006802C` (`mov r0,#1; bx lr`)

```
4006802C E3A00001  mov r0,#1
40068030 E12FFF1E  bx  lr
```

Indexed 8-byte entry (`FUN_4006802c`), argument-ignoring, writes nothing, touches no lock, preserves every callee-saved register. It returns **1**, satisfying all 16 callers. The delta versus installed is exactly §2.3's root-case delta: `[node+0x24] = 0` (already 0 on a fresh root) and the conditional `[node+0x20]` flush (not reached if `[node+0x20] == 0`). FreeNode's unlink/push then run identically. `0x4007C804` is byte-identical and equivalent; either is fine.

**Honest negatives.** (i) If the event frees a **non-root** node, the installed hook would unlink it from the FS tree and the stub does not; the record and tree are torn down together immediately after, and the node is later memset by C4 on reuse, so the dangling link is not read by the card path — but this is argued, not measured (`UNKNOWN`). (ii) If `[node+0x20] != 0`, the installed hook would flush a pending buffer; the stub abandons it. On a read-only session no such buffer is expected (`RUNTIME`). (iii) The stub gives no unique "it ran" signature (§3.6).

**Risk: LOW.**

### 3.3 Rank 2 — `0x40059634` (`mov r0,#0; bx lr`)

Passes FreeNode's own gate (0 is `>= 0`) and keeps the unlink/push. But FreeNode then returns 0, and **`0x40064F3C` treats 0 as failure** (`cmp r0,#1`). If that delete path runs during the window, it logs and sets its own error. Strictly dominated by Rank 1; no compensating advantage. **Risk: LOW–MEDIUM** (the failure needs a concurrent delete/unlink to matter).

### 3.4 Rank 3 — `0x40063BA0` (the installed first stage)

For the **root** case this reproduces the installed body exactly: `[node+0x24] = 0`, the conditional flush, return 1. But it is not a bare stub: (i) it can invoke a driver callback through `[[rec+0x3C]+0xC]` — a real, argument-dependent side effect; (ii) it returns **−1** if `[node+0x20] != 0` while `[[rec+0x3C]+0xC] == 0`, which FreeNode would treat as a **failed free** (the installed hook ignores that return). For a non-root it does not unlink the tree. **Risk: MEDIUM.**

### 3.5 Rejected — the C4 worker `0x4005B8E4`

`mov r0,r1; memset(node,0,0x9D); [node+0x70]=1; mov r0,node; bx lr`. Two disqualifiers: it returns the **node pointer**, which is never 1, so `0x40064F3C` fails; and the `memset` destroys `[node+4]`/`[node+0xC]` **before** FreeNode's tree unlink and `[node]` before the push, so the installed continuation operates on zeroed links. **Risk: HIGH.** (It is the right worker for C4 and the wrong one here.)

### 3.6 Class (c) — benign readable marker: **empty**

A marker target would need to return 1 (to be safe) **and** write a readable constant through `r1` (the node, a pool address), without writing through `r0` (the record). Scoped scan of every indexed entry of 8–200 B with no call: last `r0` write `mov r0,#1`, a store with base `r1`, and no store with base `r0` → **0 candidates**. Allowing calls (8–400 B) → **0**. Allowing a `mov r0,#0` return → **0**.

Blind spots: the index covers 38.5% of slice bytes; unindexed functions, Thumb, return patterns other than "last `r0` write before `bx lr`/`pop {…,pc}`", and fixed-address (literal) stores were not searched (a fixed-address store is not benign: it would write camera state). **Class (c) is INCONCLUSIVE as a redirect class; the fallback evidence class is the VFS pool state** (§4). The optional negative-return probe in §4.6 is the only way to observe the return path itself.

### 3.7 The node state after the event

In the measured one-free case the freed node is the **root** `R` (`R == [rec+0x2A0]`, so the installed hook takes its early return), with `[R+0x6C] == rec` and `[R+0x71] == 1`. FreeNode leaves the body intact except `[R] = F0`. The installed hook (if pre-round `[R+0x24] != 0`) would additionally zero `[R+0x24]`; the stub leaves it. That is the only possible **conditional** discriminator between installed and stub execution (§4.3), and it is unavailable when the pre-read is 0 — which the allocation memset makes likely.

### 3.8 Risk table

| Target | Return fit | Side effects | Continuation | Risk |
|---|---|---|---|---|
| `0x4006802C` | 1 → all pass | none | unlink/push identical; tree unlink skipped for non-roots | **LOW** |
| `0x4007C804` | 1 → all pass | none | same as above | **LOW** |
| `0x40059634` | 0 → fails `==1` | none | unlink/push identical; FreeNode returns 0 | **LOW–MEDIUM** |
| `0x40063BA0` | 1 normally, −1 possible | clears `[node+0x24]`, may call a driver callback | on −1 the free aborts | **MEDIUM** |
| `0x4005B8E4` | node pointer → fails `==1` | memsets the node, sets `+0x70` | destroys the links the continuation uses | **HIGH** |
| `0x40012A10` (`mvn r0,#0`) | −1 → FreeNode's error path | none | **aborts the free**; node stays in-use; record later freed | **MEDIUM** (probe only) |

---

## 4. (c) The round design

### 4.1 The 16-byte block

The 0x1027 Write copies **16 bytes** (`len 0x10`, `0x405CAD50`; `memcpy 0x40008B8C` at `0x405CAD54`) from the payload buffer `0x413E3310` to `0x40E4DF02 + off` (`0x405CAD4C`, literals `0x405CADA4`/`0x405CAE84`). At `off = 0x122A` the block is:

| Window off | VA | Field | Pre-read value | Written value |
|---|---|---|---|---|
| `0x122A` | `0x40E4F12C` | `+0x88C` C4 | `0x4005B8E4` | **`0x4005B8E4`** (unchanged) |
| `0x122E` | `0x40E4F130` | **`+0x890`** FreeNode consumer | `0x4005B90C` | **`0x4006802C`** (target) |
| `0x1232` | `0x40E4F134` | `+0x894` finder | `0x4005B72C` | **`0x4005B72C`** (unchanged) |
| `0x1236` | `0x40E4F138` | `+0x898` record-1 pool base | `0x40E62C58` | **`0x40E62C58`** (unchanged) |

**Write params:** `[0x0001122A, 0x4005B8E4, 0x4006802C, 0x4005B72C, 0x40E62C58]`.
**Restore params:** `[0x0001122A, 0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]`.
Words 0, 2, 3 are taken **from the pre-read**, never hardcoded; abort if the pre-read family is not the expected one. The write is a read-modify-write: `+0x890` is a live neighbour of C4 in the same 16-byte grain (T-221 §4).

### 4.2 Sequence

The 0x1027 Send returns `0x2001` + 5 params `[0, w0, w1, w2, w3]` (the status word then the 16 bytes; `0x405CAD04`–`0x405CAD2C`). The Write returns `0x2001` + 0 params (`0x405CAD64/68`). All reads/writes below are 0x1027 memcpys; the handler does not run `FreeNode`.

1. `0x1002` OpenSession(1).
2. **Baseline block** — Send at `0x121A`: `[0, F0, U0, 0x2A0, 0x78]` (`F0` = free head, `U0` = in-use head).
3. **Baseline slot** — Send at `0x122A`: `[0, 0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]`. **Guard:** abort if not this family, or if `U0 == F0` (the head identity would be ambiguous).
4. *(Optional)* walks from `F0` and `U0` (`off ∈ [0x1256, 0xFFF0]`, cap 200) for the counts; a Send at `U0` covers `[U0]..[U0+0xC]`, and a Send at `U0+0x20` covers the `+0x20`/`+0x24` conditional-corroboration words.
5. **Write** at `0x122A`: `[0x0001122A, 0x4005B8E4, 0x4006802C, 0x4005B72C, 0x40E62C58]` → `0x2001`, 0 params.
6. **Verify** — Send at `0x122A`: `[0, 0x4005B8E4, 0x4006802C, 0x4005B72C, 0x40E62C58]`.
7. **Freshness** — repeat step 6 immediately before telling the owner to pop. (The scoped census finds exactly one store to `[VFS+0x890]`, the one-shot initializer at `0x4005BE48`, and one load, FreeNode's `0x4005C514`; the freshness read is nevertheless the guard against any unmodelled writer.)
8. **Owner pops the card** — the demonstrated card-OUT event: handler `0x404D665C` → `DisMountStoreMemory(1)` → `0x10002` → `vfsUnmount(2)` → FAT/exFAT unmount → `FreeResource` → `FreeNode(rec,0,R)` → **`blx 0x4006802C`**.
9. **Post block** — Send at `0x121A`: `[0, U0, [U0], 0x2A0, 0x78]` (one-free case).
10. **Post node** — Send at `R = U0`: `[0, F0, …]` — `[R]` must equal `F0`.
11. **Post slot** — Send at `0x122A`: unchanged target family.
12. **Restore** — Write at `0x122A`: `[0x0001122A, 0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]` → `0x2001`.
13. **Verify restore** — Send at `0x122A`: the original family. **Done BEFORE the card is reseated**, so the card-IN mount's `AllocNode`/C4 and any other `FreeNode` run with installed values.
14. **Owner reseats the card** (the card-IN half, with installed values).

### 4.3 Predicted transcript (every reply)

Use the T-233 runbook baseline as the concrete example (pre-event free head node 63 `0x40E596B8`, post-event free head node 45 `0x40E56778`). Under the one-free/root-at-head premise that implies `F0 = 0x40E596B8` (T-233's `H0`) and `U0 = 0x40E56778`; the actual values are read, never assumed.

| # | Command | Predicted reply |
|---|---|---|
| 1 | `0x1002` OpenSession(1) | `0x2001`, 0 params |
| 2 | `0x1027` Send off `0x121A` | `0x2001`, `[0x00000000, F0, U0, 0x000002A0, 0x00000078]` |
| 3 | `0x1027` Send off `0x122A` | `0x2001`, `[0, 0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]` |
| 4 | `0x1027` Send at `U0` (optional) | `0x2001`, `[0, [U0], [U0+4], [U0+8], [U0+0xC]]` |
| 5 | `0x1027` Write off `0x122A` | `0x2001`, 0 params |
| 6 | `0x1027` Send off `0x122A` | `0x2001`, `[0, 0x4005B8E4, 0x4006802C, 0x4005B72C, 0x40E62C58]` |
| 7 | `0x1027` Send off `0x122A` (fresh) | same as 6 |
| 8 | *(owner pops the card; LED flash ≈2 s)* | — |
| 9 | `0x1027` Send off `0x121A` | `0x2001`, `[0, U0, [U0], 0x2A0, 0x78]` — **free head == the pre-event in-use head, ≠ F0** (T-233's `head == R ≠ H0`; `H0` = `F0`) |
| 10 | `0x1027` Send at `U0` | `0x2001`, `[0, F0, …]` — the pushed node's next word is the old free head |
| 11 | `0x1027` Send off `0x122A` | unchanged target family |
| 12 | `0x1027` Write off `0x122A` (restore) | `0x2001`, 0 params |
| 13 | `0x1027` Send off `0x122A` | `0x2001`, `[0, 0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]` |
| 14 | *(owner reseats the card)* | card-IN runs with installed values |

If the walks are taken, the counts are window-bounded and are **corroboration only**; the head identities (steps 9–10) are the primary observable. `R` is the first node the `FreeResource` walk frees; the one-free measured case has `R = U0` (the freed root was the in-use head), and the pre-declared check is `post free head == R` with `R` read from the post event, cross-checked against the pre-walk (a post free head that is not a pre-walk node is CONFOUNDED).

**Conditional corroboration (optional, declare before running).** If the baseline Send at `U0+0x20` shows a non-zero word, then after the event read `R+0x20`/`R+0x24`: `[R+0x24] == 0` and/or `[R+0x20]` walked to 0 means the **installed** first stage ran; unchanged means the **stub** ran. If the pre-read is 0 (the likely case), this observation cannot discriminate and must be reported as such — it is not a substitute for the slot verify.

### 4.4 Verdict rules (freeze before running)

| Post state | Reading |
|---|---|
| step 6/7 show the target; step 9 free head **`== U0`**; step 10 `[R] == F0`; free +1 / in-use −1 | **PASS (one-free):** the +0x890 slot was read, the host target was `blx`-ed, its return was accepted (`>= 0`), and FreeNode completed the unlink/push. |
| step 6/7 show the target; step 9 free head is a **different pool node** in the pre-event in-use walk, free +n / in-use −n | the event freed **n ≥ 1** nodes and the first freed node was **not** the in-use head (or n > 1); the head is the **last** pushed node, and the in-use head is `U0` if the head did not match, else advanced. The redirect was still consumed if `n ≥ 1`; report `n`, the walk and the first/last freed nodes. |
| step 6/7 show the target; **no change** at step 9 (head still `F0`, counts unchanged) | the event did **not** reach `FreeResource` (gate/latch/uwMode), or the target returned negative (which would leave a log line and the node in-use). **INCONCLUSIVE** without the camera log; a second identical pop discriminates a transient. |
| step 6/7 do **not** show the target | the write did not take; **do not pop**; re-write and re-read, or abort. |
| step 9/10 disagree with each other | **CONFOUNDED**; report and restore. |

**Restore-first rule:** the restore (steps 12–13) happens after the post reads and **before** the reseat, unconditionally. If the USB session is lost on the card-out, the slot remains the pure stub until a power cycle re-runs the initializer; that is benign (§3.8) but must be reported, not silently retried.

### 4.5 What the round does and does not prove

* **Proves:** a host-chosen, non-installed code address in `[VFS+0x890]` is consumed by the `blx` at `0x4005C528`, its return is accepted by FreeNode, and the unmount's pool accounting is unchanged from the installed case (a compatibility result for the +0x890 consumer).
* **Does not prove** a unique target side effect: the Rank-1 stub is silent, so the fingerprint is the **same** as the installed hook's. Invocation is established by (i) the verified non-null slot immediately before the pop, (ii) the single load site `0x4005C514` and the unconditional `blx` for a non-null slot, and (iii) the accounting, which would **not** show the push if FreeNode had taken the negative branch. That chain is DIRECT except the freshness interval, which is RUNTIME.
* **Does not prove** anything about the card-IN mount or C4 (the block leaves C4 installed; the card-IN half is not part of this round).
* **Does not prove** the non-root tree unlink is unnecessary — only that the demonstrated one-free event does not use it.

### 4.6 Optional second probe (only if a return-path signature is required)

A target that returns **−1** (`0x40012A10 mvn r0,#0; bx lr`, indexed 8 B) would produce the **abort fingerprint**: post free head stays `F0`, counts unchanged, `R` still on the in-use list, and FreeNode returns −1 to `FreeResource` (which ignores it). That is the only way to observe the return test itself, but it leaves a node whose `[node+0x6C]` points to a freed record — a dangling in-use entry of bounded but unproven consequence. **Not recommended for the first round**; if used, it should be a separate, approved probe after the Rank-1 round, with the restore-first and power-cycle fallback rules.

---

## 5. Claims

| ID | Claim | Proposed grade |
|---|---|---|
| T234-1 | `FreeNode` calls `[VFS+32k+0x890]` at `0x4005C528` with `(r0=rec, r1=node)`, under the VFS lock, `lr=0x4005C52C`; record 0's slot is `[0x40E4F130]` | **PASS**, DIRECT |
| T234-2 | The return is tested as **signed `r0 >= 0`** (`subs r5,r0,#0; bge`), not as zero/non-zero; `r5` is FreeNode's return value | **PASS**, DIRECT |
| T234-3 | One of the 16 direct FreeNode callers (`0x40064F3C`) requires **exactly 1**; the others accept `>= 0` or ignore the return | **PASS**, DIRECT (census) |
| T234-4 | The installed `0x4005B90C` returns 1 on the root and non-root success paths and −1 on the shared assertion path; for the root its only unconditional write is `[node+0x24] = 0` | **PASS**, DIRECT |
| T234-5 | On `r0 >= 0` FreeNode unlinks the node from the pool in-use list, pushes it onto the free head (`[node] = F0`, head = node) and returns the hook's value; on `r0 < 0` it skips both and returns negative | **PASS**, DIRECT |
| T234-6 | `FreeResource` ignores FreeNode's return after both walks and continues to free the record and clear its table slot | **PASS**, DIRECT |
| T234-7 | `0x4006802C` is an indexed 8-byte `mov r0,#1; bx lr`, argument-ignoring and side-effect-free; it satisfies every FreeNode caller's test | **PASS**, DIRECT |
| T234-8 | `0x40059634` returns 0, which passes FreeNode but fails the `==1` caller; it is strictly dominated by returning 1 | **PASS**, DIRECT |
| T234-9 | The C4 worker `0x4005B8E4` is **not** a valid +0x890 substitute: it returns a pointer (never 1) and memsets the links FreeNode needs | **PASS**, DIRECT |
| T234-10 | No indexed function of 8–200 B returns 1 and writes a readable constant through `r1`; the marker class is empty under the stated scope | **PASS** (scoped scan); class **INCONCLUSIVE** as a redirect |
| T234-11 | The scoped literal census finds one store (`0x4005BE48`, the initializer) and one load (`0x4005C514`, FreeNode) of `[VFS+0x890]` | **PASS**, DIRECT (heuristic blind spots in §6) |
| T234-12 | The write block at `0x122A` is `[0x4005B8E4, target, 0x4005B72C, 0x40E62C58]`; the 0x1027 Write is 16 bytes and replies `0x2001`/0 params | **PASS**, DIRECT |
| T234-13 | The one-free post fingerprint is free head `= U0` and `[R] = F0`, free +1 / in-use −1 | **PASS** (mechanics); the one-free premise is **PROVISIONAL** (measured 2026-11-30; RUNTIME next time) |
| T234-14 | The recommended round proves target consumption and return acceptance, not a unique target side effect | **PASS** (scope statement) |
| T234-15 | The `[node+0x20]` flush precondition is non-zero in the measured session | **UNKNOWN** (RUNTIME) |

---

## 6. Scoped negatives and blind spots

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | "The +0x890 slot is installed once and never rewritten" | The scoped census resolves bases through a VFS literal within 0xA0 B; a base built by an `add` chain (none with `#0x890` exists), a longer window, or a computed pointer would be missed. The freshness read is the operational guard. |
| N2 | "The event frees the root alone" | Measured on 2026-11-30 for a session that only did 0x1027 reads (T-233 §4D). A session that touched directories can free non-root nodes, changing the head identity and exercising the skipped tree unlink. |
| N3 | "A returning-1 stub is sufficient for the continuation" | Argued from FreeNode's words and FreeResource's ignored return; the *effect* of skipping the non-root tree unlink is not measured (the record and tree are torn down together, but no dynamic trace proves no dangling read). |
| N4 | "The class-(c) marker class is empty" | Indexed entries 8–200 B, no calls, last `r0` write `mov r0,#1`, store with base `r1`; unindexed code (61.5% of bytes), Thumb, calling targets and fixed-address stores are not covered. |
| N5 | The 16-caller census | Direct `BL` edges only; a computed `blx` target into FreeNode would be missed. All 16 were re-decoded and their return tests read. |
| N6 | The installed hook's root case | `[rec+0x2A0] == node` is assumed at hook time; the measured successful free is consistent with it, but the pointer's runtime value is not read in this task. |
| N7 | The flush semantics | `[node+0x20]`/`[node+0x24]` are a pending-buffer chain; what buffers exist on the root of a read-only mount is **UNKNOWN**. |

---

## 7. Reproduction

```
python3 -I scripts/disassembly/t234_freenode_hook.py           # full report, 561 checks
python3 -I scripts/disassembly/t234_freenode_hook.py --check   # failures + count
```

Self-check classes: slice hash/size re-pin; 440 pinned instruction/literal words across `FreeNode`, its validator, the installed hook, `0x40063BA0`, the target stubs, the FAT and exFAT unmount/pre-teardown, `FreeResource`, the 0x1027 Send/Write arms and the VFS initializer; all 38 quoted branch targets recomputed from `va+8`; the hook load/store/`blx`/`subs`/`bge` words; the VFS/lock/unlock literals; the 16-site FreeNode BL census with each site's return test classified from the words after the call and the `==1` site's `beq` pinned; the initializer's `+0x890` literal and store; the scoped `+0x890` store/load census; the target stubs' exact words and index entries (`0x4006802C`/`0x4007C804`/`0x40012A10` indexed 8 B; `0x40059634` not indexed); the class-(c) scan; the window offset arithmetic (`0x121A`, `0x121E`, `0x122A`, `0x122E`, `0x1232`, `0x1236`, end-exclusive `0x40E5DF11`); and the 0x1027 length/offset/payload/reply words and literals.

**Pre-handoff check:** (1) every word and range re-decoded by the script; the window end was corrected from T-216's `0x40E5DF12` to the exclusive `0x40E5DF11` (T-221 §4's one-byte correction) before handoff; (2) the call-site CFG is followed through the actual `ldr/cmp/beq/blx/subs/bge` words and each branch is recomputed; (3) the source→destination flow of the round write is explicit (payload buffer → `0x40E4DF02+off`, 16 B) and the runtime pointer slots are distinguished from image initialisers; (4) the strongest alternative reading is stated — a silent returning-1 stub is indistinguishable from the installed hook by accounting alone, which is why the scope is "consumption + acceptance", not "unique side effect"; (5) the PASS/INCONCLUSIVE labels match the demonstrated evidence, and no device work is authorised by this report.

---

## 8. Single best next experiment

**Run §4 with the Rank-1 target `0x4006802C`.** It is the smallest round that (i) exercises the +0x890 consumer the 2026-11-30 event **demonstrably** reached (the unmount half), rather than a consumer that requires a successful mount; (ii) satisfies the consumer's actual return contract (`>= 0` **and** the single `== 1` caller); (iii) has a pre-declared, two-word identity observable (`free head == U0`, `[U0] == F0`) that would **not** appear if FreeNode took its negative branch; and (iv) restores with one 16-byte write **before** the reseat, so the card-IN half never runs under host values. If the lead needs a return-path signature before trusting the redirect, the separate `0x40012A10` probe (§4.6) is the only option, and its dangling-node cost should be weighed first.
