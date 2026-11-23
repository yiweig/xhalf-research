# T-192 — `blx reg` edge resolution: the three residual control-flow edges

**Task:** T-192 (Linear `XHF-345`). **Agent:** `disassembly-analyst`. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear `XHF-13`); offline,
read-only static analysis. No device, no hardware, no network, no emulation, no writes under
`firmware/`. **The UPD slice was not opened.** No T-191 / T-193 file was read or touched.
Nothing here is promoted — the lead owns canonical grades.

**Question (one, falsifiable).** T-190 (`be6b571`) closed the one-hop callee closure but left
three `blx reg` control-flow edges unresolved:

| site | containing function | register source named by T-190 |
|---|---|---|
| `0x4000F4F0` | `[0x4000F458,0x4000F4F8)` | `r3` from `[r2,#0x14]` at `0x4000F4DC` |
| `0x4038D81C` | `[0x4038D764,0x4038D98C)` | `blx` register |
| `0x4038D8F8` | `[0x4038D764,0x4038D98C)` | `blx` register |

Resolve each to its dominating pointer source with caller-derived entry states; classify the
target against the five chain addresses `0x400DFE10`, `0x400DFD78`, `0x40207B60`,
`0x400DEC84`, `0x40402574`; apply the PASS-edges-resolved-off-chain / PASS-chain-reachable /
INCONCLUSIVE fork. This is a bounded edge resolution, **not** a re-derivation of T-190's census.

---

## 0. Outcome

**Fork verdict: INCONCLUSIVE** — but the three edges split cleanly, and the residual is now one
named runtime data path rather than an open-ended two-hop crawl.

* **Edge `0x4000F4F0` — PASS-off-chain.** `r2` is the literal-pool constant
  `[0x4000F4F8] = 0x40E49190` (structure **S1**), so the target is `[S1+0x14]`. The **only
  static writer** of `S1+0x14` is `0x4000F5AC` (`str r0,[r3,#0x14]`), a three-instruction
  setter at `[0x4000F5A8,0x4000F5B4)`. Its **only** direct caller is `0x40071DE0`, which passes
  `r0 = 0x40071D44` (an in-image function, indexed `[0x40071D44,0x40071DC8)`). **`0x40071D44`
  is not one of the five chain addresses.** The registration wrapper `0x40071DD8` itself has
  no direct `B`/`BL` caller and no literal occurrence in the slice, so whether it runs is
  UNKNOWN; if it does not, the field holds its RAM initial value (zero if the record is
  BSS-initialised — **not proven**), and the `blx` is skipped only when that value is zero.
  Under the static writer model the target is off-chain.
* **Edges `0x4038D81C` and `0x4038D8F8` — INCONCLUSIVE (runtime data).** Both load
  `[S2+8]` with `S2 = 0x4138E5C4` (pool word at `0x4038D98C`). The **only static writer** of
  `S2+8` is `0x4038E0E8` (`str r1,[r2,#8]`), which copies the **first word of the payload of
  message ID `0x200`** (`r1 = [payload]`). The value is runtime message data, not a static image
  constant. The only in-slice producer found by the evaluated (indexed) caller census
  (`0x405E67CC`) passes a function entry
  (`0x405E6688`), whose first word is `0xE92D4038` — an instruction word, not a plausible
  callback. That single traceable path therefore does not install a chain address (nor a valid
  callback); whether any *other* producer can supply ID `0x200` with an arbitrary payload is
  UNKNOWN (41 of 53 dispatcher call sites are outside the interpreted extents, plus indirect
  calls and other images).
* **No two-hop static closure is warranted** for edges 2/3: there is no static code target to
  close over. The next bounded step is message-flow provenance for ID `0x200`, not a callee
  census.

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT` |
| Size | 14,910,464 B (`0xE38400`); slice VA range `[0x40000000,0x40E38400)` |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — recomputed by the script; hard exit 2 on mismatch |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (recomputed) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash-pinned slice, branch arithmetic); Capstone 5.0.7 (decoder 2 and operand source); independent raw A32 masks for LDR-literal, B/BL, BX/BLX, push/pop and store classification in the task script |
| Command | `python3 scripts/disassembly/t192_blxreg_edges.py` → **32 PASS, 0 FAIL, exit 0** |
| Determinism | two runs byte-identical (`diff` empty) |
| REA / Ghidra | Not used: the Ghidra provider is unconfigured (T-157/T-160/T-164/T-180/T-185/T-186/T-190). Bounded A32 decoders with independent mask and Capstone cross-checks are sufficient. Documented limitation, not a silent substitution. |

**Address convention.** `VA = 0x40000000 + file_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the
physical load address is UNKNOWN). Every range is **end-exclusive** `[start, end)`. The APP
slice ends at `0x40E38400`; **S1 `0x40E49190` and S2 `0x4138E5C4` lie beyond it and are therefore
RAM structures, not image contents.** Their initial field values are not in this artifact.

**Cited context (claim cards only; every word relied on here is re-derived by the script):**
T-190 @ `be6b571` (one-hop closure, the three sites, the resolver and its conditional-PC-write
correction); T-185 @ `f477c6b` (the five chain addresses and their role); T-186 @ `a90a154`
(region censuses).

### Claim index

| ID | Claim | Verdict |
|---|---|---|
| T192-C0 | Provenance: hashes, tools, end-exclusive ranges, determinism, A32/LE mode control | **PASS** |
| T192-C1 | The two pointer bases: `[0x4000F4F8]=0x40E49190` (S1), `[0x4038D98C]=0x4138E5C4` (S2); both beyond the slice end (RAM); `S1+0x14=0x40E491A4`, `S2+8=0x4138E5CC` | **PASS** |
| T192-C2 | Edge `0x4000F4F0`: `r3=[S1+0x14]`; only static writer `0x4000F5AC` (setter `0x4000F5A8`); its only BL caller `0x40071DE0` passes `0x40071D44`; target is in-image code, **not** a chain address | **PASS (off-chain)** |
| T192-C3 | Edges `0x4038D81C`/`0x4038D8F8`: both read `[S2+8]`; only static writer `0x4038E0E8` copies `[payload]` of message ID `0x200`; the value is runtime message data | **INCONCLUSIVE** |
| T192-C4 | Caller-derived entry states: the pointer bases are entry-state independent; direct-call `r0` census for both containing functions | **PASS** |
| T192-C5 | Scoped writer negative: across all 33 LDR-literal sites naming S1/S2, no other statically-computed store targets either slot; no computed-base store; no base-pointer escape into memory | **PASS (scoped)** |
| T192-C6 | The only evaluated in-slice ID-`0x200` producer (`0x405E67CC`) passes a function entry (`0x405E6688`); `[0x405E6688]=0xE92D4038` — an instruction word, not a callback | **PASS (observation)** |
| T192-C7 | Fork verdict: **INCONCLUSIVE** overall; edge 1 off-chain; edges 2/3 runtime-data-driven; no two-hop closure warranted | **PASS (verdict applied)** |

---

## 2. Method

All three sites share one shape: the target register is loaded from a **literal-pool word naming
an in-image RAM structure**, then one field is read. The question is therefore "who writes that
field?", not "what does the register hold at entry?".

1. **Raw A32 LDR-literal census.** For every aligned word in the slice, test the exact
   P=1, W=0, I=0, L=1, Rn=PC form (`cond≠0xF`, bits27:26=`01`, bit25=0, bit24=1, bit21=0,
   bit20=1, bits19:16=`0xF`). Resolve `VA+8±imm12`; keep sites whose pool word equals S1 or S2.
   Result: **33 sites** (12 for S1, 21 for S2). Every site is cross-checked by Capstone: same
   instruction, PC base, and recomputed pool address (control d).
2. **Bounded constant-propagation interpreter.** Entry state: all registers TOP (no
   caller-derived value is injected). The value domain is a 32-bit constant or TOP.
   `MOV/MVN/MOVW/MOVT`, `ADR`/`ADD Rd,PC,#imm`, PC-relative `LDR`, `ADD/SUB/RSB/AND/ORR/EOR/BIC`,
   shifts, and `LDM` from a known in-image base are propagated; conditional instructions merge
   old/new state; `BL`/`BLX` clobber `r0–r3,r12,lr`; loads from RAM are TOP. Stores are
   classified with the effective address computed from a known base plus immediate or shifted
   index.
3. **Containing-function choice.** If an index record contains the LDR site, interpret from the
   record entry to its end. Otherwise interpret from the nearest block start, where a
   preceding literal-pool word (S1/S2) or a terminator/prologue ends the walk-back.
4. **Writer attribution.** Report every store whose effective address is statically `S1+0x14`
   or `S2+8`, with its value class. Then resolve the *setter* layer: find direct `B`/`BL` sites
   to the setter and evaluate `r0` at each call site by interpreting the caller function from its
   index entry.
5. **Negative checks.** Count stores whose base is S1/S2 but whose EA is computed/unknown; count
   S1/S2 pointer escapes (stored, or passed as an argument) that could let a callee write the
   slot through a derived base.
6. **Classification.** Compare each resolved target with the five chain addresses; an unresolved
   runtime value is labelled UNKNOWN, not assumed off-chain.

The interpreter is a *targeted* instrument: it is used only to answer "what is the effective
address of this store, and what is its value class", not to decompile the functions.

---

## 3. Edge 1 — `0x4000F4F0` in `0x4000F458`

### 3.1 The load chain

```
0x4000F458  push {r3,r4,r5,lr}
0x4000F45C  ldr  r4,[pc,#0x94]      ; r4 = [0x4000F4F8] = 0x40E49190 (S1)
...
0x4000F4D4  ldr  r2,[pc,#0x1c]      ; r2 = [0x4000F4F8] = 0x40E49190 (S1)
0x4000F4D8  str  r3,[r2,#0xc]       ; S1+0xC  = bit index
0x4000F4DC  ldr  r3,[r2,#0x14]      ; r3 = [S1+0x14]   <-- target register
0x4000F4E0  str  ip,[r2,#0x10]      ; S1+0x10 = built handler pointer
0x4000F4E4  cmp  r3,#0
0x4000F4E8  str  r1,[r2,#8]         ; S1+8   = advanced table cursor
0x4000F4EC  popeq {r3,r4,r5,pc}
0x4000F4F0  blx  r3
0x4000F4F4  pop  {r3,r4,r5,pc}
```

Raw words are checked exactly (control j): `0x4000F4D4=0xE59F201C`, `0x4000F4DC=0xE5923014`,
`0x4000F4F0=0xE12FFF33`; PC arithmetic `0x4000F4D4+8+0x1C = 0x4000F4F8` (control j).

### 3.2 The structure S1 and the fields it indexes

`S1 = 0x40E49190`, a **RAM** record (beyond slice end `0x40E38400`). The image supplies no
initial field value. The fields used by this function are:

| Field | Use in `[0x4000F458,0x4000F4F8)` |
|---|---|
| `S1+0x00` | read at `0x4000F464`; if zero, the function returns immediately |
| `S1+0x08` | table cursor: loaded as a pointer at `0x4000F49C`, advanced by 4 per selected bit, stored back at `0x4000F4E8` |
| `S1+0x0C` | initial shift / last selected bit index (read at `0x4000F49C`, written at `0x4000F4D8`) |
| `S1+0x10` | last selected handler pointer (written at `0x4000F4E0`) |
| `S1+0x14` | **callback read immediately before the `blx`** (this edge) |

The table behind `S1+8` holds 32-bit offsets; the loop at `0x4000F4C0–0x4000F4C8` does
`ip = [r1], r1 += 4` and `addne ip,ip,#0x40000000`, i.e. **table word + `0x40000000` → code VA**.
That base+const result is stored to `S1+0x10`, not to the callback, and is not executed here.
It is recorded only as an adjacent mechanism (the instrument does see base+const constructions;
see control c of T-190 and §6).

### 3.3 The only static writer of `S1+0x14`

```
0x4000F5A8  ldr r3,[pc,#4]        ; r3 = [0x4000F5B4] = 0x40E49190 (S1)
0x4000F5AC  str r0,[r3,#0x14]     ; S1+0x14 = r0      <-- writer
0x4000F5B0  bx  lr
0x4000F5B4  0x40E49190            ; literal pool word
```

`[0x4000F5A8,0x4000F5B4)` is a three-instruction leaf setter; it is **not** in the Ghidra index
(the record `FUN_4000f598` ends at `0x4000F5A4`). The script finds it by interpreting from the
block start after the pool word `0x4000F5A4` (control b).

### 3.4 The setter's caller

A slice-wide direct `B`/`BL` scan (raw `bits27:25=101`, `cond≠0xF`) finds **exactly one** site
targeting `0x4000F5A8`:

```
0x40071DD8  push {r3,lr}
0x40071DDC  ldr  r0,[pc,#8]       ; r0 = [0x40071DEC] = 0x40071D44
0x40071DE0  bl   0x4000F5A8       ; S1+0x14 = 0x40071D44
0x40071DE4  pop  {r3,lr}
0x40071DE8  b    0x40071D44
0x40071DEC  0x40071D44            ; literal pool word
```

The interpreter seeded at `0x40071DD8` with all registers TOP recovers `r0 = 0x40071D44`
(control h). `0x40071D44` is an indexed function `[0x40071D44,0x40071DC8)` with **zero direct
callers**; its only in-slice mention is this literal. It is not one of the five chain addresses
(control g).

### 3.5 Classification and scope

* Target: **`0x40071D44`**, in-image code, **not** any of `0x400DFE10`, `0x400DFD78`,
  `0x40207B60`, `0x400DEC84`, `0x40402574`.
* **Reachability caveat:** the wrapper `0x40071DD8` has no direct `B`/`BL` caller and **zero**
  raw-dword occurrences in the slice (only generic `MOVW #0x4007` hi-halves occur, not a full
  address). Whether it runs is UNKNOWN. If it does not, `S1+0x14` stays zero (assuming a
  zero-initialised RAM record, not proven) and the `blx` is skipped by `cmp r3,#0; popeq`.
* **Other-writer caveat:** the writer search is scoped to all 33 LDR-literal sites that
  materialise S1 or S2; no computed-base store or base-pointer escape was found (§6). An
  indirect call to the setter (not visible as a direct `B`/`BL`) is not excluded; no literal
  pointer to the setter exists (`0x4000F5A8` has zero raw-dword occurrences).

**T192-C2 = PASS (off-chain).**

---

## 4. Edges `0x4038D81C` and `0x4038D8F8` in `0x4038D764`

### 4.1 The load chains

```
0x4038D764  push {r4,r5,r6,r7,r8,sb,sl,lr}
0x4038D778  cmp  r4,#1                     ; r4 = r0 (entry argument)
0x4038D780  bne  0x4038D874                ; r0==1 path vs r0==0 path
...
; r0 == 1 path (site 0x4038D81C)
0x4038D808  ldr  r3,[pc,#0x17c]  ; r3 = [0x4038D98C] = 0x4138E5C4 (S2)
0x4038D80C  ldr  r3,[r3,#8]      ; r3 = [S2+8]        <-- target register
0x4038D810  cmp  r3,#0
0x4038D814  beq  0x4038D820
0x4038D818  mov  r0,#1
0x4038D81C  blx  r3
...
; r0 == 0 path (site 0x4038D8F8)
0x4038D87C  ldr  r5,[pc,#0x108]  ; r5 = [0x4038D98C] = 0x4138E5C4 (S2)
...
0x4038D8E8  ldr  r3,[r5,#8]      ; r3 = [S2+8]        <-- target register
0x4038D8EC  cmp  r3,#0
0x4038D8F0  beq  0x4038D8FC
0x4038D8F4  mov  r0,r6
0x4038D8F8  blx  r3
```

Exact words (control j): `0x4038D808=0xE59F317C`, `0x4038D80C=0xE5933008`,
`0x4038D81C=0xE12FFF33`, `0x4038D87C=0xE59F5108`, `0x4038D8E8=0xE5953008`,
`0x4038D8F8=0xE12FFF33`; PC arithmetic `0x4038D808+8+0x17C = 0x4038D98C` and
`0x4038D87C+8+0x108 = 0x4038D98C` (control j).

Both sites use the **same slot**, `[S2+8]`, but only one is on any given path: `r0 == 1`
reaches the first, `r0 == 0` the second. Both are guarded by `cmp r3,#0; beq skip`.

### 4.2 The structure S2

`S2 = 0x4138E5C4`, a **RAM** record (beyond slice end). The containing function writes
`S2+4` (byte flag), `S2+5` (byte flag), `S2+0xC` (word), `S2+0x10` (byte flag); it **does not
write `S2+8`**. Other functions in the `0x4038D5xx–0x4038E3xx` cluster write `S2+0x14`,
`+0x18`, `+0x1C`, `+0x20`. `S2+8` is therefore a callback slot installed elsewhere.

The string `"USB_DATA_TRX"` is attributed to the `0x4038D764` record by the index; this is a
context hint only, not a role proof.

### 4.3 The only static writer of `S2+8`

```
0x4038E0E0  ldr  r1,[r3]          ; r1 = [payload]   (message payload word)
0x4038E0E4  ldr  r2,[pc,#0x11c]   ; r2 = [0x4038E208] = 0x4138E5C4 (S2)
0x4038E0E8  str  r1,[r2,#8]       ; S2+8 = [payload]   <-- writer
0x4038E0EC  ldmib r3,{r0,r1}
0x4038E0F0  bl   0x401BA994
```

Raw words (controls i): `0x4038E0E0=0xE5931000`, `0x4038E0E4=0xE59F211C`,
`[0x4038E208]=0x4138E5C4`. The enclosing function is the indexed dispatcher
`[0x4038DDB0,0x4038E204)`; this is the only store to `S2+8` found across all 21 LDR-literal
sites that materialise S2 (control c).

### 4.4 The case and the value provenance

The dispatcher is a message-ID switch. The exact path to the writer is:

```
0x4038DDB0  push {r0,r1,r2,r3}
0x4038DDB4  push {r0,r1,r2,r4,r5,r6,r7,lr}
0x4038DDB8  ldr  r2,[sp,#0x20]    ; r2 = argument 0 (message ID)
0x4038DDC0  add  r3,sp,#0x24      ; r3 = pointer to argument 1 (payload)
...
0x4038DE3C  cmp  r2,#0x200
0x4038DE40  beq  0x4038E0E0       ; ID 0x200 -> the writer block
0x4038E0E0  ldr  r1,[r3]          ; payload[0]
0x4038E0E8  str  r1,[r2,#8]       ; S2+8 = payload[0]
```

Controls i verify the two prologue words (`0xE59D2020`, `0xE28D3024`), the `cmp` word
(`0xE3520C02`), the `beq` target arithmetic (`0x4038DE40+8+0xA6*4 = 0x4038E0E0`), and the writer
words. The stack arithmetic: after the two pushes `sp2 = sp0-0x30`; `sp2+0x20 = sp0-0x10` is the
first push's `r0` (ID), `sp2+0x24 = sp0-0xC` is the first push's `r1` (payload pointer).

Therefore `[S2+8]` is **not a static constant**: it is the first 32-bit word of a message
payload delivered to the dispatcher.

### 4.5 The only evaluated in-slice ID-`0x200` producer (observation)

A slice-wide scan of direct calls to `0x4038DDB0`, with `r0` evaluated by the interpreter where
the caller is indexed, gives:

| r0 class | sites |
|---|---:|
| const `0x200` | **1** (`0x405E67CC`) |
| const `0x100` / `0x201` / `0x300` | 1 / 2 / 5 |
| TOP (runtime) | 0 among indexed |
| unindexed or function > `0x900` B | 41 |
| call not reached by the interpreter | 3 |

The one constant ID-`0x200` site:

```
0x405E67B8  push {r3,lr}
0x405E67BC  ldr  r1,[pc,#0x14]    ; r1 = 0x405E6688 (FUN_405e6688 entry)
0x405E67C0  ldr  r2,[pc,#0x14]    ; r2 = 0x405E6430
0x405E67C4  ldr  r3,[pc,#0x14]    ; r3 = 0x405E6370
0x405E67C8  mov  r0,#0x200
0x405E67CC  bl   0x4038DDB0
```

Controls i verify `[0x405E67D8]=0x405E6688` and `[0x405E6688]=0xE92D4038`. Since the handler
dereferences the payload pointer (`ldr r1,[r3]`), this producer would store the **instruction
word `0xE92D4038`**, not a code pointer. That path therefore does not install a plausible
callback, let alone a chain address. This is recorded as an observation; it does **not** upgrade
the edge to off-chain, because the 41 unevaluated dispatcher call sites could in principle
supply ID `0x200` dynamically, and indirect calls / other images are outside the scan.

### 4.6 Classification

* Resolved source: **RAM field `S2+8`**, written once from message-`0x200` payload data.
* Target classification: **UNRESOLVED (runtime value)**; cannot be compared to the five chain
  addresses. The one traceable producer writes `0xE92D4038` (not a chain address, but also not a
  code pointer). All other producers are UNKNOWN.
* The field is guarded by `cmp r3,#0` at both sites: if unwritten it is zero and the `blx` is
  skipped.

**T192-C3 = INCONCLUSIVE (runtime-data-driven).**

---

## 5. Caller-derived entry states (T192-C4)

The pointer bases are loaded from literal-pool words with no dependence on arguments; the
interpreter seeded with all registers TOP still resolves `S1`/`S2` at the load sites. The entry
state matters only for *which* path runs, not for the pointer value:

| Function | Direct `BL` sites | `r0` at indexed call sites | Effect on the edge |
|---|---:|---|---|
| `0x4000F458` | 32 | constants `0x04,0x05,0x0C,0x0D,0x15,0x16,0x17,0x18,0x1C,0x1D,0x20`; 1 TOP; 15 callers unindexed/large | `r0` is copied to `r5` and compared in the loop only; `r2`/`r3` come from the pool. Pointer value is entry-state independent. |
| `0x4038D764` | 50 | `r0=0` at 6 sites, `r0=1` at 4 sites; 2 TOP; 38 unindexed/large | `r0==1` selects the `0x4038D81C` path; `r0==0` selects `0x4038D8F8`. Both paths read the same pool-based `S2+8`. |

This is why a caller-state injection would not change either edge: the base is a constant, not a
parameter.

---

## 6. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | The only statically-computed store to `S1+0x14` is `0x4000F5AC` | all **33** LDR-literal sites naming S1/S2, interpreted from their containing function/block with entry state TOP | a base computed rather than loaded from the pool; a base passed into a callee that then stores; indirect/computed branch into a writer; other images |
| N2 | The only statically-computed store to `S2+8` is `0x4038E0E8` | same | a store through a base register received as an argument; a computed index that makes the EA unknown (none observed: computed-base-store list empty) |
| N3 | No store with base S1/S2 has an unknown EA in the interpreted extents | the 33-site census + the escape check | pointer arithmetic that our model does not resolve; stores in uninterpreted functions |
| N4 | No S1/S2 base pointer is stored into memory; the five call sites where an S1/S2 value is live in a register carry it only in caller-saved `r2`/`r3`, never in the first two argument registers `r0`/`r1` | escape check over the interpreted extents (stores and call arguments) | an escape in an uninterpreted function; a callee that reads `r2`/`r3` despite the ABI; a computed pointer |
| N5 | The setter `0x4000F5A8` has exactly one direct caller | slice-wide raw `B`/`BL` scan | indirect calls; a literal pointer (none: zero dword occurrences) |
| N6 | The S2+8 value is runtime message data | the dispatcher's ID-`0x200` case and its single in-slice producer | 41 dispatcher call sites unindexed/large; indirect calls; other-core/IPC producers; other images |
| N7 | `0x40071D44` is not a chain address | exact equality against the five targets | none for equality; its execution is a separate, unproven question |

**Deliberately not claimed:** that the mount arm executes; that `0x40071D44` executes; that the
registration wrapper `0x40071DD8` runs; that no message `0x200` is ever sent; that the `blx`
sites are taken; that the S2 dispatcher is reachable from USB or from another core; anything
about the UPD or other images. The unequal S1/S2 addresses are RAM under the **PROVISIONAL**
mapping only; a different physical mapping would move them but not change the field-offset
relationships.

---

## 7. Alternatives considered

1. **"`r2` in `0x4000F458` is a runtime argument, so the edge is runtime."** No: `r2` is
   overwritten at `0x4000F4D4` by the literal-pool word `[0x4000F4F8]=S1`; no earlier value
   survives. The interpreter seeded with TOP recovers S1 (control e).
2. **"The callback in S1 could be installed by the same function's `S1+0x10` store."** No: the
   `addne ip,ip,#0x40000000` result is stored to `S1+0x10` and never moved to `+0x14`; the
   `blx` reads `+0x14` at `0x4000F4DC`, before that store's field is relevant.
3. **"S2+8 could be a static table entry."** No: the slot lies in RAM beyond the slice end; the
   only writer copies a message-payload word, and the raw dword `0x4138E5CC` occurs zero times in
   the image.
4. **"The ID-`0x200` producer installs a callback."** It does not install a plausible one: it
   passes a function entry, and the handler dereferences it, yielding the instruction word
   `0xE92D4038`. This makes the traceable path off-chain but does not close the runtime-data
   edge (§4.5).
5. **"A two-hop closure would resolve S2+8."** No: a two-hop *static* closure can only follow
   static code targets. `S2+8` is a runtime value; there is no static edge to close over.

---

## 8. Single best next experiment

**Question:** can any in-slice producer deliver message ID `0x200` to the dispatcher
`0x4038DDB0` with a payload whose first word is a chain address (`0x400DFE10`, `0x400DFD78`,
`0x40207B60`, `0x400DEC84`, or `0x40402574`)?

**Method (offline, bounded, ~1 h):** evaluate `r0` and the payload pointer at the **41
unindexed/large** direct call sites to `0x4038DDB0` (extend the block-start model to those
functions), and trace the payload of every site whose ID is `0x200` or TOP back to its
message-buffer origin. Stop when each such site is classified as (a) a constant ID other than
`0x200`, (b) ID `0x200` with a statically-known payload word, or (c) runtime data with a named
producer interface. **Stop condition:** if every ID-`0x200` path yields a non-chain payload
constant, the S2 edge resolves off-chain; if any payload is runtime data, INCONCLUSIVE is
confirmed with a precise interface name.

**Why it is the smallest decisive step:** the static intra-closure layer is now exhausted for
these three edges. The only remaining uncertainty is whether an in-image producer selects ID
`0x200` dynamically; that is a message-flow census, not another callee crawl.

---

## 9. Reproduction

```sh
python3 scripts/disassembly/t192_blxreg_edges.py
# exit 0, 32 PASS, 0 FAIL; deterministic (two runs diff empty)
```

The script re-hashes the slice and the index before the first query, writes nothing, and uses
only read-only access. It prints the 33 LDR-literal sites, the slot writers, the pointer-escape
census, the caller-`r0` classes, the dispatcher call-site classes and every control.

---

## 10. Explicit non-claims

This report does not establish runtime execution of any function, the value of either RAM field
on a device, the reachability of the `0x40071DD8` registration wrapper, the existence or absence
of other message-`0x200` producers outside the interpreted extents, or anything about the UPD,
Linux or other images. It resolves the three named static control-flow edges to their
dominating pointer sources under the stated model. No canonical grade is changed here — the lead
promotes after independent validation.

---

## 11. Validator focus

1. Recompute `[0x4000F4F8]=0x40E49190` and `[0x4038D98C]=0x4138E5C4`; confirm both are beyond
   `0x40E38400` and therefore RAM.
2. Re-derive the exact instruction words in controls j and the PC arithmetic.
3. Re-run the 33-site LDR-literal census and the interpreter; confirm the two writers
   (`0x4000F5AC`, `0x4038E0E8`) and the empty computed-base-store list.
4. Re-derive the setter caller `0x40071DE0` → `r0=0x40071D44`, and confirm `0x40071DD8` has no
   direct caller and no literal pointer.
5. Re-derive the dispatcher ID-`0x200` case: `0x4038DE3C` `cmp r2,#0x200`,
   `0x4038DE40` `beq 0x4038E0E0`, `0x4038E0E0` `ldr r1,[r3]`, `0x4038E0E8` `str r1,[r2,#8]`.
6. Check the scoping of N1–N7 and that the S2 edge is graded INCONCLUSIVE, not off-chain.
