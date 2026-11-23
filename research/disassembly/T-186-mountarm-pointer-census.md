# T-186 — Mount-arm pointer census: completeness closure of T-185

**Task:** T-186 (Linear `XHF-337`). **Agent:** `disassembly-analyst`. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear `XHF-13`); offline,
read-only static analysis. No device, no emulation, no network, no writes under `firmware/`.
**The UPD slice was not opened.** Region is disjoint from T-184 (mask/clock register windows and
the DDR-init consumer); no T-184 file or script was read or touched. Nothing here is promoted —
the lead owns canonical grades.

**Question (one, falsifiable).** T-185 (`f477c6b`) proved the queue-1 pump's launcher chain is
byte==0-only with every link DIRECT, but the four chain addresses have no out-of-chain static
occurrence, leaving the **computed / runtime-registered-pointer blind spot**. Resolve:

* **(a)** a complete store census of the mount-arm regions — `devInitPrimary`'s byte==1 block
  `[0x4001CDA8,0x4001CDFC)` and `0x404077A8`'s extent — with both addressing-mode families,
  immediate materialisations, literal/pool loads and base+const arithmetic;
* **(b)** resolution of every stored value against `0x400DFE10` (launcher), `0x400DFD78` (host
  entry), `0x40207B60` (stub) and `0x400DEC84` (`App_Main`), plus the queue-1 pump
  `0x40402574` as an extra target;
* **(c)** the fork verdict **PASS-no-pointer / PASS-pointer-found / INCONCLUSIVE**.

---

## 0. Outcome

**PASS-no-pointer.** The mount arm contains **no store at all** in its exclusive block, and its
shared starter's only store is a stack push. Across the starter's directly-reached code
(30 stores) the **only runtime-registered code pointers are `0x40406C30`** (a timer/event callback,
written to `0x40D650EC`) and **`0x404076BC`** (the `"IsrCallback"` thread entry, written to
`[task+0x44]` by the generic create path). Neither resolves to any chain address. The four chain
addresses — and the pump — have **no static materialisation anywhere in the 14.9 MB slice**: no
raw dword, no LDR-literal, no MOV/MVN immediate, no MOVW/MOVT pair (windowed, not just adjacent),
no ADR. The blind spot is therefore closed for the mount-arm code and its startup closure.

Two refinements to the input picture, both material to how the result should be read:

1. **The starter `0x404077A8` is shared, not mount-arm-exclusive.** It has exactly two callers:
   the mount-arm tail branch `0x4001CDF8` (`r0 = 0x64`) and a `BL` at `0x40400FF8` inside the
   byte==0 central dispatcher's disk insert/removal handling (`r0 = 0x14`). The census covers **both** arms;
   this makes the negative stronger, not weaker. It does not contradict T-166/T-176 (which
   established the mount-arm starter and the worker's *no-edge-into-the-chain* property).
2. **The "zero static occurrence" premise needs one qualification.** Three of the four addresses
   have zero raw dword occurrences; the host entry `0x400DFD78` has exactly **one**, its own
   in-chain pool word at `0x400DFE80` (T-185 §2.1), and its only literal-load site is the launcher
   at `0x400DFE58`. No other occurrence exists.

The decisive positive is that the blind spot's **mechanism is real and was found**: the mount arm
does install a runtime code pointer (`0x40406C30` at `0x40D650EC`). The census resolves every such
store; none is a chain address. A strict two-range census (R1 + R2 only) would have seen only the
stack push and missed this registration — hence the closure census below.

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT` |
| Size | 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — **recomputed, matches** (script fails closed) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` — recomputed, matches |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash-pinned slice, branch/literal primitives); Capstone 5.0.7 (second decoder and operand source); clang `-cc1as -triple armv7-none-eabi` to derive the extra-load/store encodings independently (Capstone 5.0.7 mislabels their immediate/register polarity) |
| Command | `python3 scripts/disassembly/t186_mountarm_pointer_census.py` → **160 PASS, 0 FAIL, exit 0** |
| Reproduction | Deterministic: two runs produce byte-identical output (`diff` empty) |
| REA / Ghidra | Not used: the Ghidra provider is unconfigured (as recorded by T-157/T-160/T-164/T-180/T-185). The input is a raw slice; the bounded A32 decoders and the assembler-derived encoding controls are sufficient. Documented limitation, not a silent substitution. |

**Address convention.** `VA = 0x40000000 + file_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the
physical load address is UNKNOWN). Slice offset `= VA − 0x40000000`; container absolute offset
`= 0x8FE3D20 + slice offset`. Every range is **end-exclusive** `[start, end)`.

**Cited context (claim cards only; every word this report relies on is re-derived by the script):**
T-185 @ `f477c6b` (launcher chain, byte==0-only, zero static occurrences, runtime-liveness caveat);
T-176 @ `d80f586` and T-180 @ `4186573` / Failure F53 (`XHF-329`) (the legs and the scoping);
T-157 @ `5b6a9e8` and T-164 @ `8c6f4d4` (validated arm split, `[0x40E4AE5D]` branch);
T-166 (`IsrCallback` starter/tick framing). The reports are cited for interpretation; the script
re-derives every load-bearing word.

### Claim index

| ID | Claim | Verdict |
|---|---|---|
| T186-C0 | Provenance, tool versions, end-exclusive ranges, deterministic reproduction | **PASS** |
| T186-C1 | Region extents and arm split: R1 is the byte==1 fall-through block with no branch entry; R2 is `[0x404077A8,0x404077C8)` and is **shared** (mount-arm `B` + dispatcher `BL`) | **PASS** |
| T186-C1b | Mode/endianness control: A32 little-endian is the coherent decoding; Thumb and big-endian decodes of the same bytes are not the known prologue | **PASS** |
| T186-C2 | Complete store census: raw-mask classifier agrees with Capstone on both regions; R1 has **0** stores; R2 has exactly **1** (`PUSH {r4,lr}`) | **PASS** |
| T186-C2b | Classifier self-test on assembler-derived encodings: 13 store classes + 6 non-store mimics | **PASS** |
| T186-C3 | R1 value resolution: no store; constants are two log pointers and small integers; no chain address | **PASS** |
| T186-C4 | R2 value resolution: pushed `lr ∈ {0x400035EC, 0x40400FFC}`, pushed `r4` is the caller's register; neither is a chain address | **PASS** |
| T186-C5 | Supplementary closure census (30 stores): no store/ALU/materialisation resolves to a chain address | **PASS** |
| T186-C5b | `0x404076BC` is registered as `[task+0x44]` through `0x40041138 → 0x4000C378 → 0x4001F908` (DATA FLOW); value is not a chain address | **PASS** |
| T186-C6 | Slice-wide static materialisation of all five targets is zero (raw dword, LDR-literal, MOV/MVN, MOVW/MOVT windowed, ADR) | **PASS** |
| T186-C7 | Positive controls: the resolver catches a real base+const add, a validated store address, a synthetic chain construction, and a separated MOVW/MOVT pair; a non-target control is not flagged | **PASS** |
| T186-C8 | Reference census: no branch from the mount-arm regions targets a chain address; `0x40406C30` and `0x404076BC` each occur once as data | **PASS** |
| T186-C9 | The two registered code pointers do not directly target the chain | **PASS** |
| T186-C10 | Fork verdict: **PASS-no-pointer** (scoped) | **PASS** |

---

## 2. Region extents and the arm split (T186-C1)

The arm branch is re-derived from the validated `devInitPrimary` pre-block:

```
0x4001CD58  E59F5168  ldr  r5,=0x40E4AE50     ; pool 0x4001CEC8 = 0x40E4AE50
0x4001CD9C  E5D5300D  ldrb r3,[r5,#0xD]       ; [0x40E4AE5D]
0x4001CDA0  E1530004  cmp  r3,r4               ; r4 = 0 (0x4001CD28)
0x4001CDA4  0A000014  beq  0x4001CDFC          ; taken iff arm byte == 0
```

* **R1 = `[0x4001CDA8, 0x4001CDFC)`** is the **not-taken fall-through**: the byte==1 path. A
  slice-wide branch-target census finds **no branch targeting any address in R1**; its only entry
  is the fall-through of the `BEQ` at `0x4001CDA4`. It ends:
  ```
  0x4001CDEC  E3A00064  mov  r0,#0x64            ; tick period 100
  0x4001CDF0  E28DD010  add  sp,sp,#0x10
  0x4001CDF4  E8BD4070  pop  {r4,r5,r6,lr}       ; restores lr = 0x400035EC
  0x4001CDF8  EA0FAA6A  b    0x404077A8
  ```
  `lr` on entry to `0x404077A8` is therefore `0x400035EC`, the return address of
  `BL 0x4001CD00` at `0x400035E8` (word `EB0065C4`).

* **R2 = `[0x404077A8, 0x404077C8)`** — 32 B, ending at its literal-pool word
  `0x404077C8 = 0x40406C30`. The Ghidra index agrees (`[0x404077A8,0x404077C8)`).
  ```
  0x404077A8  E92D4010  push {r4,lr}             ; <-- the only store in R2
  0x404077AC  E1A04000  mov  r4,r0               ; r0 = 0x64 (mount arm) or 0x14 (dispatcher)
  0x404077B0  EBFFFFD9  bl   0x4040771C          ; create "IsrCallback" thread / event flag
  0x404077B4  E59F200C  ldr  r2,=0x40406C30      ; callback code pointer
  0x404077B8  E3A00000  mov  r0,#0
  0x404077BC  E1A01004  mov  r1,r4               ; period
  0x404077C0  E8BD4010  pop  {r4,lr}
  0x404077C4  EAF18A46  b    0x4006A0E4          ; register timer/event
  0x404077C8  40406C30                            ; pool
  ```

**Correction/refinement — R2 is shared.** `0x404077A8` has exactly two branch callers in the
whole slice:

| Caller | Kind | Argument | Context |
|---|---|---|---|
| `0x4001CDF8` | `B` | `r0 = 0x64` | the mount-arm exit from `devInitPrimary` |
| `0x40400FF8` | `BL` | `r0 = 0x14` | inside the byte==0 central dispatcher (`0x40400D50`), whose nearby strings are `"*** SP5K_MSG_DISK_INSERT:%d"` / `"*** SP5K_MSG_DISK_REMOVAL:%d"` |

`0x40400FF4` is `mov r0,#0x14` (`E3A00014`). The dispatcher call is on the byte==0 consumer chain
(T-176/T-185) and the `0x4001CDF8` call is the mount-arm exit (T-157/T-164/T-185), so the starter is
statically reachable from **both** arms; its store census is a superset of the mount-arm path. This is a new fact, not a contradiction: T-166/T-176 described
the mount-arm *starter* and the tick body's no-edge-into-the-chain property; they did not claim the
starter had one caller.

---

## 3. Store census: method and completeness (T186-C2, T186-C2b)

### 3.1 Method

**Mode and endianness (T186-C1b).** The regions are A32 little-endian: the known prologue at
`0x404077A8` decodes as `push {r4,lr}`, while Thumb (`ands r0,r2`) and big-endian
(`subne r2,r0,sb,ror#27`) decodes of the same bytes are not the prologue, and the A32 branch word
at `0x4001CDF8` reaches that prologue. The store masks below are A32 masks, so this control is
load-bearing for the census.

Every aligned 32-bit word in each region is classified by **raw ARM masks** into all A32 classes
that can write memory:

| Class | Encoding covered |
|---|---|
| `STR` / `STRB` | bits27:26 = 01, L = 0; **I=0 (immediate) and I=1 (register)**, P=0/1 (post/pre), U=0/1 |
| `STRH` / `STRD` | bits27:25 = 000, L = 0; bits[7:4] = B/F; **I=1 immediate / I=0 register** (polarity inverted vs. single transfer, verified against clang) |
| `STM` / `PUSH` | bits27:25 = 100, L = 0; all P/U/W combinations |
| `STC` / `VSTR` / `VSTM` | bits27:25 = 110, L = 0 |
| `STREX` | bits27:20 = 0x18, bits[11:8] = F, bits[7:4] = 9 |
| `SWP` / `SWPB` | bits27:20 ∈ {0x10, 0x14}, bits[11:8] = 0, bits[7:4] = 9 |

Two guards keep media instructions from masquerading as stores: for `I=1` single transfers bit4
must be 0 (otherwise the word is `BFI/BFC/UXTB`), and the extra-load/store class only treats
`(S,H) = (0,1)/(1,1)` with L=0 as `STRH`/`STRD` (`(1,0)` is `LDRD`/`LDRSB`, a load).

**Independent cross-check.** For every region, the raw-mask store set is compared with Capstone's
memory-write set (a store is a memory operand with write access, or a `push/stm/stc/vstr/strex/swp`
mnemonic). A disagreement is a hard failure. Both named regions and all seven closure functions
agree (R1 0/0, R2 1/1, C1 3/3, C2 4/4, C3 6/6, C4 0/0, C5 0/0, C6 2/2, C7 15/15).

**Classifier self-test (T186-C2b).** 13 store words and 6 non-store words, with encodings produced
by clang's ARMv7 assembler (Capstone 5.0.7 is unreliable for the extra class). The battery covers
immediate/register, pre/post, byte/halfword/dual, block/push, exclusive, swap and coprocessor
stores, and the `BFI`/`UXTB`/`LDRD`/`LDRSH`/`LDR` mimics.

### 3.2 Result

| Region | Stores | Detail |
|---|---:|---|
| **R1** `[0x4001CDA8,0x4001CDFC)` | **0** | no store of any class; only `BL`s, `MOV`s, two literal loads, `ADD sp`, `POP`, `B` |
| **R2** `[0x404077A8,0x404077C8)` | **1** | `PUSH {r4,lr}` at `0x404077A8` (STMDB sp!) |

R1's materialised constants (T186-C3) are `0, 1, 0x10, 0x20, 0x64` and the two log-string pointers
`0x40ADD780` (`"\n Low power on\n"`) and `0x40ADD790` (`"enter charge ISR ...\n"`). None is a chain
address; no ALU result in R1 equals one.

---

## 4. Value resolution (T186-C3, T186-C4, T186-C5)

The resolver is a CFG-aware abstract interpreter over each function: basic blocks from branch
targets; a per-register lattice of finite constant sets or ⊤; tracked instructions include
`MOV/MVN/MOVW/MOVT`, PC-relative `LDR`, `ADR`, `ADD/SUB/AND/ORR/EOR/BIC` (immediate and shifted
register), `LSL/LSR/ASR/ROR`, `BL` clobbers, `POP`, and all store classes. Conditional instructions
merge the old and would-be-new state, so a `moveq` cannot hide a target. Stores are recorded with
their **effective address** where the base is known, distinguishing stack spills from
registrations.

### 4.1 R2's single store (T186-C4)

```
0x404077A8  E92D4010  push {r4,lr}
```

| Stored | Value | Target? |
|---|---|---|
| `r4` | caller's `r4`: ⊤ on the mount-arm path; `0x40E6592C` (a data pointer) on the dispatcher path | **no** |
| `lr` | `0x400035EC` (mount arm) / `0x40400FFC` (dispatcher) | **no** |

The destination is `sp`, not a registration table; the value is popped back at `0x404077C0` and
discarded. R2's only materialised pointer constant is `0x40406C30` (`LDR` at `0x404077B4`, pool
`0x404077C8`) — a code pointer, but not a chain address.

### 4.2 The supplementary closure (T186-C5)

The starter directly reaches seven code regions; all are censused with caller-derived entry states:

| ID | Extent | Stores | Role |
|---|---|---:|---|
| C1 | `[0x4040771C,0x40407770)` | 3 | thread/timer setup (`"IsrCallbackEventFlag"`, `"IsrCallback"` pools) |
| C2 | `[0x40041138,0x40041188)` | 4 | thread-create wrapper (forwards name/entry/args) |
| C3 | `[0x4006A0E4,0x4006A194)` | 6 | event/timer registration |
| C4 | `[0x40406C30,0x40406C40)` | 0 | event callback thunk |
| C5 | `[0x4006E49C,0x4006E4A4)` | 0 | thunk target |
| C6 | `[0x404076BC,0x40407714)` | 2 | `"IsrCallback"` thread entry |
| C7 | `[0x40407398,0x40407694)` | 15 | 100 ms tick body |

**All 30 stores, with resolution:**

| # | Region | Store | Class | Destination | Value | Target? |
|---:|---|---|---|---|---|---|
| 1 | C1 | `0x4040771C` | push | stack | `r0={0x14,0x64}`, r1–r4 ⊤, lr=`0x404077B4` | no |
| 2 | C1 | `0x40407750` | stm | stack | `0xF`, `3`, `1` | no |
| 3 | C1 | `0x40407768` | str | `0x413ACADC` | `r0` = task handle (⊤) | no |
| 4 | C2 | `0x40041138` | push | stack | `r0=0x40B8FF69` `"IsrCallback"`, **`r1=0x404076BC`**, r2=0, r3=4, lr=`0x40407768` | no |
| 5 | C2 | `0x40041148` | str | stack | ⊤ | no |
| 6 | C2 | `0x40041150` | str | stack | `0xF00` | no |
| 7 | C2 | `0x4004115C` | str | stack | ⊤ | no |
| 8 | C3 | `0x4006A0E4` | push | stack | r4,r5,r6 ⊤, lr=`0x400035EC` | no |
| 9 | C3 | `0x4006A124` | strb | `0x40D650E4` | `0xFF` | no |
| 10 | C3 | **`0x4006A144`** | str | **`0x40D650EC`** | **`0x40406C30`** | **no** |
| 11 | C3 | `0x4006A148` | str | `0x40D650F4` | `{0x14,0x64}` (period) | no |
| 12 | C3 | `0x4006A14C` | str | `0x40D650F8` | `{0x14,0x64}` (period) | no |
| 13 | C3 | `0x4006A170` | strb | `0x40D650E4` | status byte (⊤) | no |
| 14 | C6 | `0x404076BC` | push | stack | r4,r5,lr ⊤ | no |
| 15 | C6 | `0x404076D0` | str | stack | `0xFFFFFFFF` | no |
| 16 | C7 | `0x40407398` | push | stack | r4,r5,lr ⊤ | no |
| 17 | C7 | `0x404073D4` | str | `0x40E4AE64` | ⊤ (MMIO bitfield) | no |
| 18 | C7 | `0x40407458` | strb | `0x413ACAD4` | ⊤ (0/1 flag) | no |
| 19 | C7 | `0x4040747C` | str | `0x413ACAD0` | `0` | no |
| 20 | C7 | `0x404074A0` | str | `0x40E4AE64` | ⊤ (MMIO bitfield) | no |
| 21 | C7 | `0x404074F4` | str | `0x413ACAD0` | ⊤ (counter) | no |
| 22 | C7 | `0x40407508` | strb | `0x40E4AE71` | ⊤ | no |
| 23 | C7 | `0x4040751C` | str | `0x413ACAD8` | ⊤ (counter) | no |
| 24 | C7 | `0x40407528` | str | `0x413ACAD8` | `0xA` | no |
| 25 | C7 | `0x40407574` | str | `0x40E06660` | `0` | no |
| 26 | C7 | `0x40407594` | str | `0x40D70CA0` | `0x1C20` | no |
| 27 | C7 | `0x404075F0` | strb | `0x40E7AE47` | ⊤ (counter) | no |
| 28 | C7 | `0x40407614` | strb | `0x40E7AE47` | `3` | no |
| 29 | C7 | `0x40407670` | str | `0x40E4AE64` | ⊤ (MMIO bitfield) | no |
| 30 | C7 | `0x40407680` | str | `0x40E4AE64` | ⊤ (MMIO bitfield) | no |

No ALU result and no materialisation in any closure function equals a chain address.

### 4.3 The two registered code pointers

**(A) `0x40406C30` — timer/event callback.** R2 loads it (`0x404077B4`, pool `0x404077C8`) and
passes it in `r2` to `0x4006A0E4`. C3 saves it in `r5` (`0x4006A0EC`), builds the table base
`r4 = 0x40D650E4` (`0x4006A130`, pool `0x4006A184`), and writes it at `0x4006A144`:
`str r5,[r4,#8]` → **`0x40D650EC = 0x40406C30`**. The image word at `0x40D650EC` is `0` (the slot is
initialised at runtime); this is a genuine runtime registration, not a static table entry.

**(B) `0x404076BC` — `"IsrCallback"` thread entry.** C1 loads it (`0x40407758`, pool
`0x4040777C`) and passes it in `r1` to `0x40041138`. The DATA FLOW is:

```
0x40041144  E1A0E001  mov lr,r1          ; entry r1
0x40041164  E1A0200E  mov r2,lr          ; entry in r2
0x40041168  EBFF2C82  bl  0x4000C378
0x4000C398  E1A09002  mov sb,r2          ; entry in sb
0x4000C3F0  E1A02009  mov r2,sb          ; entry back in r2
0x4000C3F8  EB004D42  bl  0x4001F908
0x4001F9A0  E5842044  str r2,[r4,#0x44]  ; [task+0x44] = 0x404076BC
```

Neither value is a chain address. The names are confirmed from the pools:
`0x40B8FF54 = "IsrCallbackEventFlag"`, `0x40B8FF69 = "IsrCallback"`.

---

## 5. Slice-wide static materialisation (T186-C6)

For each of the five targets (`0x400DFE10`, `0x400DFD78`, `0x40207B60`, `0x400DEC84`,
`0x40402574`):

| Form | Result |
|---|---|
| raw little-endian dword, aligned or not | **zero**, except the host entry's own pool at `0x400DFE80` |
| LDR-literal site | **zero**, except the host entry's in-chain load `0x400DFE58` |
| MOV/MVN immediate (all cond, S ignored) | **zero** |
| MOVW/MOVT pair, **<=16-word window**, same Rd | **zero** (closes T-185 N3's "assembled from halves" blind spot) |
| ADR (`ADD/SUB` immediate, Rn=PC) | **zero** |

This is a **lexical/decoding census**, not a reachability proof; its known blind spot is arithmetic
construction, addressed in §6/§7.

---

## 6. Positive controls (T186-C7)

The resolver is not trusted because it returned "no":

| Control | Expected | Result |
|---|---|---|
| (a) real `add r1,r4,#4` with `r4 = 0x40D650E4` | `0x40D650E8` | **PASS** |
| (b) validated gate store `0x4001D190 strb r0,[r3,#0xD]`, `r3 = 0x40E4AE50` | address `0x40E4AE5D` | **PASS** |
| (c) synthetic `ldr r0,=0x400DF000 ; add r0,r0,#0xE10` | flagged as `0x400DFE10` | **PASS** |
| (d) synthetic `movw/movt` `0x400DFE10` | recorded as a materialisation | **PASS** |
| (e) synthetic `0x400DF000 + 0x10` | **not** flagged as a target | **PASS** |
| (f) separated `movw`/`movt` (one instruction between) | combined to `0x400DFE10` by the windowed scanner | **PASS** |

Control (c) is the critical one: the same code path that reports zero on the regions **does** flag a
base+const construction of a chain address when one exists.

---

## 7. Verdict (T186-C10)

**PASS-no-pointer.**

* R1, the only mount-arm-exclusive block, has **zero stores** and no chain-address materialisation.
* R2's only store is a stack push of a caller register and a return address; neither is a chain
  address.
* The 30 stores of the directly-reached closure contain exactly **two** runtime-registered code
  pointers — `0x40406C30` and `0x404076BC` — and neither is a chain address. The mechanism the
  blind spot hypothesised is therefore **instantiated and resolved**, not merely absent.
* Slice-wide, no static form materialises any of the five targets.

T-185's chain resolution stands; the surviving computed/runtime-pointer blind spot is closed for
the mount-arm regions and the startup closure the starter reaches.

---

## 8. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | R1 has zero stores | every aligned word in R1; all A32 store classes, both addressing-mode families; raw masks cross-checked against Capstone | a store executed by a **callee** of R1 (11 calls); a self-modifying/other-mode instruction; other images |
| N2 | R2's only store is the `PUSH` | every aligned word in R2; the same class set | as N1; the push's ⊤ `r4` could be anything at runtime, but it is popped and discarded |
| N3 | No closure store/ALU/materialisation resolves to a chain address | C1–C7 extents, caller-derived entry states, CFG-aware constant propagation | **callees of the closure** (C1/C3/C7 call many power/GPIO/queue helpers) are not followed; arithmetic construction in those shared callees is not censused |
| N4 | No static materialisation of the targets anywhere in the slice | raw dword, LDR-literal, MOV/MVN, MOVW/MOVT windowed, ADR | a **multi-instruction** arithmetic construction from a runtime/memory base; relocation; other images |
| N5 | The two registered pointers do not directly target the chain | direct branch targets of `0x40406C30`/`0x4006E49C` and `0x404076BC` | transitive reachability through their callees; a callback invoked with a different context |
| N6 | R2 is shared | two branch callers; `r0` values `0x14`/`0x64` | a computed/indirect caller; other images |
| N7 | The store classifier covers the listed classes | synthetic self-test, 13 + 6 cases | an A32 class not listed (e.g. `STREXB/H`, `STLEX`); Thumb/T32 code (the regions are A32, verified by prologue/branch coherence) |

**Runtime facts deliberately not claimed:** that a device takes the byte==1 arm; that the mount arm
executes; that the `"IsrCallback"` thread or the 0x40406C30 timer runs; that any store's ⊤ value is
not a target at runtime; that the pump ever receives a message. All findings are static and scoped
to the APP slice.

**The largest residual hole** is N3: the closure's callees (and R1's 11 calls) are shared generic
init/power/queue code. A base+const construction of a chain address inside one of them would not be
caught here. There is no evidence of one, and the slice-wide static forms are zero; this is the
next experiment.

---

## 9. Alternatives considered

1. **"A stack push of a target counts as a registration."** No: R2's push stores the caller's `r4`
   and a return address, and `pop {r4,lr}` at `0x404077C0` discards them. The value is not used as a
   function pointer.
2. **"R2 is mount-arm-exclusive, so its stores are only the mount arm's."** False: R2 has two
   callers, including the byte==0 dispatcher. The census covers both arms; the negative is stronger.
3. **"`0x40406C30` is the pump by another name."** No: it is a thunk
   `ldr r0,=0x413ACA60 ; mov r1,#0x100 ; mov r2,#0 ; b 0x4006E49C`, whose target
   (`ldr r0,[r0] ; b 0x4002A790`) is not the queue-1 dispatcher; the direct-target check in §4.3
   rules out the four chain addresses and the pump, though transitive reachability is not proven.
4. **"`0x404076BC` is the pump entry."** No: it is the `"IsrCallback"` thread entry; its direct
   targets (`0x40407398` tick, `0x401236CC`, `0x40406C64`, …) contain no chain address.
5. **"T-185's zero-static-occurrence premise is exactly zero for all four."** One qualification:
   the host entry has its own in-chain pool occurrence at `0x400DFE80`; no out-of-chain occurrence
   exists. This does not affect T-185's argument.

---

## 10. Single best next experiment

**Question:** does any **shared callee** executed by the mount arm construct one of the chain
addresses by base+const and store it?

**Method (offline, bounded, ~1–2 h):** run the same CFG-aware resolver over the one-hop callee
closure of R1's 11 calls and C1/C3/C7 (extents from the index where available, otherwise a verified
prologue-to-return scan), with unknown entry states. Report every `alu_hits` and every store whose
value set contains a target. Add a whole-slice filter on the existing co-occurrence candidates: for
each `ADD/SUB` immediate `d` and materialised base `B` pair that arithmetically yields a target,
check whether the defining `B` and the `ADD/SUB` occur in the **same basic block**; a negative rules
out the static-base arithmetic forms slice-wide.

**Why it is the smallest decisive step:** N3 is the only residual blind spot. A negative closes the
mount arm's "cannot reach the pump by any in-image form" claim at the same evidence grade as the
rest of T-185. A positive names the store and converts the fork to PASS-pointer-found.

**Stop condition:** PASS (no hit) / PASS-pointer-found (name the store and its reachability) /
INCONCLUSIVE (an extent cannot be established without extraction).

---

## 11. Reproduction and key addresses

```sh
python3 scripts/disassembly/t186_mountarm_pointer_census.py        # 160 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t186_mountarm_pointer_census.py -v     # (reserved; no extra output)
```

The script re-hashes the slice and index before the first query (hard exit 2 on mismatch), writes
nothing, and is deterministic.

| VA | slice offset | container offset | role |
|---|---|---|---|
| `0x4001CDA4` | `0x0001CDA4` | `0x009000AC4` | `beq 0x4001CDFC` arm branch |
| `0x4001CDA8`–`0x4001CDFC` | — | — | **R1**, byte==1 block (0 stores) |
| `0x4001CDEC` | `0x0001CDEC` | `0x009000B0C` | `mov r0,#0x64` (tick period) |
| `0x4001CDF8` | `0x0001CDF8` | `0x009000B18` | `B 0x404077A8` (mount-arm exit) |
| `0x4001CECC` / `0x4001CED0` | — | — | R1 pools: `0x40ADD780` / `0x40ADD790` |
| `0x400035E8` / `0x400035EC` | — | — | `BL devInitPrimary` / return address |
| `0x404077A8`–`0x404077C8` | — | — | **R2**, shared starter (1 store) |
| `0x404077B4` / `0x404077C8` | — | — | `ldr r2,=0x40406C30` / pool |
| `0x40400FF4` / `0x40400FF8` | — | — | dispatcher `mov r0,#0x14` / `BL 0x404077A8` |
| `0x4006A0E4`–`0x4006A194` | — | — | **C3**, event/timer registration |
| `0x4006A144` | `0x0006A144` | `0x00904DE64` | `str r5,[r4,#8]` → `0x40D650EC = 0x40406C30` |
| `0x40406C30`–`0x40406C40` | — | — | **C4**, event callback thunk |
| `0x404076BC`–`0x40407714` | — | — | **C6**, `"IsrCallback"` thread entry |
| `0x40407398`–`0x40407694` | — | — | **C7**, 100 ms tick body |
| `0x4001F9A0` | `0x0001F9A0` | `0x0090036C0` | `str r2,[r4,#0x44]` (thread entry registration) |
| `0x40D650EC` | `0x00D650EC` | `0x009D48E0C` | callback slot (image 0; runtime `0x40406C30`) |
| `0x400DFE10` | `0x000DFE10` | `0x0090C3B30` | launcher (target) |
| `0x400DFD78` | `0x000DFD78` | `0x0090C3A98` | host entry (target) |
| `0x40207B60` | `0x00207B60` | `0x0091EB880` | stub (target) |
| `0x400DEC84` | `0x000DEC84` | `0x0090C29A4` | `App_Main` (target) |
| `0x40402574` | `0x00402574` | `0x0093E6294` | queue-1 pump (extra target) |

---

## 12. Explicit non-claims

This report does **not** establish: that a retail device takes the byte==1 arm; that any code in
R1/R2/the closure executes; that the `"IsrCallback"` thread or the `0x40406C30` timer runs; that a
⊤ stack-spilled value is not a target at runtime; that the pump receives or dispatches any message;
that any callee of the censused regions is free of a chain-address construction; or anything about
the UPD, Linux or other images. It closes the mount-arm store/registration blind spot only. No
canonical grade is changed here — the lead promotes after independent validation.

## 13. Validator focus

1. Re-derive R1's zero store count and R2's single `PUSH` with an independent decoder, including
   the `BFI/UXTB` exclusion.
2. Re-derive R2's two callers and the `r0` values (`0x64` mount arm, `0x14` dispatcher), and the
   `lr` set `{0x400035EC, 0x40400FFC}`.
3. Re-derive the `0x4006A144` store: `r5 = r2 = 0x40406C30`, `r4 = 0x40D650E4`, destination
   `0x40D650EC`; confirm `0x40406C30` is a code pointer and not a chain address.
4. Re-derive the `0x404076BC` DATA FLOW `0x40407758 → 0x40041138 → 0x4000C378 → 0x4001F908 →
0x4001F9A0`.
5. Re-run the classifier self-test and the six positive controls; in particular, check that the
   `0x400DF000 + 0xE10` control is flagged.
6. Check the scoping of the static-materialisation census (MOVW/MOVT window, ADR, literal) and
   confirm N3's residual (closure callees) is disclosed, not claimed away.
