# T-185 — Arm membership of the `"host"` thread that runs the queue-1 pump loop

**Task:** T-185 (Linear `XHF-336`). **Agent:** `disassembly-analyst`. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear `XHF-13`); offline,
read-only static analysis. No device, no emulation, no writes under `firmware/`.
**The UPD slice was not opened.** Region is disjoint from T-184 (mask/clock windows and the DDR-init
consumer); no T-184 file or script was read or touched. Nothing here is promoted — the lead owns
canonical grades.

**Question (one, falsifiable).** T-180 (`4186573`) left T-176's leg iii — "the `0xF2000000`
consumer chain is launched by the byte==0-only `"host"` thread" — **INCONCLUSIVE**, with the
remediation note "trace the arm dispatch through `0x4066C4F4 → 0x40207A1C → 0x400DEC84`". Resolve
(a) who creates/launches the task that runs the pump loop at `0x400DEC84`, with the thread-create
call and its parameters; (b) classify that launcher by arm (byte==0-only / both / neither) with link
grades; (c) assign the fork verdict **PASS-byte0-only / PASS-both-arms / INCONCLUSIVE**.

---

## 0. Outcome

**PASS-byte0-only.** T-176's leg iii closes as stated. The `"host"` thread — the only task in the
APP slice that reaches `App_Main`'s pump loop — is created by a block that is entered **only** when
the `devInitPrimary` arm byte `[0x40E4AE5D] == 0`, and that byte is the boot byte
(`[0x40E38074]`)'s own value on cold boot (sole writer, same gate return). The complete chain, every
edge a singleton in the whole 14.9 MB slice:

```
boot fn 0x400037E8
  -> [0x40E38074] = gate() & 1           @0x400039BC   (sole writer)
  -> queues sysAppInit 0x40003498        @0x40003B40 (literal) + 0x40003B48 (B 0x4001F8CC)
sysAppInit (common pre-block, both arms)
  -> BL devInitPrimary 0x4001CD00        @0x400035E8
devInitPrimary
  -> ldrb r3,[0x40E4AE50+0xD]; cmp r3,#0 @0x4001CD9C/0x4001CDA0
  -> beq 0x4001CDFC                      @0x4001CDA4   (taken iff arm byte == 0)
  [byte==0 block [0x4001CDFC,0x4001CEB8), single entry, straight-line]
  -> BL launcher 0x400DFE10              @0x4001CE9C   (sole caller)
launcher 0x400DFE10  [0x400DFE10,0x400DFE7C), no B/Bcond]
  -> queue 1 create (r0=1)               @0x400DFE28/0x400DFE2C -> 0x40069844
  -> thread create 0x4000C420            @0x400DFE64
         r0 = "host" (0x40B11533), r2 = entry 0x400DFD78 (pool 0x400DFE80)
thread entry 0x400DFD78
  -> BL stub 0x40207B60                  @0x400DFDAC   (sole caller)
stub 0x40207B60  {mov r0,#0 ; mov r1,r0 ; b App_Main}
  -> B App_Main 0x400DEC84               @0x40207B68   (sole static entry to App_Main)
App_Main 0x400DEC84  [0x400DEC84,0x400DEFD8)
  -> BL pump 0x40402574                  @0x400DEFD0 ; B 0x400DEFD0 @0x400DEFD4
```

Downstream of the pump (`0x40402574 → 0x40400D50 → 0x404DB31C → 0x404D51B0 → 0x40517B18`) is
T-176/T-180's validated function-level chain and is **cited, not re-derived** here.

**Also corrected:** the T-180 remediation triple `0x4066C4F4 → 0x40207A1C → 0x400DEC84` is **not a
control-flow chain**. `0x4066C4F4` is the tail branch of case 2 of a camera-log dump dispatcher and
targets `0x40207A1C`, which is `LOG_CameraLogDump`, a leaf formatter that returns to its caller and
does not reach `App_Main` (§3). The real launcher chain is the one above; the T-180 note's endpoints
`0x40207A1C` and `0x400DEC84` are adjacent in the Ghidra index only.

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT` |
| Size | 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — **recomputed, matches** (script fails closed) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` — recomputed, matches |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash-pinned slice, A32 B/BL/BLX(imm) + LDR-literal + MOVW/MOVT decoders, branch arithmetic); Capstone 5.0.7 as a **second decoder only** (no assertion depends on it); independent raw-word/mask scans in the task script |
| Reproduction | `python3 scripts/disassembly/t185_host_thread_arm.py` → **101 PASS, 0 FAIL, exit 0** (`-v` adds context dumps) |
| REA / Ghidra | Not used: the Ghidra provider is unconfigured (as recorded by T-157/T-160/T-164/T-180) and the input is a raw slice with no container format. REA adds nothing over the bounded A32 decoders here; this is a documented limitation, not a silent substitution. |

**Address convention.** `VA = 0x40000000 + file_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the
physical load address is UNKNOWN). Slice offset = `VA − 0x40000000`; container absolute offset =
`0x8FE3D20 + slice offset`. Every range below is **end-exclusive** `[start, end)`.

**Cited context (claim cards only; every word this report relies on is re-derived by the script):**
T-176 @ `d80f586` (leg iii, the chain and the three legs); T-180 @ `4186573` (narrowing + the
remediation triple); T-157 @ `5b6a9e8` and T-164 @ `8c6f4d4` (boot-arm split, `[0x40E4AE5D]` branch,
gate formula); T-160 @ `1d934af` (arm census, `devInitPrimary`, `[0x40E4AE5D]` writer); T-166/T-170
(queue-1 creation and arm classification, as cited by T-176).

### Claim index

| ID | Claim | Verdict |
|---|---|---|
| T185-C0 | Provenance and decoder controls (slice/index hashes; independent branch arithmetic; Cond/link checks) | **PASS** |
| T185-C1 | `App_Main 0x400DEC84` has exactly one static entry: `B @0x40207B68`; zero literal/raw/MOVW/ADR references | **PASS** |
| T185-C2 | The stub `0x40207B60` has exactly one caller (`BL @0x400DFDAC`) and tail-branches to `App_Main` | **PASS** |
| T185-C3 | The thread entry `0x400DFD78` is materialised exactly once (pool `0x400DFE80`); the create call passes name `"host"` in `r0` and that entry in `r2` | **PASS** |
| T185-C4 | The launcher `0x400DFE10` has exactly one static caller (`BL @0x4001CE9C`) and creates the thread unconditionally | **PASS** |
| T185-C5 | That call lies inside the single-entry byte==0 block `[0x4001CDFC,0x4001CEB8)`; the byte==1 path exits with `B 0x404077A8` and cannot reach it | **PASS** |
| T185-C6 | `[0x40E4AE5D]` has one writer (the gate's positive path, `0x4001D190`), which is the same return that writes the boot byte `=1` | **PASS** |
| T185-C7 | The T-180 triple `0x4066C4F4 → 0x40207A1C` is a log-dump path, not a launcher chain; `0x40207A1C` never reaches `App_Main` | **PASS (correction)** |
| T185-C8 | `App_Main`'s terminal loop is `BL 0x40402574; B self`; no external entry into the loop block | **PASS** |
| T185-C9 | Launcher arm classification: **byte==0-only** | **PASS** |
| T185-C10 | Completeness: no other static route to `App_Main`, the stub, the entry or the launcher in this slice | **PASS (scoped)** |

---

## 2. (a) The launcher chain, link by link

### 2.1 The creator of the `"host"` thread — `0x400DFE10`

`[0x400DFE10, 0x400DFE7C)` is a straight-line function (no `B`/`Bcond`; four `BL`s only):

```
0x400DFE10  E92D4070  push {r4,r5,r6,lr}
0x400DFE14  E59F6060  ldr  r6,=0x40D6D01C          ; in-image task-attr record
0x400DFE1C  E1D610B2  ldrh r1,[r6,#2]
0x400DFE20  E3A00001  mov  r0,#1
0x400DFE24  EBFE267E  bl   0x40069824              ; queue primitive (attr/clear)
0x400DFE28  E3A00001  mov  r0,#1                    ; <-- queue id 1
0x400DFE2C  EBFE2684  bl   0x40069844              ; queue 1 create (T-176 leg i)
0x400DFE38..48        add r1,sp,#8 ; r0=1 ; str {0x10,0} ; bl 0x4006993C (queue attrs)
0x400DFE4C  E5963004  ldr  r3,[r6,#4]                ; [0x40D6D020] = 0x1F40 (8000 B)
0x400DFE50  E1A01005  mov  r1,r5 (=0x10)             ; priority 16
0x400DFE54  E58D3000  str  r3,[sp]                   ; [sp] = stack size
0x400DFE58  E59F2020  ldr  r2,=0x400DFD78            ; <-- thread ENTRY (pool 0x400DFE80)
0x400DFE5C  E1A03004  mov  r3,r4 (=0)                ; arg = 0
0x400DFE60  E59F001C  ldr  r0,=0x40B11533            ; <-- NAME "host" (pool 0x400DFE84)
0x400DFE64  EBFCB16D  bl   0x4000C420              ; thread create
0x400DFE68  E59F3018  ldr  r3,=0x40E6BCA4 ; str r0,[r3,#4]   ; store handle (BSS)
0x400DFE70  E1A00004  mov  r0,r4 ; pop {r4,r5,r6,pc}          ; returns 0
```

`0x4000C420` is a thin wrapper over `0x4000C378` (task alloc + `0x4001F908`); `0x4000C378`
forwards the caller's `r0` (name), `r2` (entry) and `r3` (arg) as `r1`/`r2`/`r3` to `0x4001F908`
after moving the allocated task into `r0`. Parameter order is confirmed against a second create
site, the `"ampfs"` thread at `0x400248A0` (`r0` = name pool, `r1` = priority `0xE`, `r2` = entry
pool, `r3` = 0, `[sp]` = `0x1000`). So the host thread is created with **name `"host"` and entry
`0x400DFD78`**. `"host"` is the exact NUL-terminated run at `0x40B11533` (`host\0`); the entry word
`0x400DFD78` occurs **exactly once** in the slice, at pool `0x400DFE80`.

**The launcher is unconditional.** Once `0x400DFE10` is entered, there is no conditional branch
between entry and the thread create, so the thread is always created (the queue create result is not
tested; the thread handle is just stored).

### 2.2 The thread entry — `0x400DFD78`

```
0x400DFD78  E92D4008  push {r3,lr}
0x400DFD7C  EB012020  bl   0x40127e04            ; per-thread init
0x400DFD80  E59F303C  ldr  r3,=0x40D6D01C ; ldrh r3,[r3]
0x400DFD88  E3530000  cmp  r3,#0 ; beq 0x400DFD98
0x400DFD90  EBFCBE44  bl   0x4000f6a8            ; attr != 0 branch
0x400DFD94  EA000004  b    0x400DFDAC
0x400DFD98  E59F3028  ldr  r3,=0x40E6BCA4 ; ldr r3,[r3]
0x400DFDA0  E3530000  cmp  r3,#0 ; beq 0x400DFDAC
0x400DFDA8  E12FFF33  blx  r3                    ; optional runtime hook (see §6 N5)
0x400DFDAC  EB049F6B  bl   0x40207B60            ; <-- the ONLY caller of the stub
0x400DFDB0..BC        log + 0x4000C448 ; pop {r3,lr}
0x400DFDC0  EAFE2696  b    0x40069820            ; task exit (never returns)
```

Both conditional branches land at `0x400DFD98` or `0x400DFDAC`; every path reaches the `BL` at
`0x400DFDAC`.

### 2.3 The stub and `App_Main`

```
0x40207B60  E3A00000  mov r0,#0
0x40207B64  E1A01000  mov r1,r0
0x40207B68  EAFB5C45  b   0x400DEC84          ; <-- the ONLY static entry to App_Main
```

`App_Main` (`[0x400DEC84, 0x400DEFD8)`) names itself via the pool at `0x400DEFDC` →
`0x40AF6CD9` `"App_Main"`; its init preamble ends in the terminal loop:

```
0x400DEFD0  EB0C8D67  bl 0x40402574         ; queue-1 pump
0x400DEFD4  EAFFFFFD  b  0x400DEFD0         ; forever
```

`0x400DEFD8` is the literal pool (`0x40AFA11C` `"#S#%s#N#"`, `0x40AF6CD9` `"App_Main"`), i.e. the
end of the function. No branch from outside `[0x400DEC84,0x400DEFD8)` lands on the loop block.

### 2.4 The creator's own call chain (above `0x400DFE10`)

`0x400DFE10` has **exactly one** static caller: `0x4001CE9C`, in `devInitPrimary`. The call chain
above it:

| Link | Word/evidence | Grade |
|---|---|---|
| boot fn `0x400037E8` — sole entry `B @0x40001034`; writes `[0x40E38074]` at `0x400039BC` from `r0&1` of `BL 0x4001D0DC @0x400039AC`; queues `sysAppInit` via `ldr r0,=0x40003498` (`0x40003B40`, pool `0x40003B80`) + `B 0x4001F8CC` (`0x40003B48`) | words | **DIRECT** (queue: DATA FLOW) |
| `sysAppInit 0x40003498` — sole pointer reference is that pool; common pre-block `BL 0x4001CD00 @0x400035E8`, **before** the boot-byte branch at `0x400035FC`/`0x40003608` | words | **DIRECT** |
| `devInitPrimary 0x4001CD00` — sole caller `0x400035E8`; `r5 = 0x40E4AE50` (`0x4001CD58`, pool `0x4001CEC8`); `ldrb r3,[r5,#0xD]` (`0x4001CD9C`); `cmp r3,r4` with `r4=0` (`0x4001CD28`, no rewrite before the compare); `beq 0x4001CDFC` (`0x4001CDA4`, cond EQ) | words | **DIRECT** |
| byte==1 path `[0x4001CDA8,0x4001CDFC)` ends `B 0x404077A8` (`0x4001CDF8`, cond AL): it cannot fall into or branch to the byte==0 block | words + branch-target census | **DIRECT (scoped negative)** |
| byte==0 block `[0x4001CDFC,0x4001CEB8)` — **single entry** (`0x4001CDA4`), one internal conditional (`0x4001CE28 → 0x4001CE34`), straight-line to `BL 0x400DFE10 @0x4001CE9C` | words + target census | **DIRECT** |
| launcher `0x400DFE10` — sole caller `0x4001CE9C`; creates queue 1 and the `"host"` thread unconditionally | words | **DIRECT** |

Only the task-create ABI detail (which register/stack slot is priority vs stack size) is inferred by
pattern-matching a second create site; the **entry** and **name** parameters, which the claim needs,
are pinned by their own raw words and single pool occurrences.

---

## 3. Correction to the T-180 remediation triple

T-180 §"What the lead should narrow" named the arm trace as
`0x4066C4F4 → 0x40207A1C → 0x400DEC84`. That is **not** a control-flow chain:

* `0x4066C4F4` (`EAEE6D48`, cond AL, `B`) is the tail branch of **case 2** of a 5-case
  `ldrls pc,[pc,r3,lsl#2]` dispatcher at `0x4066C44C` (table `0x4066C488` =
  `{0x4066C49C, 0x4066C4BC, 0x4066C4DC, 0x4066C4F8, 0x4066C510}`; `0x4066C4F4` is **not** a table
  entry).
* Its target `0x40207A1C` is `LOG_CameraLogDump` — a leaf formatter that emits
  `"===== [%s] =====\n"`, the `PrintTimes_*` fields, and ends
  `pop {r3,r4,r5,lr}; B 0x40004064` (tail call to the log print). It has exactly one caller (the
  `0x4066C4F4` tail branch), zero literal references, and **no branch reaching `0x400DEC84`**.
* `App_Main` has exactly **one** branch reference in the whole slice, from `0x40207B68`.

So the Ghidra function record for the stub carries the note "body starts `0x400DEC84`"
(a tail-branch chain), which makes `0x40207A1C`, the stub and `App_Main` adjacent in the index; the
T-180 triple is that adjacency, not a call graph. The launcher arm trace is §2 above.

---

## 4. (b) Per-arm classification

### 4.1 The arm byte identity

`devInitPrimary` reads `byte[0x40E4AE5D]` (base `0x40E4AE50`, offset `0xD`). That byte's **only**
writer in the slice is the gate evaluator's positive-return path:

```
0x4001D18C  E3A00001  mov  r0,#1
0x4001D190  E5C3000D  strb r0,[r3,#0xD]      ; r3 = 0x40E4AE50
...
0x4001D1AC  E3A00000  mov  r0,#0              ; negative path does not write
```

and the boot byte is written from the *same* call's return value:

```
0x400039AC  EB0065CA  bl   0x4001D0DC        ; sole caller of the gate
0x400039B4  E2000001  and  r0,r0,#1
0x400039BC  E5C30000  strb r0,[r3]           ; [0x40E38074]  (sole writer)
```

Census (method in the script): 32 LDR-literal references to base `0x40E4AE50`, of which exactly one
is followed by a store at offset `0xD` (`0x4001D190`); 11 absolute-address references to
`0x40E4AE5D`, **all loads**; no `MOVW/MOVT` pair builds either address; the gate evaluator has one
caller. Therefore, on cold boot (BSS 0, one evaluation, before `sysAppInit` is queued):

> `[0x40E4AE5D] == 1` ⇔ the gate returned 1 ⇔ `[0x40E38074] == 1`.

The `BEQ` at `0x4001CDA4` is taken iff `[0x40E4AE5D] == 0`, i.e. iff the boot byte is **0**.

### 4.2 Classification

| Node | byte==0 arm (`[0x40E4AE5D]==0`, full `appInit` profile) | byte==1 arm (`[0x40E4AE5D]==1`, short path + disk mount) | Basis |
|---|---|---|---|
| `devInitPrimary 0x4001CD00` | runs | runs | common pre-block `0x400035E8`; both arms (T-160) |
| byte==0 block `[0x4001CDFC,0x4001CEB8)` | **live** | **unreachable** — byte==1 path exits `B 0x404077A8` at `0x4001CDF8` | single entry `0x4001CDA4`; no other branch target in the block |
| launcher `0x400DFE10` | **live** | **not called** | sole caller `0x4001CE9C` is in that block |
| queue 1 create `0x400DFE2C` | **live** | **not executed** | inside the launcher (T-176 leg i, validated) |
| thread `"host"` / entry `0x400DFD78` | **created** | **not created** | unconditional create inside the launcher; the entry word occurs once |
| stub `0x40207B60` | **reached** | not reached | sole caller is the thread entry |
| `App_Main 0x400DEC84` / pump loop | **reached** | not reached | sole entry is the stub |
| `LOG_CameraLogDump` path (`0x4066C4F4`) | unrelated | unrelated | a log dump, not a launcher (§3) |

**Intersection with T-160's arm census.** T-160's byte==1-exclusive addresses
`{0x4001C918, 0x4067D3D8, 0x40124A38, 0x40124B74, 0x404077A8}` (and the byte==1 `cmdTaskInit`
call site `0x4000360C`; `cmdTaskInit` itself is called on both arms per T-157) contain **none** of the
launcher nodes (`0x400DFE10`, `0x400DFD78`, `0x40207B60`, `0x400DEC84`) or the pump `0x40402574`.
T-160's both-arm set contains `devInitPrimary` **as a function** (common pre-block) — this task refines
that: the function runs on both arms, but its host-thread creation block is byte==0-only. The
`0x4001CDF8 B 0x404077A8` mount-arm exit is the same `[0x40E4AE5D]` gate T-160 (T160-C12/C13) and
T-164 validated.

**Intersection with the validated boot split (T-157/T-164).** T-157 established the boot byte is
overwritten by the gate before `sysAppInit` is queued (image byte `0x09` is dead on this route) and
that both arms install the `Cmd` task; T-164 re-derived it (`SUSTAIN`). The launcher sits in the
**byte==0 full-init profile** (the arm that also runs `appInit`/`appInit2`), not in the byte==1 short
path.

### 4.3 Link grades for the launcher chain

| Link | Grade |
|---|---|
| G1 boot fn → boot byte (`0x400039BC`) | **DIRECT** |
| G2 boot fn → `sysAppInit` (single literal pointer + queue helper) | **DIRECT / DATA FLOW** |
| G3 `sysAppInit` → `devInitPrimary` (`BL @0x400035E8`, single caller) | **DIRECT** |
| G4 `devInitPrimary` → arm byte read + `BEQ` (`0x4001CD9C/0x4001CDA4`) | **DIRECT** |
| G5 `[0x40E4AE5D]==0` ⇔ boot byte==0 (sole writer; same gate return) | **DIRECT** |
| G6 byte==0 block single entry → `BL 0x400DFE10 @0x4001CE9C` | **DIRECT** |
| G7 `0x4001CE9C` → launcher (single caller) | **DIRECT** |
| G8 launcher → entry `0x400DFD78` in `r2`, name `"host"` in `r0`, `BL 0x4000C420` | **DIRECT** |
| G9 entry address materialised exactly once (pool `0x400DFE80`) | **DIRECT + scoped negative** |
| G10 `0x400DFD78` → stub (`BL @0x400DFDAC`, single caller) | **DIRECT** |
| G11 stub → `App_Main` (`B @0x40207B68`, the only static entry) | **DIRECT** |
| G12 `App_Main` → pump (`BL @0x400DEFD0`) | **DIRECT** |
| G13 no other static route to any node | **DIRECT (scoped negative; §6)** |

---

## 5. (c) Verdict

**PASS-byte0-only.** The `"host"` thread and the pump loop it runs are created/entered only in the
byte==0 arm. T-176's leg iii is confirmed as stated; the record needs **no both-arms correction**.
The mount-arm verdict is unchanged (it stands on validated legs i+ii, per Failure F53's scoping);
leg iii is no longer an INCONCLUSIVE. The only record correction is to T-180's *remediation pointer*
(§3), not to its verdict.

---

## 6. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | `App_Main 0x400DEC84` has one static entry (`0x40207B68`) | every aligned word; A32 B/BL/BLX(imm) both classes; LDR-literal; raw 4-byte pattern anywhere; MOVW/MOVT pairs; ADR (ADD/SUB-imm, Rn=PC) | an address **computed** by arithmetic from another base; a runtime-built table written by another image; other boot stages/images (UPD out of scope) |
| N2 | The stub `0x40207B60` has one caller and zero data references | as N1 | as N1 |
| N3 | The thread entry `0x400DFD78` is materialised exactly once (pool `0x400DFE80`) | raw 4-byte pattern census, aligned or not | a value assembled from halves and stored at runtime; arithmetic construction |
| N4 | The launcher `0x400DFE10` has one caller and zero data references | as N1 | as N1; a computed call into it |
| N5 | `0x400DFD78` always reaches the stub's `BL` when scheduled | static CFG: both conditionals land ≤ `0x400DFDAC`; no branch skips it | **runtime liveness:** the optional hook `[0x40E6BCA4]` is called `blx` before the stub; if it never returns, the pump loop never starts. This is a runtime fact, not an arm fact. |
| N6 | `[0x40E4AE5D]` has one writer (`0x4001D190`) | 32 base literals + 11 absolute literals + MOVW/MOVT; bounded backward base resolution | a base copied through a non-trivial ALU chain beyond the window; wider stores covering `+0xD`; DMA/device writes; other images |
| N7 | The byte==0 block has a single entry and no branch to it from the byte==1 path | branch-target census in `[0x4001CDFC,0x4001CEB8)`; the byte==1 path ends in an AL `B` | computed `pc` writes / `pop {pc}` into the block (no pointer to any address in the block exists: raw census) |
| N8 | The T-180 triple is not a chain | target census of `0x40207A1C` and `0x400DEC84` | none material — both are exhaustive for direct/static forms |

**Runtime facts deliberately not claimed:** whether a given device boots with the boot byte 0;
whether the optional hook returns; whether any task actually runs; whether the pump ever receives a
message. The classification is static, scoped to the APP slice.

---

## 7. Alternatives considered

1. **"The launcher runs in both arms because `devInitPrimary` runs in both arms."** Excluded: the
   *function* is called on both arms, but the create block is reached only through the
   `[0x40E4AE5D]==0` `BEQ`; the byte==1 path exits with `B 0x404077A8` and no branch enters the
   block.
2. **"Another task also runs the pump loop."** Not in this slice: `App_Main` has one branch entry,
   the stub has one caller, and the thread entry is materialised once. Any second task would need a
   computed target (N1–N4).
3. **"`[0x40E4AE5D]` could be a separate mode flag."** Excluded by the writer census: its sole
   writer is the gate's positive path, which is byte-for-byte the return value that writes the boot
   byte. T-157/T-164's formula and side-effect chain agree.
4. **"The `0x4066C4F4 → 0x40207A1C` path is an alternate launcher."** Excluded: `0x40207A1C` is
   `LOG_CameraLogDump`, a leaf formatter with one caller and no path to `App_Main`.
5. **"T-176's chain notation `0x400DFD78 → 0x40207B60 → 0x400DEC84` was a guess."** It is now
   confirmed word-for-word; T-176's only defect in this leg was the unproven arm polarity.

---

## 8. Single best next experiment

**Question:** is the mount arm's `B 0x404077A8` worker (the `IsrCallback` tick, `[0x40407398,
0x404076BC)` per T-176) able to *indirectly* reach the pump through a registered callback or a
runtime function pointer, i.e. does any pointer it installs name `App_Main`, the stub, the entry or
the launcher by construction?

**Method (offline, ~2–3 h, ~3 functions):** census every store of a code pointer in the
`devInitPrimary` byte==1 block `[0x4001CDA8,0x4001CDFC)` and in `0x404077A8`'s extent, resolve each
stored constant, and check whether any equals `0x400DEC84`, `0x40207B60`, `0x400DFD78` or
`0x400DFE10` (including arithmetic construction `base+const`). If none does, the byte==0-only
classification is complete even against runtime-registered pointers.

**Why it is the smallest decisive step:** the raw census already rules out any static
materialisation of these four addresses; the only surviving route is a pointer built at runtime. A
pointer-store census over the two mount-arm regions closes that last blind spot without touching the
UPD slice, hardware or the shared T-184 region.

---

## 9. Reproduction and key addresses

```sh
python3 scripts/disassembly/t185_host_thread_arm.py        # 101 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t185_host_thread_arm.py -v     # + Capstone context dumps
```

The script re-hashes the slice via `xhalf.load_slice` before the first query (hard exit 2 on
mismatch), re-hashes the index, asserts every cited word, recomputes every branch target by raw
imm24 arithmetic, and writes nothing.

| VA | slice offset | container offset | role |
|---|---|---|---|
| `0x400037E8` | `0x000037E8` | `0x008FE7508` | boot fn; writes boot byte, queues `sysAppInit` |
| `0x400039AC` | `0x000039AC` | `0x008FE76CC` | sole `BL 0x4001D0DC` (gate) |
| `0x400039BC` | `0x000039BC` | `0x008FE76DC` | sole writer `[0x40E38074]` |
| `0x40003B40` / `0x40003B48` | `0x00003B40` / `0x00003B48` | `0x008FE7860` / `0x008FE7868` | `sysAppInit` pointer + queue tail |
| `0x40003498` | `0x00003498` | `0x008FE71B8` | `sysAppInit` |
| `0x400035E8` | `0x000035E8` | `0x008FE7308` | sole `BL devInitPrimary` |
| `0x400035FC` / `0x40003608` | `0x000035FC` / `0x00003608` | `0x008FE731C` / `0x008FE7328` | boot-byte branch (T-157/T-164) |
| `0x4001CD00` | `0x0001CD00` | `0x009000A20` | `devInitPrimary` |
| `0x4001CD28` | `0x0001CD28` | `0x009000A48` | `r4 = 0` |
| `0x4001CD58` | `0x0001CD58` | `0x009000A78` | `r5 = 0x40E4AE50` |
| `0x4001CD9C` / `0x4001CDA0` | `0x0001CD9C` / `0x0001CDA0` | `0x009000ABC` / `0x009000AC0` | `ldrb` + `cmp` |
| `0x4001CDA4` | `0x0001CDA4` | `0x009000AC4` | `beq 0x4001CDFC` (arm branch) |
| `0x4001CDA8`–`0x4001CDFC` | — | — | byte==1 path; `B 0x404077A8` at `0x4001CDF8` |
| `0x4001CDFC`–`0x4001CEB4` | — | — | byte==0 block (`[0x4001CDFC,0x4001CEB8)`) |
| `0x4001CE9C` | `0x0001CE9C` | `0x009000BBC` | sole `BL 0x400DFE10` |
| `0x4001D0DC` | `0x0001D0DC` | `0x009000DFC` | gate evaluator |
| `0x4001D18C` / `0x4001D190` | `0x0001D18C` / `0x0001D190` | `0x009000EAC` / `0x009000EB0` | `r0=1`; sole `strb [..,#0xD]` |
| `0x400DFD78` | `0x000DFD78` | `0x0090C3A98` | `"host"` thread entry |
| `0x400DFDAC` | `0x000DFDAC` | `0x0090C3ACC` | sole `BL 0x40207B60` |
| `0x400DFE10` | `0x000DFE10` | `0x0090C3B30` | launcher (queue 1 + thread) |
| `0x400DFE28` / `0x400DFE2C` | `0x000DFE28` / `0x000DFE2C` | `0x0090C3B48` / `0x0090C3B4C` | `r0=1`; queue-1 create |
| `0x400DFE58` / `0x400DFE60` / `0x400DFE64` | `0x000DFE58` / `0x000DFE60` / `0x000DFE64` | `0x0090C3B78` / `0x0090C3B80` / `0x0090C3B84` | entry `r2` / name `r0` / thread create |
| `0x400DFE80` / `0x400DFE84` | `0x000DFE80` / `0x000DFE84` | `0x0090C3BA0` / `0x0090C3BA4` | pools: `0x400DFD78` / `0x40B11533` `"host"` |
| `0x400DEC84` | `0x000DEC84` | `0x0090C29A4` | `App_Main` (`[0x400DEC84,0x400DEFD8)`) |
| `0x400DEFD0` / `0x400DEFD4` | `0x000DEFD0` / `0x000DEFD4` | `0x0090C2CF0` / `0x0090C2CF4` | `BL pump` / `B self` |
| `0x40207B60` / `0x40207B68` | `0x00207B60` / `0x00207B68` | `0x0091EB880` / `0x0091EB888` | stub / sole `B App_Main` |
| `0x40207A1C` | `0x00207A1C` | `0x0091EB73C` | `LOG_CameraLogDump` (T-180 triple correction) |
| `0x4066C44C` / `0x4066C4F4` | `0x0066C44C` / `0x0066C4F4` | `0x00965016C` / `0x009650214` | log-dump dispatcher / case-2 tail `B` |
| `0x40402574` | `0x00402574` | `0x0093E6294` | queue-1 pump (T-176/T-180) |
| `0x40400D50` | `0x00400D50` | `0x0093E4A70` | central dispatcher (T-176/T-180) |

---

## 10. Explicit non-claims

This report does **not** establish: that a retail device takes the byte==0 arm; that the boot byte is
0 (`0x40E38074` image value `0x09` is dead on this route, T-157); that the optional `[0x40E6BCA4]`
hook returns; that the `"host"` task is scheduled; that the pump receives or dispatches any message;
that `ModeSet(4)`/`UsbStart(1)` executes; or anything about the UPD or Linux images. It closes
**leg iii's polarity** only; the mount-arm verdict remains founded on validated legs i+ii. No
canonical grade is changed here — the lead promotes after independent validation.

**Validator focus.** (1) Re-derive the four singleton references (`0x40207B68→App_Main`,
`0x400DFDAC→stub`, `0x400DFE58→entry`, `0x4001CE9C→launcher`) with an independent reference finder,
including the raw-dword census. (2) Re-derive the `devInitPrimary` arm branch and the
`[0x40E4AE5D]` sole-writer census, including the 32 base literals and 11 absolute literals. (3) Check
that `0x40207A1C` is `LOG_CameraLogDump` and has no path to `App_Main` (the T-180 correction).
(4) Confirm the create-call parameter roles against `0x4000C378`/`0x4001F908` or a second create
site.
