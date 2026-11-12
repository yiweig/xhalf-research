# T-027 — `0x40D73350` JPEG table: no in-image consumer; encoder route refuted (bounded)

**Task:** T-027 (2026-11-11). **Scope:** read-only static analysis of the already-extracted 2.00
main app. No extraction, execution/emulation, device work, original reads, firmware writes, or
config changes. REA/Ghidra was opened for this task and **closed** at the end (result `null`, no
snapshot written).

**Input (hash re-verified):** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`,
14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`.

`VA = 0x40000000 + f` (PROVISIONAL strong link/virtual base), `orig = 0x8FE3D20 + f`; physical
load UNKNOWN. No runtime observation is implied.

**REA/Ghidra settings (recorded).** `rea-workflow` v1 → **Ghidra 12.1.4**, `raw-binary`,
`architecture: arm`, `language_id: ARM:LE:32:v7`, `entry_point 0x40000000`, `BinaryLoader`,
default analyzer, one segment `[0x40000000,0x40E38400)`. Evidence IDs (full inspectable returns
were captured in this task's tool history; the session ledger is ephemeral, so the decisive
pseudocode/instruction excerpts are quoted below): installer `ev_4bb0286c…`, queue/semaphore
create `ev_344a45da…`, object init `ev_c7680a2f…`, command send `ev_b9def3bc…` and `ev_5f85cdde…`,
table user `ev_3452893f…`, encoder `ev_2f9cb54d…`, encoder wrappers `ev_505ac500…` /
`ev_ce50ea4f…`, block-target handlers `ev_d1c7b277…`, `ev_ea341aec…`, `ev_6bcd0043…`,
`ev_0ebf46ce…`. Target closed.

---

## 1. Claims

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T027-1** | Input matches the recorded hash; read-only scope observed | **PASS** | CONFIRMED |
| **T027-2** | The 0x40D73350 words are exactly as quoted in §2 (28 words re-read); no stride/record grammar is asserted | **PASS** | CONFIRMED (bytes) |
| **T027-3** | `0x4016CF34` installs `[OBJ+0xD4] = 0x40D73350` (OBJ = `0x40F2B7BC`) and writes `+0xD8=0xB`, `+0xDC=0x300`, `+0xE0=6`, `+0xE4=handle`, `+0xFC=0x40B09881`, `+0x10=0x40F2B890` | **PASS** | CONFIRMED |
| **T027-4** | Only **four** code sites use the block base `0x40D73350`: the installer store, two setters of `+0xB0`/`+0xB4`, and one reader of `+0xB0`/`+0xB4`. No code reads the table part | **PASS** | CONFIRMED |
| **T027-5** | The handler words (`0x4016CC70/…/0x4016D110/0x4016CA44`) exist **only** inside the table; `0x4016D110` has zero `BL`, zero `BLX-imm`, zero literal callers | **PASS** | CONFIRMED (bounded) |
| **T027-6** | No instruction reads `[OBJ+0xD4]`; the table pointer is write-only in this image | **PASS** | CONFIRMED (bounded) |
| **T027-7** | Sender side exists: `0x4016CADC` sets `[[OBJ+0x10]+8]=0x305` and sends opcode `0x385` through `0x40190784([[OBJ+0x10]], 0x385)` → `0x4006993C(channel, msg)`; the table record at `+0x50` is `{0x305,0x385,0x4016D110}` | **PASS** (values) | CONFIRMED (values) / UNKNOWN (dispatch) |
| **T027-8** | An indirect call `table[0x40D733A8] → 0x4016D110` is established | **FAIL within B** | refuted in-image; out-of-image consumer UNKNOWN |
| **T027-9** | `0x4016D110` is a concrete image/JPEG encode-and-size routine, not a log stub: it computes target sizes, sets `[obj+0x30]=0x40000`, and calls `0x40199F84` (11 args: dimensions/strides/quality/destination) and `0x4019A0AC` (9 args) | **PASS** | CONFIRMED (behaviour) / UNKNOWN (encode core target) |
| **T027-10** | The encode core is an **indirect runtime function pointer**: `0x40199F84` calls `[0x40F8203C]`, `0x4019A0AC` calls `[0x40F8203C+8]` | **PASS** | CONFIRMED (mechanism) / UNKNOWN (registration site and target) |
| **T027-11** | The T-026 writer does **not** call `0x4016D110` and has no `BLX/BX-reg`; it only calls `0x4016D074` (size estimator) near the encode logic | **PASS** | CONFIRMED |
| **T027-12** | T-026 buffer/getter correction: the getters are **single-deref** `[0x40F82094+0xC8]` (buffer) and `[0x40F82094+0xC4]` (length); the writer calls `0x401A0C98(1, buf, size)` at `0x4016B0AC` (setup) and `(0,0,0)` at `0x4016B010` (teardown) | **PASS** | CONFIRMED |
| **T027-13** | A connected still request → **encoder** → file path is demonstrated | **INCONCLUSIVE / FAIL as a connectivity claim** | the file-write half is connected; the encoder half is not |

No RAW/UI/burst/sensor claim is made. "Code present" is not "code executed".

---

## 2. The block words, read directly (no inherited grammar)

```
0x40D73350  00000300 00000380 4016cc70 00000301
0x40D73360  00000301 00000381 4016cd78 00000302
0x40D73370  00000302 00000382 4016cb44 00000303
0x40D73380  00000303 00000383 4016d940 00000304
0x40D73390  00000304 00000384 4016cadc fffffffe
0x40D733A0  00000305 00000385 4016d110 00000306
0x40D733B0  00000306 00000386 4016ca44 00000307
```

Observations, not interpretation: the region mixes small integers (0x300–0x386), six code pointers,
and a `0xFFFFFFFE` word. **No record stride, "triple" or "mixed record" grammar is adopted here**
because no reader exists to decide it. The sentinel's meaning is likewise undetermined.

---

## 3. Installer (`0x4016CF34`, `[0x4016CF34,0x4016CFE8)`)

```
0x4016CF74  EBFAF4E5  bl   0x4002A310        ; create "JPG_BK" object (1,4)
0x4016CFA0  E59F304C  ldr  r3,=0x40D73350
0x4016CFA4  E58430D4  str  r3,[r4,#0xD4]     ; table pointer
0x4016CFAC  E58430D8  str  r3,[r4,#0xD8]     ; r3=0xB
0x4016CFB4  E58430DC  str  r3,[r4,#0xDC]     ; r3=0x300
0x4016CFBC  E58430E0  str  r3,[r4,#0xE0]     ; r3=6
0x4016CFC4  E58430E4  str  r3,[r4,#0xE4]     ; = [OBJ+0xD0] (created object)
0x4016CFD8  E58430FC  str  r3,[r4,#0xFC]     ; 0x40B09881
0x4016CFE0  E5843010  str  r3,[r4,#0x10]     ; 0x40F2B890
```

`0x4002A310` is **not** a task/queue-with-entry. Its pseudocode allocates `param_3*param_2*4+0x38`
and calls `0x40041000`, which initialises a wait-list object (type tag `DAT_400410ac`, waiter links
at +0x30/+0x34, counter `DAT_400410a8`). `0x4002A444` frees it via `0x400585B8`. So the created
object behaves like a **semaphore/event**, not a message queue with a dispatch loop.

---

## 4. Who reads the block? (the decisive negative)

Every aligned word in B was checked for the value `0x40D73350`; exactly four sites exist:

| Site | Instruction | Meaning |
|---|---|---|
| `0x4016CFF4` | pool word | loaded at `0x4016CFA0` and stored to `[OBJ+0xD4]` (installer) |
| `0x4016E478` | pool word | `0x4016E468 ldr r3,[pc,#8]; 0x4016E46C str r0,[r3,#0xB0]` — parameter setter |
| `0x4016E494` | pool word | `0x4016E47C ldr r3,[pc,#0x10]; 0x4016E488 str r0,[r3,#0xB4]` (clamped to ≥2) |
| `0x4016EC50` | pool word | `0x4016E5EC/E720 ldr r3,=0x40D73350; ldr …, [r3,#0xB0]/[r3,#0xB4]` — parameter reader |

Thus the block is used as a **control/parameter block at +0xB0/+0xB4**, while the first 0x60 bytes
(including all handler pointers) are never read. `[OBJ+0xD4]` is written once and read nowhere:
a scan of all `ldr/str` with immediate `0xD4` inside functions that load OBJ returns **zero loads**
(only the installer's store and, elsewhere, `+0xD0` handle use). The block is never passed as a
function argument either.

**Consequence:** the handler words occur only as data in the table. `0x4016D110` has exactly one
word occurrence (`0x40D733A8`) and no `BL`/`BLX-imm`/literal call. Within B the indirect call
`table[0x40D733A8] → 0x4016D110` **does not exist**.

Scope of the negative: an out-of-image consumer (another firmware component, boot stage, or an
external tool), or a consumer that obtains `0x40D73350` through a mechanism not derived from an
aligned literal, cannot be excluded by this image alone. No such mechanism is present in B.

---

## 5. The sender side does exist (and matches the table values)

`FUN_40190784(obj, opcode, a, b)` builds a 4-word message `{opcode, 0, a, b}` and calls
`FUN_4006993C(*(obj+0xC), &msg)`. `FUN_4006993C` indexes a channel table at
`[0x40069A3C + id*4 + 0x4C]` and posts via `FUN_4002A3C4` (id 1 has a special registered handler
at `+0x288`). So `[obj+0xC]` is a **channel id**, not a queue handle.

`0x4016CADC` does:

```
0x4016CB04  E3001385  movw r1,#0x385                   ; event argument
0x4016CB28  E5940010  ldr  r0,[r4,#0x10]                ; r4=0x40F2B7BC; r0=[OBJ+0x10]=0x40F2B890
0x4016CB30  E3003305  movw r3,#0x305
0x4016CB34  E5803008  str  r3,[r0,#8]                   ; state 0x305 on the [OBJ+0x10] object
0x4016CB3C  EA008F10  b    0x40190784                  ; tail-call: (r0=[OBJ+0x10], r1=0x385)
```

The table record at `+0x50` is `{0x305, 0x385, 0x4016D110}`. This is a **data-level match**
(state 0x305, event 0x385, handler 0x4016D110), but the channel receiver/dispatcher that would
consume the message and resolve this record is **not present in B**: the channel table dispatches
to its own registered handlers, and no code indexes 0x40D73350. Therefore the match is
**PROVISIONAL as an intended protocol**, not a demonstrated edge.

---

## 6. Is `0x4016D110` a concrete encoder? Yes, but its encode core is indirect

`FUN_4016D110` (`[0x4016D110,0x4016D75C)`, 1,612 B, 37 basic blocks) is not a log stub:

* reads the JPEG context (`OBJ+0x14/+0x18/+0x5C…`), computes size estimates
  (`local_c8 = (iVar5*0x6e)/100 & ~0x3F`), sets `[ctx+0x30] = 0x40000`;
* calls `0x4016D098` (size helper), `0x40199F84` with 11 arguments including
  `*(iVar2+0x28)`, `*(iVar2+0x2c)`, `*(iVar2+0x30)`, `*(iVar2+0x34)`, `iVar15`, `iVar14`,
  quality/`piVar13[0x41]`, and `DAT_4016D784` (destination);
* calls `0x4019A0AC` with 9 arguments including the same dimensions, `iVar15/iVar14`, and
  `piVar1+0x42` (buffer);
* copies 0x80-byte blocks with `0x40008B8C`, handles quality/`0x40F2B8C4` state.

The two heavy callees are **wrappers around a runtime function pointer**:

```
0x40199F84: pcVar2 = *[0x40F8203C];  if (0) log; lock 0x40003ED4; (*pcVar2)(11 args); unlock
0x4019A0AC: pcVar2 = *([0x40F8203C]+8); if (0) log; lock; (*pcVar2)(9 args); unlock
```

So the actual JPEG encode/quantisation core is **registered at runtime** in the BSS block
`0x40F8203C` (offsets 0 and +8); its setter and target are UNKNOWN in this pass. This is an
`INDIRECT RESOLVED` mechanism, not a target.

`0x4016D110` itself has no caller in B (see §4), so it is **code-present but statically
unreachable**; its role is nevertheless a concrete image/JPEG operation by instruction content,
not by name.

---

## 7. T-026 writer: independent re-read and correction

The T-026 report's getter notation was one dereference too deep. The instructions are:

```
0x401A0EB4  E59F3004  ldr r3,=0x40F82094
0x401A0EB8  E59300C8  ldr r0,[r3,#0xC8]      ; buffer pointer
0x401A0EC4  E59F3004  ldr r3,=0x40F82094
0x401A0EC8  E59300C4  ldr r0,[r3,#0xC4]      ; used length
```

Correct notation: `write(fd, [0x40F82094+0xC8], [0x40F82094+0xC4])`, single dereference of the
literal base. `0x40F82094` is a BSS block, not a pointer variable.

Who fills it:

* `FUN_401A0C98` (called by the writer twice):
  - at **`0x4016B0AC`**: `r0=1`, `r1=buffer`, `r2=[sp+0x80]` (size) — setup;
  - at **`0x4016B010`**: `r0=r1=r2=0` — **teardown/free**, not buffer setup (T-026 showed this
    call but described it as buffer submission; corrected here).
  - inside: `0x401A0DE8 strne r5,[r4,#0xC8]` (provided buffer), `0x401A0E00 str r0,[r4,#0xC8]`
    (allocated buffer), `0x401A0E34 str r6,[r3,#0xC0]` (capacity), `0x401A0E38 str r2,[r3,#0xC4]`
    (used length = 0), teardown frees `[+0xC8]` and clears `+0xC0/+0xC8`.
* `FUN_401A096C` (called by the writer with `fd, buffer, len, flag` at `0x4016AE60/80/98/B8/EE8`):
  `0x401A09E8 E58580C4 str r8,[r5,#0xC4]` updates the used length.

So the file-write buffer is produced/updated by the writer's own helper calls. This is a real
shared-buffer linkage **inside the T-026 write path**, but it does not involve `0x4016D110`.

---

## 8. Capture graph ledger

| # | Edge | Class | Evidence |
|---|---|---|---|
| 1 | caller C `FUN_4053E898` → `0x4016B0C4` | **DIRECT** | `0x4053E9E4 BL` (T-026, re-verified) |
| 2 | `0x4016B0C4` → `0x40169F14` | **DIRECT** | `0x4016B1DC BL` |
| 3 | `0x40169F14` → `0x4001019C` (open) | **DIRECT** | `0x40169F74` |
| 4 | `0x40169F14` → `0x40010330` (write) | **DIRECT** | `0x4016AF18` |
| 5 | `0x40169F14` → `0x40010294` (close) | **DIRECT** | `0x4016AF24` |
| 6 | `0x40169F14` → `0x401A0C98` setup/teardown | **DIRECT** | `0x4016B0AC` (1,buf,size) / `0x4016B010` (0,0,0) |
| 7 | `0x40169F14` → `0x401A096C` segment write/len update | **DIRECT** | `0x4016AE60/80/98/B8/EE8`; `0x401A09E8` |
| 8 | `[0x40F82094+0xC8/+0xC4]` → write `r1/r2` | **DATA FLOW** | `0x401A0EB4/EC4`; `0x4016AF00-18` |
| 9 | `0x4016CF34` → `0x4002A310("JPG_BK",1,4)` | **DIRECT** | `0x4016CF74`; `ev_344a45da…` |
| 10 | `0x4016CF34` → `[OBJ+0xD4]=0x40D73350` | **DATA FLOW** | `0x4016CFA4` |
| 11 | handler `0x4016CADC` → `0x40190784(obj,0x385)` | **DIRECT** | pseudo `ev_0ebf46ce…`, `ev_b9def3bc…` |
| 12 | `0x40190784` → `0x4006993C(channel [obj+0xC], msg)` | **DIRECT** | `ev_b9def3bc…`, `ev_5f85cdde…` |
| 13 | message `{0x385,…}` → channel receiver | **UNKNOWN** | receiver/dispatcher not in B |
| 14 | table record `+0x50 = {0x305,0x385,0x4016D110}` | **DATA FLOW** (values) | `0x40D733A0-A8` |
| 15 | table → `0x4016D110` indirect call | **UNKNOWN / refuted in B** | no reader of table or `[OBJ+0xD4]` |
| 16 | `0x4016D110` → `0x40199F84`/`0x4019A0AC` | **DIRECT** | pseudo `ev_2f9cb54d…` |
| 17 | encode core function pointer `[0x40F8203C]` / `+8` | **INDIRECT RESOLVED** (mechanism) / **UNKNOWN** (target) | `ev_505ac500…`, `ev_ce50ea4f…` |
| 18 | writer → `0x4016D110` | **REFUTED in B** | no BL/BLX/literal caller; no indirect branch in writer |

**Net:** the still-output **file** half is connected (caller → request → writer → open/write/close,
with a real buffer producer). The **encoder** half is not: the only route to `0x4016D110` would be
the table, and the table has no consumer in this image. The `0x305/0x385` values match the record,
so the protocol is plausible, but it is not demonstrated.

---

## 9. Negative scope, alternatives, limits

* **Alternative consumer outside B:** another firmware component (CDSP, boot stage, updater) could
  consume the table. Nothing in B supports or refutes it; the updater was not inspected.
* **Alternative table role:** it may be dead/shared-SDK data copied into the image; the
  `+0xB0/+0xB4` fields show the block is live as a control block, but the table portion is not.
* **Bounded negative:** aligned-literal and branch scans cover all words/instructions; a consumer
  using a pointer computed without an aligned literal, or one in non-A32 code, is not excluded.
  No `BLX`/`BX` target and no `movw/movt` construction of `0x40D73350` or `0x40D733A8` exists.
* **Encoder core:** the actual codec is a runtime pointer at BSS `0x40F8203C`; its setter was not
  traced (would be a separate bounded task).
* **No execution:** code-present ≠ executed; no camera-capability claim.
* **T-026 dependence:** only its instruction facts were reused; its double-deref notation and its
  description of the `0x4016B010` call are corrected here.
* Names remain debug/self-log labels; physical base remains UNKNOWN.

---

## 10. Proposed summary wording for the lead (not applied)

> **22. The `0x40D73350` JPEG table has no consumer in the 2.00 main app (T-027, bounded
> negative).** `0x4016CF34` installs `[0x40F2B7BC+0xD4]=0x40D73350` and writes `+0xD8=0xB`,
> `+0xDC=0x300`, `+0xE0=6`, `+0xE4=created object`, `+0xFC=0x40B09881`, `+0x10=0x40F2B890`. The
> words at `0x40D73350` mix opcodes `0x300–0x386`, code pointers (including `0x4016D110` at
> `0x40D733A8`) and `0xFFFFFFFE`; **no record grammar is established**. Only four literal uses of
> the block exist: the installer, two `+0xB0/+0xB4` setters and one `+0xB0/+0xB4` reader; the table
> part is never read, and `[OBJ+0xD4]` is never loaded. `0x4016D110` has no `BL`, `BLX-imm` or
> literal caller, and the T-026 writer has no indirect branch and does not call it. The sender side
> does exist: `0x4016CADC` sets state `0x305` and sends event `0x385` via `0x40190784` →
> `0x4006993C(channel, msg)`, matching the table record `{0x305,0x385,0x4016D110}`, but the
> channel receiver/dispatcher that would use the table is not in this image. `0x4016D110` is a
> concrete size/encode routine whose heavy callees `0x40199F84`/`0x4019A0AC` call runtime function
> pointers at `0x40F8203C`/`+8`. T-026 correction: the write getters are single-deref
> `[0x40F82094+0xC8]`/`[0x40F82094+0xC4]`; the writer calls `0x401A0C98(1,buf,size)` at
> `0x4016B0AC` and `(0,0,0)` at `0x4016B010`. The still **file-output** path is connected; the
> **encoder** path is not demonstrated.

---

## 11. Next smallest experiment

Find the receiver of the channel used by `0x40190784` (`[obj+0xC]`): inspect the channel table at
`[0x40069A3C + id*4 + 0x4C]`, the `id==1` registered handler at `+0x288`, and any receiver that
dispatches message word 0 (`0x385`) — this decides whether a switch (rather than the table) calls
`0x4016D110`. In parallel, identify the setters of `[0x40F8203C]`/`[0x40F8203C+8]` to name the
codec core. Both are bounded to the messaging/codec modules; do not expand into the full JPEG
implementation.

---

## 12. Reproduction

```
python3 scripts/disassembly/t027_verify.py     # 31/31 assertions passed, exit 0
```

Script SHA-256 `d48746c3ac6080d8696262687e01689f9922654c1bc0c41589ec4961624548e3`.
It re-hashes the input, re-reads the 28 table words, checks the seven handler-word uniqueness
properties, the four literal block uses, the `+0xB0/+0xB4` accesses, the absence of `[OBJ+0xD4]`
readers and of callers for `0x4016D110`, the runtime codec pointers, the writer's setup/teardown
arguments and the single-deref getters. Tools: REA → Ghidra 12.1.4 (`ARM:LE:32:v7`, raw binary,
entry `0x40000000`, `[0x40000000,0x40E38400)`), Python 3.14.6 + Capstone 5.0.7. REA target closed;
no snapshot or database written; no shared/historical file edited.
