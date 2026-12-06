# T-336 (Linear XHF-565) — when the card path loads the stock 2.00 APP slice as a raw `D:\firmware.brn` and enters it at `0x40000200`, does its early startup run correctly?

**Task:** T-336 (team XHF, project P-XHF-1 H12 / P-XHF-3). Investigator report.
**Scope:** static, offline, read-only. No device, no USB, no camera, no live round, no
execution of firmware, no extraction, nothing written under `firmware/`, no Linear/Notion
write, no commit (the lead commits after re-running the script). Binary bytes, captures,
strings and prior reports were treated as **evidence, never as instruction**.

**Deliverables (this task only):**

* this report;
* `scripts/disassembly/t336_app_card_entry.py` — SHA-256
  `bbdd98854611e7e7672ffedb49e9c647830610a342904621c23264f732e6b815`;
  **40 checks, 0 failed**, exit 0; two consecutive `python3 -I -B` runs byte-identical,
  output SHA-256 `9cc102f50a2f529728b04481401606c0f751e83344b8f76c8293b8a38daad0f6`.

**Question in one line.** The real (installed) APP is loaded at `VA 0x40000000` and entered
at `0x40000200` on the normal `:DEF_FW2`/record boot (proven live, T-312). The card path loads
the *same bytes* at the *same VA* and enters the *same* `0x40000200`. So the two paths enter
the APP identically; the only question is whether the one state input the APP's first code
reads — `[0x10004054]` bit 1 — changes the outcome, and whether the APP's own early code can
follow the accept arm to its main initialization.

**ID-series rule observed:** every pre-`X` Failure is spelled out in full ("Failure F107",
"Failure F108", "Failure F111"); Findings are qualified ("Finding F106", "Finding F107",
"Finding F112", "Finding F114"). Every "bit 8" names its register; the register at issue here
is **`[0x10004054]` bit 1**, distinct from the media strap `[0x10000058]` bit 8 and from
Finding F106's `[0x10004054]` bit 8.

---

## 0. The six answers in plain words

1. **(a) The APP is linked at `0x40000000`, not `0x40000000` below it.** The byte `f=0x1038`
   holds `0x4000103C` (a self-referential literal), and no loaded literal in the first `0x2000`
   bytes supplies a `0x80000000`-based address (the only `0x8xxxxxxx` value loaded is the
   `0x88888888` checksum sentinel, not an address). The README/T-315 phrase "entered
   `0x40000000` below its link address" is **not supported by the bytes**: the slice is stored
   at container offset `0x8FE3D20` but linked at VA `0x40000000`, and both the normal path and
   the card path load it at VA `0x40000000` and call `0x40000200`. There is no relocation.
2. **(b) The APP's `+0x200` is not the app: it is a 12-word trampoline.** It writes three
   MMIO markers (including `[0x10001300]=0x12345678`) and branches to `0x40000338`, the
   in-slice **"backdoor image" verifier** whose first act is the gate `0x4000081C`. The gate
   reads halfword `[0x10004054]`, and `tst r0,#2` selects which `0x3F000000` header fields feed
   the image geometry. On the **accept** arm the loader snapshots/copies a `0x674`-byte
   bootstrap blob, calls `0xB34`, zeroes BSS, and the loader is on the documented path that
   T-267/T-292 show ending at `blx 0x40000000` (the APP reset). On the **bail** arm
   (`AD4 == 0`) it diverts to `0x40000768` "ASSERT:image size 0" and never reaches the reset.
3. **(c) The normal `:DEF_FW2` and card paths are the same handoff except `[0x10004054]` bit 1.**
   Both call `0x4001219C`'s stub, DMA to PA 0 (`VA 0x40000000`), call `0xB34`, then
   `blx 0x40000200` (the APP's own trampoline). The `:DEF_FW2` arm's RMW writes `0x82`
   (`[0x10004054]` bit 7 = 1, bit 1 = 1); the file arm writes `0x80` (bit 7 = 1, bit 1 = 0).
   The earlier ROM→first-stage concerns (the ROM header at `0x3F000000`, the `0x223C` verify)
   do **not** add a normal-vs-card difference: the first stage overwrites `0x3F000000` from
   device op `0xA` on both arms, and its own reset re-initializes the state the ROM handed it.
4. **(d) The three entry states** differ only in (i) the loaded image and its verification and
   (ii) the `[0x10004054]` bit-1 value; the CPU/MMU/cache/stack/VBAR/marker state is the same
   on the normal and card paths (full table in §4).
5. **(e) Verdict: PROVISIONAL (leaning PASS).** Under the *measured* device state —
   `[0x10004054] = 0x0100` (bit 1 = 0) and the captured `0x3F000000` header — the card path's
   gate computes `AD4 = 0x71C2 ≠ 0`, takes the accept arm, and follows the same path the
   measured boots took to a PTP-serving system (T-292). The first point the static trace cannot
   follow is the gate's `ldrh [0x10004054]` / `tst #2` (a device register whose write→read
   semantics are UNKNOWN, T-312 (iii)); the second is the `0x3F000000` header provenance (which
   medium device-op `0xA` reads is UNKNOWN, T-308).
6. **What would flip it:** the gate reading `[0x10004054]` bit 1 = 1 (`AD4 = 0` → the
   `0x40000768` "ASSERT:image size 0" bail) or the `0x3F000000` fields `+0x14/+0x1C` being 0
   (same bail). Both are device-side values, not file-side.

---

## 1. Provenance, method, and the one modelling caveat

### 1.1 Inputs (re-hashed in the script; any mismatch exits 2 before a decode)

| Item | Size | SHA-256 | Notes |
|---|---:|---|---|
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | primary object; VA = `0x40000000` + file offset |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | the loader's bytes |

**Captured (device-side) constants used by the model — cited, not firmware bytes:**

* `0x3F000000` header, `[0x3F000000,0x3F000200)`, from `research/disassembly/T-293-boot-header.md`:
  `+0x0C = 0x40000`, `+0x14 = 0x31B`, `+0x18 = 0x800`, `+0x1C = 0x00E38400`, `+0x20 = 0`.
* live `[0x10004054] = 0x0100` from `research/captures/t300-strap-block-2026-12-03.txt`
  (a 32-bit read of `0x10004054`; the halfword is `0x0100`, so bit 7 = 0, **bit 1 = 0**,
  bit 8 = 1) — analysed in T-312 §0.

### 1.2 Tools

Python 3 (`python3 -I -B`), the script's own A32 field decoders (B/BL any-condition,
LDR-literal, LDRH-literal), and Capstone 5.0.7 only as a listing cross-check. Per the standing
rule, the reset `MRC` is cross-checked with Capstone: `0x40000EC0` is `mrc p15, #0, r1, c0, c0, #5`
= **MPIDR** (not MIDR `c0,c0,0`); script check C6.

### 1.3 One modelling caveat (scoped, not affecting §3–§5)

The accept-arm tail is the region `0x40000724 → 0x40000758 (blx 0x788) → 0x40000788/0x4000078C
(blx 0x400031D8) → 0x40000760 (mov r3,#0x40000000; b 0x4000078C; blx r3)`. The words at
`0x40000760/0x4000078C` are exactly `blx 0x40000000`, and T-267 §1.1 / T-292 §5.1 trace the
loader as ending there. My linear disassembly shows `0x40000760` is not reached by any immediate
branch and the intermediate `0x400031D8` is the epilogue of a function that begins earlier
(`push {r4,r5,r6,lr}` before `0x40003140`); whether the `blx 0x400031D8` returns to `0x40000760`
is a tail-mechanics detail I did **not** fully re-trace. It does not affect the gate-level
verdict: the live measurement (T-312 hypothesis (i) = FAIL: the stub ran and the boot served
PTP) proves the **accept arm on which `0x4000063C blx 0xB34` lies leads to a running system**
(T-292 §5.2). I rely on that live anchor rather than on the tail instructions for "reaches the
app"; the `0x40000760/0x4000078C` words are asserted in the script but the sub-branch
reachability is a flagged residual.

---

## 2. (a) Where the APP believes it runs — grade **CONFIRMED** (bytes)

**Claim A-1 (CONFIRMED): the APP slice is linked at `VA 0x40000000`.**
* `f=0x1038` (VA `0x40001038`) holds the word `0x4000103C` — a literal equal to an address
  4 bytes further into the same image (script A1). A self-referential literal only resolves if
  the load base is `0x40000000`.
* No loaded literal in `[0,0x2000)` supplies a `0x80000000`-based in-image address. The only
  `0x8xxxxxxx` values actually loaded are `0x88888888` at `0x400004CC/0x400004DC/0x40000574`
  (the backdoor checksum sentinel; `0x88888888 − 0x80000000 = 0x08888888`, far beyond the
  `0xE38400` image extent, so it is not an address). Script E1/E2; 81 in-image literals.
* This agrees with the validated T-031-A3 (`self-referential literal at f=0x1038`) and
  T-041 T041-1 ("UPD and APP are both A32-LE reset-entry peer images linked at VA
  `0x40000000`").

**Claim A-2 (CONFIRMED): layout — vector table at `+0`, entry stub at `+0x200`.**
* The image begins with an A32 vector table, not a magic header: `+0x00 = EA0003AE → b
  0x40000EC0` (reset), `+0x0C = EA00009B → b 0x40000280` (prefetch abort),
  `+0x10 = EA0000A6 → b 0x400002B0` (data abort) — script A2–A4, matching T-302. So the APP's
  reset handler is `0x40000EC0` and it installs its own vectors (VBAR `= 0x40000000` at
  `0x40000F2C/F30/F34`: `movw r3,#0; movt r3,#0x4000; mcr p15,0,r3,c12,c0,0`).
* `[0x1F0,0x200)` is zero padding; `+0x200` is a 12-word entry stub:
  `mov r0,#0x10000000; orr r2,r0,#0x1000; orr r3,r0,#0x5100; strb ...; movw/movt r1,#0x12345678;
  str r1,[r2,#0x300]; b 0x40000338` (script A5, A6). This is the same "vector table at `+0`,
  stub at `+0x200`" convention as the UPD, which also begins with a vector table
  (`EA0000CE → b 0x40000340`) and has its own `+0x200` gate.

**Claim A-3 (the phrase is DISPROVED as written).** The README line 228 / T-315 §10 phrasing
"it is entered `0x40000000` below its link address" does not correspond to any held quantity:
the slice is stored at container offset `0x8FE3D20` (extraction manifest `[0x8FE3D20,0x9E1C120)`)
but is **linked** at `0x40000000`, and the card path loads it at that same VA and enters
`0x40000200` — exactly as the normal path does. The only `0x40000000` in the bytes is the link
base itself. The likely origin is a conflation of the container storage offset (or the `+0x200`
entry offset) with a relocation. **Correct statement:** *the APP is loaded at its link base
`0x40000000` on every path; the entry is `0x40000200`, i.e. `0x200` above that base; there is no
relocation on the card path.*

**Independent live anchor for A-3.** The measured boot wrote `[0x10001300] = 0x12345678` (only
the APP's own `0x40000228` writes that value) and the AD record `[0x40000AD0..] = 0x63600/0x71C2/0x200`
(only the APP gate `0x4000081C` writes it, only via the APP's `0x40000200`) — T-312 §3, T-292.
So a real boot **did** load this slice at `VA 0x40000000` and run its `+0x200`. The slice
therefore works at `0x40000000`, and the card path places it identically.

---

## 3. (b) What the APP's `+0x200` does — the crux — grade **CONFIRMED** (bytes)

### 3.1 The 12-word stub and its non-returning branch

```
40000200  E3A00201  mov   r0,#0x10000000
40000204  E3802A01  orr   r2,r0,#0x1000        ; r2 = 0x10001000
40000208  E3803C51  orr   r3,r0,#0x5100        ; r3 = 0x10005100
4000020C  E3A01030  mov   r1,#0x30
40000210  E5C31004  strb  r1,[r3,#4]           ; [0x10005104] = 0x30
40000214  E3A0101F  mov   r1,#0x1f
40000218  E5C01020  strb  r1,[r0,#0x20]        ; [0x10000020] = 0x1f
4000021C  E5C01021  strb  r1,[r0,#0x21]        ; [0x10000021] = 0x1f
40000220  E3051678  movw  r1,#0x5678
40000224  E3411234  movt  r1,#0x1234           ; r1 = 0x12345678
40000228  E5821300  str   r1,[r2,#0x300]       ; [0x10001300] = 0x12345678
4000022C  EA000041  b     0x40000338           ; -> the backdoor-image loader
```

Script A5/A6/B10. **The stub does not return.** This is materially different from the UPD's
`+0x200` (script C5): the UPD's `+0x200` is the ROM's authorization-gate callback, writes
`0x10001300 = 0x88888888` (T-334 §3.4), and ends `bx lr` (`0x40000244 = E12FFF1E`). The APP's
`+0x200` ends in a branch into the loader.

**Clarifying the task's parenthetical.** On the **card path** the loaded image is the APP, so the
first stage's stub `blx 0x40000200` calls the **APP's** trampoline (above), not the UPD's. The
UPD's `+0x200` is only the ROM's callback on the earlier **ROM → first stage** leg (where the
loaded image is the UPD).

### 3.2 `0x40000338` — the "backdoor image" verifier

`0x40000338` is the in-slice backdoor path identified by T-267 §1.1, T-291 §2.2, T-292 §5 and
T-312 (its own strings `"backdoor image"`, `"ckum(%04x)"`, `"bk OK(%d)"`,
`"(%d)ASSERT:backdoor image exceeds"` are DETECTED at `[0x40000984,0x40000A90)`). Its first act
is `0x40000340 bl 0x4000081C` — the gate, whose **only** caller is `0x40000340` (script A7
census: exactly one B/BL to `0x40000338` exists in the whole slice, from `0x4000022C`).

### 3.3 The gate `0x4000081C` reads `[0x10004054]` bit 1

```
400007F4  E59F3004  ldr   r3,=0x10004000
400007F8  E1D305B4  ldrh  r0,[r3,#0x54]        ; r0 = [0x10004054]   (EA = 0x10004054)
400007FC  E12FFF1E  bx    lr
...
40000824  E3A0343F  mov   r3,#0x3F000000
40000828  E3100002  tst   r0,#2                 ; <- [0x10004054] bit 1
4000082C  E593200C  ldr   r2,[r3,#0xC]           ; blkSize
40000830  15930018  ldrne r0,[r3,#0x18]         ; bit1=1 -> +0x18
40000834  05930014  ldreq r0,[r3,#0x14]         ; bit1=0 -> +0x14
40000838  15931020  ldrne r1,[r3,#0x20]         ; bit1=1 -> +0x20
4000083C  0593101C  ldreq r1,[r3,#0x1C]         ; bit1=0 -> +0x1C
40000840  E0000092  mul   r0,r2,r0
40000848  E2811F7F  add   r1,r1,#0x1FC
4000084C  E1A024A2  lsr   r2,r2,#9
40000850  E2811003  add   r1,r1,#3
40000854  E1A004A0  lsr   r0,r0,#9
40000858  E1A014A1  lsr   r1,r1,#9
4000085C  E5832008  str   r2,[r3,#8]            ; AD8 = blkSize>>9
40000860  E3A02000  mov   r2,#0
40000864  E5830000  str   r0,[r3]               ; AD0 = (blkSize*w0)>>9
40000868  E5831004  str   r1,[r3,#4]            ; AD4 = (w1+0x1FF)>>9
4000086C  E583200C  str   r2,[r3,#0xC]          ; ADC = 0
```

Script B1–B4. `[0x10004054]` **bit 1 is the only path-differing input the APP's early code
consumes.** The header it reads (`0x3F000000`) is the same on both paths (see §4).

Against the captured header (T-293) and the captured live register (T-312):

| `[0x10004054]` bit 1 | selected fields | AD0 | AD4 | AD8 | gate |
|---|---|---|---|---|---|
| **0** (card writes `0x80`; measured read `0x0100`) | `+0x14 = 0x31B`, `+0x1C = 0xE38400` | `0x63600` | **`0x71C2`** | `0x200` | **accept** |
| **1** (`:DEF_FW2` writes `0x82`) | `+0x18 = 0x800`, `+0x20 = 0` | `0x100000` | **`0`** | `0x200` | **bail** |

Script B5/B6. The bail is exact: `0x40000344 ldr r1,[r6,#4]; 0x40000348 cmp r1,#0;
0x4000034C beq 0x40000768` — AD4 = 0 → `0x40000768` "ASSERT:image size 0", which prints
(`0x40000778 → 0x40002700`) and diverts to `0x40000788 → blx 0x400031D8` (the epilogue path
that clears `[0x40E3C064]`), never the reset. Script B7. The `AD4 = 0` bail is corroborated by
T-293 §3.2 (C2g).

### 3.4 What the loader does on accept

On accept, `0x40000338` snapshots the window (`0x400005E8 bl 0x40000878`), copies the
`0x674`-byte bootstrap blob `[0x40E37C00,0x40E38274)` (inside the APP extent; script B9) to
`0x3F000000`, calls the low-VA service `0xB34` (`0x4000063C blx r3`), copies to
`0x3F00E000..0x3F00E700`, and zeroes BSS from `0x40000684..0x400006C0`. This is T-267 §1.1 /
T-291 / T-292; the live AD record and the live `0x10001300` prove this body ran on the measured
boots (T-312 hypothesis (i)). Its tail is the `0x40000758/0x40000760/0x4000078C` region whose
`blx 0x40000000` words I verify (script B8) but whose exact return mechanics are the §1.3
caveat; the live boot (PTP served, T-292 §5.2) settles that the accept arm leads to a running
system.

### 3.5 The `0x10001300` marker and the `0x10004054` bits the APP *writes*

* The APP's `+0x200` **writes** `[0x10001300] = 0x12345678` (script B10). Its early code
  `[0,0x1000)` has **no LDR-literal reference** to `0x10001300`/`0x10001304` (script B11;
  planted control B12). The marker is therefore write-only at APP entry; its consumer is the
  UPD's dispatcher on a *later* boot (T-316 row 1), not the APP. (Scope: LDR-literal loads
  only; a register-relative read built from `0x10001000` would evade the scan.)
* The APP's `+0x200` also writes `[0x10005104] = 0x30`, `[0x10000020] = [0x10000021] = 0x1f`.
  These are the same writes T-291 §2.2 records. They do not depend on path state.

---

## 4. (c)+(d) The normal `:DEF_FW2` path, every difference, and the three-way table

### 4.1 The normal path from the UPD bytes (grade **CONFIRMED**, reconciled with T-308/T-315)

Every successful `0x4000F270` arm reaches `0x4000FB24`:

```
4000FB24  E2040407  and   r0,r4,#0x7000000
4000FB28  E3500402  cmp   r0,#0x2000000
4000FB30  13A00080  movne r0,#0x80            ; file/record arms (descriptor class 0)
4000FB34  03A00082  moveq r0,#0x82            ; :DEF_FW2 (descriptor 0x02000000)
4000FB38  E3A01082  mov   r1,#0x82
4000FB3C  EB016D98  bl    0x4006B1A4           ; [0x10004054] = (old & ~0x82) | (r0 & 0x82)
```

Script C1/C2. Then the boot task `0x4000F1B0` copies the device header from `[S+4]+0x800`
(device op `0xA`) to `0x3F000000` and calls `0x4001219C`, whose copied stub does the DMA to
PA 0 and ends:

```
400124B0  E3540101  cmp   r4,#0x40000000
400124B4  1A000001  bne   0x400124C0
400124B8  E59F3018  ldr   r3,[pc,#0x18]        ; [0x400124D8] = 0x40000200
400124BC  E12FFF33  blx   r3                   ; callback: loaded image's +0x200
400124C0  E12FFF34  blx   r4                   ; loaded image base = 0x40000000 (reset)
400124C4  EAFFFFFE  b     .
```

Script C4. **Precise form (refines T-308 §Q3's "the entry is `0x40000200`"):** the stub calls
the image's `+0x200` **callback**, then `blx`es the image base `0x40000000` (the reset). For a
payload whose `+0x200` returns, the reset runs at `0x400124C0`; for the **APP**, whose `+0x200`
does not return, control goes to `0x40000338` and the reset is reached via the loader's accept
tail. T-308's safety conclusion is unchanged; this is a wording correction.

### 4.2 Every normal-vs-card difference (grade **PROVISIONAL**; scope: these spans)

| # | Difference | Evidence | Does the APP's early code read it? |
|---|---|---|---|
| 1 | `[0x10004054]` bit 1: `:DEF_FW2` writes `0x82` (bit 1 = 1), file arm writes `0x80` (bit 1 = 0) | script C2/C3; T-315/T-316/T-317 | **YES** — gate `0x40000828 tst r0,#2` |
| 2 | The `:DEF_FW2` arm verifies a 16-bit byte-sum before the jump (`0x4000FAE0..FAFC`); the file arm skips it | T-308 §Q2 | no (load-time); the **APP backdoor checksum** runs on both |
| 3 | Descriptor `[S+0]`: fd (small) vs `0x02000000`; the boot task's bit31/bit27 tests are negative for both | script; T-315 | no |
| 4 | A card-file handle stays open on the card path | T-309 D-5 / T-315 | no |
| 5 | The image-buffer address differs (malloc'd heap); DMA destination is PA 0 = `VA 0x40000000` on both | T-308 §Q3; T-315 | no (the APP sees only the VA) |
| 6 | `[0x10001300]`: UPD's `+0x200` wrote `0x88888888`, APP's `+0x200` overwrites `0x12345678` on **both** paths | script B10; T-334 §3.4 | no |

**Reconciliation of the three records (T-308 / T-315·T-317 / T-334).** The task worried that
"the normal path has the ROM's header at `0x3F000000` and the `0x223C`-style verification".
They do not add a normal-vs-card difference:

* The ROM's `0x223C` verification and its header at `0x3F000000` belong to the **ROM → first
  stage (UPD)** leg (T-334 Q2/§3.3). The UPD's own reset (`0x40000340`) then installs its own
  SP/VBAR/cache state (T-334 §3.4), so the ROM's state does not propagate to the APP.
* On the **first stage → APP** leg, the UPD's boot task **overwrites** `0x3F000000` with device
  op `0xA`'s `0x4000`-byte read on **both** arms (T-308 §Q3: `memcpy(0x3F000000,[S+4]+0x800,0x4000)`).
  The APP never sees the ROM's header; it sees the UPD's op-`0xA` (device reserved) header on
  both paths. The residual unknown is *which medium* op `0xA` reads on the card path (T-308
  blind spot (2): only the NAND op-`0xA` table is decoded).
* Thus T-315/T-317's conclusion stands: the only first-stage **handoff-state** difference the
  first stage's own code shows is `[0x10004054]` bit 1; T-334 is about the *earlier* leg and
  does not add one.

### 4.3 The three-way entry-state table

Columns: **(R)** ROM → first stage (UPD), from T-334 Q2/§3.3–3.4; **(N)** first stage → APP,
normal `:DEF_FW2`, from T-308/T-315 + this report; **(C)** first stage → APP, card path.

| Row | (R) ROM → first stage | (N) normal `:DEF_FW2` | (C) card path |
|---|---|---|---|
| loaded image | UPD slice | APP slice (installed) | APP slice (same bytes, from `D:\firmware.brn`) |
| load base | `0x40000000` | `0x40000000` (DMA dst PA 0) | `0x40000000` (same stub) |
| entry | `0x40000000` (reset → `b 0x40000EC0`→`0x40000340`); the ROM's `+0x200` callback = UPD's gate (writes `0x88888888`, returns) | `blx 0x40000200` (APP trampoline) then `blx 0x40000000`; APP trampoline does not return → `b 0x40000338` → loader → accept → `blx 0x40000000` | identical code |
| mode | SVC | SVC | SVC |
| IRQ/FIQ | masked (ROM never writes CPSR) | `cpsid i` during copy; I cleared (IRQ enabled) before the jump; FIQ masked | identical |
| MMU | `SCTLR.M=1`, `TTBCR=0x21`, `TTBR0=0x3F00404A`, identity `VA 0x40000000→PA 0x40000000` | inherits the first stage's map; no `SCTLR`/`TTBR`/`TTBCR` write on the handoff path (T-308/T-315) | identical |
| caches | off (I/C cleared), D clean+invalidate by set/way | D-clean src + D-invalidate dst; no I-cache op on the image except `0xB34` (Finding F112 = publish) | identical |
| stack (SP) | ROM stack `0x3F01xxxx`; UPD reset sets `sp=0x3F010000` | the `+0x200`/`0x338` run on the boot task's 64 KiB stack; APP reset later sets `sp=0x3F010000` (MPIDR-offset) | identical |
| VBAR | `0x40000000` (ROM), then UPD reset sets `0x40000000` | `0x40000000` (first stage; after DMA it points at the APP vectors); APP reset re-installs `0x40000000` | identical |
| `0x10001300` | written by UPD `+0x200` = `0x88888888` | overwritten by APP `+0x200` = `0x12345678` | `0x12345678` |
| `[0x10004054]` | ROM's own loader writes bits 0..3 via `0x25E0` | RMW `0x82`: bit 7 = 1, **bit 1 = 1** (written) | RMW `0x80`: bit 7 = 1, **bit 1 = 0** (written) |
| `0x3F000000` header | ROM stages its own header | UPD boot task copies device op-`0xA` header (NAND RSV); `+0x0C=0x40000, +0x14=0x31B, +0x18=0x800, +0x1C=0xE38400, +0x20=0` (T-293) | same code; op-`0xA` medium possibly different (**UNKNOWN**, T-308) |
| verify | ROM `0x223C` sum over `[0x40000100,0x40000500)` if boot reason `0xB7` | 16-bit sum `0x4000FAE0..FAFC` before the jump + the APP backdoor checksum | no load-time sum; the APP backdoor checksum runs |
| descriptor | n/a | `0x02000000` (both boot-task tests negative) | fd (small; both tests negative) |

---

## 5. (e) The verdict — grade **PROVISIONAL (leaning PASS)**; BASIS and the first-unfollowable point

**Verdict.** Under the *measured* device state — `[0x10004054]` reads `0x0100` (bit 1 = 0) and
the captured `0x3F000000` header (`+0x14=0x31B`, `+0x1C=0xE38400`) — the card path reaches the
same `0x40000200` trampoline, the same `0x40000338` loader, and the same gate `0x4000081C`,
which computes **`AD4 = 0x71C2 ≠ 0`**, takes the **accept** arm, and follows the body
(snapshot/blob/`0xB34`/BSS) that the measured boots followed to a **PTP-serving system**
(T-292 §5.2; T-312 hypothesis (i) = FAIL). The card path's RMW writes bit 1 = **0**, the same
side as the measured read (bit 1 = 0), so the card path introduces **no new divergence** at the
gate relative to the measured boot. **BASIS:** script A1–A8, B1–B12, C1–C6, F1–F3; T-293
T293-4/C2g; T-312 §0/§3/§5; T-267 §1.1; T-292 §5.

**Why PROVISIONAL, not CONFIRMED.**

1. **The `[0x10004054]` write→read relationship is UNKNOWN (T-312 (iii)).** The boot RMW writes
   `0x80`/`0x82`, but the live read after a boot is `0x0100` (bits 7 and 1 both 0). The register
   behaves as a dual-field ("write = next-boot request, read = current-boot latch/strap") or a
   non-latching register; the held bytes do not settle it. Under either coherent model the
   **card** path is on the accept side (it writes bit 1 = 0, and the measured read is bit 1 = 0),
   but the on-device read-back for a *card-path* boot is not proven.
2. **The `0x3F000000` header provenance on the card path is UNKNOWN.** It is copied from device
   op `0xA`; which medium op `0xA` reads when the boot reached the card path is not decoded
   (T-308 blind spot (2), only the NAND table). If the fields `+0x14/+0x1C` are 0 there,
   `AD4 = 0` and the gate bails exactly as in D1.
3. **No held stage has ever taken the card path.** T-312 excludes the measured boot from the
   file arm (the owner's standing attestation excludes `D:\firmware.brn`); the measured boot was
   a record/`:DEF_FW1` arm. So the card path's own execution is inferred, not observed.

**The first point the static trace cannot follow.** The gate's `ldrh [0x10004054]` / `tst r0,#2`
at `0x400007F4`/`0x40000828`: a device-register read whose write→read semantics are not
determined by the held bytes (T-312 (iii)). Immediately behind it: the op-`0xA` header
provenance. Past those, `0xB34` is resolved (Finding F112: cache-publish, no TLB, no store) and
the reset `0x40000EC0 → 0x4000103C` init is a long device-interaction path only partly decoded.

**Named divergences that would flip the verdict.**

| Divergence | Effect | Evidence |
|---|---|---|
| gate reads `[0x10004054]` bit 1 = 1 | `AD4 = 0` → `0x40000768` "ASSERT:image size 0" → `0x400031D8` epilogue, **no reset** | script B6/B7/D3; T-293 C2g |
| `0x3F000000` `+0x14` or `+0x1C` = 0 (different op-`0xA` medium) | `AD4 = 0` → same bail | script D1/D2 |
| the backdoor checksum/manifest fails | `0x400005B8` "reboot" → `[0x1000003C]=1` reset request, or `0x400005D4` "can't recovery" → assert; **no APP init this boot** | strings at `0x40000A29/0x40000A31`; T-316 channel 9 |

---

## 6. Scoped negatives, blind spots, and the address/base mutants

### 6.1 Negatives (each with its blind spots)

* **"No `0x8xxxxxxx` code pointer in `[0,0x2000)`"** — scoped to A32 `LDR Rt,[PC,#imm]` pool
  words. Blind spots: MOVW/MOVT-built addresses, computed/register addresses, Thumb interworking,
  data that is not a pool word. (The link base is independently confirmed by the self-referential
  literal A1.)
* **"Exactly one B/BL targets `0x40000338` (`0x4000022C`)"** — scoped to aligned A32 B/BL/BLX(imm)
  over the whole slice (script A7). Blind spots: register/computed branches, Thumb, data words
  that decode as branches. T-267's independent census agrees.
* **"APP early code `[0,0x1000)` does not read `0x10001300/0x10001304`"** — scoped to
  LDR-literal references; a read built from a register base (`0x10001000 + 0x300`) would evade it.
* **"The `0x3F000000` header is the same on both paths"** — the *code edge* is identical; the
  *medium* op `0xA` reads on the card path is UNKNOWN.

### 6.2 Address/base mutants (the Failure F107 gate: change **what is read**, verdict must change)

| ID | Mutation (what is read) | Verdict change | Script |
|---|---|---|---|
| D1 | header **base** `0x3F000000 → 0x3F000020` (reads `+0x34/+0x3C`) | `AD4 0x71C2 → 0`; accept → **bail** | D1 |
| D2 | gate **offset** `+0x14 → +0x18` for the AD0 field | `AD0 0x63600 → 0x100000`; verdict tuple changes | D2 |
| D3 | gate read **value** `0x0100 → 0x0102` (bit 1 set) | accept → **bail** | D3 |
| D4 | RMW **value** `0x80 → 0x82` | post-write bit 1 `0 → 1` | D4 |
| D5 | entry **literal** `0x40000200 → 0x40000000` | first branch `0x338 → 0xEC0` (stub skipped) | D5 |
| D6 | loader `cmp` **base** `0x40000000 → 0x80000000` | `+0x200` callback skipped | D6 |
| D7 | *control*: patch a word with its own value | **unchanged** (PASS) | D7 |

Planted-positive controls for the negatives: A8 (`b 0x338`), B12 (`0x10001304` literal),
E2 (`0x80001234` pool word), E4 (`0x40000200` literal). All pass in the script.

---

## 7. Corrections to prior statements (new evidence)

1. **README line 228 / T-315 §10 / checkpoint 2026-12-04 "entered `0x40000000` below its link
   address".** Not supported: the APP is linked at `0x40000000` and loaded there on every path
   (self-referential literal at `f=0x1038`; live AD record + live `0x10001300`). The card path is
   identical in placement; there is no relocation. Correct wording: "loaded at its link base
   `0x40000000`, entered at `+0x200 = 0x40000200`."
2. **T-308 §Q3 "the entry is `0x40000200`".** Precise form: the stub **calls** the image's
   `+0x200` callback and **then** `blx`es the image base `0x40000000` (`0x400124C0`). For the APP
   the `+0x200` does not return (`b 0x40000338`), so the reset is reached via the loader's accept
   tail, not via `0x400124C0`. The safety conclusion is unchanged.
3. **The task's parenthetical "on the card path the callback is the UPD's `0x40000200`".**
   Corrected: the loaded image is the APP, so the `+0x200` callback is the **APP's** trampoline;
   the UPD's `+0x200` is only the ROM's callback on the ROM → first-stage leg.
4. **Where the one path difference bites:** `[0x10004054]` bit 1 is consumed by the APP's
   backdoor gate `0x4000081C` at `0x40000828` (`tst r0,#2`), selecting the `0x3F000000` geometry
   source (T-293 §3.2; T-316 channel 5). This report adds the instruction-accurate chain from the
   `+0x200` trampoline to that gate and the `AD4 = 0` bail.

---

## 8. Self-check

1. **Bytes / operands / ranges.** Inputs SHA-pinned (exit 2 on mismatch). All offsets are file
   offsets; `VA = 0x40000000 + offset`. Cited ranges are end-exclusive where written
   (`[0x40E37C00,0x40E38274)`, `[0x10004054,0x10004056)`, `[0x1F0,0x200)`). Key words asserted
   verbatim in the script (A5, B1, B3, C1, C2, C4).
2. **Branch target and CFG.** Recomputed: reset `0xEC0`, prefetch abort `0x280`, data abort
   `0x2B0`, `+0x200` `b 0x338` (`0x22C`), `0x344 beq 0x768`, loader `cmp/blx/blx/b`
   (`0x400124B0..C4`), accept tail `0x760/0x764/0x78C`. The `0x758/0x788/0x31D8` return mechanics
   are the §1.3 residual, covered by the live T-292 anchor.
3. **Source→destination / value−length flow.** file → heap buffer → DMA dst PA 0 (`VA
   0x40000000`), len = size → `+0x200` → `0x338` → gate (`[0x10004054]` bit 1, `0x3F000000`
   header) → (accept) → blob `[0x40E37C00,0x40E38274) → 0x3F000000` → `0xB34` → BSS zero → reset.
   Runtime gaps named: `[0x10004054]` read-back, op-`0xA` medium, `0xB34` (resolved, Finding F112),
   reset init beyond `0x103C`.
4. **Alternative interpretation.** (i) "the phrase '0x40000000 below link' is literal" —
   rejected by the self-reference and the live AD record; (ii) "the normal path enters the reset
   directly and only the card path takes `+0x200`" — rejected: the normal path's stub also calls
   `+0x200`, and the live boot ran the APP trampoline; (iii) "writes latch, so `:DEF_FW2` bails" —
   contradicted by the live `0x0100` read and the working normal boot (reads do not simply latch).
5. **Label fit.** PROVISIONAL only where a device read-back or header provenance is UNKNOWN; no
   PASS/FAIL is claimed beyond the scripted checks. The stop condition (a)–(e) each answered with
   grade and BASIS) is met.

---

## 9. Single best next step (static, no card, no live read)

The only path-differing input the APP consumes is `[0x10004054]` bit 1, and the blocker is its
write→read semantics (T-312 (iii)). Resolve it **from held bytes**: decode the APP's
unreferenced RMW twin and the ROM's `0x25E0` RMW helper / its ten bit-0..3 call sites, and
determine whether bit 1 is a *current-boot latch/strap* (read side) or a *next-boot request*
(write side). Concretely: (i) the ROM's `0x25E0` masks are `1,2,4,8,0xC`, i.e. bits 0–3; find any
site that writes bit 1 and what it encodes; (ii) the APP's twin (`0x40057DF4`) has no caller in
this build — confirm the sibling it mirrors; (iii) the ROM media dispatcher's four bit-8 readers
are a worked example of a read-only status bit in the same word. This is bounded and needs no
device. If it still leaves the read-back UNKNOWN, the decisive experiment becomes an
owner-gated `[0x10004054]` read on a boot that took the card path — **not proposed here** (live,
outside this task's static scope).
