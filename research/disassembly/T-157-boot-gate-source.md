# T-157 — the boot gate's source: `0x4001D0DC` → `0x400039BC` → `0x40E38074`, and the second `cmdTaskInit` call

**Task:** XHF-290 (`T-157`) · **Agent:** disassembly-analyst (subagent) · **Date:** 2026-11-22
**Charter:** owner blanket offline-analysis permission (2026-11-22, recorded on XHF-13); offline static analysis only.
**Input:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-hashed, verified on every run).
**Tooling:** Python 3.14.6, Capstone 5.0.7 (bounded A32 decode), repo `scripts/analysis/xhalf.py` (slice pin + branch/literal primitives), function index `research/tooling/firmware-2.00-app-index.json` SHA-256 `323f6ed0…32a5`.
**Address convention:** `VA = 0x40000000 + file_offset` (PROVISIONAL; physical load address UNKNOWN). All ranges below are end-exclusive `[start,end)`.

---

## 0. Result in one paragraph

The byte at `0x40E38074` is **not** an in-image constant and the second `cmdTaskInit` call is **not a resume path**. The byte is overwritten on every path through the boot function `0x400037E8` before `sysAppInit` is even queued (sole writer `0x400039BC`), with bit 0 of the return value of `0x4001D0DC`. That return value is a **runtime conjunction**; a **necessary** input is bit 0 of the USB-controller window byte `0x1000517A` (read-only in this slice), and additional inputs are a **checksum-gated RTC-backed config header** (RTC registers `0x10`/`0x11`) plus MMIO bits from `0x100003A3`, `0x10000020/21`, `0x10001304` and `0x10401D18`. The recorded "second unconditional `cmdTaskInit` at `0x400F8758` (resume path)" is in fact the **byte==0 arm of the same `sysAppInit` conditional**: `0x400F86F4` (`appInit`) has exactly one caller, `0x40003700`, reachable only through the `beq 0x4000361C` taken when the byte is zero. The byte!=0 arm calls `cmdTaskInit` directly at `0x4000360C`. **Both arms install the same `Cmd` task and set the shell enable word `[0x40FD1210+0x2AC]`.** The gate is therefore a **boot-mode selector, not a shell-installation gate**; the sealed T-143/T-145 consequence ("if the byte is 0, `cmdTaskInit` does not run") is **contradicted**.

**Fork grades**

| Fork | Grade |
|---|---|
| **PASS-in-image** | **FAIL** — the image byte `0x09` is dead: the sole writer precedes every read. |
| **PASS-hardware-source** | **PARTIAL / NOT ESTABLISHED as a per-device fact** — a hardware register bit (`0x1000517A` bit 0) is a proven *necessary* input, but the byte is a conjunction, not a pure copy; whether that bit is a per-device strap/OTP or a runtime USB status is **INCONCLUSIVE** (semantics unnamed). |
| **PASS-resume-reachable** | **PASS** — the alternate install is not a resume path but the byte==0 cold-boot arm; together with the direct call on the byte!=0 arm, **both values install the shell**. |
| **INCONCLUSIVE (source class)** | **The source is runtime** (a hardware status/strap bit + an RTC-backed persistent header + MMIO bits). Missing fact: the semantics of `0x1000517A.0` and the factory/user provenance of RTC `0x10`/`0x11`. |
| **Overall** | **PASS-resume-reachable** (decisive) + **INCONCLUSIVE source class** (runtime conjunction; hardware bit necessary; not in-image). The gate does not decide whether the shell exists; it decides *which init sequence* runs. |

---

## 1. Method and what was verified

1. Slice re-hashed and pinned by `xhalf.load_slice('app')` (fails closed on size/hash).
2. Exact-byte digests and named raw words for every consequential instruction; branch targets recomputed with `xhalf.branch_target` (not read from Capstone).
3. The gate evaluator `0x4001D0DC` was **interpreted instruction-by-instruction** over its own words for all 128 combinations of the modelled inputs, and compared with an independently written Boolean formula (128/128). Unknown words raise; all 54 words of the function are covered.
4. **Access census** (writer/reader): same-block constant propagation covering literal-pool loads, `MOVW/MOVT` pairs, `MOV`/`MOV`-register, `ADD/SUB` immediate and register, and immediate-offset single data transfers; word/halfword stores are checked for byte-range coverage. It over-approximates (conditional assignments are applied as if taken; constants persist across `B`), so "no store found" is the safe direction.
5. **Call/target census**: every aligned `B`/`BL`/`BLX(imm)` word, target recomputed; plus literal-pool words and `MOVW/MOVT` pairs equal to the target address.
6. **CFG membership**: all branch targets landing inside the byte==0 block and inside `appInit`'s pre-call body.

Scripts (deterministic, read-only, fail closed):

```
python3 scripts/disassembly/t157_gate_chain.py       # 78 PASS, exit 0
python3 scripts/disassembly/t157_gate_branches.py    # 48 PASS, exit 0
```

Shared helpers: `scripts/disassembly/t157_lib.py`.

---

## 2. The actual `sysAppInit` CFG (T157-C1, T157-C9, T157-C10)

`sysAppInit` = `0x40003498`. The decision is at `0x400035FC`–`0x40003618`:

```
0x400035FC  E59F3148  ldr  r3,=0x40E38074        ; pool 0x4000374C
0x40003600  E5D34000  ldrb r4,[r3]
0x40003604  E3540000  cmp  r4,#0
0x40003608  0A000003  beq  0x4000361C            ; byte == 0
0x4000360C  EB07B19F  bl   0x401EFC90            ; cmdTaskInit  (byte != 0)
0x40003610  E3A00000  mov  r0,#0
0x40003614  EB00301B  bl   0x4000F688
0x40003618  EA000048  b    0x40003740            ; leave the block
```

The taken arm begins at `0x4000361C` and runs the long subsystem-init sequence
(`0x4000F458`/`0x4000F51C`/`0x4000459C` console/LCD helpers, `modeswInit 0x400D3A5C`,
`cdspBootInit 0x400D3ECC`, the `0x400D4074`/`0x400D4AE4` block, `0x40080D6C`, …) and at
`0x40003700`:

```
0x40003700  EB03D3FB  bl   0x400F86F4            ; appInit
```

Inside `appInit` (`0x400F86F4`), with **no conditional branch or return** until the call:

```
0x400F8750  E3A00901  mov  r0,#0x4000
0x400F8754  EB03DD49  bl   0x401EFC80            ; stores that value at +0x70
0x400F8758  EB03DD4C  bl   0x401EFC90            ; cmdTaskInit (unconditional)
```

Verified memberships (all in the APP slice):

* The **only** branch target inside `[0x4000361C,0x40003704)` is `0x40003608 → 0x4000361C`.
  Therefore `0x40003700` (and hence `appInit`) is reachable only when the byte is zero.
* The **only** branch target inside `[0x400F86F4,0x400F8758)` is `0x40003700 → 0x400F86F4`.
* All 14 control-flow instructions between `appInit`'s entry and `0x400F8758` are `BL` calls; there is no conditional branch, `BX` or `pop{…pc}`.
* The byte==0 arm `[0x4000361C,0x40003700)` likewise contains only `BL` calls (25 of them) and no conditional branch, so the call to `appInit` is statically reached.
* `cmdTaskInit 0x401EFC90` has exactly two `B/BL/BLX` callers: `0x4000360C` (byte != 0) and `0x400F8758` (byte == 0, inside `appInit`). No literal-pool or `MOVW/MOVT` pointer to it exists.
* `appInit 0x400F86F4` has exactly one caller (`0x40003700`) and no pointer reference.

**Consequence.** Both byte values call `cmdTaskInit`; the arms are mutually exclusive, so `cmdTaskInit`'s duplicate guard (`[0x40FD1210+0x2B0]`) is not involved. The sealed label "resume path" for `0x400F8758` is not supported by any caller, string, or pointer in this image; `0x400F86F4` is the application-init stage (it loads the literal `"appInit"` at `0x40AFA104` and `"MULTI_BOOT_STAGE_CMD:E"` at `0x40AFA1A1`).

`cmdTaskInit` creates the task named `"Cmd"` (string `0x40B311BA`, body `0x401EFC38`). The task body calls `0x40295888`, which tails to `0x401EFC70` and stores 1 into `[0x40FD1210+0x2AC]` at `0x401EFC74`. That slot has exactly one writer (`0x401EFC74`) in the slice. Thus the shell enable is set by the task body on **either** arm.

> **Caveat (runtime liveness, not statically decidable):** the byte==0 arm executes 25 calls before `appInit`; a non-returning/hanging callee there would prevent the second call. The byte!=0 arm's direct call is earlier and shorter. Both are statically reachable.

---

## 3. The byte's writer and ordering (T157-C4)

Sole writer in the APP slice:

```
0x400039A8  EB0067BB  bl   0x4001D89C      ; build mask global 0x40E4AEAC
0x400039AC  EB0065CA  bl   0x4001D0DC      ; evaluate -> r0 in {0,1}
0x400039B0  E59F319C  ldr  r3,=0x40E38074  ; pool 0x40003B54
0x400039B4  E2000001  and  r0,r0,#1
0x400039B8  E3500000  cmp  r0,#0
0x400039BC  E5C30000  strb r0,[r3]         ; <-- the write
```

* Census: exactly one store to `0x40E38074` (byte) in the image, at `0x400039BC`; five loads
  (`0x400034B4`, `0x40003568`, `0x40003600`, `0x40003A18`, `0x40003A70`). The two `0x40003A…`
  reads follow the write in the same function; the three `0x40003…` reads are in `sysAppInit`,
  which is queued afterwards.
  Literal-pool words equal to `0x40E38074` occur exactly twice (`0x4000374C` reader pool,
  `0x40003B54` writer pool); no `MOVW/MOVT` pair produces the address.
* The boot function `0x400037E8` writes the byte, and later queues `sysAppInit`:
  `0x40003B40 ldr r0,=0x40003498` (pool `0x40003B80`), `0x40003B44 pop {…}`, `0x40003B48 b 0x4001F8CC`
  (helper stores the pointer at `0x40E4AEB4`; the helper and the dispatcher `0x40049D88`
  each have a single caller in the slice). No branch before `0x400039BC` skips the write
  (the only pre-write `B` is the `beq 0x40003928`, which lands before the write).
* `sysAppInit` has no direct `B/BL` caller and exactly one literal reference (`0x40003B40`).
  Therefore, within this image, the only route to `sysAppInit` passes through the function that
  first overwrites the byte.
* Image value at `0x40E38074` is `0x09`; it is **not read before the write** on this route.

**Link grade:** writer → read = **DIRECT**; ordering = **DIRECT within the same function**, plus
"only pointer reference to `sysAppInit`" (**DATA FLOW**, one queue helper).

---

## 4. What the return value of `0x4001D0DC` is (T157-C2, T157-C3)

The function bytes `[0x4001D0DC,0x4001D1B4)` (216 B) are pinned by digest and interpreted
word by word. Its logic, with constants named:

```
r5 = 0x40E4AE50
r0 = 0x40E4AE64 ; bl 0x40041CA4        ; refresh packed RTC config header word
r1 = sp+4       ; r0 = -1 ; bl 0x4001D880
                 ; -> [sp+4] = *(u32)0x40E4AEAC  (the mask built just before)
r3 = mask
B24 = mask & 0x01000000
if B24:
    if (byte[0x40E4AE64] & 3) in {1,2}: return 0
    if byte[0x40E4AE65] & 8:            return 0
if !(byte[0x1000517A] & 1):            return 0
if mask & 0x8000:                       ; B15
    if !B24:                            return 0
    if (byte[0x40E4AE64] & 3) != 3:     return 0
if byte[0x40E4AE65] & 0x60:             return 0
return 1
```

Equivalently, with `P = byte[0x1000517A]&1`, `C = byte[0x40E4AE64]&3`,
`D = byte[0x40E4AE65]&8`, `E = byte[0x40E4AE65]&0x60`, `B24`, `B15` as above:

```
result = P && !E
         && (!B15 || (B24 && C==3))
         && (!B24 || ((C!=1) && (C!=2) && !D))
```

The interpreter and the formula agree for all 128 combinations of
`mask ∈ {0, 0x8000, 0x1000000, 0x108000}`, `P ∈ {0,1}`, `C ∈ {0,1,2,3}`,
`D,E ∈ {0,8,0x60,0x68}`. A separate sweep with `P=0` produces zero positive returns.

**Necessary condition (the only claim the report leans on):** `result == 1` **requires**
`byte[0x1000517A] & 1 == 1`. This is a hardware-window byte; see §5.

On the positive path the function also writes side effects (not part of the return value):
`byte[0x40E4AE5D]=1`, `byte[0x40E4AE68]=1`, and `byte[0x40E4AE71]=bit0(0x100003A3)`.

---

## 5. The hardware inputs: `0x1000517A` and the mask bits (T157-C6, T157-C8)

`0x4001D89C` builds `*(u32)0x40E4AEAC` immediately before the evaluation:

| bits | source | evidence |
|---|---|---|
| 0–7 | `byte[0x100003A3]` (via getter `0x400470C0`: `mov r3,#0x10000000; ldrb r0,[r3,#0x3a3]`); OR'd into bits 5–7 as well | direct |
| 5–14 | `(byte[0x10000020] | byte[0x10000021]<<5) << 5` (getter `0x40047160`, which then writes `0xFF` to both) | direct |
| 15–22 | `byte[0x10001304]<<15` (base `0x10001000`; `ldrb [.,#0x304]`) | direct |
| 24 | `bit6(*(u32)0x10401D18)<<24` (base `0x10401000`, used by the DDR/memory-controller init at `0x4000219C`) | direct |
| others | 0 | — |

The mask builder writes `0x40E4AEAC` at `0x4001D8CC`; if the composed value is zero it calls
`0x4004712C(0)`/`0x400470CC(0)` and loops forever at `0x4001D8E4`. The mask global therefore
has one writer and one reader (the evaluator at `0x4001D884`).

**`0x1000517A`.** Base `0x10005000` is the USB device-controller window already used by the
validated USB work (`EP0 FIFO +0x200`, EP select `+0x310`, byte count `+0x410`; T-098/T-150).
`0x1000517A` is byte offset `+0x17A` in that window. Evidence:

* 15 read sites, **zero stores**, in the APP slice (census below). One getter
  `0x40056F1C`: `ldr r3,=0x10005000; ldrb r0,[r3,#0x17a]; and r0,r0,#1; bx lr`.
  The neighbouring accessors program `+0x140`, `+0x150`, `+0x177`, `+0x178`, `+0x17E`, while
  `+0x17A`/`+0x17B` are only read — consistent with a **read-only status/strap pair**, not a
  software-maintained variable.
* The standby/power module treats the block as named USB registers:
  `"%s USB addr (%#x) tmpRegOffset(%#x) tmpBitOffset(%#x)\n"` (`0x40B58DD1`) and
  `standbyExWakeupSet` / `standby_ex.c` (`0x40B58D16`/`0x40B58D5B`). The same block is read
  by the USB driver (`0x4005642C`, `0x40056520`, `0x40056914`, `0x40056DBC`), by a timer/debounce
  routine (`0x40122CD0` group), and by standby-exit code (`0x40328E14`, `0x40329624`).

Read sites (sorted): `0x4001D140`, `0x4001D154`, `0x4002C84C`, `0x4005642C`, `0x40056520`,
`0x40056914`, `0x40056DBC`, `0x40056F20`, `0x40122CD8`, `0x40123010`, `0x40123900`,
`0x40123D48`, `0x40328E14`, `0x40328E24`, `0x40329624`.
`0x40328E24` is a conditional alias (`ldrb r2,[r1]` where `moveq r1,=0x1000517A` after a
prior `ldrb …[+0x17a]`); the census deliberately includes it (over-approximation).

**Semantics: UNKNOWN.** Candidates, not distinguished by the bytes:
(a) a USB PHY/controller status bit (VBUS/cable/clock) sampled at boot;
(b) a reset-latched strap exposed in the USB window.
The instruction is `ldrb; and #1` everywhere, and no writer exists in this slice. Naming the bit
requires either the SoC USB-controller documentation or a runtime read; neither is available
offline here.

> Instruction-accuracy note: the `ubfx` at `0x4001D1A0` (`0xE7E02052`) is decoded as
> `ubfx r2,r2,#0,#1`; the decoder is calibrated against the committed vector
> `0xE7E20E54 = ubfx r0,r4,#0x1c,#3` (`tests/t042-bytes.py`) and Capstone 5.0.7. It affects only
> the `0x100003A3` side-effect byte, not the gate's return value.

---

## 6. The persistent-config input (T157-C7)

`0x4001D0DC` calls `0x40041CA4`, which calls `0x4006B4D4`, which calls `0x40028584`
(record read, 26 bytes) → `0x4002832C` (per-byte read) → `0x40057524`. That last function is
the **RTC register-read mailbox**: it writes the register index to `0x10000980`, polls status
bit 1, and reads the data at `0x1000098C`, with the error string
`"[ERR rtc] reg read time out"` (`0x40AE63F0`, `hal_rtc_init.c`). The write twin `0x40057484`
logs `"[ERR rtc] reg write time out"` (`0x40AE63D2`).

For offset 0 and length 26 the record read is split:

* `RTC[0x10..0x15]` → buffer bytes 0..5 (header),
* `RTC[0x40..0x53]` → buffer bytes 6..25 (body).

`0x40041CA4` validates and packs the header:

```
sum = (RTC[0x10] + RTC[0x11] + RTC[0x12] + RTC[0x13]) & 0xFF
if sum == RTC[0x15]:
    *(u32)0x40E4AE64 = RTC[0x10] | RTC[0x11]<<8 | RTC[0x12]<<16 | RTC[0x13]<<24
else:
    the previous word is kept (BSS zero at cold boot)
```

Therefore `C = RTC[0x10]&3`, `D = RTC[0x11]&8`, `E = RTC[0x11]&0x60`, gated by the header
checksum. The record is **battery-backed persistent data, not in-image**: no image bytes supply
it, and there is an in-image write path (`0x400283F0` writes the 6-byte header at RTC `0x10` and
sets RTC `0xB0` bit 0; called from `0x40028168`). Whether a user-facing path ever writes bytes
`0x10`/`0x11` is **UNKNOWN** (not traced).

**Class:** (b) persistent setting (software-writable RTC backup data), possibly factory-set.
Not (c) in-image.

---

## 7. Source-chain link grades

| Link | Claim | Evidence | Grade |
|---|---|---|---|
| L0 | image byte `0x40E38074 = 0x09` | observed | OBSERVED but **dead** on this route (no read before writer) |
| L1 | `0x40E38074 ← r0&1` at `0x400039BC` | exact word + sole-writer census | **DIRECT** |
| L2 | `r0 = 0x4001D0DC(...)` | `bl` at `0x400039AC`; evaluation follows mask build in the same block | **DIRECT** |
| L3 | return = formula(P, B24, B15, C, D, E) | instruction-level interpretation + independent formula, 128/128 | **DIRECT/FORMULA** |
| L4a | `P` ← `byte[0x1000517A]&1` | `ldrb [r1,#0x17a]` at `0x4001D140`/`0x4001D154`; read-only census | **DIRECT** (semantics UNKNOWN) |
| L4b | `mask` ← `0x40E4AEAC` ← `0x4001D89C` | builder write `0x4001D8CC`, evaluator read `0x4001D884` | **DIRECT** |
| L4c | mask bit15 ← `0x10001304.0`; bit24 ← `0x10401D18.6` | getter words/shifts | **DIRECT** (semantics UNKNOWN) |
| L4d | `C,D,E` ← RTC header `0x10/0x11`, checksum-gated | call chain + strings + packing/checksum instructions | **DATA FLOW** (multi-hop, modelled) |
| L5 | `sysAppInit` reads `0x40E38074` at `0x40003600` | exact words | **DIRECT** |
| L6 | `cmdTaskInit` called on both arms | `0x4000360C` and `0x400F8758`; CFG membership | **DIRECT** |
| L7 | shell enable word set by the task body | `0x401EFC38 → 0x40295888 → 0x401EFC70 → 0x401EFC74` | **DIRECT** |

The chain is a **conjunction of runtime inputs**, not a copy from a single register and not an
image constant. `P` alone is necessary; `C/D/E` and the mask bits decide the rest.

---

## 8. The "resume path" claim (T157-C9) and the gate's scope (T157-C10, T157-C11)

* `appInit 0x400F86F4` is called only from `0x40003700`, in the byte==0 arm of `sysAppInit`.
* `0x400F8758` is an unconditional `BL 0x401EFC90` in straight-line code inside `appInit`.
* The only branch into `appInit`'s body is that call site; all preceding control flow is `BL`.
* `cmdTaskInit`'s only callers are the two arms.

So the sealed statement *"A second `cmdTaskInit` path is unconditional: `0x400F8758` calls `0x401EFC90` without the `0x40E38074` test"* is true only in the narrow sense that the **call** is
unconditional *inside `appInit`*; the **path to `appInit`** is conditioned on the byte being zero.
The two arms are complementary, so the byte never suppresses `cmdTaskInit`; it selects the
surrounding init sequence:

* byte != 0 → short init, `cmdTaskInit` at `0x4000360C`, `appInit` skipped;
* byte == 0 → full subsystem init, then `appInit`, then `cmdTaskInit` at `0x400F8758`.

The task body and the enable word are identical in both cases. **The gate is not a
shell-installation gate.**

> Scope note: `appInit`'s byte==0 arm performs substantial subsystem initialization before the
> task call. Whether skipping it (byte != 0) leaves the *rest* of the composed route (USB/PTP,
> SaveFile, AMPFS mounts) usable is a separate question and is not decided here.

---

## 9. Function index (this task's chain)

| Address | Extent | Tentative role | Evidence | Confidence | Direct xrefs (this slice) |
|---|---|---|---|---|---|
| `0x400037E8` | `[0x400037E8,0x40003B4C)` | boot reconfiguration; builds mask, evaluates gate, writes byte, queues `sysAppInit` | direct calls/write; queue tail | HIGH (role narrow) | 1 tail-`b` from `0x40001034`; `sysAppInit` pointer |
| `0x4001D0DC` | `[0x4001D0DC,0x4001D1B4)` | gate evaluator (returns 0/1) | interpreted; formula | HIGH | 1 (`0x400039AC`) |
| `0x4001D89C` | `[0x4001D89C,0x4001D8E8)` | mask builder from MMIO getters | calls + OR shifts | HIGH | 1 (`0x400039A8`) |
| `0x40041CA4` | `[0x40041CA4,0x40041D0C)` | read/validate/pack RTC header | packing + checksum instructions | HIGH | 1 (`0x4001D0F8`) |
| `0x4006B4D4` | `[0x4006B4D4,0x4006B594)` | config-record read wrapper | call chain | MEDIUM | 1 (`0x40041CBC`) |
| `0x40028584` | `[0x40028584,0x40028608)` | split 26-byte record read | bounds + split offsets | HIGH | 1 (`0x4006B550`) |
| `0x4002832C` | `[0x4002832C,0x40028368)` | per-byte RTC read | loop + `0x40057524` | HIGH | 1 (`0x400285C0`) |
| `0x40057524` | `[0x40057524,0x400575C0)` | RTC register-read mailbox (`0x10000980`) | error string | HIGH | 1 (`0x40028344`) |
| `0x40057484` | `[0x40057484,0x40057524)` | RTC register-write mailbox | error string | HIGH | 32 `BL` sites |
| `0x400283F0` | `[0x400283F0,0x40028488)` | RTC header rewrite API | calls read/write mailboxes | MEDIUM-HIGH | 1 (`0x40028168`) |
| `0x400F86F4` | `[0x400F86F4,0x400F88FC)` | `appInit` stage | literal `"appInit"` | HIGH (name) | 1 (`0x40003700`) |
| `0x401EFC90` | `[0x401EFC90,0x401EFD34)` | `cmdTaskInit` — creates `"Cmd"` task | string/handle/body | HIGH | 2 (`0x4000360C`, `0x400F8758`) |
| `0x401EFC38` | `[0x401EFC38,0x401EFC60)` | `Cmd` task body → `0x40295888` | call + pool | HIGH | 1 (task create) |
| `0x40056F1C` | `[0x40056F1C,0x40056F2C)` | USB status bit-0 getter | `ldrb +0x17a; and #1` | HIGH (effect) | not indexed/unknown |

`Direct xrefs` counts are `BL`/`BLX(imm)` targets only; "unknown" means the target is not an
indexed entry and was found by the bespoke scanner.

---

## 10. Scoped negatives and blind spots

1. **One writer of `0x40E38074`.** Scope: every aligned word of the APP slice; literal-pool
   words equal to the address; `MOVW/MOVT` pairs; same-block constant-offset stores (including
   word/halfword range coverage). Blind spots: register-offset stores with a computed register,
   DMA/device writes, other images (UPD, boot ROM, Linux), and runtime-mapped aliases.
2. **No store to `0x1000517A`.** Same census; 15 reads found. Blind spots as above. A store in
   an earlier stage (UPD/boot ROM) would change the class but is out of this task's image.
3. **`appInit` has one caller.** Scope: `B/BL/BLX(imm)`, literal pools, `MOVW/MOVT` in the APP
   slice. Blind spot: an indirect/table pointer installed by another image or a computed target.
4. **`cmdTaskInit` has two callers.** Same scope. Blind spot: computed/indirect callers, and
   the UPD/Linux images.
5. **No branch into the byte==0 block except `0x40003608`.** Scope: every aligned branch word in
   the slice. Blind spot: computed `pc` writes (none modelled in ARM mode here).
6. **`0x1000517A` semantics are not named.** The strings identify the block as USB, not the bit.
7. **RTC record body layout (`0x40..0x53`) is inferred** from the split read; only the header
   bytes `0x10/0x11` are used by the gate.
8. **No runtime claim.** The actual retail value of `0x40E38074` is a runtime observation of
   `0x1000517A.0` and the RTC header; static analysis cannot evaluate it.

---

## 11. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T157-C0** | Provenance: slice size/SHA-256 re-verified; scripts fail closed; tool versions recorded | **PASS** |
| **T157-C1** | `sysAppInit`'s `beq 0x4000361C` (byte==0) is the only entry to the full-init block; the byte!=0 path calls `cmdTaskInit` at `0x4000360C` and skips it | **PASS** |
| **T157-C2** | `0x4001D0DC` is fully covered by the interpreter (54 words, 216 B digest); branch targets recomputed | **PASS** |
| **T157-C3** | Return = 1 iff the stated formula; interpreter == formula for all 128 modelled combinations; `byte[0x1000517A]&1 == 1` is necessary | **PASS** |
| **T157-C4** | Sole writer of `0x40E38074` is `0x400039BC`; it precedes every read and precedes `sysAppInit`'s only queueing (`0x40003B40/0x40003B48`) | **PASS** |
| **T157-C5** | The byte is not an in-image constant (image `0x09` is dead on this route) | **PASS** (class: runtime conjunction) |
| **T157-C6** | `0x1000517A.0` is a necessary hardware-window input; read-only in this slice; semantics (strap vs runtime status) | **PASS (necessary input) / INCONCLUSIVE (silicon-vs-status)** |
| **T157-C7** | Config bytes `C/D/E` come from a checksum-gated, software-writable RTC-backed record (RTC `0x10/0x11`), not the image | **PASS** |
| **T157-C8** | Mask bits 15/24 come from `0x10001304.0` and `0x10401D18.6`; bits 0–14 from `0x100003A3` and `0x10000020/21` | **PASS** (addresses); semantics **UNKNOWN** |
| **T157-C9** | `0x400F8758` is not a resume path: `appInit`'s only caller is `0x40003700` in the byte==0 arm | **PASS** (refutes the sealed label) |
| **T157-C10** | Both byte arms call `cmdTaskInit`; the same `Cmd` task body sets `[0x40FD1210+0x2AC]` | **PASS** |
| **T157-C11** | The byte does not gate shell installation; it selects the init sequence (short vs full `appInit`) | **PASS** |
| **T157-C12** | The retail value of `0x40E38074` | **INCONCLUSIVE** — runtime observation of `0x1000517A.0`, the RTC header and the mask bits |

**Overall:** **PASS-resume-reachable** (the alternate install is real and is the byte==0 cold-boot arm); **INCONCLUSIVE for the source class** — the source is a runtime conjunction with a necessary hardware bit (`0x1000517A.0`), not an in-image constant (**FAIL for PASS-in-image**) and not proven to be a per-device silicon fact. The gate's scope re-grades to: *"boot-mode selector; `cmdTaskInit` is installed on both arms; it is not a shell-enable gate."*

---

## 12. Why this matters for the composed route

The USB-EUC edge's composed route needs the shell dispatcher enabled
(`[0x40FD1210+0x2AC] != 0`). That enable is set by the `Cmd` task body, and the `Cmd` task is
created on both boot arms. **The boot byte is not a blocker for shell installation** on either
arm. What the byte still controls is *which* init sequence runs first; if the byte==1 short arm
skips initialization that the SaveFile/AMPFS/NAND commands depend on, command *usefulness* could
still differ even though command *availability* does not. That is a separate, testable question.

---

## 13. Single best next experiment

**Name the semantics of `0x1000517A` bit 0 (offline, bounded, ~3 functions).** Start from the
debounce/timer user `0x40122CD0` (reads `P`, divides a counter by 10, compares against `0x3E80`)
and the standby-exit logger `0x40328E08` (`"%s USB addr … tmpRegOffset … tmpBitOffset"`), and
follow their callers/strings to decide whether the bit is a USB **attach/VBUS/clock status**
(runtime state at boot) or a **reset-latched strap**. This converts `T157-C6` from
"necessary hardware input, semantics UNKNOWN" to a named fact class, which is the only piece
needed to close the source question. If the bit is a runtime status, the retail byte is a
function of whether USB is attached at boot, not a per-device fuse; if it is a strap, it is a
silicon fact. The UPD/earlier-stage writer census for `0x1000517A` would be the complementary
check but belongs to a task with that image in scope (T-156's slice is out of scope here).

---

## 14. Reproducibility

```bash
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 scripts/disassembly/t157_gate_chain.py       # 78 PASS, exit 0
python3 scripts/disassembly/t157_gate_branches.py    # 48 PASS, exit 0
```

Key absolute source ranges (file offsets = VA − `0x40000000`):

| VA range | Content |
|---|---|
| `[0x4001D0DC,0x4001D1B4)` | gate evaluator |
| `[0x4001D89C,0x4001D8E8)` | mask builder |
| `[0x40003600,0x4000361C)` | `sysAppInit` decision |
| `[0x400039A0,0x400039C4)` | writer call sequence |
| `[0x40003B34,0x40003B4C)` | `sysAppInit` queue tail |
| `[0x400F86F4,0x400F875C)` | `appInit` head through second `cmdTaskInit` |
| `[0x401EFC90,0x401EFD34)` | `cmdTaskInit` |
| `[0x401EFC38,0x401EFC60)` | `Cmd` task body |
| `[0x4002832C,0x40028368)` | per-byte RTC read |
| `[0x40028584,0x40028608)` | 26-byte record read |
| `[0x40057524,0x400575C0)` | RTC read mailbox |
| `[0x40057484,0x40057524)` | RTC write mailbox |

Independent validator focus: re-derive the `sysAppInit` CFG membership (C1/C9), re-decode
`0x4001D0DC` and re-evaluate the 128-combination formula (C3), and re-run the two writer
censuses with an independent method (C4/C6/C7).
