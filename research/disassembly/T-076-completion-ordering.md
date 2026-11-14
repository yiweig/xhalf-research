# T-076 — Does the USBTARGET completion message order the boot-stub copy?

**Task:** T-076 (fresh session). One bounded question: after
`halusbBulkDataRx(pispBuf,size)` succeeds and a type-10 message is posted to queue 1
(validated in T-071), who consumes it, and is there an instruction-proven
synchronization edge from that completion to the state-6 boot body `0x401E1F40`
that calls the loader `0x401EB1EC`?

**Mode:** offline, read-only static analysis. No execution/emulation, no device or USB
interaction, no extraction, no network. `firmware/original/` untouched.
REA **not used** (no target opened; Capstone 5.0.7 used only to enumerate — every
asserted operand is re-derived from the raw little-endian word by my own bitfield
decoders in `scripts/disassembly/t076_lib.py`).
**Notion:** read-only; no writes attempted.
**Outputs:** this file + `scripts/disassembly/t076_{lib,scan,states,pool,occur,producers,regargs,ordering}.py`.

## Verdict

**ORDERING ESTABLISHED** — a named, instruction-proven edge exists, but it is **not** a
flag/semaphore wait. The state-6 boot body **is a branch of the queue-1 type-10
consumer**, selected by the state byte. Prior work (T-070 §6, T-071 §8c) concluded
"nothing visible joins receive-complete to loader state 6" because it stopped at
`0x401BA0AC`, which is a **per-target indirect dispatch stub**, not the consumer.

The edge, in words:

> `0x401DF9CC` posts type 10 to queue 1 **only** on `halusbBulkDataRx` success.
> Queue 1 is read by exactly one task (`USBTARGET`, entry `0x401BA2B8`).
> Its dispatcher `0x401BA030` routes type 10 to `0x401BA0AC`, which loads
> `*(0x40FC7B78 + 4·idx + 0x2C)` where `idx = byte [0x40FC7B78+0x14]`.
> For the loader target (`idx==0`) that slot holds **`0x401E1280`**, whose first
> instruction reads the state byte `0x40D79B21` and whose jump table maps
> `state 6 → 0x401E1F40`. Therefore the boot body executes **inside the consumer of
> the completion message**, after that message is dequeued. There is no poll, no
> wait, and no separate handshake to miss — the copy is a continuation of the
> completion event.

Scope of the verdict: it orders the copy after **the consumption of a qualifying
completion event**. It is *not* token-matched to the specific transfer (residual in §7).

## 0. Input, provenance, tool settings

| Item | Value | Verified |
|---|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (opened `rb`) | yes |
| Size | 14,910,464 B (`0xE38400`) | recomputed |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | `hashlib.sha256` on load, aborts on mismatch |
| Mapping | `f = VA − 0x40000000`, `orig(APP) = f + 0x8FE3D20` | **PROVISIONAL** T-042 link mapping; no physical claim; all VAs below are on this mapping |
| Tool | Python 3 + Capstone 5.0.7 (`CS_ARCH_ARM/CS_MODE_ARM`, A32 LE) for enumeration; own decoders for every asserted operand | `python3 scripts/disassembly/t076_ordering.py` → **129 checks, 0 failures, exit 0** |

All ranges are **end-exclusive** `[start,end)`. Recomputed conversions for the
decision-critical ranges:

| Region | VA `[start,end)` | f `[start,end)` | orig(APP) `[start,end)` |
|---|---|---|---|
| Queue-1 consumer loop | `[0x401BA2B8,0x401BA2EC)` | `[0x1BA2B8,0x1BA2EC)` | `[0x919DFD8,0x919E00C)` |
| Type dispatcher `0x401BA030` | `[0x401BA030,0x401BA144)` | `[0x1BA030,0x1BA144)` | `[0x919DD50,0x919DE64)` |
| Type-dispatch table (20 words) | `[0x401BA048,0x401BA098)` | `[0x1BA048,0x1BA098)` | `[0x919DD68,0x919DDB8)` |
| Vtables dispatch stub `0x401BA0AC` | `[0x401BA0AC,0x401BA0C0)` | `[0x1BA0AC,0x1BA0C0)` | `[0x919DDCC,0x919DDE0)` |
| Vtables registrar `0x401BA258` | `[0x401BA258,0x401BA290)` | `[0x1BA258,0x1BA290)` | `[0x919DF78,0x919DFB0)` |
| Index-0 registrar wrapper | `[0x401E2104,0x401E2138)` | `[0x1E2104,0x1E2138)` | `[0x91C5E24,0x91C5E58)` |
| State machine (type-10 callback) | `[0x401E1280,0x401E12C0)` | `[0x1E1280,0x1E12C0)` | `[0x91C4FA0,0x91C4FE0)` |
| State jump table (7 words) | `[0x401E12A4,0x401E12C0)` | `[0x1E12A4,0x1E12C0)` | `[0x91C4FC4,0x91C4FE0)` |
| Abort fn (registered `base[0]`) | `[0x401E122C,0x401E1270)` | `[0x1E122C,0x1E1270)` | `[0x91C4F4C,0x91C4F90)` |
| State-6 boot body | `[0x401E1F40,0x401E1FE4)` | `[0x1E1F40,0x1E1FE4)` | `[0x91C5C60,0x91C5D04)` |
| Loader wrapper `0x401EB1EC` | `[0x401EB1EC,0x401EB3AC)` | `[0x1EB1EC,0x1EB3AC)` | `[0x91CEF0C,0x91CF0CC)` |
| USB init | `[0x401E024C,0x401E0440)` | `[0x1E024C,0x1E0440)` | `[0x91C3F6C,0x91C4160)` |

## 1. Who consumes queue 1 / the type-10 message

### 1.1 Queue 1 identity (from the creation site)

`[0x401E024C,0x401E0440)` creates three tasks and three queues over the handle block
`0x40FD0D10`:

| idx | queue name | queue-create | handle slot | task name | task entry |
|---|---|---|---|---|---|
| 0 | `USB-CONTROL-QUE` (`0x40B173B6`) | `mov r0,=…` @`0x401E038C` | `[+0xC]`, alias `[+0x1C]` | `USBCONTROL` (`0x40B17364`) | `0x401E0E6C` |
| 1 | `USB-TARGET-QUE` (`0x40B173D8`) | @`0x401E03C8` | `[+0x10]`, alias `[+0x20]` | `USBTARGET` (`0x40B1738A`) | `0x401BA2B8` |
| 2 | `USB-MSDC-QUE` (`0x40B173E7`) | @`0x401E0404` | `[+0x14]`, alias `[+0x24]` | `USBMSDC` (`0x40B173AE`) | `0x401BA2F8` |

String names are corroboration only; the queue index→handle arithmetic is the evidence
(`0x401E0090` and `0x401E0148` both compute `[0x40FD0D10 + 0x1C + 4·idx]`, asserted).

**Queue 1 has exactly one consumer.** The blocking-receive wrapper `0x401E0148` has
four users (it is reached only through function pointers, never `BL`):
`0x401BA2C4` (idx 1), `0x401BA2FC` (idx 2), `0x401C1ACC` (idx 3), `0x401E0E70` (idx 0).
Only `0x401BA2C4` uses index 1. The raw receive wrapper passes timeout `-1`
(`0x401E0198 mvn r2,#0`) — a plain blocking queue receive, **no semaphore**.

### 1.2 The consumer loop and dispatcher

```
401BA2B8  E92D4037  push {r0,r1,r2,r4,r5,lr}
401BA2BC  ldr  r3,=0x401B9658        ; per-task init
401BA2C0  blx  r3
401BA2C4  ldr  r5,=0x401E0148        ; blocking recv
401BA2C8  ldr  r4,=0x401BD248        ; free(message)
401BA2CC  add  r1,sp,#4              ; &msg
401BA2D0  E3A00001  mov r0,#1        ; QUEUE 1
401BA2D4  blx  r5                    ; recv(queue 1, &msg, infinite)
401BA2D8  ldr  r0,[sp,#4]
401BA2DC  EBFFFF53  bl 0x401BA030    ; type dispatcher
401BA2E0  ldr  r0,[sp,#4]
401BA2E4  blx  r4                    ; free(message)
401BA2E8  EAFFFFF7  b  0x401BA2CC     ; loop
```

`0x401BA030` dispatches on the message header `u16`:

```
401BA034  E1D030B0  ldrh r3,[r0]           ; type
401BA03C  E3530013  cmp  r3,#0x13
401BA040  979FF103  ldrls pc,[pc,r3,lsl#2] ; table base 0x401BA048
```

Table `[0x401BA048,0x401BA098)`: **entry 10 = `0x401BA0AC`**. Entries 7 and 12 also
point at `0x401BA0AC`; entries 6/9/11/13 point elsewhere (negative control asserted).

### 1.3 `0x401BA0AC` is a dispatch stub — the real consumer is index-dependent

```
401BA0AC  ldr  r3,=0x40FC7B78        ; per-target table base
401BA0B0  E5D31014  ldrb r1,[r3,#0x14]  ; idx = active target
401BA0B4  E0833101  add  r3,r3,r1,lsl#2
401BA0B8  E593302C  ldr  r3,[r3,#0x2c]  ; handler = *(base + 4*idx + 0x2C)
401BA0BC  b    0x401BA130
401BA130  cmp  r3,#0
401BA134  popeq {r3,pc}              ; null handler -> drop
401BA138  E9920003  ldmib r2,{r0,r1} ; r0 = msg[+4] (payload), r1 = msg[+8] (=12)
401BA13C  E12FFF33  blx r3
```

The slot is written only by the registrar `0x401BA258` (`str r2,[r0,#0x2C]` at
`0x401BA26C`; `r0 = base + 4·idx`). There are six registration call sites; the ones
relevant here:

| idx | registrar call | args `r0,r1,r2,r3` | `+0x2C` value |
|---|---|---|---|
| **0** | `0x401E212C` (wrapper `0x401E2104`) | `0, 0x401E122C, 0x401E1280, 0` | **`0x401E1280`** |
| 1 | `0x402E0E64` | `1, 0x402E0D7C, 0x402E08F0, 0x4032F78C` | `0x402E08F0` |
| 2 | `0x402E6344` | `2, 0x402E4F80, 0x402E5D78, 0x4033555C` | `0x402E5D78` |
| 2 | `0x402E64DC` (re-register) | `2, 0, 0, 0` | `0` (clears the target) |
| 3 | `0x401BD034` | `3, 0x401BCDAC, 0x401BC540, 0` | `0x401BC540` |
| 4 | `0x402E0F50` | `4, 0x402E0EA4, 0x402E0EC4, 0` | `0x402E0EC4` |

(`+0x2C` is `r2` at the call; `r3` and the stack words fill `+0x40`, `+0x54`, `+0x68`,
`+0x7C`, `+0x18`. Values above are decoded mechanically by
`scripts/disassembly/t076_regargs.py`, not by hand.)

**Only index 0 installs the loader state machine** — and the whole-slice dword census
(`0x401E1280` occurs exactly once) already forbids any other site from installing it. The index-0 wrapper
`0x401E2104` passes `r0=0` (`0x401E210C mov r0,#0`), `r1=0x401E122C` (registered as
`base[0]`, an abort/reset fn), `r2=0x401E1280`, `r3=0`. Since `0x401BA258` has no
push/pop, its four extra arguments are the caller's stack (`[sp]…[sp+0xC]`), which is
why `0x401E2120` writes them before the call.

**Correction to T-070 §6 / T-071 §8d wording:** "the type-10 consumer is
`0x401BA0AC`" should read "the type-10 **dispatch stub** is `0x401BA0AC`; the consumer
for the loader target is `0x401E1280`". The substance of 8d (it is **not**
`0x401E1F40`) remains correct.

## 2. The real consumer `0x401E1280` is the loader state machine

```
401E1280  E92D4FF0  push {r4-r8,sb,sl,fp,lr}
401E1284  ldr  r3,=0x40D79B21        ; STATE BYTE
401E1288  sub  sp,sp,#0x14
401E128C  E5D32000  ldrb r2,[r3]     ; r2 = state
401E1290  mov  sb,r0                 ; sb = payload pointer
401E1294  E2422002  sub  r2,r2,#2
401E1298  E3520006  cmp  r2,#6
401E129C  979FF102  ldrls pc,[pc,r2,lsl#2]   ; table base 0x401E12A4
401E12A0  b    0x401E1FE4            ; state <2 or >8 -> log + return
```

Jump table `[0x401E12A4,0x401E12C0)`, indexed by `state − 2`:

| state | entry |
|---|---|
| 2 | `0x401E12C0` (parse inbound packet) |
| 3 | `0x401E19C4` (loader command dispatcher; contains the 0x4F1/0x4F7 arms) |
| 4 | `0x401E1F28` |
| 5 | `0x401E1F28` |
| **6** | **`0x401E1F40`** |
| 7 | `0x401E1FF8` |
| 8 | `0x401E1FF8` |

So the *entire* loader protocol — parse (state 2), execute command / arm the op-3
receive (state 3), boot (state 6) — is driven by inbound queue-1 messages. This is the
structural point prior work missed: the state byte is not a flag the boot path waits
on; it is the **selector that routes the next completion message to the next stage**.

## 3. The boot body `0x401E1F40` has no gating before the copy

```
401E1F40  ldr  r2,=0x40FD0D50      ; loader struct
401E1F44  ldr  r3,[r2,#0x40]       ; optional pre-boot hook
401E1F4C  cmp  r3,#0
401E1F54  blx  r3                  ; (only if non-null)
401E1F58  ldr  r3,[r4,#0x3c]       ; boot address
401E1F60  cmp  r3,#0
401E1F64  ldreq r3,=0x40FD0D50
401E1F68  moveq r2,#0x40000000
401E1F6C  streq r2,[r3,#0x3c]      ; default +0x3C := 0x40000000
401E1F70  blx  0x40021C7C          ; object getter
401E1F7C  ldr  r3,[r0,#0x60]       ; device method
401E1F84  mov  r0,#0xA
401E1F88  add  r1,r1,#0x800        ; base+0x800
401E1F8C  mvn  r2,#0
401E1F90  blx  r3                  ; device op 0xA read
401E1FA8  …    memcpy(0x3F000000, base+0x800, 0x4000)   ; 0x40008B8C
401E1FC0  mov  r3,#2
401E1FC4  str  r3,[sp]             ; 5th arg = 2
401E1FC8  E5940028  ldr r0,[r4,#0x28]   ; src  = pispBuf
401E1FCC  E5941020  ldr r1,[r4,#0x20]   ; dst  = base buffer
401E1FD0  E594202C  ldr r2,[r4,#0x2c]   ; len
401E1FD4  E594303C  ldr r3,[r4,#0x3c]   ; boot address
401E1FD8  ldr  ip,=0x401EB1EC
401E1FDC  blx  ip                  ; loader(src, base, len, addr, 2)
```

Between entry and the loader call there is **no read of the state byte, no flag, no
semaphore take, no event wait**. The only memory the body writes are
`[0x40FD0D50+0x3C]` (the conditional default) and its own stack slot. Its complete
literal set is `{0x40FD0D50, 0x40021C7C, 0x40B176F7 (string), 0x40004064 (log),
0x40008B8C (memcpy), 0x401EB1EC}` — asserted, and asserted *absent*: `0x40D79B21`,
`0x40FD0CF0`.

The loader `0x401EB1EC` likewise never reads the state byte. It logs, dispatches on its
5th argument, does `cpsid i` (`0x401EB358`), writes the handoff block
`{src,len,addr,*(0x40FD0D84),*(0x40FD0D88)}` to `0x3F00D000`, and `blx r6`
(`0x401EB398`, `r6` = the base buffer, where the 0x800-byte stub from `0x401ED070`
was copied). No gating, no wait.

## 4. Why the copy cannot precede the receive on the designed path

Three independent facts combine:

1. **`0x401E1F40` occurs exactly once in the entire 14,910,464-byte slice** — at
   `0x401E12B4`, i.e. jump-table entry 4 of `0x401E1280`. There is no `B`/`BL`/`BLX` to
   it, no literal pointing at it, and no other table containing it (dword census and a
   whole-slice branch-target census, both asserted).
2. **`0x401E1280` occurs exactly once** — at `0x401E2138`, the index-0 registration
   slot. It is only ever invoked through `*(0x40FC7B78+4·idx+0x2C)`.
3. **State 6 is written exactly once** — `0x401E1DA0`, immediately after
   `0x401E0EA0(op=3)` returns in the 0x4F1/0x4F7 flow. Since the writer is `USBTARGET`
   itself and queue 1 has a single consumer, the store is necessarily complete before
   that task can dequeue any subsequent message. A completion message therefore cannot
   be consumed while the state is still 3.

Corollary: the loader flow cannot even *start* without a type-10 message consumed by
index 0, because state 3 (the only writer of state 6) is itself reached only through
`0x401E1280`'s jump table. So `idx==0` is self-consistent for any run in which op=3 is
armed.

## 5. Complete shared-state inventory checked

| # | Object | Writers (site → value) | Readers | Used by boot path? |
|---|---|---|---|---|
| 1 | **state byte `0x40D79B21`** | `0x401E1244`→2, `0x401E17C0`→2, `0x401E1870`→2, `0x401E18AC`→2, `0x401E18F4`→2, `0x401E1990`→2, `0x401E19B0`→**3**, `0x401E1DA0`→**6**, `0x401E1F2C`→2 | `0x401E128C` (dispatch), `0x401E1F1C` (`cmp #3` guard) | **Yes — dispatch selector** |
| 2 | **loader struct `0x40FD0D50`** | `+0x04`←0 @`0x401E1F38`; `+0x2C` @`0x401E1B90`, `0x401E1CB8`, `0x401E1CF4`; `+0x30`←1 @`0x401E1C84`; `+0x3C` @`0x401E1D74`, default @`0x401E1F6C`; `+0x40` @`0x401E20F8`; `+0x28`/`+0x2C` early stores in the 0x4F1/0x4F7 block (register-held base, `0x401E1B20`/`0x401E1B30`) | `+0x40` @`0x401E1F44`; `+0x20` @`0x401E1F80`; `+0x28`/`+0x20`/`+0x2C`/`+0x3C` @`0x401E1FC8–1FD4` | **Yes — copy operands** |
| 3 | **active target index `0x40FC7B78+0x14`** | `0x401B9FFC` only (from `0x401B9FCC`, bounded `cmp r0,#4`) | `0x401B9E80`, `0x401B9EC4`, `0x401BA024`, `0x401BA0B0`, `0x401BA1C8`, `0x401BA1DC`, `0x401BA1F0`, `0x401BA204` | **Yes — selects the handler** |
| 4 | **per-target handler slot `0x40FC7B78+4·idx+0x2C`** | `0x401BA26C` (registrar `0x401BA258`) only | `0x401BA0B8` (type 7/10/12), `0x401BA1D0` (queue-2 mirror) | **Yes — resolves to `0x401E1280`** |
| 5 | **queue handles `0x40FD0D10+{0x1C,0x20,0x24}`** (aliases `+{0x0C,0x10,0x14}`) | `0x401E03A8`, `0x401E03E4`, `0x401E041C`, `0x401E0410`, `0x401E03DC` | post `0x401E00A0`/`0x401E00D0`; recv `0x401E0160`/`0x401E016C` | **Yes — the ordering object** |
| 6 | `0x40D79B20` (adjacent byte) | `0x401DF484`→0, `0x4032F7C4`→1 | `0x401DF55C` | No — **negative control**, distinct variable |

Explicitly checked and **not** used by the boot path: `0x40FD0CF0+0x1D` (the
`halusbBulkDataRx` busy/status byte), `0x40FC7B8C` (the setup-notification queue
selector), `0x3F00D000` (written by the loader, read by the stub). None appears in the
`0x401E1F40` literal set or in `0x401EB1EC`.

## 6. Inverse check: USBCONTROL / type-9 / `halusbBulkDataRx` touch neither global

Bounded negative, asserted three ways for each window
`{0x401E0B98 handler, 0x401DF9CC type-9, 0x40056798 halusbBulkDataRx}`:

- no literal `0x40D79B21` bytes and no literal `0x40FD0D50` bytes in the window;
- no `LDR`-literal site inside the window resolves to either value.

So the receive side does **not** set any state the boot side reads. Its only shared
writes are the heap message object, the controller MMIO, and the vendor busy byte
`0x40FD0CF0+0x1D` — the last of which the boot body never reads. This is consistent
with, and now explains, T-071's Claim-7 negative.

## 7. What is *not* ordered (residual hazards)

1. **Event-class trigger, not a per-transfer token.** The boot body ignores the message
   payload entirely; it re-reads `+0x28/+0x2C/+0x3C`. Any message that the dispatch stub
   routes to the same slot while `state==6` runs the boot. Table entries **7 and 12**
   also point at `0x401BA0AC`, and additional producers to queue 1 exist:

   | producer | type | queue |
   |---|---|---|
   | `0x401DF7F4` | 7 | 1 |
   | `0x401DF994` (control-setup notification) | 10 | 1, or 2 if `[0x40FC7B8C]==1` |
   | `0x401DFA0C` (Rx success arm) | 10 | **1** |
   | `0x401DFAB4` | 12 | 1 or 2 |

   If the host causes another such event to be queued *after* the 0x4F7 command and
   *before* the bulk receive completes, the state-6 body runs early with an
   unpopulated `pispBuf`. Statically I cannot exclude that; it depends on host
   sequencing. **This is an ordering hazard of the "wrong event fires first" kind, not
   a failure of the edge itself.**
2. **Active index must be 0.** Argued necessary by §4, but the value comes from a stack
   byte computed at `0x4038D700` (`0x4038D738 bl 0x401B9FCC`), i.e. a runtime
   enumeration value. I did not resolve that selection (out of budget).
3. **Computed-branch blind spot.** The "occurs exactly once" census covers absolute
   dwords in instruction words and tables. A `mov pc, rX`-style computed transfer with
   a runtime-computed address could reach `0x401E1F40` or `0x401E1280` without the
   address appearing as data. I found no such construct in the traced windows, but the
   census does not exclude it globally.
4. **Post-loss semantics are fail-safe.** `0x401E0090` sets timeout 0 internally
   (`0x401E00D8 mov r2,#0`); on a full queue `0x40057FD4` returns `0xB`
   (`0x4005817C mov r0,#0xB`) and does not park. Callers ignore the status, so a lost
   completion means the state machine **stalls** at 6 — it does not copy early.
5. **Failure direction of the receive** is unchanged from T-071: on non-zero return
   `0x401DF9CC` posts no type-10, so the state machine stalls rather than booting.

## 8. Negative controls exercised (each can fail)

- **[NEG] Adjacent byte `0x40D79B20` is a different variable**: 3 references, disjoint
  from `0x40D79B21`'s 11, written with 0 and 1 by `0x401DF484`/`0x4032F7C4`, read at
  `0x401DF55C`. Proves the state-byte census is address-exact, not "any nearby byte".
- **[NEG] Table neighbours differ**: `table[9] != table[10]`, `table[11] != table[10]`;
  `table[0] = 0x401BA098` is a real handler, not the stub.
- **[NEG] No fall-through into the boot body.** The state-3 handler's tail is
  `0x401E1DA4 b 0x401E1F18`, which re-reads the state byte (`0x401E1F1C`), compares it
  to 3 (`0x401E1F20`) and — since the just-executed `0x401E1DA0` stored 6 — takes
  `bne 0x401E1FF8` and returns. The reset block it would otherwise enter ends with
  `0x401E1F3C b 0x401E1FF8`. So `0x401E1F40` cannot be reached by falling out of the
  state-3 (or state-4/5) code; it is reachable only from the jump table.
- **[NEG] State-6 entry is distinct**: `jt[4] = 0x401E1F40` while `jt[1] = 0x401E19C4`
  and `jt[2] = 0x401E12C0`; `jt[2·?]` for states 4/5 is `0x401E1F28`.
- **[NEG] Boot body does not read the state byte**: raw-byte scan of
  `[0x401E1F40,0x401E1FE4)` finds no `0x40D79B21` literal; same for the loader.
- **[NEG] Inverse windows are clean** (§6).
- **[NEG] Queue-full returns `0xB` without parking** (§7.4).
- **Decoder self-tests** (`t076_lib.py`): `0xE59F3098` is `ldr r3,=…` and its slot
  resolves to `0x401BA14C`; `0xE5850028` is `str r0,[r5,#0x28]` with `(Rt,Rn,off,U,B)
  = (0,5,0x28,1,0)`; `0xE5C34090` is `strb r4,[r3,#0x90]`; `0xE1C030B0` is
  `strh r3,[r0]`; `0xEBFFFF53` at `0x401BA2DC` branches to `0x401BA030`.

**Two decoder bugs of my own were caught by these controls and fixed before use:** (i)
the single-data-transfer predicate required `W=0` but tested bit 20 instead of bit 21,
so no load/store matched at first; (ii) for *extra* load/store, bit 22 = **1** means
**immediate** (opposite polarity to single data transfer), which I had inverted. Both
are recorded because an undetected version of either would have produced silently
wrong operand claims.

## 9. Artefacts and reproduction

| Path | Purpose |
|---|---|
| `research/disassembly/T-076-completion-ordering.md` | this report |
| `scripts/disassembly/t076_lib.py` | slice access (hash-gated), A32 field decoders, decoder self-tests |
| `scripts/disassembly/t076_scan.py` | BL/BLX-target and literal-pool censuses |
| `scripts/disassembly/t076_states.py` | byte-level read/write classification of shared globals |
| `scripts/disassembly/t076_pool.py` | per-function literal resolution |
| `scripts/disassembly/t076_occur.py` | 32-bit occurrence census |
| `scripts/disassembly/t076_producers.py` | message-type producer/queue census |
| `scripts/disassembly/t076_regargs.py` | mechanical registrar-argument resolution |
| `scripts/disassembly/t076_ordering.py` | **129-check deterministic verifier** |

```
shasum -a 256 firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
python3 scripts/disassembly/t076_lib.py        # decoder self-tests, exit 0
python3 scripts/disassembly/t076_ordering.py   # 129 PASS / 0 FAIL, exit 0
```

## 10. Handoff

- **Verdict:** **ORDERING ESTABLISHED** — the state-6 boot body is a branch of the
  queue-1 type-10 consumer (`0x401BA2B8 → 0x401BA030 → 0x401BA0AC → *(0x40FC7B78+
  4·0+0x2C)=0x401E1280 → state 6 → 0x401E1F40`), so the copy is a continuation of the
  completion event, not a poll or a race.
- **Correction to prior work:** `0x401BA0AC` is a per-target **dispatch stub**;
  T-070 §6 / T-071 §8c "nothing joins receive-complete to state 6" is superseded.
  T-071's 8d ("consumer ≠ `0x401E1F40`") stays correct as worded.
- **Grade only the ordering edge:** this does **not** upgrade H12 beyond what T-071
  allowed. Transport delivery (T-071 §8b) and executability of `pispBuf` remain
  untouched, and the end-to-end host→`pispBuf`→stub edge remains PROVISIONAL.
- **Remaining runtime unknowns:** which target index is active
  (`0x40FC7B78+0x14`, set from a byte computed at `0x4038D700`); whether the host can
  emit another type-7/10/12 event between the 0x4F7 command and bulk completion
  (§7.1); `[0x40FC7B8C]`; the conditional pre-boot hook `*(0x40FD0D50+0x40)`.
- **Independent validation warranted:** **yes, cheap.** A validator should re-derive
  from raw words only: (i) `0x401BA048 + 40 = 0x401BA0AC`; (ii) `0x401BA0B8 = E593302C`
  and `0x401BA26C = E580202C`; (iii) `0x401E2108 → 0x401E1280` and
  `0x401E2138 = 0x401E1280`; (iv) `0x401E12B4 = 0x401E1F40` and
  `0x401E128C = E5D32000`; (v) the single-occurrence censuses.
- **Single best next experiment (offline):** resolve `0x4038D6D0`/`0x4038D700` to
  determine which target index is active when the loader runs, and whether the index-0
  registration at `0x40234A80` is on the firmware-update path. That closes the last
  static precondition of the edge and would let the ordering claim be stated
  unconditionally.
