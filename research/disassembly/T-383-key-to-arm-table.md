# T-383 — the numeric key→arm table: what the Silego handler really stores, and why it cannot name L2 vs SNAP2

**Task:** XHF-619 (`T-383`), the plan-critic's BLOCKING edit for the T-380 lever-identity
round (critique @ `ebf79dc`, finding F1). **Date:** 2026-12-11.
**Owner:** disassembly-analyst. **Mode:** static, offline, read-only. No camera, no USB,
no payload, no Linear writes.

**Question (falsifiable):** decode the 19 handlers of the `FUN_401F1210` jump table, state
what key code each stores and where, trace each key to the UI message arm it feeds
(`MSG_KEY_L2` `0xF0000015` vs `MSG_KEY_SNAP2` `0xF0000001` or another consumer), name the
L2/SNAP2 key values with byte citations, and prove uniqueness or state the collisions.

**Inputs (hash-verified by `xhalf.load_slice`):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Size | 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Index | `research/tooling/firmware-2.00-app-index.json` (direct `BL`/`BLX(imm)` only) |
| VA mapping | `VA = 0x40000000 + file_offset` — **PROVISIONAL**; corroborated here (§3.2) |
| Tools | capstone 5.0.7 (repo venv), `xhalf.py`, `locate.py` |

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t383_key_to_arm.py --check`
→ **168 checks, 0 failure(s)**. All ranges are `[start, end)`, end-exclusive. Every word
cited below is asserted by that script.

**Prior record read first:** T-342 §2.2 (the two paths and the store), T-374 §2.3(a) /
OQ-2 (the "which key code is SNAP2 is UNKNOWN" grade), T-376 §2 (the L2 arm and its
`BL 0x405621D4`), T-379 §4, and the T-380 plan/critique. **This report corrects a premise
those records share** (§3); the correction is mechanical, not interpretive.

---

## 1. Result summary

| # | Question | Result | Grade |
|---|---|---|---|
| 1 | **Handler decode** — what key does each of the 19 jump-table handlers store? | **PASS.** Sources `0..0x12` map to keys `(s+9) mod 19` — i.e. source 0→9, 1→0xA, … 9→0x12, 0xA→0, 0xB→1, … 0x12→8. Source >0x12 stores nothing and returns 1. | **CONFIRMED** |
| 2 | **Where does the key go?** | **The key is stored at `[*(0x40D65430)+6]`** (`strb r2,[r3,#6]` @`0x401F1398`; pool `0x401F13AC = 0x40D65430`). The thread's `strb r0,[sl,#0x6C]` @`0x401F1580` writes the **return value of `FUN_401F1210`** — `0` (valid) or `1` (source >0x12) — to `[*(0x40D65428)+0x6C]`. The T-342/T-374/T-382/T-380 premise that `[*(0x40D65428)+0x6C]` is the key byte is **wrong**: it is a validity flag. | **CONFIRMED** (value lineage) |
| 3 | **Which path feeds `[P+0x6C]`?** | **First path only** (event flag bit 4, source `[+0x22C]`), and it feeds it the 0/1 status. The second path (bit 2, source `[+0x234]`, `FUN_401F13B0`) writes nothing to `P+0x6C`; its key is posted as the payload of message `0xF40000C5` and the consumer stores it at `Q[0x33]`. | **CONFIRMED** |
| 4 | **Key→message-arm trace** | **No Silego key value maps to `MSG_KEY_L2` or `MSG_KEY_SNAP2`.** The thread posts only `0xF40000C4` (payload 0) and `0xF40000C5` (payload key). The `0xF40000C4` consumers read `Q[6]` and pass it to step/zoom adjusters (`FUN_4043EA54`/`FUN_4043EDC4`), or range-check it (`key ∈ [3,0xF]`). `0xF0000001` (SNAP2) has producers in the slice, but none is key-conditioned; `0xF0000015` (L2) has **no producer anywhere in the slice** — only two comparators. | **CONFIRMED (negative, scoped)** |
| 5 | **USB-entry value** | **No writer of `[P+0x6C]` other than `0x401F1580` exists in the slice**, so there is no USB-entry value to test. (Two UI arms can zero `Q[6]` under a mode condition; that is a different slot.) Outcome 3 of T-380 has no testable predicate. | **CONFIRMED (scoped)** |
| 6 | **Non-lever control** | The store's gate is the Silego sensor event-flag bit 4; only the Silego interrupt callback sets the thread's event flags. Ordinary buttons (playback/menu/shutter) do not traverse the store. A freely chosen non-lever button is **not** a positive control for `[P+0x6C]`. | **CONFIRMED (module scope); PROVISIONAL (IRQ wiring)** |
| 7 | **Stale/boot value** | Both slots live in RAM structs beyond the image (`P+0x6C = 0x40E65D78`, `Q+6 = 0x40E65956`), i.e. BSS: **0 before any press** (PROVISIONAL on the BSS clear). `P+0x6C = 0` is also its value after every *valid* key — non-discriminating. `Q[6] = 0` collides with the real source-0xA key. | **PROVISIONAL** |

**Headline for the lead.** *There is no numeric key→arm table to publish, because no Silego
key reaches L2 or SNAP2.* The round's read target is also the wrong byte: it is a 0/1
validity flag that cannot distinguish any two keys. A perfect T-380 capture would return
`0` after **any** valid lever press (and `0` before one), so outcomes 1 and 2 are
indistinguishable — not because the table is missing from the record, but because the
mapping does not exist in the APP. The round should be re-scoped, not merely re-worded
(§9).

---

## 2. The handler decode (question 1)

### 2.1 The dispatch

`FUN_401F1210` (`0x401F1210`) is a 19-way code-pointer switch on the Silego interrupt
source:

```
0x401F1210  E3500012  cmp   r0,#0x12
0x401F1214  979FF100  ldrls pc,[pc,r0,lsl #2]   ; table base = 0x401F121C
0x401F1218  EA000061  b     0x401F13A4            ; source > 0x12 -> r0=1, no store
```

The jump table at `0x401F121C` (19 words, `[0x401F121C, 0x401F1268)`):

| source | handler | source | handler | source | handler |
|---|---|---|---|---|---|
| 0x0 | `0x401F1268` | 0x7 | `0x401F12D8` | 0xE | `0x401F134C` |
| 0x1 | `0x401F1278` | 0x8 | `0x401F12E8` | 0xF | `0x401F135C` |
| 0x2 | `0x401F1288` | 0x9 | `0x401F12F8` | 0x10 | `0x401F136C` |
| 0x3 | `0x401F1298` | 0xA | `0x401F1308` | 0x11 | `0x401F137C` |
| 0x4 | `0x401F12A8` | 0xB | `0x401F131C` | 0x12 | `0x401F138C` |
| 0x5 | `0x401F12B8` | 0xC | `0x401F132C` | | |
| 0x6 | `0x401F12C8` | 0xD | `0x401F133C` | | |

### 2.2 The key each handler stores

Eighteen handlers are three instructions: load `r3` from the literal pool, `mov r2,#key`,
`ldr r3,[r3]`, `b 0x401F1398`. Source 0xA is special: `mov r0,#0; strb r0,[r3,#6]; bx lr`.
The common tail is:

```
0x401F1398  E5C32006  strb r2,[r3,#6]   ; key -> [*(0x40D65430)+6]
0x401F139C  E3A00000  mov  r0,#0        ; return = 0 (valid)
0x401F13A0  E12FFF1E  bx   lr
0x401F13A4  E3A00001  mov  r0,#1        ; default (source > 0x12)
0x401F13A8  E12FFF1E  bx   lr
```

Every handler's literal load resolves to the same pool word `0x401F13AC = 0x40D65430`
(asserted for all 19 by the script), so `r3` is `Q = *(0x40D65430)`.

| source | key | `mov` word | address | `strb` path |
|---|---|---|---|---|
| 0x00 | **0x09** | `E3A02009` | `0x401F126C` | common tail `0x401F1398` |
| 0x01 | **0x0A** | `E3A0200A` | `0x401F127C` | common tail |
| 0x02 | **0x0B** | `E3A0200B` | `0x401F128C` | common tail |
| 0x03 | **0x0C** | `E3A0200C` | `0x401F129C` | common tail |
| 0x04 | **0x0D** | `E3A0200D` | `0x401F12AC` | common tail |
| 0x05 | **0x0E** | `E3A0200E` | `0x401F12BC` | common tail |
| 0x06 | **0x0F** | `E3A0200F` | `0x401F12CC` | common tail |
| 0x07 | **0x10** | `E3A02010` | `0x401F12DC` | common tail |
| 0x08 | **0x11** | `E3A02011` | `0x401F12EC` | common tail |
| 0x09 | **0x12** | `E3A02012` | `0x401F12FC` | common tail |
| 0x0A | **0x00** | `E3A00000` | `0x401F130C` | own `strb r0,[r3,#6]` @`0x401F1314` |
| 0x0B | **0x01** | `E3A02001` | `0x401F1320` | common tail |
| 0x0C | **0x02** | `E3A02002` | `0x401F1330` | common tail |
| 0x0D | **0x03** | `E3A02003` | `0x401F1340` | common tail |
| 0x0E | **0x04** | `E3A02004` | `0x401F1350` | common tail |
| 0x0F | **0x05** | `E3A02005` | `0x401F1360` | common tail |
| 0x10 | **0x06** | `E3A02006` | `0x401F1370` | common tail |
| 0x11 | **0x07** | `E3A02007` | `0x401F1380` | common tail |
| 0x12 | **0x08** | `E3A02008` | `0x401F1390` | common tail |
| >0x12 | — | `E3A00001` | `0x401F13A4` | none; returns 1 |

So the decode is a **rotation**: `key = (source + 9) mod 19`. It is a bijection on
`0..0x12`, so the source→key table is invertible. This is the table T-342 left undecoded
and T-374 graded UNKNOWN; it is now byte-pinned.

**What the value is not.** The value in `r0` at `0x401F1580` is **not** the key. It is the
function's return code: `0` for every valid source, `1` for source >0x12. The key is in
`r2` and lands in `Q[6]`. This is the single most consequential distinction in this report.

---

## 3. The correction: `Q[6]` is the key, `P+0x6C` is a validity flag

### 3.1 The thread's value flow, instruction by instruction

```
0x401F14F4  E3130010  tst    r3,#0x10        ; event flag bit 4 = first path
...
0x401F1564  E59F8174  ldr    r8,[pc,#0x174]  ; r8 = 0x40D65428 (pool 0x401F16E0)
0x401F1568  E19400B6  ldrh   r0,[r4,r6]      ; r0 = source, r6 = 0x22C
0x401F156C  E598A000  ldr    sl,[r8]         ; sl = P = *(0x40D65428) = 0x40E65D0C
0x401F1570  EBFFFF26  bl     0x401F1210      ; source -> key; r0 = 0/1 on return
0x401F1574  E59F6168  ldr    r6,[pc,#0x168]  ; r6 = 0x40D65430 (pool 0x401F16E4)
0x401F1578  E5983000  ldr    r3,[r8]         ; r3 = P
0x401F157C  E5962000  ldr    r2,[r6]         ; r2 = Q = *(0x40D65430) = 0x40E65950
0x401F1580  E5CA006C  strb   r0,[sl,#0x6C]   ; P+0x6C = return value (0 valid / 1 invalid)
0x401F1584  E5D21006  ldrb   r1,[r2,#6]      ; r1 = Q+6 = the key
0x401F1588  E59F0158  ldr    r0,[pc,#0x158]  ; "-- psViewSet->nExpBias =%d, %d\n"
0x401F158C  E5D3206C  ldrb   r2,[r3,#0x6C]   ; r2 = P+0x6C (the status, read back)
0x401F1590  EBF84AB3  bl     0x40004064      ; printf("%d, %d", Q[6], P[0x6C])
```

`BL 0x401F1210` is mechanically `PC(0x401F1578) + (-0xDA)*4 = 0x401F1210`. The diagnostic
prints both bytes, which is exactly why the two were conflated: the *printf at
`0x401F1590`* reads `Q[6]` as its first integer and `P[0x6C]` as its second.

### 3.2 The two slots are distinct objects in the image

`0x40D65420` is an indexed pointer table in the image data
(`[0x40D65420, 0x40D65434)`):

| slot | value | meaning |
|---|---|---|
| `0x40D65420` | `0x40E6693C` | object |
| `0x40D65424` | `0x40E65D88` | object |
| **`0x40D65428`** | **`0x40E65D0C`** | **P** — the status/state struct |
| `0x40D6542C` | `0x40E65CF0` | `Q + 0x3A0` (8×0x74) — arithmetic, PROVISIONAL role |
| **`0x40D65430`** | **`0x40E65950`** | **Q** — the key/lever array |

Therefore:

- key byte = `Q + 6` = **`0x40E65956`**;
- status byte = `P + 0x6C` = **`0x40E65D78`**.

They are different addresses (`0x40E65D78` vs `0x40E65956`, 0x422 bytes apart) and cannot
alias for any fixed pointer pair with these values. (The initialized pointers also corroborate
the PROVISIONAL `VA = 0x40000000 + offset` mapping: they are absolute addresses that only
make sense at that link base.)

**Runtime caveat (scoped negative).** The scan finds **no** store to the pointer slots
`0x40D65428`/`0x40D65430` themselves in the literal-reference classes searched, so the
image values are presumed to be the runtime values. A computed/relocated assignment
outside those classes is not excluded. The round captures `P` anyway; it should also
capture `Q` (`*(0x40D65430)`) and read `Q+6` if any capture is still wanted.

### 3.3 The 8-slot broadcast

The same thread copies `Q[6]` into eight `0x74`-stride slots starting at `Q`:

```
0x401F1594  ldr   r2,[r6]        ; r2 = Q
0x401F1598  mov   r3,r5          ; r5 = 0 on the key path
0x401F159C  add   r1,r3,r7       ; r7 = 0x40E65950
0x401F15A0  ldrb  r0,[r2,#6]     ; key
0x401F15A4  add   r3,r3,#0x74
0x401F15A8  cmp   r3,#0x3A0
0x401F15AC  strb  r0,[r1,#6]
0x401F15B0  bne   0x401F159C
```

`0x3A0 / 0x74 = 8`, and `0x40E65950 + 0x3A0 = 0x40E65CF0` — exactly the table entry at
`0x40D6542C`. So `Q` is an 8-record key array, and `Q[6]` is record 0's key. This is
further independent evidence that `Q` (not `P`) is the key object.

---

## 4. The two thread paths (question 3, part 1)

### 4.1 First path — bit 4, source `[+0x22C]`, message `0xF40000C4`

Event-flag bit `0x10` (`0x401F14F4`). Reads the Silego source at `[0x40FD14C4+0x22C]`,
calls `FUN_401F1210`, stores the key at `Q[6]` and the status at `P[0x6C]`, broadcasts the
key into the 8 slots, logs, and posts:

```
0x401F15D0  mov  r1,#0
0x401F15D4  ldr  r0,[pc,#0x114]   ; 0x401F16F0 = 0xF40000C4
0x401F15D8  mov  r2,r1
0x401F15DC  mov  r3,r1
0x401F15E0  bl   0x4006F330      ; post msg 0xF40000C4, payload 0
```

**Gate detail (important for a one-press capture; PROVISIONAL semantics).** The key path
runs only when `[0x40FD14C4+0x236] == 0` (`ldrb r5,[r4,#0x236]` @`0x401F1510`;
`cmp r5,#0; beq 0x401F1564` @`0x401F1518`). When it is non-zero the thread takes a repeat
branch (`0x401F1520..0x401F1560`) that compares the current source with
`[0x40FD14C4+0x232]`, decrements `[+0x236]` on equality, and signals an event **without
storing the key**. The bit-0 setup block sets `[+0x236] = 3` (`mov r3,#3` @`0x401F14D8`,
`strb r3,[r4,#0x236]` @`0x401F14E8`). The intended press/repeat semantics are **UNKNOWN**;
what is confirmed is that the store is conditional on this counter, so a single event may
not update `Q[6]`. The round must not assume one press = one store.

### 4.2 Second path — bit 2, source `[+0x234]`, message `0xF40000C5`

Event-flag bit `0x4` (`0x401F1600`). Reads `[+0x234]`, maps it through `FUN_401F13B0`,
and — only if the source is one of six filtered values — posts the **key as the payload**:

```
0x401F161C  mov  r6,#0x234
0x401F163C  ldrh r0,[r4,r6]
0x401F1640  bl   0x401F13B0       ; value v -> key (v-1) for v in 2..0xE
0x401F16A0  ldr  r0,[pc,#0x58]    ; 0x401F1700 = 0xF40000C5
0x401F16A4  mov  r1,r5            ; payload = key
0x401F16AC  bl   0x4006F330      ; post msg 0xF40000C5
```

`FUN_401F13B0`: `sub r0,r0,#2; uxth; cmp r0,#0xC; ldrls r3,=0x40B189E0;
addls r0,r3,r0; ldrbls r0,[r0,#0x116]; movhi r0,#0`. The table at
`0x40B18AF6 = 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D`, so Silego values `2..0xE` map to
keys `1..0xD`.

**The 6-value pre-filter.** Before the map, the thread copies six bytes from
`0x40B18B03 = 01 04 07 0A 0D 0E` (`mov r2,#6` / `bl 0x40008B8C` @`0x401F1620-2C`) onto
the stack and compares each against the source (`0x401F1658..0x401F1678`); it posts only
if one matches. So the second path's effective sources are `{1,4,7,0xA,0xD,0xE}` and its
effective keys are **`{0,3,6,9,0xC,0xD}`** — a strict subset of the first path's domain.

### 4.3 Which path writes `P+0x6C`? First only

A whole-slice two-step dataflow scan (load `0x40D65428`, then dereference, then store with
displacement `0x6C`) finds **exactly one** writer: `0x401F1580` (`strb r0,[sl,#0x6C]`).
The second path has no store to `P+0x6C`. The consumer of `0xF40000C5` stores the payload
at `Q[0x33]` (§5.2). **So T-342 §2.2's "first path only" is correct as to the slot — but
the value stored is the status, not the key.**

---

## 5. The key→arm trace (question 3)

### 5.1 The consumer of `0xF40000C4` reads `Q[6]` and calls a step adjuster

`FUN_4041AB6C` (`0x4041AB6C`) dispatches the two Silego message ids:

```
0x4041ADB8  ldr  r3,[pc,#0xd98]   ; pool 0x4041BB58 = 0xF40000C4
0x4041ADBC  cmp  r0,r3
0x4041ADC0  beq  0x4041AE3C       ; 0xF40000C4 arm
0x4041ADC4  add  r3,r3,#1         ; 0xF40000C5
0x4041ADC8  cmp  r0,r3
0x4041ADCC  bne  default
0x4041ADD0  b    0x4041B164       ; 0xF40000C5 arm
```

The `0xF40000C4` arm reads the key and range-checks it:

```
0x4041AE48  ldr  r3,[pc,#0xe68]   ; pool 0x4041BCB8 = 0x40D65430
0x4041AE4C  ldr  r3,[r3]
0x4041AE50  ldrb r3,[r3,#6]       ; the key
0x4041AE54  sub  r3,r3,#3
0x4041AE58  cmp  r3,#0xC          ; key in [3,0xF] ?
0x4041AE5C  bls  0x4041AE6C
0x4041AE60  ...  "*** NOT Video +- 2EV \n"   ; out-of-range keys log and return
```

For in-range keys it continues through mode gates and ends at
`ldrb r0,[r3,#6]; bl 0x4043EA54` (`0x4041B0C4/0x4041B0C8`). `FUN_4043EA54` clamps the key
to `[3,0xF]` in the "Video ±2EV" mode and calls `FUN_4043E774`; `FUN_4043EDC4` is the
sibling entry used by `FUN_4041F930`, and both call the step table `FUN_4043EB08`
(23-entry jump table at `0x4043EB18`, a focal-length/EV delta per key). **This is a
step/lever-position consumer, not a message-arm selector.**

`FUN_4041F930` (`0x4041F930`) also handles `0xF40000C4` (`0x4041FA64/6C` → `0x4041FB78`)
and likewise reads `Q[6]` and calls `FUN_4043EDC4` (`0x4041FC34/38`). It does not post
L2 or SNAP2 from the key.

The `0xF40000C5` arm stores the payload key: `strb r5,[r3,#0x33]` @`0x4041B18C`
(`r3 = *(0x40D65430) = Q`). `Q[0x33]` is later compared with `0xD` and used in the
"Video ±2EV" branch — again a mode/step value, not a message id.

### 5.2 The L2 arm and SNAP2 arm are not key-conditioned

**L2.** `FUN_4041AB6C` enters `0x4041C8CC` only when `r0 == 0xF000001B − 6 = 0xF0000015`
(`0x4041ABE4..FC`). The arm's first instructions load the system block `0x10009000`
(`ldr r3,=0x10009000` pool `0x4041BC50`; `ldrb r2,[r3,#0x4C]` @`0x4041C8D0`) and a
`[+0xF8C]` state byte; **it never reads `Q[6]`**. It then does the
`BL 0x405621D4` film-sim draw T-376 documented. The arm is a *message/state* handler, not
a key handler.

**SNAP2.** `FUN_4041F930` enters `0x40420460` on `r0 == 0xF0000001`
(`0x4041F97C/80/84`). The arm logs `">>>> SNAP2 S"` / `"UIMode_ViewSnapOneHold"` and calls
`0x4040A6E0`, `0x4023226C`, `0x4043C4D4`, `0x4049F690`, `0x4044520C`, etc.; it does not
read `Q[6]` either.

### 5.3 Producers: SNAP2 exists in the slice, L2 does not

A whole-slice producer census (all `bl 0x4006F330` sites, first argument resolved from
`ldr r0,=…` / `mov r0,#…`) finds many producers of `0xF0000001`, e.g.:

| address | word | note |
|---|---|---|
| `0x4040EE74` | `E3A0021F` `mov r0,#0xf0000001` | then `bl 0x4006F330` @`0x4040EEAC` |
| `0x4041E47C` | `E3A0021F` | then `bl 0x4006F330` @`0x4041E480` |
| `0x4029B028` | `E3A0021F` | then `bl 0x4006F330` @`0x4029B02C` |

None of the sampled producers is conditioned on `Q[6]`; they read mode/state bytes
(`[0x40E6592C+0xE8]`, `[+0xF]`, `[+0x48]`), not the Silego key.

For `0xF0000015` the census is empty of producers:

- `literal_refs(0xF0000015)` returns exactly **one** site, `0x405DB698` — a **comparator**
  inside `FUN_405DB640` (`ldr r3,=0xF0000015; cmp r0,r3`);
- no `MOVW/MOVT` pair builds it (whole-slice scan);
- the only other use is the derived compare `0xF000001B − 6` at `0x4041ABF4`;
- `literal_refs(0xF000001B)` returns six code sites: `0x4041ABE4` (the L2 dispatcher's
  comparison), `0x4047324C`/`0x404D5148`/`0x40158EA8` (comparisons), and
  `0x404137A4`/`0x4041D4DC` (argument loads into the `0x40473220` timing/mode helper) —
  none posts `0xF0000015`.

**Conclusion (CONFIRMED negative, scoped):** within the 2.00 APP slice, `MSG_KEY_L2`
(`0xF0000015`) is **never produced**; it is only consumed. A message with that id would
have to arrive from outside the slice (another component/core or a computed runtime value).
`MSG_KEY_SNAP2` (`0xF0000001`) is produced, but not from any Silego key.

### 5.4 Therefore: no numeric key→arm table exists

Mapping every Silego key value:

| key | first-path store | first-path consumer result | second path? |
|---|---|---|---|
| 0x00 | `Q[6]` | C4 arm: out of `[3,0xF]` → log/return; **no L2/SNAP2** | yes (src 1) → `Q[0x33]` |
| 0x01 | `Q[6]` | out of range → log/return | no |
| 0x02 | `Q[6]` | out of range → log/return | no |
| 0x03 | `Q[6]` | in range → `FUN_4043EA54` step adjust | yes (src 4) |
| 0x04 | `Q[6]` | in range → step adjust | no |
| 0x05 | `Q[6]` | in range → step adjust | no |
| 0x06 | `Q[6]` | in range → step adjust | yes (src 7) |
| 0x07 | `Q[6]` | in range → step adjust | no |
| 0x08 | `Q[6]` | in range → step adjust | no |
| 0x09 | `Q[6]` | in range → step adjust | yes (src 0xA) |
| 0x0A | `Q[6]` | in range → step adjust | no |
| 0x0B | `Q[6]` | in range → step adjust | no |
| 0x0C | `Q[6]` | in range → step adjust | yes (src 0xD) |
| 0x0D | `Q[6]` | in range → step adjust | yes (src 0xE) |
| 0x0E | `Q[6]` | in range → step adjust | no |
| 0x0F | `Q[6]` | in range → step adjust | no |
| 0x10 | `Q[6]` | out of range → log/return | no |
| 0x11 | `Q[6]` | out of range → log/return | no |
| 0x12 | `Q[6]` | out of range → log/return | no |

**No cell is L2 or SNAP2.** There is no collision to state, because there is no
key→arm edge at all. What does exist is a key→*step-adjuster* edge (all keys) and a
key→*range-gate* edge (keys `3..0xF` pass). This is the interpretation layer the round
needed — and it says the round's question cannot be answered from this key.

---

## 6. USB-entry value (question 4)

**No writer of `[P+0x6C]` exists other than `0x401F1580`.** The two-step dataflow scan
over all literal references to `0x40D65428` finds exactly one store with displacement
`0x6C`. A USB-mode entry that wrote the byte would have to be such a writer; none is in
the slice. **Outcome 3 of T-380 ("the control byte shows a USB-entry code") therefore has
no numeric predicate and no mechanism in the APP.** It should be removed or reframed as
"USB entry did not change the status byte" — which is untestable as an identity signal.

One adjacent fact: two UI arms of `FUN_4041AB6C` **zero `Q[6]`** under a mode condition
(`strb r4,[r3,#6]` @`0x4041B890`, `strb r2,[r3,#6]` @`0x4041BE20`). Those are the only
non-Silego writes to `Q[6]` besides the save/restore in `FUN_400DF618`
(`strb r6,[r3,#6]` @`0x400DFA0C`). If a USB/mode transition enters one of those arms,
`Q[6]` can be cleared to 0 — which collides with the valid source-0xA key. So even the
corrected read target (`Q[6]`) is not immune to a mode-transition clear.

---

## 7. The positive control (question 5)

The store is inside `SilegoSensor_InterruptThread` (`0x401F1478`), gated on event-flag
bit 4 (`tst r3,#0x10` @`0x401F14F4`). The thread waits on the Silego device object
`0x40FD14C4` (`ldr r0,=0x40FD14C4` @`0x401F1498`, `bl 0x4006E4A4` @`0x401F14A8`). Those
event flags are set by the Silego interrupt callback `FUN_401F0A9C` (`0x401F0A9C`), which
is registered as the Silego sensor's interrupt callback (T-342 §2.2) and sets
`[0x40FD14C4+0x220]` and posts the event (`bl 0x40041138` @`0x401F0AE8`).

**No ordinary button path is shown to enter this thread or call `FUN_401F1210`.** A
playback/menu/shutter press goes through the normal input path (`FUN_400DF618` and the
`0x4040F3xx` handler are the observed key/GPIO paths; `FUN_400DF618` only *save/restores*
`Q[6]` around `FUN_400DE390`, it does not store a new key). So a freely chosen non-lever
button is **not** a valid positive control for `[P+0x6C]` or `Q[6]`: it will leave the
byte stale, and "control ≠ lever" can hold for the wrong reason (or both can be 0).

If a control must be kept, the only defensible one is a **second Silego-sensor input** —
but the source→physical-input map is a device property (T-342 §2.4), so even that has to
be chosen from the Silego map, not from the camera's buttons. The simplest honest fix is
to drop the control and re-scope the round.

---

## 8. Stale/boot value (question 6)

`P+0x6C = 0x40E65D78` and `Q+6 = 0x40E65956` are beyond the image end (`0x40E38400`), in
the RAM/BSS region. The image's own pointer table initialises `P` and `Q` to point there;
the *contents* are BSS, expected zero at boot (PROVISIONAL: the BSS clear is not in the
slice). So:

- before any key press, a first-sitting read shows **`P+0x6C = 0`, `Q+6 = 0`**;
- after any **valid** Silego source, `P+0x6C` is **still 0** (the return code is 0 for all
  valid sources) and `Q+6` is the key (9,0xA,… or 0…8);
- only an out-of-range source (>0x12) writes `P+0x6C = 1`.

This is the decisive non-discrimination: **`P+0x6C` is 0 before and after every valid
press.** A capture of that byte cannot tell "no press" from "any valid lever key", let
alone L2 from SNAP2.

---

## 9. What this does to the T-380 round

The critique's F1 said the record lacked a key→arm table and reserved the case that the
step is not in the APP bytes. This decode lands in that reserved branch:

1. **The read target is wrong.** `[*(0x40D65428)+0x6C]` is the `FUN_401F1210` return
   status (0/1). The key is `[*(0x40D65430)+6]`. T-342 line 81, T-374 §2.3(a), and
   T-382 check 2 all repeat the store but not its value lineage. `t342_lever.py` asserts
   the store word `E5CA006C` but never the `mov r0,#0` that feeds it — exactly the gap the
   critique suspected.
2. **Even the correct byte does not name L2 or SNAP2.** The key feeds step/zoom adjusters
   and a `[3,0xF]` range gate. `0xF0000015` has no producer in the slice; `0xF0000001` has
   producers but no key-conditioned one.
3. **Outcome 3 has no mechanism** (no USB writer), and **the control has no path**
   (Silego-only gate).
4. **A one-press capture may not even update `Q[6]`** because of the `[+0x236]` repeat
   gate (§4.1, PROVISIONAL).

**Recommendation (for the lead; no action taken here):** do **not** send the T-380 plan to
the owner with outcomes 1–3. The round cannot decide the identity from the persisted key
byte. Re-scope to one of:

- **Offline first:** determine whether the film lever is a Silego sensor input at all.
  If it is a normal button, `Q[6]` is unrelated and the whole byte-capture route is void.
  The cheapest next experiment is a *static* one: trace the physical-button input path
  (`FUN_400DF618`, `0x4040F3xx`) and the Silego source→input map, and check whether the
  film lever's review action is a `0xF0000015` producer from another component.
- **If a live round is still wanted:** change the read set to `P = *(0x40D65428)`,
  `Q = *(0x40D65430)`, `[P+0x6C]` **and** `[Q+6]`/`[Q+0x33]`, and pre-declare that the
  **outcome is a raw lever-position code** (0..0x12), not L2/SNAP2. That is a
  lever-source capture (still useful: it may identify the Silego source), not an identity
  test. It cannot close the T-379 build gate.
- **The identity question** needs a different instrument: the producer of `0xF0000015`
  is outside the APP slice, so either a cross-component trace or a live capture at the
  UI queue (message word, not key byte) is required. That is a new design and should go
  back through the plan-critic.

---

## 10. Evidence index (exact VAs / file offsets)

| Item | VA | File offset |
|---|---|---|
| `FUN_401F1210` dispatch | `0x401F1210` | `0x1F1210` |
| jump table (19 entries) | `0x401F121C` | `0x1F121C` |
| common key store | `0x401F1398` | `0x1F1398` |
| `mov r0,#0` (return status) | `0x401F139C` | `0x1F139C` |
| default `mov r0,#1` | `0x401F13A4` | `0x1F13A4` |
| handler pool `0x40D65430` | `0x401F13AC` | `0x1F13AC` |
| `SilegoSensor_InterruptThread` | `0x401F1478` | `0x1F1478` |
| bit-4 gate | `0x401F14F4` | `0x1F14F4` |
| source read / key call / status store | `0x401F1568` / `0x401F1570` / `0x401F1580` | same |
| key read / printf | `0x401F1584` / `0x401F158C` | same |
| 8-slot broadcast | `0x401F1598..0x401F15B0` | same |
| msg `0xF40000C4` post | `0x401F15D4..0x401F15E0` | same |
| bit-2 gate / source / msg `0xF40000C5` | `0x401F1600` / `0x401F163C` / `0x401F16A0..AC` | same |
| second-path map `FUN_401F13B0` | `0x401F13B0` | `0x1F13B0` |
| second-path table | `0x40B18AF6` | `0xB18AF6` |
| 6-value filter table | `0x40B18B03` | `0xB18B03` |
| thread pools (P, Q, msgs) | `0x401F16E0` / `0x401F16E4` / `0x401F16F0` / `0x401F1700` | same |
| Silego callback `FUN_401F0A9C` | `0x401F0A9C` | `0x1F0A9C` |
| P / Q pointer table | `0x40D65428` / `0x40D65430` | `0xD65428` / `0xD65430` |
| `FUN_4041AB6C` dispatch | `0x4041ADB8..0x4041ADD0` | `0x41ADB8` |
| C4 arm key read / step call | `0x4041AE50` / `0x4041B0C8` | `0x41AE50` / `0x41B0C8` |
| C5 arm key store `Q[0x33]` | `0x4041B18C` | `0x41B18C` |
| L2 dispatch / arm | `0x4041ABE4..FC` / `0x4041C8CC` | `0x41ABE4` / `0x41C8CC` |
| SNAP2 dispatch / arm | `0x4041F97C..84` / `0x40420460` | `0x41F97C` / `0x420460` |
| `FUN_4041F930` C4 arm | `0x4041FB78..0x4041FC38` | `0x41FB78` |
| step table `FUN_4043EB08` | `0x4043EB08`, table `0x4043EB18` | `0x43EB08` |
| SNAP2 producers (sampled) | `0x4040EE74`, `0x4041E47C`, `0x4029B028` | — |
| L2 comparator | `0x405DB698` | `0x5DB698` |
| `Q[6]` save/restore (`FUN_400DF618`) | `0x400DFA0C` | `0x0DFA0C` |
| `Q[6]` zeroing arms | `0x4041B890`, `0x4041BE20` | — |

---

## 11. Negative searches, limits and blind spots

- **`[P+0x6C]` writer census.** Scan: for every LDR-literal site whose pool value is
  `0x40D65428`, decode the next 16 instructions, find a `ldr Rt2,[Rt]`, then a
  `str/strb/strh` to `[Rt2,#0x6C]`. Result: exactly `0x401F1580`. Blind spots: a base
  computed without the literal (pointer copy through another global, MOVW/MOVT address,
  runtime table), and stores in other stages/components.
- **`Q[6]` writer census.** Same shape for `0x40D65430`/disp 6. Result: the handler tail
  `0x401F1398`, the source-0xA `0x401F1314`, `0x400DFA0C` (save/restore),
  `0x4041B890`/`0x4041BE20` (zero). No ordinary-button writer found.
- **`0xF0000015` producer census.** `literal_refs` (one comparator), full `MOVW/MOVT` pair
  scan (none), and the derived `0xF000001B−6` use (`0x4041ABF4`). Blind spots: a value
  received from another core/queue, a computed address, or a producer outside the slice.
  "No producer in this slice" is not "never posted".
- **Key→L2/SNAP2 trace.** Scope: the two dispatchers `FUN_4041AB6C` and `FUN_4041F930`,
  the `Q[6]` readers enumerated by the literal scan, and the `0x4006F330` post census.
  Blind spots: indirect dispatch (`BX`/`BLX Rn`), registered callbacks, a second
  instruction mode, and any consumer reached through a pointer table.
- **The `[+0x236]` repeat gate** is described mechanically; its intended press/repeat
  semantics are **UNKNOWN** and could change whether a single press stores the key.
- **The BSS zero-init** is assumed, not observed in the slice.
- **The physical Silego source→lever map** remains a device property (T-342 §2.4); this
  report does not change that grade.

---

## 12. Self-check

1. **Bytes/operands/ranges.** Every word is asserted by
   `scripts/disassembly/t383_key_to_arm.py --check` (168/168). `strb r0,[sl,#0x6C]`
   (`E5CA006C`) and `strb r2,[r3,#6]` (`E5C32006`) were also decoded by hand from the ARM
   encoding. Ranges are `[start,end)`.
2. **Branch targets.** `bl 0x401F1210` recomputed as `0x401F1578 + (−0xDA)*4`; the
   `ldrls pc` table base recomputed as `PC+8 = 0x401F121C`; the L2 dispatch recomputed as
   `0xF000001B − 6`; the SNAP2 dispatch word `E350021F` decoded as `cmp r0,#0xF0000001`.
3. **Value flow.** `source → r2 (key) → Q[6]` and `source → r0 (status) → P[0x6C]` are
   tracked through the actual instructions; the two pointer slots are read from the image
   and their targets computed. The runtime-pointer gap is stated (§3.2).
4. **Alternative interpretation.** The strongest alternative is that the *initialized*
   pointer table is rewritten at runtime and `P`/`Q` alias; no such writer was found, and
   the image values are self-consistent with the 8-slot array bound. The second
   alternative — that `0xF0000015` is posted from another component — is exactly the
   scope caveat, not a refutation.
5. **Label fit.** The handler table and the two store targets are CONFIRMED (bytes and
   value lineage). The "no key→L2/SNAP2 edge" is CONFIRMED for the slice and explicitly
   scoped. The boot-zero and the BSS clear are PROVISIONAL. The round-level conclusion
   (it cannot decide L2 vs SNAP2) is INCONCLUSIVE-by-construction for the identity, with
   the reason demonstrated.

---

## 13. Handoff

**Report:** `research/disassembly/T-383-key-to-arm-table.md`.
**Script:** `scripts/disassembly/t383_key_to_arm.py` (`--check`, 168 checks, 0 failures).
**Commit:** (recorded by the lead after this file is committed.)

**Headline for the lead:**
- Handler decode: source `s` → key `(s+9) mod 19`; key stored at `[*(0x40D65430)+6]`.
- `[*(0x40D65428)+0x6C]` is `FUN_401F1210`'s return status (0 valid / 1 invalid), **not**
  the key. The T-380 read target is the wrong byte.
- The Silego keys feed step/zoom adjusters and a `[3,0xF]` range gate. **No key reaches
  `MSG_KEY_L2` or `MSG_KEY_SNAP2`.** `0xF0000015` has no producer in the slice;
  `0xF0000001` has producers, none key-conditioned.
- **Single biggest remaining ambiguity:** whether the physical film lever is a Silego
  sensor input at all, and where `0xF0000015` is produced (outside the APP slice). That
  decides whether the whole byte-capture route is void or merely the wrong byte.
- **Single best next experiment:** trace the physical film-lever input path statically
  (normal button path vs Silego source map) and locate the `0xF0000015` producer. If the
  producer is outside the slice, the identity question needs a cross-component or UI-queue
  capture, not a key-byte read; re-scope the round and return it to the plan-critic.
