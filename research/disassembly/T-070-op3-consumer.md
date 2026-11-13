# T-070 — Consumer trace: what `0x401E0EA0(op=3, pispBuf, size)` actually does

**Task:** T-070 (fresh session; bounded to `0x401E0EA0` + the op-3 callee chain).
**Mode:** offline, read-only static analysis. No execution/emulation, no device or USB
interaction, no payload work, no extraction. `firmware/original/` untouched; REA not used
(no target ever opened). `firmware/extracted/` opened `rb` only.
**Notion:** read-only per task instruction; no Notion writes attempted.
**Answers:** A: **PASS**. B: **FAIL** (scoped to this path). C: not supported.

## 0. Input, provenance, tool settings

| Item | Value | Verified |
|---|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | opened `rb` |
| Size | 14,910,464 B (`0xE38400`) | recomputed |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed, matches T-070 input |
| Mapping | `f = VA − 0x40000000`, `orig(APP) = f + 0x8FE3D20` | **PROVISIONAL** T-042 link mapping; no physical claim |
| Tool | Python 3 + Capstone 5.0.7, `CS_ARCH_ARM` / `CS_MODE_ARM` (A32, little-endian) | `scripts/disassembly/t070_op3_trace.py` exit 0, 191/191 |
| Method | Capstone used only to enumerate; every cited operand is re-decoded from the raw word by purpose-built hand decoders (mov/ldr/ldrb/str/strb/strh/B/BL/jump-table) with negative controls | see §10 |

All ranges are end-exclusive `[start, end)`. Addresses are VAs on the provisional mapping.
Every instruction quoted below was read as a 32-bit little-endian word at that VA; the
script asserts the word value, the destination/source registers and the immediate offset.

**One correction to T-068's transcript (no semantic change).** T-068 §2.1 lists
`0x401E1D98 mov r2,#6` immediately followed by `0x401E1DA0 strb r2,[r3]`. The word at
`0x401E1D9C` is `E59F325C  ldr r3,[pc,#0x25c]` → slot `0x401E2000` = `0x40D79B21`. Without
it, `r3` would still hold the (clobbered) return value of the `blx` and the state write would
target address 0. With it, the state write is correct. T-068's *conclusion* is unaffected;
its table omitted one word. Likewise T-068's early-store table omits the decisive
`0x401E1B44 ldr r5,[r5,#0x28]` (see §5).

## 1. Result in one paragraph

`0x401E0EA0` is **not** a USB-endpoint/DMA setup routine and **not** a storage read. It is a
12-byte-descriptor **message submission shim**: it allocates a `{buf, buf, size}` block, tags
the enclosing message object with a 16-bit type selected by `op`, and posts it to the
`USBCONTROL` task's queue with a **zero timeout**, returning the post status. For `op=3` the
type is **9**; the `USBCONTROL` task dequeues it and tail-calls `0x401DF9CC`, which calls
`0x40056798` **`halusbBulkDataRx(dst = *(0x40FD0D50+0x28), len = *(0x40FD0D50+0x2c))`**.
That routine copies `len` bytes **from the USB controller block at `0x10005000` into `dst`**,
either byte-wise from the data register `0x10005208` or by programming a DMA descriptor whose
**destination** field is the translated `dst` and whose length field is `chunk−1`. The
`dst`/`len` pair is exactly the host-supplied `payload[0]`/`payload[4]` (0x4F7) or
`payload[0]`/`payload[12]<<8` (0x4F1) that the loader later hands to the boot stub. So op=3
is a **host-directed USB bulk receive into `pispBuf`** — hypothesis A — with the qualification
that the *call* only enqueues; the transfer is performed later by another task.

## 2. `0x401E0EA0` is a submission shim (function `[0x401E0EA0,0x401E0F7C)` + pool to `0x401E0F98`)

```
401E0EA0  E92D41F0  push {r4,r5,r6,r7,r8,lr}
401E0EA4  E59F30D0  ldr  r3,=0x401BD1FC        ; 12-byte object getter
401E0EA8  E1A08000  mov  r8,r0                  ; op
401E0EAC  E3A0000C  mov  r0,#0xc                ; payload request = 12 bytes
401E0EB0  E1A07001  mov  r7,r1                  ; buf  (arg 1)
401E0EB4  E1A05002  mov  r5,r2                  ; size (arg 2)
401E0EB8  E12FFF33  blx  r3                     ; -> r0 = {u16 type; void* payload; u32 len}
401E0EBC  E5904004  ldr  r4,[r0,#4]             ; r4 = 12-byte payload block
401E0EC0  E1A06000  mov  r6,r0                  ; r6 = message object
401E0EC4  E5847000  str  r7,[r4]                ; payload+0  <- buf
401E0EC8  E5847004  str  r7,[r4,#4]             ; payload+4  <- buf   (duplicate)
401E0ECC  E5845008  str  r5,[r4,#8]             ; payload+8  <- size
```

`0x401BD1FC(n)` is itself simple and is read out in full: it allocates `0xc` bytes for the
object (`strh #0xffff` at `+0`, then `[+4]=0`, `[+8]=0`), and if `n != 0` allocates `n` bytes
and writes `[obj+4]=ptr`, `[obj+8]=n` (`0x401BD230–0x401BD238`). So `0x401E0EA0`'s object is
`{u16 type; void* payload; u32 12}` and the payload is `{buf, buf, size}`.

**No MMIO, no descriptor, no copy happens in this function.** The only callees in its body
are `0x401BD1FC` (heap), `0x401E020C` (heap, op=4 arm), `0x40008B8C` (memcpy, op=4 arm),
`0x401BD278` (log+panic, default arm) and `0x401E0090` (post, tail). That is the complete
absolute-operand census for the function (§9).

### 2.1 op encoding and dispatch (verified, with negative controls)

```
401E0ED0  E3580004  cmp  r8,#4
401E0ED4  979FF108  ldrls pc,[pc,r8,lsl #2]   ; PC = 0x401E0EDC
401E0ED8  EA000017  b    0x401E0F3C            ; op > 4 -> error
```

Table `[0x401E0EDC,0x401E0EF0)` = `0x401E0EF0, 0x401E0F58, 0x401E0EF8, 0x401E0F00, 0x401E0F08`
for op 0..4. Message type per op, from the `strh r3,[r6]` at `0x401E0F64`:

| op | branch | type word | type | note |
|---|---|---|---|---|
| 0 | `0x401E0EF0` | `mov r3,#5` | 5 | |
| 1 | `0x401E0F58` | `mov r3,#6` | 6 | contrast case, §8 |
| 2 | `0x401E0EF8` | `mov r3,#0xb` | 11 | Tx path (§8) |
| **3** | **`0x401E0F00`** | **`E3A03009 mov r3,#9`** | **9** | **this task** |
| 4 | `0x401E0F08` | `mov r3,#0xd` | 13 | allocate+memcpy of `buf`, then type 13 |

Negative controls actually exercised (they can fail and do discriminate):
`mov_imm(0x401E0F00)==9` **and** `mov_imm(0x401E0F58)==6` and `9 != 6`; the table words for
op=1 and op=3 differ (`0x401E0F58 != 0x401E0F00`); op=3's 9 differs from op=2's 11 and op=4's
13. So op=1 and op=3 cannot be confused at either the branch or the type word. The `op > 4`
arm returns `0xffff` (`movw r3,#0xffff`, `0x401E0F50`) and logs `"Unknown EP"` from
`usb_app_if.c` (`0x40B175D8`, `0x40B175E3`) — the module thinks of `op` as an endpoint
selector, but see §11 (it selects a *message class*, not an endpoint register).

### 2.2 The call returns after *posting*, not after a transfer

```
401E0F64  E1C630B0  strh r3,[r6]        ; message type
401E0F68  E1A01006  mov  r1,r6          ; message handle
401E0F6C  E59F3020  ldr  r3,=0x401E0090 ; usbSignalSend
401E0F70  E3A00000  mov  r0,#0          ; queue index 0
401E0F74  E12FFF33  blx  r3
401E0F78  E8BD81F0  pop  {r4,r5,r6,r7,r8,pc}
```

`0x401E0090(queue_idx, msg)` validates `queue_idx ≤ 3`, loads the queue handle from
`0x40FD0D10 + 0x1c + 4·idx` (`0x401E00A8/AC`, `0x401E00D0` — index 0 → `+0x1c`), passes
**timeout 0** (`0x401E00D8 mov r2,#0`) and calls `0x4002A3C4` → `0x4002A3A4` → `0x40057FD4`.
Mechanically: for `r2 = 0`, `sub ip,r2,#1` gives `0xffffffff`, so `cmn ip,#3` sets C=1, Z=0
and the `bhi` at `0x4002A3AC` skips the tick conversion, leaving r2=0. `0x40057FD4` is a real
RTOS message-queue send: `mrs r6,apsr` / `cpsid i` (`0x40057FDC/0x40057FE0`), capacity check
with a **forward** early exit on full (`0x40057FF0 bls 0x400580E8`), ring insert, return.
The full-queue arm branches on the timeout: `0x400580E8 cmp r2,#0` / `0x400580EC beq
0x40058178`, and only a non-zero `r2` reaches the task-parking code at `0x400580F0+`. Because
`0x401E0EA0` passes `r2 = 0`, the op=3 submission never parks: it returns an error status.
`0x401E0090` returns that status in `r0` (`0x401E0118 mov r0,r6`), and `0x401E0EA0` returns it
unchanged (`0x401E0F74`).

**Consequence:** `0x401E0EA0` returning 0 means "the request was enqueued", not "the bytes
arrived". This is the "queue submission mistaken for completion" control, and it fails closed:
the function contains no transfer primitive at all.

Weak corroboration of identity: the post wrapper's own strings are `"usbSignalSend"`,
`"Unknown taskID"`, `"usb_platform.c"` (`0x40B17283`, `0x40B172F4`, `0x40B172A8`), and on a
full queue it logs `"WARNING %s %d Que %d 0x%x Maybe Full,flush it !!\n"` then calls
`0x4002A43C` (queue flush). Naming is corroboration only; the flow above is the evidence.

## 3. Queue 0 → `USBCONTROL` task → type-9 branch

The queue-0 consumer loop `[0x401E0E6C,0x401E0EA0)`:

```
401E0E78  E28D1004  add  r1,sp,#4        ; &msg
401E0E7C  E3A00000  mov  r0,#0           ; queue 0
401E0E80  E12FFF35  blx  r5              ; 0x401E0148 = blocking receive
401E0E84  E59D0004  ldr  r0,[sp,#4]
401E0E88  EBFF...   bl   0x401E0B98       ; handler
401E0E8C  E59D0004  ldr  r0,[sp,#4]
401E0E90  E12FFF34  blx  r4              ; 0x401BD248 = free(message)
401E0E94  EAFFFFF7  b    0x401E0E78
```

This loop is a **task entry**: the init block stores `0x401E0E6C` into slot `0x401E066C`
(loaded at `0x401E0294` as the `r2` argument of the create call `0x4001F908`, `0x401E0298`)
together with the task name slot `0x401E0668` = `0x40B17364` = **`"USBCONTROL"`**. The
free happens *after* the handler returns, so the handler reads a still-allocated payload.

Handler `0x401E0B98` dispatches on the message's first `u16`:

```
401E0BA0  E1D000B0  ldrh r0,[r0]
401E0C34  E3520013  cmp  r2,#0x13
401E0C38  979FF102  ldrls pc,[pc,r2,lsl #2]   ; table base 0x401E0C40
```

Table `[0x401E0C40,0x401E0C90)` (20 words). Type 9 → `0x401E0DB0`:

```
401E0DB0  E5940004  ldr  r0,[r4,#4]      ; r0 = message payload block
401E0DB4  E59F309C  ldr  r3,=0x401DF9CC
401E0DB8  EA00000B  b    0x401E0DEC → blx r3
```

Negative controls: type 6 (op=1) → `0x401E0CE4`, type 11 (op=2) → `0x401E0DA4`, type 13
(op=4) → `0x401E0DBC`, none equal to type 9's `0x401E0DB0`. A scan of the 21 in-slice
`0x401BD1FC` call sites whose message type is stored within the following 12 instructions
found producers of types 1, 8, 10, 12, 14, 15, 17, 18, 19 — **type 9 is produced only by
`0x401E0EA0` with op=3** (its `strh` is at `0x401E0F64`, beyond that scan window, and the
value comes from the op table). Blind spots: producers that do not use `0x401BD1FC`.

## 4. The type-9 consumer: `0x40056798` = `halusbBulkDataRx(dst, len)`

```
401DF9CC  E92D4070  push {r4,r5,r6,lr}
401DF9D0  E5905008  ldr  r5,[r0,#8]        ; r5 = size   (payload+8)
401DF9D4  E5904000  ldr  r4,[r0]           ; r4 = buf    (payload+0)
401DF9D8  E1A01005  mov  r1,r5             ; arg1 = size
401DF9DC  E1A00004  mov  r0,r4             ; arg0 = buf  <-- destination
401DF9E0  E59F3094  ldr  r3,=0x40056798
401DF9E4  E12FFF33  blx  r3
401DF9E8  E2506000  subs r6,r0,#0
401DF9EC  1A00000E  bne  0x401DFA2C         ; non-zero = failure arm
```

The duplicate `payload+4` field is **not** read here (`ldr_imm(0x401DF9D4)` has offset 0;
the suite asserts offset ≠ 4). On success the handler builds a **new** type-10 message with
`{buf, buf, size}` and posts it to **queue 1** (`0x401DFA0C mov r3,#0xa`, `0x401DFA10
strh r3,[r0]`, `0x401DFA18 mov r0,#1`, `0x401DFA1C blx`) and clears a vendor busy byte
(`0x401DFA24 strb r6,[0x40FD0CF0+0x1d]`). On failure it logs
`"\n[halusbBulkDataRx Fail]\n"` (`0x40B1724F`) and sets that byte to 1; it does **not**
touch the caller's buffer.

### 4.1 Direction evidence inside `0x40056798` (body `[0x40056798,0x40056AA4)` + pool)

Identity (the routine names *itself* in its own failure path, at `0x400569C4/C8/D0`):

| slot | value | string |
|---|---|---|
| `0x40056AB4` | `0x40AE6356` | `hal_usb/hal_usb.c` |
| `0x40056AB8` | `0x40AE6368` | `[%s] line %d: halusbUsbToDram failed\n` |
| `0x40056ABC` | `0x40AE6315` | `halusbBulkDataRx` |

The sibling `[0x40056AC0,0x40056EE0)` carries the mirror pair: `0x40056EF0 = "halusbBulkDataTx"`,
`0x40056EF4 = "[%s] line %d: halusbDramToUsb failed\n"` — and its log site is inside its own
body (`0x40056D3C/D44`). Two routines, two names, two opposite direction strings, each logging
from its own body.

**PIO path (data register → caller buffer):**

```
400567C8  ldr  r3,=0x10005000                 ; controller block
400567CC  mov  r2,#0x10
400567D4  strb r2,[r3,#0x310]                 ; Rx command byte 0x10
40056880  ldrb r2,[r4]                        ; poll status bit 0x10 at +0
40056884  and  r2,r2,#0x10
4005689C  ldr  r3,=0x10005000
400568A0  E5D31208  ldrb r1,[r3,#0x208]       ; read DATA register 0x10005208
400568A4  E7C61002  strb r1,[r6,r2]           ; write into r6 = the caller's buffer
400568A8  add  r2,r2,#1
400568AC  E1520005  cmp  r2,r5 ; bne loop     ; r5 = chunk
400569DC  rsb  r7,r5,r7                       ; remaining -= chunk
400569E0  add  r6,r6,r5                       ; buf += chunk
```

**DMA path (chunk > 0x3F and config byte `[0x40D64E67] != 0`), `0x400568B8–0x400569DC`:**

```
400568D8  bic  fp,r6,#0x3f                    ; block-aligned buffer start
400568DC  rsb  r8,fp,r6                       ; offset of buf within the block
400568E0  add  sl,r8,r5                       ; offset + chunk
400568E4/8E8  mov r1,sl / mov r0,fp
400568EC  bl   0x4002A7BC                     ; validate range, cache-maint, translate
400568F4  add  r0,r0,r8
400568F8  E5840394  str r0,[r4,#0x394]        ; DMA DESTINATION = buffer (translated)
400568F0/FC  sub r1,r5,#1 ; str r1,[r4,#0x398] ; DMA length-1
40056900/904 mov r1,#0x10 ; strb r1,[r4,#0x390] ; Rx DMA command
```

`0x4002A7BC(start,len)` validates the range, calls `0x400029C8` (which is
`mov r2,#2; b 0x400028C4` — a cache-maintenance-by-range entry) and returns
`bic r0,r4,#0x40000000` (`0x4002A880`), i.e. the DMA-visible form of the same address. The
only value stored into the controller as an *address* is therefore `buffer`.

**Direction conclusion:** in both paths the controller is the source and the caller's `r6`
(the `dst` argument) is the destination. By contrast, `0x40056AC0` loads **from** the caller's
buffer (`0x40056B98 ldrb r1,[r7,r3]`) and stores **to** `[base+0x204]` (`0x40056BA0`); the two
routines' load/store base registers are structurally opposite, which the suite asserts.
This is the explicit "a DMA-looking routine may read RAM rather than write it" control: here
the descriptor address field is the *destination*.

Runtime inputs not resolvable statically: the chunk unit is `ldrh [0x40E4E818+4]` (a RAM
u16, not a register), and the PIO/DMA choice depends on `[0x40D64E67]`; both are set
elsewhere/at runtime. `0x4005671C`/`0x40056780` take/give an RTOS mutex
(`[0x40E4E818+8]`, timeout `0x1388`); they are not I/O.

## 5. Where `pispBuf` and `size` come from at the call sites

This is the edge T-068 asserted but did not tabulate; it is the one that makes op=3 a
*host-directed* receive rather than a fixed-buffer one.

State-3 entry sets `r5 = 0x40FD0D50` (`0x401E19C4 ldr r5,=0x40FD0D50`). Both loader branches
run the "early store" block, because `0x4F1`/`0x4F7` are not in `{0x4F4,0x4F5}`
(`0x401E1B08 cmp r3,#1`; `0x401E1B0C movls r5,#0`):

```
401E1B14  ldr  r7,=0x4002116C                 ; LE unaligned u32 reader
401E1B18/1C  mov r0,r4 / blx r7               ; payload[0]
401E1B20  E5850028  str r0,[r5,#0x28]         ; +0x28 <- payload[0]
401E1B24/28  add r0,r4,#4 / blx r7            ; payload[4]
401E1B2C  E5951028  ldr r1,[r5,#0x28]         ; log arg: "dramFWUpDnAddr: 0x%x, size:%d"
401E1B30  E585002C  str r0,[r5,#0x2c]         ; +0x2c <- payload[4]
401E1B38/3C/40  log(0x40B1765E)               ; r1=+0x28, r2=payload[4]
401E1B44  E5955028  ldr r5,[r5,#0x28]         ; <-- r5 := *(struct+0x28) = pispBuf
```

`0x401E1B44` is `ldr r5,[r5,#0x28]` (`E5955028`: Rt=5, Rn=5, imm=0x28). It is the instruction
that converts `r5` from "address of the loader struct" into "the host-supplied DRAM address".
Negative controls: the word is not `mov r1,r5` (`E1A01005`) and the offset is not `0x2c`.

**0x4F7 branch** (`[0x401E1D20,0x401E1DA4)`):

```
401E1D20..1D5C  blx 0x40058EF8 with r0=0,1,2, r1=r2=r3=0   ; USB IRQ prep, 0x10015000 block (see S12.4)
401E1D60  add  r0,r4,#8
401E1D68  blx  0x4002116C                     ; payload[8]
401E1D74  str  r0,[r4,#0x3c]                  ; +0x3c <- boot address ("boot Addr = %x")
401E1D84  E594202C  ldr r2,[r4,#0x2c]         ; r2 = size
401E1D88  E3A00003  mov r0,#3                 ; op = 3
401E1D8C  E1A01005  mov r1,r5                 ; r1 = pispBuf
401E1D90  E59F32E4  ldr r3,=0x401E0EA0
401E1D94  E12FFF33  blx r3
401E1D98  mov  r2,#6
401E1D9C  ldr  r3,=0x40D79B21
401E1DA0  strb r2,[r3]                        ; state <- 6
```

**0x4F1 branch** converges on the same call word:

```
401E1B80  add  r0,r4,#0xc                     ; payload[12]
401E1B84  blx  0x4002116C
401E1B8C  E1A02400  lsl r2,r0,#8              ; shift field = 8 (not 7, not 9)
401E1B90  str  r2,[r3,#0x2c]                  ; +0x2c <- payload[12]<<8
401E1B94  mov  r0,#3
401E1B98  mov  r1,r5                          ; r1 = pispBuf (from 0x401E1B44)
401E1B9C  EA00007B  b 0x401E1D90
```

So at `0x401E1D90`: `r0=3` (immediate), `r1 = *(0x40FD0D50+0x28)` (host `payload[0]`),
`r2 = *(0x40FD0D50+0x2c)` (host `payload[4]`, or `payload[12]<<8`).

Data flow, end to end (all values checked as instructions, not names):

```
payload[0]  --str-->  [0x40FD0D50+0x28]  --ldr 0x401E1B44-->  r5
          --mov 0x401E1D8C-->  r1 of 0x401E0EA0  --str 0x401E0EC4-->  payload_blk+0
          --ldr 0x401DF9D4-->  r4  --mov 0x401DF9DC-->  r0 of 0x40056798  --strb 0x400568A4 / DMA dst 0x10005394-->  *pispBuf
payload[4] (+0x4F1: payload[12]<<8)
          --str-->  [0x40FD0D50+0x2c]  --ldr 0x401E1D84-->  r2 of 0x401E0EA0
          --str 0x401E0ECC-->  payload_blk+8  --ldr 0x401DF9D0-->  r5  --mov 0x401DF9D8-->  r1 of 0x40056798 = len
```

No bound check, clamp or range test exists on the destination anywhere on this path; the only
limit is the chunking inside `0x40056798` (`min(unit or 0x100000, remaining)`), which does not
restrict the total.

## 6. Queued vs synchronous, and the ordering gap

| Step | Who | Blocking? |
|---|---|---|
| `0x401E0EA0` builds the message and posts to queue 0 | caller (USB dispatch context) | **no** — timeout 0, return = post status |
| state byte set to 6 (`0x401E1DA0`) | same context | immediately after the post |
| dequeue + `0x401DF9CC` → `0x40056798` | `USBCONTROL` task | yes, that task blocks in the transfer |
| completion notify: type 10 → queue 1 | `USBCONTROL` task | post; `r2` (timeout) is **not set** here, so a full queue could park that task (`0x400580F0+`) — not decoded further, and not on the op=3 path |
| type 10 consumed by `0x401BA030` → `0x401BA0AC` | `USB-TARGET` task | — |

`0x401BA030`'s table (base `0x401BA048`, 20 entries) maps type 10 → `0x401BA0AC`, which loads
a function pointer out of `0x40FC7B78` and calls it. That is **not** the loader's state-6 block
`0x401E1F40` (asserted). So nothing on the visible path joins "receive completed" back to
"loader state 6".

**Therefore:** the submission is asynchronous. Whether `pispBuf` is populated when the state-6
block runs is a **runtime scheduling question** and is **UNKNOWN** from this slice. The design
evidently relies on the host sending the bulk payload promptly and on the `USBCONTROL` task
being scheduled before the state-6 handoff, but no handshake enforces it in the code examined.
This is a genuine new caveat for the H12 chain, and it is *not* a defect claim: the dispatcher
entry that reaches state 6 may well be several control transfers later.

## 7. Provenance of the bytes the boot stub later copies

The loader wrapper `0x401EB1EC` is fed at `0x401E1FC8–0x401E1FDC` (words re-read in this task:
`E5940028`, `E5941020`, `E594202C`, `E594303C`, `ldr ip,=0x401EB1EC`, `blx ip`) with
`r0 = [0x40FD0D50+0x28]`, `r1 = [0x40FD0D50+0x20]`, `r2 = [0x40FD0D50+0x2c]`,
`r3 = [0x40FD0D50+0x3c]` (source, base buffer, length, destination). The source is the **same
field** (`+0x28`) that `0x401E1B44` loaded into `r5` and that became op=3's destination, and
nothing on the 0x4F1/0x4F7 path rewrites `+0x28` after `0x401E1B20`. So:

> the bytes the boot stub copies are the bytes `halusbBulkDataRx` writes at `pispBuf`, and
> `pispBuf` is the host's own `payload[0]`.

That closes T-068's chain edges 7 ("the bytes at pispBuf are host-supplied") and 8
("USB-sourced vs internal-storage-sourced") **at the device-side instruction level**: the
producer is the USB bulk receive, not the device-#1 read / `0x3F000000` staging. It does not
close the *transport* edge (whether the host's `WriteFile` payload is what this bulk receive
returns) — see §12.

Scope note: `+0x28` could in principle be rewritten between the post and the state-6 read by a
*different* command (`0x4F4`/`0x4F5` write `+0x28`), which would be a runtime ordering effect,
not a static one. Within the 0x4F1/0x4F7 flow it is not.

## 8. How `op=1` differs, and what that discriminates

`op=1` (type 6) → `0x401E0CE4` → `0x401DF648` (when `[0x40FD0D4C+2] == 0`):

```
401DF64C  ldr  r4,[r0,#8]        ; size
401DF650  ldr  r5,=0x40FD0CF0
401DF65C  ldr  r2,[r0]           ; buf
401DF660  ldr  r3,[r5,#0xc]      ; control descriptor object
401DF664  str  r2,[r3]           ; desc+0  <- buf
401DF668  ldr  r2,[r0,#4]        ; buf (duplicate)
401DF670  stmib r3,{r2,r4}       ; desc+4 <- buf, desc+8 <- size
401DF674  mov  r3,#2
401DF678  strb r3,[r5,#8]        ; control state <- 2  (or 4 when size == 0)
```

`op=1` does **not** call any transfer primitive. It installs the `{buf,buf,size}` triple into
the EP0/control state machine at `0x40FD0CF0` and lets that state machine
(`0x401DF6D0`) advance it. `op=2` (type 11) → `0x401DFAEC`, which loads
`{r0=[p+4], r1=[p+8]}` and calls `0x40056AC0` = **`halusbBulkDataTx`** (`0x401DFB64`), the
mirror-image routine that reads the buffer and writes the controller. `op=4` (type 13) →
`0x401DFB84` after the caller-side allocate+memcpy.

This contrast **does** discriminate: the same API is used as (a) "arm a control-stage
descriptor" (op=1), (b) "send these bytes out" (op=2, op=4), (c) "receive these bytes in"
(op=3, this task). The two loader handlers that expect an inbound bulk payload (0x4F1, 0x4F7)
use exactly the inbound one. The two handlers that read device memory back to the host
(0x4F2, and 0x4F4/0x4F5) use op=2:
`0x401E1BA4 mov r0,#2` and `0x401E1CD0 mov r0,#2` (the latter with
`r1 = payload[4]`, `r2 = payload[0]` — swapped relative to 0x4F7, i.e. address then length,
outbound). A storage-read interpretation would have to explain why the *read-back-memory*
commands are the op=2/Tx ones and the *program-memory* commands are the op=3/Rx one.

## 9. Persistent writes on the bounded path: named negative

Callee set actually reached (direct `bl`/`blx` on the op=3 path, each verified to lie in the
slice): `0x401BD1FC` (heap object getter, allocator `0x401E09E8`), `0x401E020C` (heap alloc),
`0x40008B8C` (memcpy), `0x401BD278` (log + panic loop), `0x401E0090` (post), `0x4002A3C4` /
`0x4002A3A4` / `0x40057FD4` (msgQ send), `0x40056798` (bulk Rx), `0x4005671C`/`0x40056780`
(mutex take/give), `0x4000C30C` (`msr cpsr_c`, critical section), `0x4002A7BC` (range validate
+ cache maintenance + `bic #0x40000000` address mask), `0x40024EA8` (timer busy-wait; it loops on `0x4000CC48` and names `timer_waitlist.c`),
`0x400070D8` / `0x40004064` / `0x40007148` (log; the last ends in `bkpt`), `0x401DF34C`
(thin wrapper calling `0x401DEF04(0xA, arg)` — unresolved, not I/O in itself), `0x4018D318` (flag getter), `0x4018D2CC` (RTOS semaphore give).

Store census (exact instruction lists asserted):

* `[0x401E0EA0,0x401E0F7C)`: payload+0, payload+4, payload+8 (`str`), `str r0,[r4]` +
  `stmib r4,{r3,r5}` on the op=4 arm, and `strh r3,[r6]` (message type).
* `[0x401DF9CC,0x401DFA7C)`: new payload `{buf,buf,size}`, `strh` type, two `strb` to
  `0x40FD0CF0+0x1d`.
* `[0x40056798,0x40056AA4)`: controller MMIO at `0x10005000` (+0x300, +0x304, +0x310, +0x311,
  +0x390, +0x391, +0x394, +0x398, +0x43c, +0x440, +0x704, +0x80, base+0/8) and the caller's
  buffer (PIO store or DMA descriptor); the mutex take/give are calls, not stores.

Absolute-operand census over the five path windows: the **only** constant below `0x40000000`
is `0x10005000` (the USB controller). There is no flash/NAND/MMC controller base, no
erase/program command sequence, and no persistent store anywhere on this path.
**Bounded negative:** "no persistent-write operation is reachable in the directly executed
op=3 path as traced here". Blind spots: indirect calls through object fields (none appear on
this path), the runtime state machine behind `0x4018D2CC`/`0x401DF34C`, and anything reached
only via the `USB-TARGET`/`MSDC` queues. The persistent-write risk in this subsystem remains
where T-068 left it: the *loader's* DMA to the host-chosen `0x3c` destination and the `blx`.

## 10. Negative controls exercised (all can fail; none vacuous)

1. **op=1 mistaken for op=3** — dispatch words and table entries differ
   (`0x401E0F58` vs `0x401E0F00`), type words 6 vs 9, and the queue-0 table sends type 6 to
   `0x401E0CE4` and type 9 to `0x401E0DB0`. Also traced op=1's actual behaviour (§8): it
   never calls a transfer routine.
2. **Parameter is a device identifier/descriptor rather than a destination pointer** — the
   value at `payload+0` is used as `r6` in `strb r1,[r6,r2]` (a memory write) and as the
   address field of a DMA descriptor whose length field is `chunk−1`; it is never compared,
   masked or used as an index. The *duplicate* at `payload+4` is unused by the op=3 handler.
3. **Queue submission mistaken for transfer completion** — the post has timeout 0, and on a
   full queue the send branches on `r2 == 0` to a non-parking error exit (`0x400580E8`/`0x400580EC`)
   instead of the parking arm at `0x400580F0+`; `0x401E0EA0` returns the post status, and the state
   byte is written to 6 immediately after the post. §6.
4. **Storage read mistaken for USB ingress** — direction strings, routine self-naming,
   `hal_usb/hal_usb.c`, the `USBCONTROL` task and `USB-CONTROL-QUE` naming, the MMIO census
   (only `0x10005000`), and the op=2/TxC-vs-op=3/Rx split (§8).
5. **DMA direction** — PIO path reads the data register and writes the buffer; DMA path stores
   the *buffer* into the address field. The Tx sibling has the reversed load/store bases.
6. **Arithmetic controls** — the `lsl #8` shift field is 8 (not 7/9); the `add` immediate is
   12 (not 8/16); `0x401E1B44` is an `ldr` at offset `0x28` (not `mov`, not `0x2c`); the
   timeout arithmetic for `r2=0` is computed explicitly rather than assumed.
7. **Jump-table bases** are computed as `instruction_address + 8`, and each table's entry count
   is bounded by its own `cmp` immediate.

## 11. Verdicts

| Hypothesis | Verdict | Grade | Scope |
|---|---|---|---|
| **A** — op=3 configures/executes a USB receive that places externally supplied bytes at `pispBuf` | **PASS** | **CONFIRMED** for the device-side data flow (instruction-level, string-corroborated); **PROVISIONAL** for "the host's bulk payload is what arrives" | `0x401E0EA0` → type 9 → `USBCONTROL`/queue 0 → `0x401E0B98` → `0x401DF9CC` → `0x40056798 halusbBulkDataRx(dst, len)`; `dst = *(0x40FD0D78)`, `len = *(0x40FD0D7C)` |
| **B** — op=3 merely queues an internal-storage/device-object read | **FAIL** | **CONFIRMED negative** within this path | No storage primitive, no storage controller base, no device-object method on the path; the only device access is USB MMIO `0x10005000`. The device-#1 read (`0x401E1F90`, op 0xA) is a *different* call in the state-6 block and is not part of op=3 |
| **C** — some third operation | **not supported** | — | The path is fully accounted for: build/message/post/consume/receive/notify |

Two qualifications that belong with the PASS:
1. **`op` is not an endpoint number at the register level.** It selects a message class
   (5/6/11/9/13). The `"Unknown EP"` string shows the module's own naming, but no endpoint
   index or configuration register is programmed from `op` anywhere in the traced path. The
   actual endpoint is implicit in `halusbBulkDataRx`.
2. **Asynchrony** (§6) — a 0 return means "queued".

## 12. Remaining unknowns (ordered by consequence)

1. **Ordering between the receive and the state-6 handoff.** `0x401E1DA0` sets state 6 right
   after the post; the receive runs in another task; nothing visible joins them. Static
   analysis cannot order them. This is the top runtime question and it bears directly on
   whether `pispBuf` is populated when the loader copies.
2. **Transport delivery.** Whether the host's `WriteFile` payload is delivered to the endpoint
   that `halusbBulkDataRx` drains. T-067 left the host endpoint choice/transport placement
   INCONCLUSIVE; this task adds only the device-side half.
3. **Runtime constants** in `0x40056798`: chunk unit `ldrh [0x40E4E818+4]` (0 would divide by
   zero at `0x400567F8`), mode byte `[0x40D64E66]`, PIO/DMA selector `[0x40D64E67]`, and the
   mutex handle `[0x40E4E818+8]`. All are RAM values written elsewhere.
4. **What `0x40058EF8(0/1/2)` does** before the 0x4F7 receive (it touches a `0x10015000` block
   with `+0x800/+0x808` interrupt-enable-looking registers). Called with `r1=r2=r3=0`; not on
   the data path, not needed for this verdict, not resolved here.
5. **`0x401DF6D0`** (EP0/control state machine fed by op=1) — out of scope, unexamined beyond
   the store at `0x401DF648`.
6. Executability of `pispBuf`: unchanged by this task. What is new is that `pispBuf` is a
   **host-chosen, host-length, unchecked RAM write destination** reached by a USB receive —
   so the executability question now applies to bytes the host actually delivers, not merely to
   a pointer the host names.

## 13. Artifacts and reproduction

| Path | Purpose |
|---|---|
| `research/disassembly/T-070-op3-consumer.md` | this report |
| `scripts/disassembly/t070_op3_trace.py` | deterministic read-only harness, **exit 0, 191/191 PASS**, Capstone 5.0.7 |

`python3 scripts/disassembly/t070_op3_trace.py` → 191/191, exit 0. The harness opens the slice
`rb`, verifies size and SHA-256, and asserts: the dispatch table and each op→type word with
cross-op negative controls; the 12-byte payload stores; the post path (queue index, timeout 0,
the `r2=0` branch arithmetic, the `cpsid i` send body); the queue-0 loop, its task-creation
site and the `USBCONTROL`/`USB-*-QUE` strings; the type table and the type-9 arm (with type
6/11/13 controls); `0x401DF9CC`'s field offsets (including the unused `+4`); the Rx routine's
identity strings and its *own* failure-log site; the PIO read/store pair and the DMA
destination/length/command words; `0x4002A7BC`'s `bic #0x40000000`; the Tx mirror pair; both
loader call sites and `0x401E1B44`; the state-6 loader argument words (`0x401E1FC8–0x401E1FDC`) and the bounded census of
stores to field `+0x28`; the store census per window; and the absolute-operand census showing
`0x10005000` is the only peripheral base on the path.

**Failures during development** (recorded because they are the kind of error this task is
meant to catch): my first A32 operand decoders rejected valid words (`mov` immediate/move-reg,
`ldr` pre-index P-bit, `strh` immediate layout) and were corrected against the raw encodings —
these were my helpers, not the firmware. A first literal census falsely flagged pool *data*
decoded as instructions; fixed by restricting the sweep to five verified pool ranges whose
first word is an address. One earlier assertion was a vacuous `all(True ...)`; it was removed
and replaced by the real absolute-operand census.

## 14. Handoff

**Answer to the task question.** `0x401E0EA0(op=3, pispBuf, size)` submits a type-9 message to
the `USBCONTROL` task, which calls `halusbBulkDataRx(pispBuf, size)` — a **USB→DRAM** copy of
`size` bytes from the controller at `0x10005000` into `pispBuf` (PIO from `0x10005208`, or a DMA
descriptor whose destination is `pispBuf` and whose length is `chunk−1`). `pispBuf` and `size`
are the host's `payload[0]`/`payload[4]` (0x4F7) or `payload[0]`/`payload[12]<<8` (0x4F1).
**A PASS / B FAIL / C unsupported.**

**Consequences.** H12's byte-provenance edge is now closed on the device side: the bytes the
loader hands to the boot stub are the bytes this USB receive wrote at a host-named address,
with a host-named length and no range check. Two things it does *not* establish:
that the transfer completes before state 6, and that the host's `WriteFile` reaches this
endpoint.

**Independent validation:** recommended, and cheap. A validator should re-derive four things
from raw words alone: (i) `0x401E1B44 = E5955028` and its role in making `r1` the host value;
(ii) the op→type table at `0x401E0EDC` and the type→handler table at `0x401E0C40` (entry 9);
(iii) the PIO store direction `0x400568A0/A4` and the DMA descriptor words
`0x400568F8/FC/0x40056904`; (iv) the timeout-0, non-blocking post (`0x401E00D8`,
`0x4002A3A4`, `0x40057FD4`). The load-address mapping stays PROVISIONAL; nothing here depends
on a physical map.

**Single best next experiment (offline):** resolve unknown #1 without hardware is hard, but
unknown #2 is partly static — trace the host-side bulk endpoint choice (T-067's driver struct)
and the device USB core's endpoint configuration (`hal_usb.c` init, `0x10005000` block
programming) to see whether the bulk OUT endpoint that the host writes is the one
`halusbBulkDataRx` drains. That is the last static link in "host bytes → `pispBuf`".
Beyond that, ordering requires device interaction and therefore separate owner approval.
