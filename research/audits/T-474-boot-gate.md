# T-474 — blind audit, tranche 1 (“boot gate”)

**Status: SEALED — first-pass blind report.**  
**Audit date:** 2026-12-30  
**Auditor:** evidence-auditor (Kimi K3.1 Pro)  
**Scope:** only the three neutral claim cards and the additional low-range write questions in the task prompt. No prior investigator/validator report, persisted index, REA session, Linear, Notion, or legacy repository was consulted.

## 1. Verdict matrix

| Claim | Verdict | Static result and scope |
|---|---|---|
| **Card 1 — zero-fill and entry transfer** | **PASS** | The decoded loop writes zero to exactly **`[0x40E37C00, 0x40E68880)`**. The success path executes `blx r3` at `0x4000078C` with `r3 = 0x40000000`. In a direct-CFG, normal-call-return model with the image's actual table bytes, every route to that **base-target success transfer** passes the completed fill. Important scope: the same `blx r3` instruction is also used by error paths with `r3 = 0x000031D8`; those paths need not execute the fill. |
| **Card 2 — 212-byte zero region** | **PASS** | All **212** bytes in file range **`[0xE38274, 0xE38348)`** are `0x00`. Under the corroborated mapping, this is VA **`[0x40E38274, 0x40E38348)`**, equal to offsets **`[0x674, 0x748)`** within the Card-1 fill. |
| **Card 3 — six values, compare site, accumulator** | **FAIL** | The six halfwords match, and a byte-sum result is accumulated through `0x40000C00`. But the routine at `0x4002A174` **does not select an expected value from the six words at `0x40000B94…0x40000BA8`**. On one path it compares `[0x40000C00]` directly with incoming `r0`; on the other it compares `[0x40000C40]` with a halfword assembled from `0x40000C80`-relative bytes. The claimed `0x40000B00` range provenance for every accumulated range is also not established by this routine. |
| **Additional question: other low-range loops/copies writing at or above `0x40D5EFD0`** | **Scoped negative** | No *other* statically resolved high-destination copy/fill loop was found in the selected low A32 code. This is not a runtime-wide exclusion: there are non-loop high writes, dynamic pointer writes, external calls, and unselected data/code ambiguity. Exact copy-loop evidence is below. |
| **Additional question: any low-range write into `[0x40001820, 0x40D5EFD0)`** | **YES** | The IRQ path increments and decrements the word at **`0x40D5DC58`**, which is inside that interval, at `0x400018BC` and `0x4000194C`. This is an existence result, not an exhaustive runtime write set. |

### Three most consequential points

1. **Card 3's compare-site mechanism is contradicted by the instruction bytes.** The six expected values existing in the image does not connect them to `0x4002A174`.
2. **`0x4000078C` is not unconditionally a transfer to `0x40000000`.** It is a shared indirect `blx r3`: success uses `0x40000000`; error paths use `0x000031D8` and can bypass the fill. Card 1 passes only for the explicitly stated base-target transfer.
3. **The low-range write result must not be overgeneralized.** There is a proven middle-range IRQ-counter write, plus fixed and dynamic non-loop high writes. Static store coverage does not prove the contents of RAM at entry in the presence of callbacks, another core, IRQs, or external loaders.

## 2. Primary input and address convention

Input:

```text
firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
expected size = 14,910,464 bytes = 0xE38400
expected SHA-256 = 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
```

Initial verification command:

```sh
stat -f 'size=%z' firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin && \
shasum -a 256 firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
```

Output:

```text
size=14910464
80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
```

The image therefore has VA end `0x40000000 + 0xE38400 = 0x40E38400` under the tested convention.

### Convention tested, not merely assumed

The one-to-one mapping `VA = 0x40000000 + file offset`, little-endian A32, is internally corroborated by:

- sustained four-byte-aligned A32 decode at the stated entry and other direct branch targets;
- direct branch arithmetic, e.g. file `[0x22C,0x230)` = `0xEA000041`, decoded at VA `0x4000022C` as `b 0x40000338`;
- PC-relative literal pools resolving to coherent absolute pointers, e.g. `[0x798,0x79C)` = `0x40000B00`, used by the instruction at `0x40000684` to address the table at file offset `0xB00`;
- direct `bl` targets landing on coherent prologues and helper routines;
- the final success target `0x40000000` being even, so `blx` retains ARM state.

`t474_verify.py` includes wrong-base and wrong-site mutants; changing the base or a compared literal/address causes the relevant identity/range check to fail. This corroborates the static convention. It does **not** prove a runtime MMU mapping, physical address mapping, or that an external pre-entry agent never changes memory.

All ranges below are **end-exclusive**. For an instruction listed at VA `0x40000000 + X`, its source bytes are file `[X, X+4)`.

## 3. Card 1 evidence — PASS

### 3.1 Table words and rounded bounds

The literal load at `0x40000684` resolves through literal `[0x798,0x79C)` to table VA `0x40000B00`.

| Source range | Little-endian value | Role established by code |
|---|---:|---|
| file `[0xB00,0xB04)` / VA `[0x40000B00,0x40000B04)` | `0x00000006` | table word 0; controls the alternate branch at `0x40000370` |
| file `[0xB1C,0xB20)` / VA `[0x40000B1C,0x40000B20)` | `0x00E37C00` | table word index 7; start |
| file `[0xB2C,0xB30)` / VA `[0x40000B2C,0x40000B30)` | `0x00E68858` | table word index 11; unrounded end |

The code computes:

```text
rounded_end = (0x00E68858 + 0x3F) & ~0x3F
            = 0x00E68880
start_VA    = 0x40000000 + 0x00E37C00 = 0x40E37C00
end_VA      = 0x40000000 + 0x00E68880 = 0x40E68880
length      = 0x30C80 bytes (199,808 bytes)
iterations  = 0x30C8 (12,488), each writing four words
```

Since `rounded_end > start`, the unsigned `bls` skip is not taken for these actual values.

### 3.2 Exact loop decode

The claimed loop/table range is file **`[0x684,0x6C4)`**, VA **`[0x40000684,0x400006C4)`**. The listing also includes the four-byte normal-exit instruction at `0x400006C4`, so the full listed range is **`[0x684,0x6C8)`**:

```text
0x40000684: 0xE59F210C  ldr  r2, [pc, #0x10c]  ; [0x40000798] = 0x40000B00
0x40000688: 0xE592301C  ldr  r3, [r2, #0x1c]   ; start word
0x4000068C: 0xE592202C  ldr  r2, [r2, #0x2c]   ; raw end word
0x40000690: 0xE282203F  add  r2, r2, #0x3f
0x40000694: 0xE3C2203F  bic  r2, r2, #0x3f
0x40000698: 0xE1520003  cmp  r2, r3
0x4000069C: 0x9A000020  bls  0x40000724
0x400006A0: 0xE2821101  add  r1, r2, #0x40000000  ; end VA
0x400006A4: 0xE2833101  add  r3, r3, #0x40000000  ; cursor/start VA
0x400006A8: 0xE3A02000  mov  r2, #0
0x400006AC: 0xE4832010  str  r2, [r3], #0x10
0x400006B0: 0xE1530001  cmp  r3, r1
0x400006B4: 0xE503200C  str  r2, [r3, #-0xc]
0x400006B8: 0xE5032008  str  r2, [r3, #-8]
0x400006BC: 0xE5032004  str  r2, [r3, #-4]
0x400006C0: 0x1AFFFFF9  bne  0x400006ac
0x400006C4: 0xEA000016  b    0x40000724             ; normal loop exit
```

The post-index first store advances the cursor by `0x10`; the following three stores cover the remaining words in that same 16-byte block. Equality at `0x400006B0` does not skip the final three stores. An interval model driven by these instructions merged to exactly:

```text
merged_writes=[0x40E37C00,0x40E68880)
```

No gap or overrun was produced. Mutation checks changed the start table word, raw end table word, load base, and stored value independently; each broke the fixed claimed range/zero property. An initial version of the checker compared only internal contiguity and was corrected to compare against the fixed claimed addresses before these controls were accepted.

### 3.3 Transfer and path scope

Relevant bytes are in file **`[0x760,0x790)`**:

```text
0x40000760: 0xE3A03101  mov  r3, #0x40000000
0x40000764: 0xEA000008  b    0x4000078c
...
0x40000788: 0xE59F3060  ldr  r3, [pc, #0x60]  ; [0x400007F0] = 0x000031D8
0x4000078C: 0xE12FFF33  blx  r3
```

Thus the `mov` and `blx` are on the success path but are **not adjacent instructions**. The success branch at `0x40000764` skips the error setup at `0x40000788`.

The two possible bypasses around the fill were checked explicitly:

```text
0x40000364: 0xE59F342C  ldr  r3, [pc, #0x42c]  ; [0x40000798] = 0x40000B00
0x40000368: 0xE5932000  ldr  r2, [r3]
0x4000036C: 0xE3520000  cmp  r2, #0
0x40000370: 0x0A0000D4  beq  0x400006c8        ; alternate path, can reach 0x40000724
```

For this image, `[0x40000B00] = 6`, so that `beq` is not taken. The other bypass is the `bls 0x40000724` at `0x4000069C`, false for the actual bounds. In the direct CFG, `0x40000724` can otherwise be reached from the completed-fill branch at `0x400006C4` or from the alternate path's ordinary fall-through after `0x40000720`.

`t474_verify.py` performs reachability with calls modeled as returning normally:

```text
PASS direct-CFG success path to mov r3,#0x40000000 is reachable in normal-return model
PASS no direct-CFG path to the base-target success setup avoids zero-loop completion
PASS error path can reach shared BLX setup 0x40000788 without the fill (target 0x31D8)
PASS MUTANT table word 0 opens alternate path that bypasses zero-loop completion
PASS MUTANT end<=start guard opens guarded bypass of zero-loop completion
```

The mutants demonstrate that the reachability check actually exercises both claimed guards rather than merely printing a fixed conclusion.

**Alternative reading:** if “every path to `0x4000078C`” means every execution of that opcode irrespective of target, the claim is false: error paths reach it through `0x40000788` without the fill. The PASS here is for the card's stated transfer **to VA `0x40000000`**.

**Runtime boundary:** this proves static instruction behavior and direct-CFG dominance under image constants and ordinary call returns. It does not prove that external code preserves table bytes, that every indirect call returns normally, that no exception/second core intervenes, or that the range remains zero until the application uses it.

## 4. Card 2 evidence — PASS

Command:

```sh
.venv/bin/python3 research/audits/t474_boot_gate.py zero-check 0x40E38274 0x40E38348
```

Material output:

```text
range_va=[0x40E38274,0x40E38348) range_file=[0xE38274,0xE38348) length=0xD4
zero_bytes=212 nonzero_bytes=0
nonzero_preview=
```

Containment is exact:

```text
0x40E38274 - 0x40E37C00 = 0x674
0x40E38348 - 0x40E37C00 = 0x748
[0x674,0x748) is contained in [0,0x30C80)
```

Positive/negative controls: file byte `0xB00` is nonzero and is detected; synthetic first-byte and last-byte mutations of an in-memory copy of the 212-byte region are both detected. The last-byte mutant specifically checks the end-exclusive boundary. The firmware was not modified.

The zero bytes could independently be padding; no semantic role is inferred from their value alone. The conclusion is only the observed file bytes plus code-derived VA containment, not a runtime memory readback.

## 5. Card 3 evidence — FAIL

### 5.1 The six stored values reproduce

Command:

```sh
.venv/bin/python3 research/audits/t474_boot_gate.py words 0x40000B94 0x40000BAC --width 2
```

Output (the intervening upper halfwords are zero):

```text
0x40000B94: 0x8E05
0x40000B96: 0x0000
0x40000B98: 0xBDE6
0x40000B9A: 0x0000
0x40000B9C: 0xCD8F
0x40000B9E: 0x0000
0x40000BA0: 0xD350
0x40000BA2: 0x0000
0x40000BA4: 0x9677
0x40000BA6: 0x0000
0x40000BA8: 0xB757
0x40000BAA: 0x0000
```

This is a successful subcheck only; it does not establish a code reference.

### 5.2 What the claimed compare routine actually does

Code range: file **`[0x2A174,0x2A1F0)`**, VA **`[0x4002A174,0x4002A1F0)`**. Key complete control-flow decode:

```text
0x4002A174: 0xE3700001  cmn   r0, #1
0x4002A178: 0xE92D4008  push  {r3, lr}
0x4002A17C: 0xE1A02000  mov   r2, r0
0x4002A180: 0x1A00000B  bne   0x4002a1b4

; r0 == -1 path
0x4002A184: 0xEB00B710  bl    0x40057dcc
0x4002A188: 0xE59F3060  ldr   r3, [pc, #0x60]   ; [0x4002A1F0] = 0x40000C80
0x4002A18C: 0xE3100002  tst   r0, #2
0x4002A190: 0x13A01024  movne r1, #0x24
0x4002A194: 0x03A01022  moveq r1, #0x22
0x4002A198: 0xE7D32081  ldrb  r2, [r3, r1, lsl #1]
0x4002A19C: 0xE0833081  add   r3, r3, r1, lsl #1
0x4002A1A0: 0xE5D33001  ldrb  r3, [r3, #1]
0x4002A1A4: 0xE1822403  orr   r2, r2, r3, lsl #8
0x4002A1A8: 0xE59F3044  ldr   r3, [pc, #0x44]   ; [0x4002A1F4] = 0x40000C00
0x4002A1AC: 0xE1D314B0  ldrh  r1, [r3, #0x40]   ; reads 0x40000C40
0x4002A1B0: 0xEA000003  b     0x4002a1c4

; r0 != -1 path
0x4002A1B4: 0xE59F3038  ldr   r3, [pc, #0x38]   ; [0x4002A1F4] = 0x40000C00
0x4002A1B8: 0xE3A00000  mov   r0, #0
0x4002A1BC: 0xE1D310B0  ldrh  r1, [r3]          ; reads 0x40000C00
0x4002A1C0: 0xE5830000  str   r0, [r3]           ; clears the accumulator word

; common comparison and result
0x4002A1C4: 0xE1510002  cmp   r1, r2
0x4002A1C8: 0x0A000006  beq   0x4002a1e8         ; success
0x4002A1CC: 0xE59F3024  ldr   r3, [pc, #0x24]   ; [0x4002A1F8] = 0x88888888
0x4002A1D0: 0xE1520003  cmp   r2, r3
0x4002A1D4: 0x0A000003  beq   0x4002a1e8         ; sentinel accepted
0x4002A1D8: 0xE59F001C  ldr   r0, [pc, #0x1c]   ; message pointer, not relevant here
0x4002A1DC: 0xEBFF67A0  bl    0x40004064
0x4002A1E0: 0xE3A00001  mov   r0, #1             ; failure result
0x4002A1E4: 0xE8BD8008  pop   {r3, pc}
0x4002A1E8: 0xE3A00000  mov   r0, #0             ; success result
0x4002A1EC: 0xE8BD8008  pop   {r3, pc}
```

For `r0 != -1`, `r2` is simply the incoming `r0`; it is **not** used as an index into `0x40000B94…0x40000BA8`. For `r0 == -1`, `r2` is a little-endian halfword assembled from `0x40000C80 + 2*(0x22 or 0x24)`, i.e. offsets `0x44` or `0x48`, and `r1` comes from `0x40000C40`. Neither path selects among the six claimed table words.

Inequality normally produces return value `1`, subject to equality with the additional `0x88888888` sentinel. Thus “inequality is failure” is broadly present, but the claimed operands/provenance are wrong.

A raw whole-image search found no aligned absolute word pointer exactly equal to any of `0x40000B94`, `0x40000B98`, `0x40000B9C`, `0x40000BA0`, `0x40000BA4`, or `0x40000BA8`. That search is only supporting evidence: base-plus-index references need no such literal, and runtime-populated structures remain possible.

**Alternative considered:** a caller could pass one of the six values in `r0`, or populate the `0x40000C80` structure from them. That would not make this routine itself perform the claimed stage-index selection. Caller/data-flow analysis would be needed for any larger checksum-chain claim.

### 5.3 Byte summation and accumulation reproduce only in part

At the accumulator entry:

```text
0x40029E04: 0xE59F3350  ldr  r3, [pc, #0x350]  ; [0x4002A15C] = 0x40000E80
0x40029E0C: 0xE5934018  ldr  r4, [r3, #0x18]
...
0x40029E38: 0xE59F6320  ldr  r6, [pc, #0x320]  ; [0x4002A160] = 0x40000C00
0x40029E3C: 0xE2800602  add  r0, r0, #0x200000
0x40029E40: 0xE1A00480  lsl  r0, r0, #9
0x40029E44: 0xE1A01485  lsl  r1, r5, #9
0x40029E48: 0xE5968000  ldr  r8, [r6]
0x40029E4C: 0xEB00B7BB  bl   0x40057d40
0x40029E50: 0xE0800008  add  r0, r0, r8
0x40029E54: 0xE5860000  str  r0, [r6]
```

The helper at `0x40057D40` is a byte sum:

```text
0x40057D40: 0xE3A03000  mov   r3, #0
0x40057D44: 0xE1A02003  mov   r2, r3
0x40057D48: 0xEA000002  b     0x40057d58
0x40057D4C: 0xE7D0C003  ldrb  ip, [r0, r3]
0x40057D50: 0xE2833001  add   r3, r3, #1
0x40057D54: 0xE082200C  add   r2, r2, ip
0x40057D58: 0xE1530001  cmp   r3, r1
0x40057D5C: 0x1AFFFFFA  bne   0x40057d4c
0x40057D60: 0xE6FF0072  uxth  r0, r2
0x40057D64: 0xE12FFF1E  bx    lr
```

The helper sums exactly `r1` bytes and truncates that chunk sum to 16 bits. The caller adds it to the prior **32-bit** word at `0x40000C00`; there is no `uxth` after that addition at `0x40029E50–0x40029E54`. The later compare's `ldrh` consumes the low halfword.

The visible initial bound is derived from the structure at `0x40000E80`, with address/length calculations based on the input and a `0x200000 << 9` bias. The full routine `0x40029E04–0x4002A158` has no direct `0x40000B00` literal. Indirect provenance through runtime structures was not excluded, so the specific assertion that its ranges are “taken from the table at `0x40000B00`” is **not established**, rather than proven universally false.

Per the task boundary, the six expected sums were **not recomputed**.

## 6. Additional low-range loop/copy and write results

### 6.1 Copy/fill loops adjacent to Card 1

The following routines were decoded in VA `[0x40000000,0x40002000)`. None is an additional high-destination write.

#### A. Loop at `0x40000604`: high source, low destination

Establishing literals and loop instructions:

```text
0x400005F4: 0xE59F11B0  ldr  r1, [pc, #0x1b0]  ; [0x400007AC] = 0x3F000000
0x400005F8: 0xE59F21A4  ldr  r2, [pc, #0x1a4]  ; [0x400007A4] = 0x3F000674
0x400005FC: 0xE59FE1CC  ldr  lr, [pc, #0x1cc]  ; [0x400007D0] = 0x40E37C00
0x40000604: 0xE79E0003  ldr  r0, [lr, r3]
0x40000608: 0xE7830001  str  r0, [r3, r1]
0x4000060C: 0xE2833004  add  r3, r3, #4
0x40000610: 0xE083C001  add  ip, r3, r1
0x40000614: 0xE15C0002  cmp  ip, r2
0x4000061C: 0x1AFFFFF8  bne  0x40000604
```

Result:

```text
source      = [0x40E37C00,0x40E38274)
destination = [0x3F000000,0x3F000674)
length      = 0x674 bytes
written     = copied words from the high source
```

The source ends exactly where Card 2 begins; this is a read from high memory, not a write to it.

#### B. Loop at `0x40000650`: zero iterations for this image

The next source cursor is computed as follows:

```text
0x40000620: 0xE0602002  rsb  r2, r0, r2        ; 0x3F000674 - 0x3F000000 = 0x674
0x40000624: 0xE59F41A4  ldr  r4, [pc, #0x1a4]  ; [0x400007D0] = 0x40E37C00
0x40000628: 0xE3C22003  bic  r2, r2, #3
0x4000062C: 0xE0844002  add  r4, r4, r2        ; r4 = 0x40E38274
0x40000644: 0xE59F1168  ldr  r1, [pc, #0x168]  ; [0x400007B4] = 0x3F00E000
0x40000648: 0xE59F0160  ldr  r0, [pc, #0x160]  ; [0x400007B0] = 0x3F00E000
0x40000650: 0xE7942003  ldr  r2, [r4, r3]
0x40000654: 0xE7832001  str  r2, [r3, r1]
0x40000658: 0xE2833004  add  r3, r3, #4
0x4000065C: 0xE0832001  add  r2, r3, r1
0x40000660: 0xE1520000  cmp  r2, r0
0x40000664: 0x1AFFFFF9  bne  0x40000650
```

Result:

```text
source base = 0x40E38274 (Card 2's start)
destination = [0x3F00E000,0x3F00E000)
length      = 0
written     = nothing, because initial destination equals the bound
```

#### C. Loop at `0x4000066C`: low-memory zero fill

```text
0x4000066C: 0xE4821004  str  r1, [r2], #4
0x40000674: 0xE59F315C  ldr  r3, [pc, #0x15c]  ; [0x400007D8] = 0x3F00E700
0x40000678: 0xE3A01000  mov  r1, #0
0x4000067C: 0xE1520003  cmp  r2, r3
0x40000680: 0x1AFFFFF9  bne  0x4000066c
```

With `r2 = 0x3F00E000` after the zero-length copy test:

```text
destination = [0x3F00E000,0x3F00E700)
length      = 0x700 bytes
written     = zero words
```

### 6.2 Argument-driven copy helper at `0x40000804`

The helper itself can write a caller-selected destination, so its actual callers matter:

```text
0x40000804: 0xE0802002  add  r2, r0, r2      ; destination end = destination + byte length
0x40000808: 0xE4913004  ldr  r3, [r1], #4
0x4000080C: 0xE4803004  str  r3, [r0], #4
0x40000810: 0xE1500002  cmp  r0, r2
0x40000814: 0x1AFFFFFB  bne  0x40000808
0x40000818: 0xE12FFF1E  bx   lr
```

A whole-image aligned-word scan for direct A32 `bl` instructions targeting `0x40000804` found exactly two sites:

```text
site=0x4000088C file=0x88C word=0xEBFFFFDC
site=0x4000089C file=0x89C word=0xEBFFFFD8
direct_BL_hits=2
```

Their operands and resulting ranges are:

| Call site | Source | Destination | Length | Data written |
|---|---|---|---:|---|
| `0x4000088C` | `[0x3F000000,0x3F000200)` | `[0x40000C80,0x40000E80)` | `0x200` | copied words from low source |
| `0x4000089C` | `[0x3F00C518,0x3F00C53C)` | `[0x40000E80,0x40000EA4)` | `0x24` | copied words from low source |

Both destinations end below `0x40001820`. The direct-call scan does not cover indirect `blx` targets or a function address computed at runtime; raw data words can also resemble `bl`, so the two-hit result is a scoped direct-edge result.

Branch decoding was checked against known positive controls at `0x4000088C` and `0x400004C8`; changing either the immediate or the site/base made the target test fail.

### 6.3 Proven write into the requested middle interval

The IRQ prologue constructs `0x40D5DC58` with `movw/movt` and increments it:

```text
0x400018A8: 0xE30D1C58  movw  r1, #0xdc58
0x400018AC: 0xE34410D5  movt  r1, #0x40d5    ; r1 = 0x40D5DC58
0x400018B0: 0xE5910000  ldr   r0, [r1]
0x400018B4: 0xE3500000  cmp   r0, #0
0x400018B8: 0xE2800001  add   r0, r0, #1
0x400018BC: 0xE5810000  str   r0, [r1]
```

A later block decrements the same word:

```text
0x4000193C: 0xE30D3C58  movw  r3, #0xdc58
0x40001940: 0xE34430D5  movt  r3, #0x40d5    ; r3 = 0x40D5DC58
0x40001944: 0xE5932000  ldr   r2, [r3]
0x40001948: 0xE2522001  subs  r2, r2, #1
0x4000194C: 0xE5832000  str   r2, [r3]
```

`0x40D5DC58` satisfies `0x40001820 <= 0x40D5DC58 < 0x40D5EFD0`. A mutant changing the `movt` high half to `0x40E3` moves the computed address outside the middle interval and is rejected by the check.

### 6.4 Why the loop negative cannot be broadened

The low range also contains fixed **non-loop** high writes, for example:

```text
0x400017A4: 0xE5830000  str  r0, [r3]          ; [0x400017AC] = 0x40E4AF04
0x400017B4: 0xE5830000  str  r0, [r3]          ; [0x400017BC] = 0x40E49020
0x40001DA0: 0xE8830007  stm  r3, {r0,r1,r2}    ; [0x40001DA8] = 0x40E37C00
0x40001E8C: 0xE5C43030  strb r3, [r4,#0x30]    ; r4 = 0x40E37C00, target 0x40E37C30
0x40001AC8: 0xE5890000  str  r0, [sb]           ; sb = 0x40E38AF4
```

There are further high structure setters around `0x40001D9C–0x40001E40`, dynamic pointer/context writes in the IRQ code, and runtime-derived writes in `0x4000148C–0x40001770`. Consequently:

- “no other high-destination copy/fill loop found” is **not** “no other high writes”;
- the proven `0x40D5DC58` writes do not enumerate every possible middle-range write;
- the audit does not establish that the Card-2 bytes remain zero at application entry under asynchronous/runtime activity.

## 7. Commands, outputs, and controls

### 7.1 Principal reproducible commands

From repository root:

```sh
.venv/bin/python3 research/audits/t474_boot_gate.py disasm 0x40000684 0x400006C4
.venv/bin/python3 research/audits/t474_boot_gate.py disasm 0x40000760 0x40000790
.venv/bin/python3 research/audits/t474_boot_gate.py disasm 0x4002A174 0x4002A200
.venv/bin/python3 research/audits/t474_boot_gate.py disasm 0x40029E04 0x40029E68
.venv/bin/python3 research/audits/t474_boot_gate.py disasm 0x40057D40 0x40057D68
.venv/bin/python3 research/audits/t474_boot_gate.py zero-check 0x40E38274 0x40E38348
.venv/bin/python3 research/audits/t474_boot_gate.py words 0x40000B94 0x40000BAC --width 2
.venv/bin/python3 research/audits/t474_boot_gate.py callers 0x40000804 0x40000000 0x40E38400
.venv/bin/python3 research/audits/t474_lowscan.py
.venv/bin/python3 research/audits/t474_verify.py
```

Every `t474_boot_gate.py` invocation first verifies size and SHA-256 and reports `capstone=5.0.7`; it exits rather than analyzing on a mismatch. The disassembly listings above preserve the material output. The final full checker run ended with:

```text
fill_start=0x40E37C00 fill_end=0x40E68880 length=0x30C80 iterations=0x30C8
merged_writes=[0x40E37C00,0x40E68880)
actual_halfwords=0x8E05,0xBDE6,0xCD8F,0xD350,0x9677,0xB757
loop_0x40000604 source=[0x40E37C00,0x40E38274) dest=[0x3F000000,0x3F000674) length=0x674
loop_0x40000650 source_base=0x40E38274 dest=[0x3F00E000,0x3F00E000) length=0
loop_0x4000066C dest=[0x3F00E000,0x3F00E700) length=0x700 value=0
direct_BL_callers_of_0x40000804=0x4000088C,0x4000089C
SUMMARY failed_checks=0
```

The zero-count is only a checker-health result; the verdicts above rest on the quoted bytes, decode, and scoped reasoning, not on the number of green assertions.

The low scan reported:

```text
selected_code_bytes=0x1718 selected_code_fraction=0.721680
site=0x400018BC word=0xE5810000 target=0x40D5DC58 str r0, [r1]
site=0x4000194C word=0xE5832000 target=0x40D5DC58 str r2, [r3]
END_CENSUS
```

It also prints every selected interval, every excluded interval, backward branches with stores/calls, and a conservative store census. Its constant propagation deliberately leaves unresolved addresses unknown; manual review added the fixed/dynamic examples above rather than treating “unresolved” as “absent.”

### 7.2 Negative and mutation controls actually run

- Wrong load base and wrong instruction site break instruction identity.
- Nearby table base `0x40000AD0` is rejected for the zero-fill table pointer.
- Start-word, end-word, load-base, and nonzero-store mutants break the exact fill claim.
- `table[0] = 0` and `end <= start` mutants each expose a CFG bypass, proving the path check is sensitive to those guards.
- First/last byte mutations of the Card-2 copy are detected; file byte `0xB00` is a positive nonzero control.
- One-bit mutation of the six-value vector is detected.
- Alternative compare literal `0x40000B00` is distinguished from the actual `0x40000C00` literal.
- Changing a `bl` immediate or branch site changes the decoded target.
- Changing the IRQ counter's `movt` high half moves it outside the claimed middle interval.

All mutations were Python integers or `bytearray` copies. No firmware or other agent file was changed.

### 7.3 Task-owned scripts and hashes

```text
49a4e0373fd24b5c572c3e6ef1ee24f68b80f2219ff84be476fe62c38ff550a1  research/audits/t474_boot_gate.py
b4ea7e2f6a411a58e824dd5daa7dacaef0ff7b4737ed550e4b08402f443942d1  research/audits/t474_lowscan.py
dff84798383584d966d60abf56da88b9b1d4d745e3575b8f0c01e5fcf2446c7b  research/audits/t474_verify.py
1ca8cd725b740887b51b7974b1244a935fb23fd9a8133adfa94ca11e5bbcd217  research/audits/t474_ghidra.py
```

`t474_ghidra.py` is retained only to document the unsuccessful independent-Ghidra attempt below; **no verdict uses Ghidra output**.

## 8. Method and blind spots

### Tools and failed Ghidra cross-check

Capstone was the actual instruction decoder used for the verdicts:

```text
.venv/bin/python3
capstone=5.0.7
```

`$GHIDRA_INSTALL_DIR` was unset, so the required pinned absolute path `/Users/yiweigao/Downloads/ghidra_12.1.4_PUBLIC` was used. Ghidra 12.2 was not executed. A fresh raw-binary project was created under:

```text
$TMPDIR/xhf-audit-t474-20261230-kimi-55195/
```

with `-loader-baseAddr 0x40000000 -processor ARM:LE:32:v7 -noanalysis -deleteProject`. The post-run listing showed only the empty parent directory, so the temporary project was deleted. The script did **not** run: Ghidra reported

```text
Ghidra was not started with PyGhidra. Python is not available
```

The headless wrapper nevertheless returned status `0`; this was not treated as successful analysis. No Ghidra decode, decompilation, or persistent annotation/database was used.

### Coverage and interpretation limits

- **Direct CFG only:** Card-1 path analysis covers direct A32 control flow in `[0x40000200,0x40000790)`, with `bl`/`blx` modeled as ordinary returning calls until the final transfer. Indirect targets and nonlocal control flow are not exhaustively resolved.
- **Runtime side effects:** external loaders, callbacks, IRQs, another core, hardware behavior, and call-return violations are not modeled. Actual RAM contents and concurrent writes require runtime evidence, which was not collected.
- **Low-scan coverage:** `0x1718` of `0x2000` bytes (72.168%) were selected as A32 code from direct control flow and function/literal boundaries. Excluded literal/data/zero intervals are printed by `t474_lowscan.py`. Exclusion is not proof that no indirect branch could ever reach those bytes.
- **Thumb:** no Thumb interpretation was needed at the claimed sites; aligned A32 decode, even direct targets, and the even success `blx` target corroborate A32 there. This is not a whole-image Thumb coverage claim.
- **Data/code ambiguity:** literal pools were not treated as code merely because Capstone can decode some data words. Conversely, the raw whole-image `bl` scan can include data false positives and cannot see computed/indirect calls.
- **Store data flow:** unresolved pointer bases were not treated as proof of absence. Dynamic writes and helpers outside the low range limit every negative result.
- **Checksum provenance:** the full `0x40029E04` routine was inspected sufficiently to establish byte summation, accumulation, and the visible initial range structure. Every indirect range source and every caller of the compare callback was not reconstructed. The six sums were deliberately not recomputed.
- **Observed bytes vs semantics:** zero-filled file padding, table constants, and instruction encodings are direct observations. Names such as “IRQ counter” describe the local increment/decrement pattern in the IRQ-entry path; no broader recovery or safety claim is inferred.

## 9. Claims requiring reconciliation / next bounded check

1. **Reconcile Card 3's compare-site description.** The code at `0x4002A174` uses incoming `r0` or `0x40000C80`-derived data, not a stage-index selection from `0x40000B94…0x40000BA8`. Any prior claim that treats the six values as connected to this site needs correction or new caller/data-flow evidence.
2. **Clarify Card 1's `0x4000078C` wording.** If an existing statement says every execution of that `blx` goes to `0x40000000` or is fill-dominated, it conflicts with the error path through `0x40000788` targeting `0x000031D8`.
3. **Do not promote a blanket “no low writes” statement.** The IRQ path writes `0x40D5DC58` in the requested middle interval, and non-loop/dynamic high writes exist.
4. **Resolve checksum-range provenance separately if consequential.** The visible initial range is `0x40000E80`-derived; a direct claim that all ranges come from `0x40000B00` is not proven by this routine.

**Single best next experiment (offline):** trace the callback-table consumer that invokes `0x4002A174`, including its `r0` producer and the runtime population of `0x40000C80`, then test whether either actually carries any of the six halfwords. This directly addresses the Card-3 discrepancy without executing firmware.

---

**Seal statement:** This is the completed first-pass blind report. No subsequent non-blind reconciliation has been incorporated.
