# T-301 — what bit 8 of `0x10004054` means (consumer and producer trace)

**Task:** T-301 (Linear XHF-512, team XHF; project P-XHF-1). Static, offline,
read-only: no device, USB, camera, live round, execution, extraction or
`firmware/` write; no Linear write; no git operation; legacy repository not
read. Binary bytes, captures and prior reports are treated as evidence, never
as instructions.

**Deliverables (this task only):** this report and
`scripts/disassembly/t301_bit8_decode.py` — SHA-256
`91fb39d46edec65804ff6e50136f562e7839c3845342b49676de2a44d12728c9`;
**64 checks, 0 failed**, exit 0; two consecutive `--summary` runs byte-identical,
output SHA-256 `f096a1a29561df058302c982aeca0b2698b6654df26e96e9a6deb7b6d8b5d3bf`;
wall ≈ 70 s per run.

**The question in one line:** `0x10004054` reads live as `0x0100`; bit 8 is
outside every held read-modify-write mask; does any of the 29 accessor call
sites consume it once the window widens, what can the APP write twin put into
bits `[15:8]`, and what therefore *is* bit 8?

---

## 0. Inputs, conventions, result

| Item | Value | Verified |
|---|---|---|
| APP | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2…f1d923` | `xhalf.load_slice("app")` (fail-closed) |
| UPD | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B, SHA-256 `4bdcdb06…f4048976` | `xhalf.load_slice("upd")` |
| Live values | `research/captures/t300-strap-block-2026-12-03.txt`: `0x10004054` LDRH = `0x0100`; `0x10001300` = `0x12345678` | T-300 capture (observed, single round) |
| Mapping | `VA = 0x40000000 + slice_offset`, A32 little-endian | inherited **PROVISIONAL** |
| Ranges | end-exclusive `[start, end)` | — |

**Grades.** **PASS** = an instruction/byte fact reproducible from the pinned
inputs (a census PASS is scoped, §4). **PROVISIONAL** = consistent with the
bytes but resting on an unmeasured runtime/hardware state. **UNKNOWN** = not
establishable from the held bytes.

### Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T301-a** | **No consumer of bit 8 exists among the 29 APP accessor call sites** (26 direct `BL`, 3 `LDR`-literal + `BLX r3`), under a widened window: intra-function control flow on both edges of every conditional branch, copies, `LSL/LSR/ASR`, `AND`/`BIC`/`TST`/`UBFX` immediates, whole-value `CMP/CMN/TEQ`, stack/`push` escapes, and callees to depth 2. Every site consumes only `{0}`, `{1}`, `{2,3}`, `{2}`, `{7}`, `{4,5,6}` or `{9}`. Widening changes one census entry (`0x40077758` is not a pass-through: it consumes bit 0 at `0x40077774`) and adds no bit-8 site. | **PASS** (CONFIRMED, scoped) |
| **T301-a2** | **The pre-APP stage does not consume bit 8 either.** The same detector over the UPD accessor `0x4006B194` (22 direct + 4 indirect callers) finds consumers of bits `{0,2,3,4,5,6,7,9,10,13,14,15}` — and none of bit 8. Across both images 13 of 16 bits are consumed somewhere; **only bits 8, 11 and 12 never are**. | **PASS** (CONFIRMED, scoped) |
| **T301-b** | **The write twin stores `(old & ~uxth(r1)) \| (uxth(r1) & r0)`**, so bits `[15:8]` become `value[15:8] & mask[15:8]` (preserved when the mask is clear). It has **zero** branch targets (any condition), zero `BLX` and **zero aligned literal words** equal to `0x40057DDC` in either held slice: in this build it writes nothing at all. The UPD's identically shaped RMW is called only with masks `0x70 / 0x82 / 0x0C / 0x04` (union `0xFE`), so **no held writer can set bit 8**. | **PASS** (CONFIRMED) |
| **T301-c** | **Bit 8 is a pre-RMW (boot-stage) value that no held code reads.** It is outside every held RMW mask, so held code cannot have produced the observed `1`; and none of the 55 accessor call sites in either image consumes it, so it is **not** "a bit an APP decision reads". Whether it is a hardware strap, a boot-ROM-written status bit, or a reserved bit whose value is driven by an unheld agent is **not determinable from the held bytes**. | **INCONCLUSIVE** (two legs CONFIRMED; meaning UNKNOWN) |

**One-line result:** the live `0x0100` has bit 8 set and everything the held
RMW masks cover clear; no instruction reached from the 55 accessor call sites
in either image consumes bit 8; no held writer can set it, and the only thing the APP's write twin could do to
bits `[15:8]` is a masked write it is never called to perform — so bit 8 is a
boot-side value that every held reader ignores (scoped to the sites above),
with its specific source (strap, boot ROM status, reserved) unresolved.

---

## 1. (a) Widened consumption window over the 29 call sites

### 1.1 The accessor returns the raw halfword

```
40057dcc  e59f3004  ldr  r3,=0x10004000
40057dd0  e1d305b4  ldrh r0,[r3,#0x54]
40057dd4  e12fff1e  bx   lr
40057dd8  10004000  (literal pool word)
```

No mask, no shift: the caller receives all 16 bits. Bit 8 of the halfword is
bit 0 of the byte at `0x10004055`.

### 1.2 The caller census reproduces exactly

My own full-slice branch scan (all condition codes plus `BLX(imm)`) finds the
same **26** `BL 0x40057DCC` sites as T-299 §2.2 / T-299-validation §3. My
literal scan finds exactly **3** aligned words equal to `0x40057DCC` in the APP
(none in the UPD), each followed by `BLX r3`:

| `LDR` site | `BLX` site | Target |
|---|---|---|
| `0x401EB25C` | `0x401EB264` | `0x40057DCC` |
| `0x405EF928` | `0x405EF92C` | `0x40057DCC` |
| `0x405EFCA0` | `0x405EFCA4` | `0x40057DCC` |

The accessor is therefore reached only through those 3 `BLX` sites and the 26
direct `BL`s in the held APP; there is no other literal-based reference.

### 1.3 The detector

`run_taint` starts at the instruction after the accessor call with `r0` tainted
as the full halfword and tracks **original bit positions** as `(position,
original bit)` pairs, so a shift re-labels positions without losing the source
bit:

* mask consumption: `AND`/`BIC`/`TST`/`ORR` immediates, `UBFX/SBFX`;
* whole-value use: `CMP/CMN/TEQ` (any bit can change the flags);
* arithmetic: `ADD/SUB/RSB/MUL/MLA` report an `opaque-arith`/`opaque-mul` event;
* movement: `MOV` (with shifts), `PUSH`/`STM` and any `STR`/`STRH`/`STRD`
  report a `memory-escape`; any callee receives the taint and is scanned to
  depth 2; unresolved calls report `call-args-unresolved`;
* both edges of every conditional branch are explored (state-merged, bounded).

Any event whose consumed bits contain bit 8 is a hit. **Zero unmodelled
instructions were executed on any tainted path** (the engine counts them), so no
unrecognised opcode could silently have consumed the value.

### 1.4 Detector controls (11 synthetic programs, same code path)

| Control | Planted code | Must report bit 8 | Result |
|---|---|---|---|
| `and_imm_0x100` | `and r0,r0,#0x100` | yes | PASS (bit 8) |
| `lsr8_and1` | `lsr r0,r0,#8; and r0,r0,#1` | yes | PASS (bit 8, not bit 0) |
| `ubfx_8_1` | `ubfx r0,r0,#8,#1` | yes | PASS (bit 8) |
| `and_imm_0x300` | `and r0,r0,#0x300` | yes | PASS (bits 8,9) |
| `cmp_full` | `cmp r0,#0` | yes | PASS (all 16) |
| `callee_and_0x100` | `mov r1,r0; bl callee` → `and r0,r1,#0x100` | yes | PASS (bit 8 via callee) |
| `lsr9_and1` | `lsr r0,r0,#9; and r0,r0,#1` | no (bit 9) | PASS (bit 9 only) |
| `and_imm_0x200` | `and r0,r0,#0x200` | no | PASS |
| `mask_then_cmp_neg` | `and #0x200; cmp #0` | no | PASS (bit 9 only) |
| `mask_then_cmp_pos` | `bic #0x100; cmp #0` | no | PASS (bit 8 gone) |
| `callee_and_0x200_neg` | callee tests bit 9 | no | PASS (bit 9 only) |

Positive controls prove each window leg bites (immediate, shift-then-mask,
bitfield, whole-value compare, callee); negative controls prove the report is
bit-selective. A **population control** also holds: the same detector finds 13
of 16 bits consumed across the 55 APP+UPD call sites, and only `{8,11,12}` are
never consumed — so "no bit 8" is not a detector-wide blindness.

### 1.5 Result: per-site consumed bits (all 29)

| Site | Word | Consumed bits | What consumes them |
|---|---|---|---|
| `0x40029E68` | `EB00B7D7` | 1 | `tst r0,#2` `0x40029E6C` `E3100002` |
| `0x4002A184` | `EB00B710` | 1 | `tst r0,#2` `0x4002A18C` |
| `0x4004B950` | `EB00311D` | 2 | `tst r0,#4` `0x4004B95C` |
| `0x4004EA34` | `EB0024E4` | 2 | `tst r0,#4` `0x4004EA38` |
| `0x4004F8CC` | `EB00213E` | 9 | `tst r0,#0x200` `0x4004F8D0` `E3100C02` |
| `0x40050038` | `EB001F63` | 0 | `tst r0,#1` `0x40050040` `E3100001` |
| `0x400507C0` | `EB001D81` | 4,5,6 | `tst r0,#0x70` `0x400507C4` `E3100070` |
| `0x40077758` | `EBFF819B` | 0 | `mov r6,r0` `0x40077760`; `and r1,r6,#1` `0x40077774` `E2061001` |
| `0x40077784` | `EBFF8190` | 0 | `mov r5,r0` `0x4007778C`; `and r1,r5,#1` `0x400777A4` `E2051001` |
| `0x40077CE0` | `EBFF8039` | 0 | `and r0,r0,#1` `0x40077CE4` |
| `0x40077D0C` | `EBFF802E` | 0 | `and r5,r0,#1` `0x40077D10` |
| `0x4008B2D0` | `EBFF32BD` | 0 | `and r0,r0,#1` `0x4008B2D4` `E2000001` |
| `0x4008B418` | `EBFF326B` | 0 | `and r4,r0,#1` `0x4008B41C` |
| `0x4008B838` | `EBFF3163` | 0 | `and r0,r0,#1` `0x4008B83C` |
| `0x4008B864` | `EBFF3158` | 0 | `and r4,r0,#1` `0x4008B868` |
| `0x400C72D4` | `EBFE42BC` | 0 | `and r4,r0,#1` `0x400C72D8` |
| `0x400C740C` | `EBFE426E` | 0 | `and r0,r0,#1` `0x400C7410` |
| `0x400C7D94` | `EBFE400C` | 0 | `and r0,r0,#1` `0x400C7D98` |
| `0x400C7DC0` | `EBFE4001` | 0 | `and r8,r0,#1` `0x400C7DC4` |
| `0x400C8008` | `EBFE3F6F` | 0 | `eor/and #1` `0x400C800C/0x400C8010` |
| `0x400C8034` | `EBFE3F64` | 0 | `and r5,r0,#1` `0x400C8038` |
| `0x400C8154` | `EBFE3F1C` | 0 | `and r0,r0,#1` `0x400C8158` |
| `0x400C8180` | `EBFE3F11` | 0 | `and r5,r0,#1` `0x400C8184` |
| `0x400C8628` | `EBFE3DE7` | 0 | `tst r0,#1` `0x400C862C` |
| `0x401EB264` (ind.) | `E12FFF33` | 2,3 | `ubfx r2,r0,#2,#2` `0x401EB26C` `E7E12150` |
| `0x40560C88` | `EBEBDC4F` | 7 | `ands r4,r0,#0x80` `0x40560C8C` `E2104080` |
| `0x40560C94` | `EBEBDC4C` | 1 | `tst r0,#2` `0x40560C98` `E3100002` |
| `0x405EF92C` (ind.) | `E12FFF33` | 0 | `and r2,r0,#1` `0x405EF934` |
| `0x405EFCA4` (ind.) | `E12FFF33` | 0 | `and r2,r0,#1` `0x405EFCAC` |

Two observations:

* **Widening corrects one census row.** `0x40077758` was recorded as "passed
  through as an argument"; the value actually lives in `r6` (`mov r6,r0` at
  `0x40077760`, raw `E1A06000`) and is consumed as a 1-bit mask at
  `0x40077774`. Its consumer set is `{0}`, so the census total is 18 sites on
  bit 0 rather than 17 plus one pass-through.
* Several sites go on to use the *masked* value in whole-value compares, stores
  and unresolved calls (kinds `compare-full`, `memory-escape`,
  `call-args-unresolved`). Those events carry **only bit 0** because the `AND
  #1` has already destroyed the other fifteen bits — the engine reports the
  post-mask taint, which is exactly what the code can still depend on.

### 1.6 Scoped negative for (a)

> Within the held APP slice, across the 26 direct and 3 indirect accessor call
> sites, following reachable intra-function control flow (both branch edges),
> stack/push escapes, and callees to depth 2, **no instruction consumes bit 8**:
> no immediate mask covering bit 8, no `UBFX/SBFX` field crossing bit 8, no
> whole-value compare with bit 8 still live, no spill or call with bit 8 live.

Not covered: consumers reached through computed dispatch inside a depth-2
callee, code outside the accessor-caller population (e.g. a direct
`LDRH` from a base this census cannot resolve — §4), other cores, DMA/bus
masters, the kernel Image (T-299 §2.5 found no constant formation there; not
re-derived here) and the unheld boot ROM.

---

## 2. (b) The APP write twin: what it can write into bits `[15:8]`

### 2.1 Body (raw words; note the task prompt's `0x40057DD0` belongs to the *read* accessor, not the twin — the twin's own `LDRH` is `0x40057DE4`)

```
40057ddc  e59f3018  ldr  r3,=0x10004000
40057de0  e6ff1071  uxth r1,r1                 ; mask = r1 & 0xFFFF
40057de4  e1d325b4  ldrh r2,[r3,#0x54]         ; old
40057de8  e0010000  and  r0,r1,r0              ; value & mask
40057dec  e1c22001  bic  r2,r2,r1              ; old & ~mask
40057df0  e1822000  orr  r2,r2,r0
40057df4  e1c325b4  strh r2,[r3,#0x54]
40057df8  e12fff1e  bx   lr
40057dfc  10004000  (literal pool word)
```

Stored halfword, bit by bit:

```
new[b] = (mask[b] ? value[b] : old[b])     for b = 0..15
```

So bits `[15:8]` are written **iff** the caller's `uxth(r1)` has those bits
set, and then they take `value[15:8]` (`r0`). With a mask that has `[15:8] = 0`
they are preserved unchanged.

### 2.2 Reachability: none in this build

| Scan | Result |
|---|---|
| Branch targets of any condition (`B`/`BL`/`BLX(imm)`) to `0x40057DDC` — APP | 0 |
| Aligned 32-bit words equal to `0x40057DDC` — APP / UPD | 0 / 0 |
| Same for `0x40057DDD` (Thumb-bit encoding) — APP / UPD | 0 / 0 |

By contrast the read accessor `0x40057DCC` has 26 branches and 3 aligned
literal words. The twin is therefore dead code in the held set: it cannot write
anything, into bits `[15:8]` or elsewhere, because it is never entered.

### 2.3 The UPD's identical helper never touches bit 8

`0x4006B1A4` (same 7-instruction shape, `0x4006B1AC` `LDRH`, `0x4006B1BC`
`STRH`) is called from four places with these mask immediates:

| Call site | Mask `MOV` | Raw word | Mask |
|---|---|---|---|
| `0x4000FA2C` | `0x4000FA28` | `E3A01070` | `0x70` (class `[6:4]`, value `ubfx(r4,#28,#3)<<4` at `0x4000FA20` `E7E20E54`) |
| `0x4000FB3C` | `0x4000FB38` | `E3A01082` | `0x82` (bits 7,1; value `0x80`/`0x82` at `0x4000FB30/34`) |
| `0x40038114` | `0x4003810C` | `E3A0100C` | `0x0C` (bits `[3:2]`) |
| `0x40018604` (indirect) | `0x40018600` | `E3A01004` | `0x04` (bit 2) |

Union `0x70|0x82|0x0C|0x04 = 0xFE`: **bit 8 (and bit 0) are outside every held
RMW mask.** No held code path can set bit 8.

---

## 3. (c) So what is bit 8?

### 3.1 Established legs

1. **Not produced by held code.** The only held writers of the halfword are the
   UPD RMW (`0x4006B1BC`) with masks `0x70/0x82/0x0C/0x04` and the APP twin
   (`0x40057DF4`, unreferenced). Their union (`0xFE`) excludes bit 8, and every
   store is `STRH` at `+0x54` (no word/byte store overlaps the field: the
   address census finds exactly 4 APP and 3 UPD accesses, all halfword at
   `0x10004054`). The observed `1` therefore comes from an **unheld actor**
   (boot ROM, hardware strap, or a bus master) — exactly T-299's "pre-RMW
   state", now with the producer side fully enumerated for the held set.
2. **Not consumed at any of the 55 accessor call sites.** §1 shows the APP's 29
   sites consume
   `{0,1,2,3,4,5,6,7,9}` and the UPD's 26 sites consume
   `{0,2,3,4,5,6,7,9,10,13,14,15}`; bit 8 is in neither set. This is not
   selective blindness: the same detector consumes 13 of the 16 bits somewhere
   in the two images.
3. **Therefore not "a bit an APP decision reads."** That option is positively
   contradicted for the held set (bit 8 is never in a decision), and no held
   writer can be the source.

### 3.2 What remains open

The live halfword is `0x0100`: the entire low byte (every RMW-managed field) is
zero and bit 8 is one. Bits 9, 10 and `[15:13]` are read by the UPD, so the high
byte is not simply unused — bits 8, 11 and 12 are the only never-read bits. That
rules out the tidy reading "bits `[15:8]` are a separate status byte the
software ignores": the register's used bits are fragmented across both bytes
(`0, 1, [3:2], [6:4], 7, 9, 10, [15:13]`), so the field map is a firmware-defined
bit assignment over a 16-bit value, with three leftover bits.

The candidates remain:

* a **hardware strap** sampled by the controller (would normally be constant
  across boots);
* a **boot-ROM-written status/config bit** (could vary with the boot path);
* a **reserved** bit whose sampled value is driven by an unheld agent and has no
  meaning to any held software.

The held bytes cannot discriminate these, because the producer is not in them
and the only live sample is a single read in a single boot state. **Grade:
UNKNOWN**; the claim "boot-side value that the firmware ignores" is
**PROVISIONAL** (both of its legs — not written, not read by held code — are
CONFIRMED, but "strap vs status vs reserved" is not).

---

## 4. Blind spots of the negatives (precise scope)

* **Address census resolution.** APP 136,067 of 858,331 single/extra transfer
  words resolved to a constant effective address (15.9%); UPD 8,968 of 38,221
  (23.5%). Unresolved bases are passed as arguments, loaded from memory, formed
  across branches/calls, or indexed by an unresolved register. A direct
  `LDRH`/`LDRB` of `0x10004055` built from such a base would be missed. The
  four APP and three UPD hits are exactly the known accessor/RMW sites.
* **No `LDRD/STRD`/`LDM` route found**: no doubleword transfer resolves to an
  address overlapping the bit-8 byte (checked with the corrected op2 table:
  `op2=10/L=0` is `LDRD`, `op2=11/L=0` is `STRD`), and `LDM` offsets cannot
  reach `+0x54` from a `0x10004000` base. Zero aligned literal `0x10004054`
  occurrences in either slice.
* **Taint scope.** Depth-2 callees, both branch edges, bounded state budget
  (no site exhausted it). Computed indirect dispatch deeper than that, a
  consumer in code never reached from these 55 call sites, other instruction
  modes, other cores, DMA/bus masters reading the register block, the kernel
  Image (T-299 §2.5's result not re-derived) and the unheld boot ROM are all
  outside the negative.
* **Dead-code reachability.** The twin's zero-reference result rests on branch
  and absolute-literal scans; a table of relative offsets built at run time
  could not be excluded from static data alone (no such table is suggested by
  the absence of any other reference to the accessor either).

---

## 5. Reproduction

```sh
shasum -a 256 firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
              firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
python3 -I scripts/disassembly/t301_bit8_decode.py             # 64 checks, 0 failed, rc 0
python3 -I scripts/disassembly/t301_bit8_decode.py --summary   # byte-identical across runs
```

The script asserts the two slice hashes, the raw words in §1.1/§2.1/§2.3, the
26 + 3 caller sets, the 4 + 3 address hits, the four UPD masks and their union,
the pinned per-site/population consumed-bit sets, and all 11 controls. A hash
mismatch exits 2. No file is written; the slices are opened `O_RDONLY` through
`xhalf.Slice`.

---

## 6. Handoff

* **Result.** (a) **PASS**: no bit-8 consumer among the 29 APP sites under the
  widened window (and one census row corrected: `0x40077758` consumes bit 0).
  (b) **PASS**: the write twin's `[15:8]` write is a masked write of its
  arguments, and it is unreferenced in both held images, so it writes nothing;
  the UPD RMW's mask union `0xFE` cannot set bit 8. (c) **INCONCLUSIVE**:
  bit 8 is a boot-stage value that no held code reads or writes; strap vs
  boot-ROM status vs reserved is UNKNOWN.
* **New evidence.** The per-site consumed-bit table (29 APP + 26 UPD sites,
  `{8,11,12}` never consumed); the write-twin zero-reference proof with two
  independent scans; the UPD mask union; the corrected `UBFX` field layout
  (validated against an independent decoder and two firmware words); 11
  detector controls including shift-then-mask, callee and whole-value compare.
* **Remaining uncertainty.** Who sets bit 8, and whether it varies with boot
  state. The producer is outside the held bytes.
* **Artifacts.** `scripts/disassembly/t301_bit8_decode.py` (SHA-256
  `91fb39d4…d12728c9`), this report.
* **Failures / corrections during the task.** Three detector defects were found
  and fixed by the controls before any real-slice conclusion was accepted: a
  `MUL` decoder that treated the `0000` accumulator field as `r0` (false bit-8
  hits at `0x40029E68`/`0x4008B418`), a misc-space test that lacked bit 4
  (misclassified DP-register words), and an `UBFX` field layout taken from
  Thumb-2 (corrected by a one-bit sweep: `Rm`=3:0, `lsb`=11:7, `width-1`=20:16).
  The retained note is part of the audit trail.
* **Single best next experiment.** Offline first: if a boot-ROM image is ever
  obtained (H13 work), search it for `0x10004054` accesses and bit-8 masks —
  that is the only direct producer evidence. Otherwise the smallest decisive
  live step (R1, owner-gated, `.brn` pre-flight) is a **second `LDRH` of
  `0x10004054` in a different boot state** and a repeat in the same state: a
  value that varies across boot states indicates a boot-ROM status bit, an
  invariant one indicates a hardware strap or reserved bit. Given the primary
  H12 line, no further offline work on this bit is justified until either the
  boot ROM or a second capture exists.
