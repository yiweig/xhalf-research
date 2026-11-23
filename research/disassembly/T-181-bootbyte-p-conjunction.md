# T-181 — the split byte's writer and the boot-gate formula's conjunct inputs

**Task:** T-181 (Linear `XHF-330`). **Investigator:** disassembly-analyst. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`); offline, read-only
static analysis. No device, no emulation, no network, no writes under `firmware/`. **The UPD slice
was not opened.** Region is disjoint from T-178 (secondary-core entry word); no `T-178-*` /
`t178_*` file was read or touched. Nothing here is promoted; the lead owns canonical grades.

**Question (one, falsifiable).** Is the mount/full split byte `[0x40E4AE5D]` — the byte
`devInitPrimary` branches on — *structurally* coupled to `P = byte[0x1000517A] & 1`, such that
`byte == 0` implies `P == 0`? The persistence-bridged route (F67) needs the next power-on to be
**byte == 0** (the consumer arm: full init + `ProcessPowerOnEvent` deriving `+0x101D`, gate 2)
while **gate 1** needs `P == 1`. Split into (a) the writer/input set of the split byte, (b) the
classified input set of the formula function `0x4001D0DC`, (c) the conjunct states that give
`byte == 0` with `P == 1`, (d) the verdict fork.

---

## 0. Outcome

**PASS-conjunction-reachable.** The split byte is **not** structurally tied to `P`. Its only
writer in the image is the gate evaluator itself, and that writer stores a **constant 1 on the
success path only** (it never stores 0). Therefore

> `byte == 1` **⇒** the formula returned 1 **⇒** `P == 1`,
> but **`byte == 0` does not imply `P == 0`**: 53 of the 64 `(B15,B24,C,D,E)` combinations
> evaluate to 0 with `P == 1`.

Three results carry the verdict:

1. **(a) The writer is the formula, not a consumer of the boot byte.** `0x4001D190` is
   `strb r0,[r3,#0xD]` with `r3 = 0x40E4AE50` and `r0 = 1` set by the immediately preceding
   `mov r0,#1`. It reads **no memory**; it is *not* `0x40E38074` (the `sysAppInit` boot byte,
   written later at `0x400039BC` from `bit0` of the same call's return) and not an independent
   source. The split byte and the boot byte are two *uses* of one evaluation, with no data-flow
   edge between them. Grade: **DIRECT**.
2. **(b) The input set is a five-term conjunction with a software-mutable middle.** `P` is a
   read-only USB-window status bit (15 literal-base reads, 0 stores). `B15` is mask bit 15 =
   `bit0(byte[0x10001304]) | bit5(byte[0x10000021])` — one never-written device byte plus one
   **read-clear latched status** bit; `B24` is bit 6 of `u32[0x10401D18]` (1 read, 0 stores).
   `C`, `D`, `E` come from the packed word `0x40E4AE64`, which is **persisted** to a
   hardware-backed 6-byte record and has **25 resolved static store sites** — including the
   `clbt` handler family and `0x404073D4`, both of which re-persist the word. So `C/D/E` are
   **software-mutable, not a factory constant**; at least one writer family is reachable from
   the shell. Grade: **DIRECT** for the extractions; the record's RTC identity carries T-157's
   sealed evidence (see §6).
3. **(c) The route is not dead, and the residual is small.** In the *default* word
   (`C=D=E=0`) the formula collapses to `byte == P` when `B15 == 0` and `B24 == 0`, and to
   **`byte == 0` regardless of `P`** when `B24 == 1` or `B15 == 1`. After the P-gated
   normalisation in `App_PreBootProc` (`C := 3`, `E := 0`, persisted — §3.5) the residual is
   exactly two single-bit conditions: **(B24 = 1 and D = 1)** or **(B24 = 0 and B15 = 1)**.
   Neither involves `P`. The "how many runtime bits" answer to T-179 §8 is therefore **two to
   three bits (B15, B24, and the persistent RTC bit D), not five.**

| Fork | Grade |
|---|---|
| **PASS-conjunction-reachable** | **This is the result** — 53/64 formula-false states with `P == 1`; no structural `byte==0 ⇒ P==0` |
| PASS-mutually-exclusive | Not the result — refuted by the writer's position and value (§2), not merely by a runtime sample |
| INCONCLUSIVE | Not applicable — no missing fact is needed for the code-level input-set analysis. What remains unknown is a *runtime value* (B15/B24/D), not a code link |

Two honest limits up front:

* **This is a code-level input-set analysis, not a runtime claim.** Which of the 64 states a
  given camera is in is a hardware/persistent-data fact (B15, B24, `D`, and the record bytes).
  Nothing here says any retail device reaches any state.
* **The byte is a set-only cell in a RAM region outside the loaded image.** `0x40E4AE5D` is at
  `0x12A5D` past the slice end (`0x40E38400`), and no in-slice store ever writes 0 to it.
  `byte == 0` on a given boot therefore also requires that the cell was 0 before the read
  (BSS-zero at a cold boot; not verified in this slice — §6 N4).

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Provenance | `[0x8FE3D20, 0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`; 14,910,464 B (`0xE38400`) |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-hashed before analysis and on every script run (`xhalf.load_slice`, fail-closed) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed0…32a5`; 38.5 % coverage. Used only for orientation; **no claim depends on it** |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice pin, `branch_target`, `_ldr_literal_fields`); Capstone **5.0.7** for disassembly display only, with every asserted word re-derived from raw masks by the task script; independent local A32 decoders (B/BL/BLX, LDR-literal, single transfer incl. byte/halfword, DP-immediate/register, MOV-reg, UXTB, UBFX, BFC) |
| Command | `python3 scripts/disassembly/t181_bootbyte_p_conjunction.py` (**54 checks, 0 FAIL, exit 0**); `--tables` prints the split-byte census and the 64-row P==1 table; `--json` for machine-readable output. Two consecutive runs are byte-identical |
| Census | one linear pass over 3,727,616 aligned words with same-block constant propagation; 369 watched-set hits; scope and blind spots in §6 |

Address convention: `va = 0x40000000 + file_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the physical
load address is UNKNOWN). Slice offset `= va − 0x40000000`; container offset
`= 0x8FE3D20 + slice offset`. Every range is **end-exclusive**.

**Validated/sealed context cited:** T-157 @ `5b6a9e8` (gate evaluator, formula 128/128, writers,
RTC hop); T-164 @ `8c6f4d4` (independent 64/64 formula reproduction; sole writer of
`[0x40E4AE5D]` = `0x4001D190`; P census); T-160 @ `1d934af` (P = USB attach bit; getter);
T-173 @ `2248477` / T-175 @ `0553496` (COLDDATA trigger, gate 2, gate 1 = `[[0x40D6D014]].bit0`);
T-179 @ `63c41f4` (the named follow-up; mount-arm writer / byte==0 consumer split).

### Claim index

| ID | Claim | Status |
|---|---|---|
| T181-C0a–d | Provenance; decoder controls; independent-vs-shared branch decoder on 126 words; one-pass census | PASS |
| T181-C1a–k | The split-byte writer: word, base, constant value, fall-through-only, sole writer (byte **and** overlapping word/halfword stores), set-only, outside image, readers, arm test | PASS |
| T181-C2a–d | Formula conjunct extraction: `r5`, P base, B24/C/D/E, B15, two P reads | PASS |
| T181-C3a–d | Mask builder and the two hardware bits (B15, B24); single mask writer | PASS |
| T181-C4a–f | Packer, record offset split (`+0x10` / `+0x3A`), persist idiom to the read/write mailbox pair | PASS |
| T181-C5a–f | Input census: P, B15, B24, packed-word writers, the gate's own reads, the packer's pointer argument | PASS |
| T181-C6a–e | P-gated normalisation (`C:=3`, `E:=0`, persisted), gate-1 setter/stub, and the runtime guard | PASS |
| T181-C7a–e | Decision spine == sealed formula 64/64; transient two-read safety; the 53/64 false set; first-failure partition; post-normalisation residual | PASS |
| T181-C8a–g | Boot-byte sibling, single caller of the evaluator/builder, ordering words | PASS |
| T181-C9a–b | Census scope/determinism | PASS |

---

## 2. (a) The split byte's writer and its inputs

### 2.1 The store

The gate evaluator `[0x4001D0DC, 0x4001D1B4)` ends:

```
0x4001D17C  E59F3030  ldr  r3,=0x40E4AE50     ; pool 0x4001D1B4
0x4001D180  E5D32015  ldrb r2,[r3,#0x15]      ; E source byte
0x4001D184  E3120060  tst  r2,#0x60           ; E
0x4001D188  1A000007  bne  0x4001D1AC         ; E != 0 -> r0 = 0, return
0x4001D18C  E3A00001  mov  r0,#1
0x4001D190  E5C3000D  strb r0,[r3,#0xD]       ; <-- [0x40E4AE5D] = 1
0x4001D194  E5C30018  strb r0,[r3,#0x18]      ; [0x40E4AE68] = 1
0x4001D198  E3A02201  mov  r2,#0x10000000
0x4001D19C  E5D223A3  ldrb r2,[r2,#0x3a3]
0x4001D1A0  E7E02052  ubfx r2,r2,#0,#1
0x4001D1A4  E5C32021  strb r2,[r3,#0x21]      ; [0x40E4AE71] = bit0(0x100003A3)
0x4001D1A8  EA000000  b    0x4001D1B0
0x4001D1AC  E3A00000  mov  r0,#0
0x4001D1B0  E8BD807C  pop  {r2,r3,r4,r5,r6,pc}
```

What `0x4001D190` reads: **nothing.** `r0` is overwritten by `mov r0,#1` one word earlier; the
stored value is a literal constant. The store is reachable only by fall-through from that `mov`
(no branch in the function targets `0x4001D18C` or `0x4001D190`; T181-C1d), and it executes only
when the E term has just passed (`tst r2,#0x60 / bne 0x4001D1AC`; T181-C1e). So:

> `[0x40E4AE5D] := 1` **iff** the evaluator is on its success path. On every other path the store
> is skipped and the cell keeps its previous value.

### 2.2 It is not fed by the boot byte, and not an independent source

`0x4001D190` is inside the function that `0x400039AC` calls. The boot byte is written from the
*same call's* return value, in the same function that later queues `sysAppInit`:

```
0x400039A8  EB0067BB  bl   0x4001D89C      ; build mask
0x400039AC  EB0065CA  bl   0x4001D0DC      ; evaluate -> r0
0x400039B0  E59F319C  ldr  r3,=0x40E38074
0x400039B4  E2000001  and  r0,r0,#1
0x400039B8  E3500000  cmp  r0,#0
0x400039BC  E5C30000  strb r0,[r3]         ; boot byte
...
0x40003B40  E59F0038  ldr  r0,=0x40003498  ; sysAppInit
0x40003B48  EA...     b    0x4001F8CC      ; queue it
```

There is **no** read of `0x40E38074` anywhere on the split-byte path, and no read of the split
byte in the boot function. The two bytes are siblings off one evaluation: the split byte is the
*constant 1* materialised inside the function, the boot byte is `bit0(return)` written afterwards
by the caller. T-157's "sole writer `0x400039BC`" and T-164's "sole writer `0x4001D190` (the
gate's positive path)" are both correct and describe the same evaluation, not a chain.

| Link | Claim | Evidence | Grade |
|---|---|---|---|
| La | `0x40E4AE5D` ← `strb` at `0x4001D190` | exact word `E5C3000D`; base `r3` from pool `0x4001D1B4 = 0x40E4AE50` | **DIRECT** |
| Lb | stored value = constant 1 | `0x4001D18C E3A00001 mov r0,#1`; no memory read between it and the store | **DIRECT** |
| Lc | store only on the success path | `E`-test `bne` at `0x4001D188`; no branch target at `0x4001D18C/90`; function has exactly one caller (`0x400039AC`) | **DIRECT** |
| Ld | no other/overlapping writer | whole-slice census: one byte store covering `0x40E4AE5D`, and no word/halfword store overlaps it | **DIRECT** (scoped, §6) |
| Le | no clear-to-zero path | the one covering store is the constant-1 store; no in-slice 0-store | **DIRECT** (scoped) |
| Lf | cell is outside the image | `0x40E4AE5D > 0x40E38400` (slice end) | **DIRECT** |
| Lg | boot byte is a sibling, not a source | `0x400039B0/BC`; no cross-read | **DIRECT** |
| Lh | evaluator runs once per pass of the boot route | one direct caller `0x400039AC`; one direct caller of the mask builder `0x400039A8` | **DIRECT** |

**Readers of the split byte** (whole-slice census, 13 sites): `0x4001C96C` (inside the disk-
enumeration helper `0x4001C918`, on the byte != 0 arm only), `0x4001CD9C` (the `devInitPrimary`
arm test), `0x40125144`, `0x4015992C/9A18/9AEC/9BCC/9CA8/9F88/ACBC/AD90/AE64` (the config/AMPFS
region), `0x404076E4`. All are reads; none writes.

**The arm test** (unchanged from T-160/T-173, re-verified):

```
0x4001CD9C  E5D5300D  ldrb r3,[r5,#0xD]   ; r5 = 0x40E4AE50 (pool 0x4001CEC8)
0x4001CDA0  E1530004  cmp  r3,r4          ; r4 = 0
0x4001CDA4  0A000014  beq  0x4001CDFC     ; byte == 0 -> full path
```

### 2.3 Ordering: the write precedes the read on the same boot

The write is at `0x400039BC` in the boot function `0x400037E8`; `sysAppInit` is queued at
`0x40003B48` from that same function; `devInitPrimary` is called from `sysAppInit`'s common
pre-block at `0x400035E8` (T-173, T-179), and its arm test is at `0x4001CD9C`. So within a boot,
`byte` is *computed first, read later*. This is what makes the formula the splitting variable at
all, and it is why a stale-1 cell could survive a formula-false boot (§6 N4).

---

## 3. (b) The formula function's input set, each classified

### 3.1 The decision spine (words, in execution order)

| Site | Word | Instruction | Role |
|---|---|---|---|
| `0x4001D0E0` | `E59F50CC` | `ldr r5,[pc,#0xCC]` (pool `0x4001D1B4`) | `r5 = 0x40E4AE50` |
| `0x4001D0F0` | `E2850014` | `add r0,r5,#0x14` | packer argument `0x40E4AE64` |
| `0x4001D0F4` | `E5C54018` | `strb r4,[r5,#0x18]` (`r4=0`) | **clears** `+0x18` at entry |
| `0x4001D0F8` | `EB0092E9` | `bl 0x40041CA4` | repack `C/D/E` from the record |
| `0x4001D104` | `EB0001DD` | `bl 0x4001D880` | snapshot the mask into `[sp+4]` |
| `0x4001D10C` | `E2132401` | `ands r2,r3,#0x1000000` | **B24** |
| `0x4001D114` | `E5D51014` | `ldrb r1,[r5,#0x14]` | **C** byte |
| `0x4001D118` | `E2011003` | `and r1,r1,#3` | **C** |
| `0x4001D124` | `9A000020` | `bls 0x4001D1AC` | `C ∈ {1,2}` → 0 |
| `0x4001D128` | `E5D51015` | `ldrb r1,[r5,#0x15]` | **D/E** byte |
| `0x4001D12C` | `E2011008` | `and r1,r1,#8` | **D** |
| `0x4001D138` | `1A00001B` | `bne 0x4001D1AC` | `D != 0` → 0 |
| `0x4001D13C` | `E59F1074` | `ldr r1,[pc,#0x74]` (pool `0x4001D1B8`) | `r1 = 0x10005000` |
| `0x4001D140` | `E5D1017A` | `ldrb r0,[r1,#0x17A]` | **P** (read #1) |
| `0x4001D144` | `E3100001` | `tst r0,#1` | P |
| `0x4001D14C` | `E3130902` | `tst r3,#0x8000` | **B15** |
| `0x4001D154` | `E5D1017A` | `ldrb r0,[r1,#0x17A]` | **P** (read #2) |
| `0x4001D158` | `E2100001` | `ands r0,r0,#1` | P |
| `0x4001D160` | `E3520000` | `cmp r2,#0` | B24 |
| `0x4001D16C` | `E5D33014` | `ldrb r3,[r3,#0x14]` | C |
| `0x4001D174` | `E3530003` | `cmp r3,#3` | `C == 3` |
| `0x4001D180` | `E5D32015` | `ldrb r2,[r3,#0x15]` | E |
| `0x4001D184` | `E3120060` | `tst r2,#0x60` | **E** |
| `0x4001D1AC` | `E3A00000` | `mov r0,#0` | false exit |

The sealed formula (T-157 C3, independently reproduced 64/64 by T-164):

```
result = P && !E && (!B15 || (B24 && C==3)) && (!B24 || ((C!=1) && (C!=2) && !D))
```

The task script models exactly this spine (including the two separate P reads) and reproduces the
formula on **64/64** stable-P combinations (T181-C7a). It does not re-run a full interpreter and
does not re-derive T157-C3; it checks the extraction sites and the decision order this report
relies on.

**A precision note on the two P reads.** The first read (`0x4001D140`) is tested; if it is 0 the
code jumps to `0x4001D154` and re-reads. On the `B15==1` branch, a *first-read 1* also lands on
the second read. The script enumerates all `(P₁,P₂)` interleavings: a transient never produces 1
where stable `P==1` would not, and `P==0` at both reads always returns 0 (T181-C7b). The formula
is therefore safe to reason about as a single `P` when the bit is stable across the window.

### 3.2 `B15` and `B24` — two hardware bits with no software-settable value

The mask builder `[0x4001D89C, 0x4001D8E8)`:

```
0x4001D8A0  bl 0x400470C0        ; byte[0x100003A3]          -> mask bits 0..7
0x4001D8A8  bl 0x40047160        ; read-clear latch          -> mask bits 5..17
0x4001D8AC  ldr r3,=0x10001000   ; pool 0x4001D8E8
0x4001D8B0  ldrb r3,[r3,#0x304]  ; byte[0x10001304]
0x4001D8B4  orr r4,r4,r3,lsl#15  ; mask bits 15..22 = that byte
0x4001D8B8  orr r4,r4,r0,lsl#5   ; latch<<5  -> bits 5..17 (overlaps 15..17!)
0x4001D8BC  bl 0x400471C4        ; ubfx(u32[0x10401D18],6,1)
0x4001D8C4  orr r4,r4,r0,lsl#24  ; => B24 = bit 6 of that word
0x4001D8CC  str r4,[r3]          ; *0x40E4AEAC = mask (sole writer)
```

* **`B15` has two OR'd sources, not one.** The `0x10001304` byte shifted by 15 puts its
  **bit 0** at mask bit 15; the latch term is `(b20 | b21<<5) << 5`, whose **bit 10** is
  `b21 bit 5`, which also lands at mask bit 15. So

  > **B15 = bit0(byte[0x10001304]) | bit5(byte[0x10000021])**

  (a 2048-case check: all 256 `b21` values × `b20 ∈ {0,0xFF}` × four `b304` values;
  T181-C3c). `b20` occupies mask bits 5..12 and cannot reach bit 15. This corrects the
  "bits 5–14" wording of T-157/T-164's mask table (the latch actually spans bits 5..17); their
  *formula* is unaffected — B15 is still "mask bit 15" — but its source list gains a second bit.
* `0x10001304`: the whole slice contains **one** access (this read) and **zero** stores
  (T181-C5b). The `0x10001000` block is initialised by the boot function itself (`0x40003844`
  loads the base, then clears `+4,+0x14,+0x1C,+0x24,+0x25,+0x818`); neighbour getters read
  `+0x306`/`+0x304`. The byte's *meaning* is **UNKNOWN**.
* `0x10000020/0x10000021` are a **read-clear latched status pair**: the getter reads both and
  then writes `0xFF` to both (`0x40047170/78`); the slice has 13 accesses to each byte (several
  other readers/writers in the USB and power modules). So B15's second source is a *volatile,
  event-like* status bit, not a strap.
* `B24` = `bit6(u32[0x10401D18])`, base `0x10401000` (the DDR/memory-controller block T-157
  notes, used by the DDR init at `0x4000219C`). **One** read (`0x400471C8`), **zero** stores
  (T181-C5c). Nothing else in the mask reaches bit 24 (latch ≤ bit 17, `0x3A3` ≤ bit 7,
  `0x10001304` ≤ bit 22), so B24 is exclusively the DDR bit.
* The mask's bits 0–14 come from `byte[0x100003A3]` and the latch; none of them is a formula
  input. Recorded for completeness only.

### 3.3 `P` — read-only USB-window status

`P` is `byte[0x10005000+0x17A] & 1`. The census finds **15** literal-base read sites and **zero**
stores in the slice (T181-C5a); T-160/T-164 count 16, the extra being `0x40056C54`
(`E5D1217A`, base in a parameter) — a stated census blind spot, not a contradiction. T-160 names
the bit as the USB attach status (plug-in detect); both gate-1 and the formula read it through
`ldrb; and #1` and never write it. Class: **volatile external status, influenced by physical
cable/charger presence, not by host software in this slice.**

### 3.4 `C`, `D`, `E` — the packed word and its persistence

`0x4001D0F8` calls `0x40041CA4(&0x40E4AE64)`, which reads a 6-byte record (via `0x4006B4D4`,
T-157's read hop) and, **only if the header checksum matches**, packs:

```
b0 | b1<<8 | b2<<16 | b3<<24   ->  *0x40E4AE64      (0x40041CF8)
checksum = (b0+b1+b2+b3) & 0xFF compared with buffer byte 5 (0x40041CDC/0x40041CE4)
```

Therefore `C = word bits 1:0`, `D = word bit 11`, `E = word bits 14:13` — i.e. `RTC[0x10]&3`,
`RTC[0x11]&8`, `RTC[0x11]&0x60` (T-157 §6; the `+0x10` / `+0x3A` split is re-derived here at
`0x400285B8/0x400285E8`). A checksum failure keeps the previous RAM word.

**Persistence is real and bidirectional in this slice.** The same 6-byte record has a write path
that this task re-derived end-to-end at the instruction level:

```
0x40041BE8(word)                 pack 6 bytes + checksum
  -> 0x4004148C(buf,0,6)
      -> 0x40028608 (offset router: first chunk = RTC+0x10, remainder = RTC+0x3A)
          -> 0x400283A4 (per-byte: read 0x40057524, or #8, write 0x40057484)
```

`0x40057524`/`0x40057484` are exactly the read/write mailbox pair T-157 identifies as the RTC
register interface (`hal_rtc_init.c` strings). The *mailbox identity* carries T-157's sealed
evidence; the call graph to those two addresses is re-derived here (T181-C4e/f).

**The word is not a factory constant.** The census resolves **25** static store sites into
`0x40E4AE64` (T181-C5d), of which the load-bearing examples are:

* `0x40523EF4` / `0x40523F34` (inside the `clbt` handler family, row 124 — T-179 §2.2) — three of
  its four cases set `E` to `0x20` / `0x40` / `0x60` (the fourth sets bit 9 and leaves `E`), then
  every case `bic #3` (C := 0) and `bfc #11,#1` (D := 0) and persists via `0x40041BE8`
  (`0x40523F38`). **Software-writable from the shell.**
* `0x404073D4` — `bfi` writes `C` (bits 0–1) and `D` (bit 11) from one parameter register, then
  persists (`0x404073D8`).
* `0x400DF828` — the P-gated normalisation below.
* `0x4001CCB0/0x4001CCCC` — `devInitPrimary`'s own repair path (clears `C`, `D`, sets bit 8,
  persists) when the header checksum fails or a condition bit is set.
* `0x40041CF8` / `0x40041C94` — the two packers (function-parameter base).

So `C/D/E` are **runtime-variable, persistent, and software-mutable**; at least one writer family
is host/operator-reachable through the shell command registry (T-179). Which exact command token
selects which value is out of scope and not claimed.

### 3.5 The P-gated normalisation in `App_PreBootProc` (new evidence)

`App_PreBootProc` `0x400DF618` runs on a dedicated **`"PowerOnCtrlThread"`** (string
`0x40AF745B`, entry `0x400DFBF8`, created at `0x400DFCD8`) in up to three stages. Its stage-1
path samples `P` and, when the cable is present, rewrites the persistent record:

```
0x400DF740  ldr r5,=0x40D6D014
0x400DF744  ldr r3,[r5] ; r6 = [r3,#4]        ; 0x400DF748
0x400DF74C  cmp r6,#0
0x400DF750  beq 0x400DF850                    ; guard: r6 == 0 -> skip the P block
0x400DF7FC  mov r0,#1
0x400DF800  bl  0x40125138
0x400DF804  bl  0x40123D44                    ; P getter (ldrb[+0x17A]; and #1)
0x400DF808  cmp r0,#0
0x400DF80C  beq 0x400DF848                    ; P == 0 -> skip
0x400DF810  ldr r4,=0x40E4AE64
0x400DF814  mov r0,r4
0x400DF818  bl  0x40041C44                    ; read+validate+pack the record
0x400DF81C  ldr r0,[r4]
0x400DF820  orr r0,r0,#3                      ; C := 3
0x400DF824  bfc r0,#0xD,#2                    ; E := 0   (bits 13,14)
0x400DF828  str r0,[r4]
0x400DF82C  bl  0x40041BE8                    ; persist the 6-byte record
```

`D` (bit 11) is untouched. So **when the guard is open and `P == 1`, the next record read yields
`C = 3`, `E = 0`** — irrespective of what C/E were before. This is a *code-level* coupling
between `P` and two of the formula's conjuncts, in the direction that *helps* the success path of
the formula (C=3 is the value the B15 term needs; E=0 is required), which is precisely why the
formula reduces to `D`/`B15` in §4. The guard `[[0x40D6D014]+4] != 0` is a runtime mode word
(written 6/7 at `0x400DF73C` under another condition), so the normalisation is *conditional*, not
guaranteed (T181-C6a/C6e).

**Gate 1 is `P`'s shadow, re-derived:** `0x400DF530` calls the same P getter `0x40123D44`; if
non-zero it does `[[0x40D6D014]].byte0 |= 1` (`0x400DF55C/60`); the companion "clear" path calls
`0x40123C0C`, which is `mov r0,#0; bx lr` in this build. Gate 1's consumer is
`0x405181A4..B0` (`ldr r3,=0x40D6D014; ldr r3,[r3]; ldrb r3,[r3]; tst #1`). So gate 1 = *the
logical OR of `P` samples taken by the pre-boot thread* — one bit, sampled at a different time
than the formula's sample.

### 3.6 Classification table

| Input | Extraction site(s) | Runtime-variable? | Persistent? | Host/software-influenced? | Evidence grade |
|---|---|---|---|---|---|
| **P** | `0x4001D140`, `0x4001D154` (`ldrb [0x10005000+0x17A]; tst/ands #1`) | yes (MMIO status) | no | not by host software in this slice; **physical cable/charger presence** | **DIRECT** (semantics named by T-160) |
| **B15** | `0x4001D8B0/B4` → mask bit 15 = `bit0(0x10001304) \| bit5(0x10000021)` | yes (MMIO + read-clear latch) | no | no software-settable value; second source is a **latched event/status** | **DIRECT** (addresses); semantics **UNKNOWN** |
| **B24** | `0x400471C8/CC` → mask bit 24 | yes (MMIO) | no | no writer in slice; DDR-block status/config, meaning UNKNOWN | **DIRECT** (addresses); semantics **UNKNOWN** |
| **C** | `0x4001D114/118` (bits 1:0 of `0x40E4AE64`) | yes | **yes** (RTC-backed header) | **yes** — 25 store sites incl. `clbt` + persist; also P-gated to 3 | **DIRECT** extraction; persistence via T-157's mailbox identity |
| **D** | `0x4001D128/12C` (bit 11) | yes | **yes** | **yes** (`0x404073D4` writes C and D from a parameter + persist) | **DIRECT** |
| **E** | `0x4001D180/184` (bits 14:13) | yes | **yes** | **yes** (`clbt` sets E = 0x20/0x40/0x60 in three cases and persists; P-gated to 0) | **DIRECT** |
| (mask bits 0–14) | `0x4001D8A0/A8/B8` | yes | no | — | not used by the formula |

---

## 4. (c) The conjunct states that give `byte == 0` with `P == 1`

`--tables` prints the full 64-row table. Partitioned by the **first failing test in code order**
(T181-C7d):

| Bucket | Condition | Count (of 64 with `P=1`) |
|---|---|---|
| `F1` | `B24 ∧ C ∈ {1,2}` (fails at `0x4001D124`) | 16 |
| `F2` | `B24 ∧ D` (fails at `0x4001D138`) | 8 |
| `F3` | `B15 ∧ ¬(B24 ∧ C=3)` (fails at `0x4001D160`/`0x4001D178`) | 18 |
| `F4` | `E ≠ 0` (fails at `0x4001D188`) | 11 |
| TRUE | formula == 1 → `byte := 1` | 11 |
| **Total false with P=1** | | **53** |

*(The 11 TRUE states are exactly: `E=0` and [`B24=0`] or [`B24=1`, `D=0`, and (`C=3` or
(`C=0` and `B15=0`))].)*

**These counts are a truth table, not a probability.** The states are not equiprobable, and the
reachability classification is what matters:

| Bucket | Reachability classification |
|---|---|
| `F1` `C ∈ {1,2}` | **Persistent-data, suppressed by the P-gated rewrite.** Reachable only while the record holds `C ∈ {1,2}` (an `App_PreBootProc` P pass with the guard open would rewrite it to 3; the `clbt` family clears it to 0). Not host-independent: the record is software-writable and persisted. |
| `F2` `D = 1` (with `B24=1`) | **Persistent, survives the rewrite.** `D` is bit 11 of the record; the P-gated rewrite deliberately preserves it, and `0x404073D4` can set it. This is the *durable* single-bit residual. |
| `F3` `B15 = 1` (with `¬(B24∧C=3)`) | **Hardware/latched state.** `B15 = bit0(0x10001304) \| bit5(byte[0x10000021])`; neither source has a software-settable value in the slice, and the second is a read-clear latched status. If `B15 = 1` on a given boot, the formula is 0 with `P=1` for *every* `C/D/E` unless `B24=1 ∧ C=3`. Because one source is a latch, this bucket is **event-reachable**, not only strap-reachable. |
| `F4` `E ≠ 0` | **Persistent-data, directly host-influenced.** The `clbt` family sets E to 0x20/0x40/0x60 and persists; the P-gated rewrite clears it. So this bucket is reachable (and *removable*) by software. |
| TRUE | `byte := 1` — the mount arm. Requires `E=0` and one of the three shapes above. |

**The decisive specialisation — the default word.** If the record is absent/invalid the packer
leaves the RAM word at its BSS value, `C=D=E=0`. Then:

```
formula(P=1) = (!B15 || (B24 && false)) && (!B24 || true) = !B15 && !B24
```

| default state | formula with `P=1` | split byte |
|---|---|---|
| `B15=0, B24=0` | 1 | **byte == P** → `byte=1` (mount arm) |
| `B15=0, B24=1` | 0 | **byte = 0 with P=1** — route compatible |
| `B15=1, B24=*` | 0 | **byte = 0 with P=1** — route compatible |

So in the *default persistent state* the route is compatible unless **both** `B15 = 0` **and**
`B24 = 0`; in that one configuration the split byte degenerates to `P` itself, and `byte==0` with
`P==1` is then impossible *for that configuration* — not structurally, but because the two
remaining hardware bits happen to make the other conjuncts true.

**After the P-gated normalisation** (`C=3`, `E=0`, guard open, `P=1` at the pre-boot sample) the
formula is `(¬B15 ∨ B24) ∧ (¬B24 ∨ ¬D)`, i.e. false iff

> **(B24 = 1 and D = 1)** or **(B24 = 0 and B15 = 1)**

— 4 of the 8 `(B15,B24,D)` states, none involving `P` (T181-C7e). This is the sharpest form of
the answer: the residual is `D` (persistent RTC bit) plus the `B15`/`B24` hardware pair.

---

## 5. (d) Verdict

**PASS-conjunction-reachable.**

> **Structural statement.** `[0x40E4AE5D]` is written only by the gate evaluator's success path,
> with the constant 1. Consequently `byte == 1` **implies** `formula == 1` **implies** `P == 1`
> (absent a stale 1 left in the RAM cell by an earlier boot — N4) — but `byte == 0` carries **no**
> implication about `P`. With `P == 1` the formula is false in **53 of 64** input combinations,
> and at least three of the negating mechanisms (`C∈{1,2}`, `D=1`, `E≠0`) live in a
> **software-writable, persistent** record. The persistence-bridged route is therefore **not
> structurally dead**: it is conditioned on
> (i) a persistent bit `D` (when `B24=1`), or (ii) the hardware/latched bit `B15` (when
> `B24=0`, given the P-gated normalisation), plus (iii) the set-only/BSS caveat below.

What this changes in the T-173 §7 / T-179 §5 framing:

* The tension is **not** "`P==1` forces `byte!=0` unless another conjunct negates" with the
  other conjuncts being exotic. The negating conjuncts are ordinary: in the default record,
  `B24=1` alone is enough (or `B15=1` alone, for any record).
* The residual conjunction is **not five independent bits**. Two of the five (`C`, `E`) are
  actively normalised *toward* the formula-success values by a `P`-gated pre-boot path, and two
  (`C`, `D`) are additionally writable from the shell. What remains is `D` (one persistent bit),
  `B15`, and `B24` (two MMIO bits).
* Gate 1 and the formula's `P` are **one bit sampled at two times** (pre-boot thread vs early
  boot function), not two independent bits. The route needs the cable present at both samples.

**What is still NOT established (runtime facts):**

1. The values of `B15` and `B24` on a real device (and whether they can differ between boots).
2. The record's `D` bit on a real device.
3. Whether the pre-boot thread's guard `[[0x40D6D014]+4] != 0` is open at the relevant boot, and
   whether the record write succeeds.
4. Whether the split-byte RAM cell is 0 when a formula-false boot reads it (BSS-zero at a cold
   power-on; no explicit clear in this slice).
5. The relative order of `PowerOnCtrlThread` and the early boot function within one boot (the
   thread is created at `0x400DFCD8`; the formula runs in `0x400037E8` reached from
   `0x40001034`). **Immaterial to the next-boot analysis** — either order leaves the record
   normalised for the *following* boot (provided the thread ran in the earlier boot and its guard
   was open) — but it is not statically fixed.

---

## 6. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | Exactly one store to `0x40E4AE5D` (`0x4001D190`), value 1 | every aligned word; literal-pool, MOVW/MOVT, ADD/SUB-immediate bases, write-back; byte + word/halfword overlap check | register-offset operands, bases from unmodelled arithmetic, stores through a pointer loaded from memory, DMA/device writes, other images |
| N2 | No in-slice store writes 0 to `0x40E4AE5D` | same | same; **plus** a possible clear in another stage (boot ROM/UPD/Linux), out of scope |
| N3 | The cell is outside the loaded image (`0x40E4AE5D > 0x40E38400`) | the APP slice bounds | a different load mapping would move the boundary (the mapping is PROVISIONAL) |
| N4 | The cell is set-only, so `byte==0` also needs a 0 prior value | derived from N1/N2 | BSS initialisation is not in this slice; a RAM-preserving warm boot could carry a 1; no `memset` of `PARAM_BLOCK` was located or claimed |
| N5 | `P`: 15 literal-base reads, 0 stores | whole slice | T-164's 16th site `0x40056C54` has a parameter base (`E5D1217A`) and is missed by this census — disclosed, not contradicted; writers in earlier stages are out of scope |
| N6 | `B15`: one read of `0x10001304`, zero stores; `0x10000020/21`: 13 accesses each (the getter's read + clear-to-`0xFF`); `B24`: one read, zero stores | whole slice | the semantic class (strap vs status vs latched event) is UNKNOWN; a different boot stage could drive the registers |
| N7 | `0x4001D0DC` has one direct caller (`0x400039AC`); `0x4001D89C` one (`0x400039A8`) | `B/BL/BLX(imm)` + literal pools | computed/indirect targets, relocation, other images |
| N8 | The split byte is read after the formula on the same boot | the words at `0x400039A0–C4`, `0x40003B40/48`, `0x4001CD9C`; T-157's route uniqueness and T-173's call site | a second route into `sysAppInit` outside this image; runtime reaching the queue out of order |
| N9 | `C/D/E` are software-writable and persisted | 25 resolved store sites; the persist idiom to the mailbox pair | which shell token selects which value; the record's RTC identity is T-157's sealed evidence (the mailbox *addresses* are re-derived here, the register semantics are not) |
| N10 | The pre-boot normalisation is conditional on `[[0x40D6D014]+4] != 0` | the guard words `0x400DF744/50` | the guard word's runtime value and writer history (written 6/7 at `0x400DF73C` under another condition; other writers not traced) |

**Runtime facts deliberately not claimed:** any MMIO bit value; any record byte; the guard word;
whether `PowerOnCtrlThread` ran; whether the record write succeeded; whether any of the 53 states
occurs on a real camera.

**Assumption stated:** `va = 0x40000000 + offset` is PROVISIONAL. All internal pointers used here
(table/pool/string/function addresses) resolve consistently under it; a different load base
would move the image but not the layout.

---

## 7. Alternatives considered

1. **"`0x4001D190` copies the boot byte `0x40E38074`, so `byte==0` follows the boot byte."**
   No: the store's value is `mov r0,#1`; there is no load of `0x40E38074` in the function, and the
   boot byte is written *later* by the caller from the return value. Same evaluation, sibling
   uses.
2. **"The split byte is a separate function that consumes the formula result."** No: the store is
   inside `[0x4001D0DC, 0x4001D1B4)`, reachable only by fall-through from the success path; the
   evaluator has one caller.
3. **"Because `P` is necessary, `P==1` implies `byte!=0`."** Refuted at the code level: only
   `byte==1 ⇒ P==1` holds. The converse fails for 53/64 combinations, including the default
   record whenever `B24=1` or `B15=1`.
4. **"`C/D/E` are a factory constant, so the only runtime input is `P`."** No: the packed word has
   25 static store sites, the `clbt` family and `0x404073D4` write it and persist it, and a
   P-gated pre-boot path rewrites `C`/`E`.
5. **"The two P reads make the formula nondeterministic."** Bounded check: the transient
   interleavings never produce a 1 that stable `P=1` would not, and `P=0` at both reads always
   returns 0 (T181-C7b).
6. **"Byte==0 is guaranteed on a formula-false boot."** No: the cell is set-only; a stale 1 in
   RAM would take the mount arm even though the formula returned 0. This is the *opposite*
   hazard to the one the task asked about, and it is why N4 is stated.

### Corrections to prior reports (for the lead to record; not applied here)

1. **T-157 §5 / T-164's mask table:** "bits 5–14 ← `(byte[0x10000020] | byte[0x10000021]<<5) << 5`"
   undercounts the shift. The latch value is 13 bits and the builder shifts it by 5, so it spans
   **bits 5–17**, and mask **bit 15 has two OR'd sources**: `0x10001304` bit 0 and
   `byte[0x10000021]` bit 5. The formula and the 64/64 result are unaffected (B15 is still
   "mask bit 15"); only its source list narrows/widens.
2. **T-157 §6 / T-164's provenance caveat:** the 6-byte record has an **in-slice persist path**
   (`0x40041BE8 → 0x4004148C → 0x40028608 → 0x400283A4 → 0x40057484`) used by many config
   writers, separate from the `0x400283F0` API T-157 found caller-less. "That API has no caller"
   therefore does **not** mean the header is never written; `App_PreBootProc` and the `clbt`
   family both write and persist it.
3. **T-179 §8's framing** ("shared `P` input ⇒ mutually exclusive; disjoint inputs ⇒ two
   independent bits") is resolved in a third way: the coupling is **one-way**. `P` feeds the
   formula, but the formula also depends on a software-writable persistent record and two MMIO
   bits, so `byte==0` with `P==1` exists (53/64) and the route's residual is `D` + `B15`/`B24`,
   not a `P` disjunction.

---

## 8. Single best next experiment

**Question:** what are `B15` (`bit0(byte[0x10001304]) | bit5(byte[0x10000021])`) and `B24`
(`bit6(u32[0x10401D18])`) on this SoC, and are they fixed per board, boot-time status, or a
latched event?

**Why it decides the route.** §4 shows the whole residual collapses to those two bits (plus the
persistent `D`): if `B24 = 1` or `B15 = 1` in the default record, `byte==0` with `P==1` is the
*normal* state and the persistence-bridged route's next-boot consumer is available; only
`B15=B24=0` makes the split byte track `P` exactly in the default record, and then the route
needs a persistent `D=1`.

**Method (offline, bounded, ~2 functions + one census):** follow the consumers to their
semantics. `0x10001000` is initialised by the boot function (`0x40003844` and the clears that
follow); `0x10000020/21` is a read-clear latched pair with 13 accesses each in the slice (other
drivers read and clear it too); the DDR init at `0x4000219C` consumes `0x10401D18`. Enumerate
every access to `[0x10001300,0x10001310)`, `[0x10000020,0x10000022)` and
`[0x10401D00,0x10401D40)` in the slice, and read the DDR-init consumer to decide whether bit 6 is
a configuration strap (fixed) or an initialisation status (boot-dependent). If either is a strap,
the route's hardware condition is a *board fact* and can be settled without hardware access; if
the latch bit is the operative one, the route's remaining condition is genuinely event-dependent
and the next step is a read-only runtime observation (owner-gated), not another static pass.

**Why not something else:** the mount-arm writer/consumer chain is closed (T-179); the register
rows and the queue path are validated; the only decision-relevant unknown left in this route's
code-level map is the value class of these two bits. `D`'s value is the second-order question and
is already known to be persistent.

*Adjacent note (not this task's claim):* T-179 §2.1 records a second installer caller,
`CustomerCmdInit 0x40158DB8`, whose arm membership it left unestablished. If the shell registry is
also installed on the byte==0 arm, the "mount arm as writer" half of the composition may not be
required. That is a separate, bounded question for the lead.

---

## 9. Reproduction and key ranges

```sh
python3 scripts/disassembly/t181_bootbyte_p_conjunction.py            # 54 checks, 0 FAIL, exit 0
python3 scripts/disassembly/t181_bootbyte_p_conjunction.py --tables   # split-byte census + 64-row table
python3 scripts/disassembly/t181_bootbyte_p_conjunction.py --json     # machine-readable
```

The script verifies the slice SHA-256 through `xhalf.load_slice` before the first query (mismatch
aborts with exit 1) and writes nothing to the repository, the index or the firmware. Two runs are
byte-identical.

| VA range | slice offset | container offset | role |
|---|---|---|---|
| `[0x4001D0DC,0x4001D1BC)` | `[0x1D0DC,0x1D1BC)` | `[0x9000DFC,0x9000EDC)` | gate evaluator + pools |
| `[0x4001D190,0x4001D194)` | `[0x1D190,0x1D194)` | `[0x9000EB0,0x9000EB4)` | split-byte store |
| `[0x4001D89C,0x4001D8F0)` | `[0x1D89C,0x1D8F0)` | `[0x90015BC,0x9001610)` | mask builder |
| `[0x400470C0,0x40047180)` | `[0x470C0,0x47180)` | `[0x902ADE0,0x902AEA0)` | mask bits 0–7 getter; read-clear latch getter (bits 5–17) |
| `[0x400471C4,0x400471D8)` | `[0x471C4,0x471D8)` | `[0x902AEE4,0x902AEF8)` | B24 getter |
| `[0x4001CD40,0x4001CE00)` | `[0x1CD40,0x1CE00)` | `[0x9000A60,0x9000B20)` | `devInitPrimary` arm-test region (entry `0x4001CD00`, called at `0x400035E8`) |
| `[0x400039A0,0x400039C4)` | `[0x39A0,0x39C4)` | `[0x8FE76C0,0x8FE76E4)` | mask build / evaluate / boot-byte write |
| `[0x400037E8,0x40003B84)` | `[0x37E8,0x3B84)` | `[0x8FE7508,0x8FE78A4)` | boot function incl. `sysAppInit` queueing |
| `[0x400DF7F4,0x400DF830)` | `[0xDF7F4,0xDF830)` | `[0x90C3514,0x90C3550)` | P-gated record rewrite |
| `[0x400DF530,0x400DF5A0)` | `[0xDF530,0xDF5A0)` | `[0x90C3250,0x90C32C0)` | gate-1 shadow setter |
| `[0x400DFC94,0x400DFCE0)` | `[0xDFC94,0xDFCE0)` | `[0x90C39B4,0x90C3A00)` | `"PowerOnCtrlThread"` registration |
| `[0x40041CA4,0x40041D0C)` | `[0x41CA4,0x41D0C)` | `[0x90259C4,0x9025A2C)` | header packer |
| `[0x4004148C,0x400414FC)` | `[0x4148C,0x414FC)` | `[0x90251AC,0x902521C)` | record read/persist wrappers |
| `[0x40028584,0x40028608)` | `[0x28584,0x28608)` | `[0x900C2A4,0x900C328)` | record offset router (`+0x10`, `+0x3A`) |
| `[0x4002832C,0x400283D8)` | `[0x2832C,0x283D8)` | `[0x900C04C,0x900C0F8)` | per-byte record access (mailbox pair) |
| `[0x405181A0,0x405181E8)` | `[0x5181A0,0x5181E8)` | `[0x94FBEC0,0x94FBF08)` | gate-1/gate-2 consumer |

---

## 10. Handoff

* **Result and grade: PASS-conjunction-reachable** (code level). (a) PASS — the split byte's only
  writer is the gate evaluator's success path storing the constant 1; it is not fed by the boot
  byte and has no other source. (b) PASS — all six conjunct inputs classified (P/B15/B24 hardware;
  C/D/E persistent, software-mutable, partly P-normalised). (c) PASS — 53/64 formula-false states
  with `P==1`, enumerated and partitioned; the durable residual is `D` plus the `B15`/`B24` pair.
  (d) PASS-conjunction-reachable.
* **New evidence:** the split-byte store's value/position (constant 1, fall-through-only,
  set-only, outside the image); the sibling relation with the `sysAppInit` boot byte; the 25-site
  writer inventory of the packed word and its persist idiom to the RTC mailbox pair; the
  **P-gated `C:=3`, `E:=0` normalisation** in `App_PreBootProc` stage 1 (with its runtime guard);
  the `"PowerOnCtrlThread"` registration of that stage; the 64/64 spine-vs-formula check; the
  transient two-P-read check.
* **Remaining uncertainty:** the runtime values of `B15`, `B24`, `D`; whether the guard is open;
  whether the record write succeeds; whether the split-byte cell is 0 when read (BSS); the
  relative order of the pre-boot thread and the early boot function. None is a missing code link.
* **Reproducible artifacts:** `scripts/disassembly/t181_bootbyte_p_conjunction.py`
  (54 checks, 0 FAIL), this report. Commit URL(s) in the task handoff message.
* **Failures/negatives:** no second/overlapping writer of the split byte; no zero-store; no
  software writer of `0x10001304` or `0x10401D18`; the "P==1 ⇒ byte!=0" converse is false.
  One census miss was caught and disclosed (`0x40056C54`, parameter base) rather than papered
  over.
* **Single best next experiment:** determine whether `B15`/`B24` are board straps or boot status
  (§8) — that single fact decides whether the route's residual is "normal", "RTC-conditioned" or
  "closed" on a given device.
* Nothing is promoted; promotion remains with the lead after independent validation.

**Validator focus.** (1) Re-derive `0x4001D190` and confirm the stored value is the literal 1 and
that no branch targets `0x4001D18C/90`. (2) Re-run the split-byte writer census with an
independent method, including word/halfword overlap. (3) Re-derive the mask-builder shifts,
especially the **two** sources of bit 15 (`0x10001304` bit0 and `0x10000021` bit5) and the
single-source bit 24. (4) Re-derive the packer/offset split and the persist idiom to
`0x40057484`. (5) Re-derive the pre-boot P block (`orr #3`, `bfc #13,#2`, persist) **and its
guard**, since the normalisation claim depends on both. (6) Re-derive the 53/64 partition and the
post-normalisation residual; check the formula's TRUE set (11 states) against the spine.
(7) Re-check the set-only conclusion and the BSS caveat's scope.
