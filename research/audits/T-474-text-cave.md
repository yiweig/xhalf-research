# T-474 — blind audit, tranche 2 (“an unreferenced region” / text cave)

**Status: SEALED — first-pass blind report, resumed after the provider-limit interruption.**  
**Audit date:** 2026-12-30  
**Auditor:** evidence-auditor (Kimi K3.1 Pro)  
**Scope:** Cards 4 and 5 only, using the approved APP bytes and the auditor's own tranche-1 files. No prior investigator/validator report, persisted analysis index/database, REA session, Linear, Notion, or legacy repository was consulted.

## 1. Verdict matrix

| Claim or sub-claim | Verdict | Result and exact scope |
|---|---|---|
| **Card 4 zero bytes and hash** | **PASS** | File `[0x93DB1C,0x93E000)` is 1,252 zero bytes, SHA-256 `c8480951197fbce4ebab9923b03fecb68cd29cc03a8aec33566ca90b604f19b0`. |
| **4(a), A32 literal/PC-relative forms** | **PASS — static target-resolution scope** | All 3,727,616 aligned word positions were tested for the requested classes. No `LDR` literal, `LDRD`/`STRD` literal, immediate `ADR`/`ADD`/`SUB`, or computable `Rm=PC` immediate-shift form resolved into `[0x4093DB1C,0x4093DBF0)`. Register-dependent forms whose input value is not encoded remain a blind spot, not a runtime guarantee. |
| **4(b), absolute 32-bit words at any byte offset** | **PASS** | All 14,910,461 byte offsets with four available bytes were tested. Zero addresses in the 212-byte subrange and zero bit-0-set forms were found. |
| **4(c), direct A32 `B`/`BL`/`BLX(imm)`** | **PASS** | All 3,727,616 aligned positions were tested. No branch-mask target landed in the subrange, so there was no target hit requiring code/data classification. |
| **4(d), A32/T32 `MOVW`+`MOVT` construction** | **PASS** | All 3,727,616 A32 positions and 7,455,231 T32 halfword positions were tested. Stronger than the pair result: **no A32 or T32 `MOVT` with high half `0x4093` was found anywhere**, so no such pair can construct an address in `[0x4093D000,0x4093E000)` at any separation. |
| **4(e), readers of data at `0x4093E000` cannot read below it** | **INCONCLUSIVE** | No genuine external literal reader was found in the scanned forms, and no aligned absolute pointer targets `[0x4093E000,0x40965000)`. But later resource-like data is reached by table entries such as `0x40965C00`; the generic consumer and its index bounds were not resolved. Unaligned pointer candidates, register-offset reads, and runtime-computed bases prevent a no-reader/no-backward-reader proof. |
| **Card 4 as a whole** | **INCONCLUSIVE** | The static reference scans strongly support the 212-byte subrange being unreferenced, but (e) is not proven. |
| **Card 5, low boot writes into the full cave** | **PASS — statically resolved destinations** | The tranche-1 high fill `[0x40E37C00,0x40E68880)` and all 16 checked resolved destination ranges/points from the low scan have zero intersection with `[0x4093DB1C,0x4093E000)`. Dynamic/indirect destinations and other masters are outside this result. |

### Three most consequential limitations or contradictions

1. **The broad “nothing references it” assertion is not fully proven.** The exact 212-byte subrange passes (a)–(d), but (e) remains open because table-driven consumers were not bounded.
2. **The post-cave data is not uniformly unreferenced.** A later table entry at `0x4090D16C` contains `0x40965C00`, pointing into the same resource-like format. This does not itself prove a backward read into the cave, but it defeats any claim that the whole following block has no pointers.
3. **Static Card-5 non-intersection is not a boot-time RAM guarantee.** Dynamic pointers, indirect calls, another core, DMA, and code outside the selected low A32 intervals can read or write independently of the resolved destinations.

## 2. Primary input and VA convention

Input verification was repeated before analysis:

```sh
stat -f 'size=%z' firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin && \
shasum -a 256 firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
```

Output:

```text
size=14910464
80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
```

Thus `size = 0xE38400`, and the tested image end is `0x40E38400`.

The convention `VA = 0x40000000 + file offset`, little-endian, is again corroborated rather than assumed:

- The decoder control `0xEA000041` at VA `0x4000022C` resolves by A32 branch arithmetic to `0x40000338`.
- Immediately before this cave, that mapping produces a coherent A32 function ending, including:

```text
0x4093DB0C: 0xE12FFF14  bx   r4
0x4093DB10: 0xE8BD41FC  pop  {r2, r3, r4, r5, r6, r7, r8, lr}
0x4093DB14: 0xE12FFF1E  bx   lr
0x4093DB18: 0x40E37BEC  literal/data word 0x40E37BEC
```

- The zero region starts immediately after that code/literal boundary and ends at the next `0x1000`-aligned address.

This is static internal consistency, not proof of a runtime MMU or physical mapping. All ranges below are **end-exclusive**.

## 3. Card 4 zero region — PASS

Command:

```sh
.venv/bin/python3 research/audits/t474_cave_scan.py scan
```

Material output:

```text
ZERO_REGION
file=[0x93DB1C,0x93E000) va=[0x4093DB1C,0x4093E000) length=1252
sha256=c8480951197fbce4ebab9923b03fecb68cd29cc03a8aec33566ca90b604f19b0
nonzero_bytes=0
subregion_file=[0x93DB1C,0x93DBF0) subregion_va=[0x4093DB1C,0x4093DBF0) length=0xD4
```

A separate layout scan from `0x4093C000` through `0x40944000` found this as the only zero run of at least 16 bytes:

```text
zero_run file=[0x93DB1C,0x93E000) length=0x4E4
before16=14ff2fe1fc41bde81eff2fe1ec7be340
after16=07b10181b0b00084000000008498757f
```

The bytes may simply be alignment padding. Their value and hash do not prove that the range is writable, safe to use, or unexecuted at runtime.

## 4. Card 4(a) — PASS for statically resolvable forms

### Scan scope and counts

Every aligned four-byte position in the image was tested: **3,727,616 positions**. Counts below are raw encoding-class candidates, including data interpreted as a potential instruction position, not claims of executed instructions.

| Class | Positions tested | Raw class candidates | Targets into `[0x4093DB1C,0x4093DBF0)` |
|---|---:|---:|---:|
| A32 `LDR Rd,[pc,#imm]` | 3,727,616 | 184,945 | 0 |
| A32 `LDRD` literal | 3,727,616 | 5 | 0 |
| A32 `STRD` literal | 3,727,616 | 65 | 0 |
| A32 `ADD Rd,pc,#modified-imm` / `ADR` | 3,727,616 | 129 | 0 |
| A32 `SUB Rd,pc,#modified-imm` | 3,727,616 | 1,535 | 0 |
| A32 `ADD Rd,pc,pc,<immediate shift>` | 3,727,616 | 187 | 0 |
| A32 `SUB Rd,pc,pc,<immediate shift>` | 3,727,616 | 125 | 0 |

Output summary:

```text
A32_TARGET_HITS
no A32 literal/PC-arithmetic/branch target hits in Card-4 subrange
```

The decoder computes A32 PC as `site + 8`, handles the sign of literal offsets, rotates modified immediates, and resolves `Rm=PC` immediate shifts. Register-controlled shifts and RRX are not guessed. There were **19,568** remaining raw `ADD`/`SUB` PC-register candidates whose other register value was not encoded. Examples included obvious data words, but the audit did not establish a complete executable-code map for all of them.

Decoder controls cross-checked against Capstone included:

```text
A32 word=0xE59F210C  ldr  r2, [pc, #0x10c]
A32 word=0xE1CF00D0  ldrd r0, r1, [pc]
A32 word=0xE1CF00F0  strd r0, r1, [pc]
A32 word=0xE28F1001  add  r1, pc, #1
A32 word=0xE08F100F  add  r1, pc, pc
```

**Boundary of the PASS:** no statically computable instance resolved into the subrange. If (a) is instead intended to quantify over every runtime value of every source register, that stronger assertion is **INCONCLUSIVE**. This register-dependent limitation is not silently converted into evidence of absence.

## 5. Card 4(b) — PASS

The scanner evaluated every byte offset with four available bytes:

```text
positions=14910461
marker_candidates=0
address_hits=0 bit0_set_hits=0
```

It accepts either:

- `start <= word < end`, or
- `word & 1` and `start <= (word & ~1) < end`.

The range-specific candidate marker `DB 93 40` did not occur at any relevant byte position. The test is not restricted to aligned pointers.

Synthetic controls inserted values at unaligned offsets and checked both address forms. The bit-0-set value also lies inside the subrange and therefore correctly appears in both categories:

```text
synthetic_any_offset_normal_hits=2 odd_hits=1 expected=2,1
```

A separate end-boundary control inserted `start-1`, `end`, `start`, `end-1`, and `end|1`:

```text
boundary_normal_hits=2 boundary_odd_hits=1 expected=2,1; start-1,end,end|1 rejected
```

This proves the scanner's boundary behavior and its ability to find unaligned values. It does not prove that a runtime-computed pointer cannot be produced without storing the 32-bit pattern in the image.

## 6. Card 4(c) — PASS

All **3,727,616** aligned positions were tested for direct A32 branch encodings:

```text
B=245410
BL=262203
BLX_imm=2723
no A32 ... branch target hits in Card-4 subrange
```

`B`/`BL` targets use signed `imm24 << 2` plus `site+8`; `BLX(imm)` also applies the H bit. No target landed in `[0x4093DB1C,0x4093DBF0)`.

**Classification:** there were zero target hits, so no target hit required a code-versus-data decision. The large class counts are raw mask counts and are not represented as executable branches.

The branch decoder control was:

```text
branch_control=0x40000338 expected=0x40000338
```

## 7. Card 4(d) — PASS

### A32

Scope: **3,727,616** aligned positions.

```text
MOVW=42155
MOVT=8011
A32_relevant_high=0 relevant_low=279 target_pairs=0
```

There were 279 raw `MOVW` values in `0xD000…0xDFFF`, but **zero `MOVT` values `0x4093`**. A `MOVW(low) -> MOVT(0x4093)` pair is therefore absent regardless of pair distance.

### T32 / Thumb-2

Scope: **7,455,231** halfword positions with four bytes available.

```text
MOVW=450
MOVT=428
T32_relevant_high=0 relevant_low=26 target_pairs=0
```

Again, **zero `MOVT` values `0x4093`** were found. The script also checked same-register `MOVW` to `MOVT` pairs within a conservative 32-byte window; the zero-high-half result makes the window immaterial.

Positive controls prove that the exact encodings used to construct `0x4093DB1C` are recognized:

```text
A32_synthetic_MOVW=0xE30D1B1C decode=('MOVW', 1, 56092)  ; 0xDB1C
A32_synthetic_MOVT=0xE3441093 decode=('MOVT', 1, 16531)  ; 0x4093
T32_synthetic_low  hw1=0xF64D hw2=0x311C  movw r1, #0xdb1c
T32_synthetic_high hw1=0xF2C4 hw2=0x0193  movt r1, #0x4093
```

Other address-construction mechanisms—literal pools, arithmetic from a different high half, register tables, and external/runtime values—are outside (d), not disproved by it.

## 8. Card 4(e) — INCONCLUSIVE

### 8.1 Bytes at the data boundary

The first words reproduce the card:

```text
0x4093E000: 0x8101B107
0x4093E004: 0x8400B0B0
0x4093E008: 0x00000000
0x4093E00C: 0x7F759884
```

No 32-bit word exactly equal to `0x4093E000` or `0x4093E001` was found at any byte offset. Exact searches for `0x4093E004`, `0x4093E008`, `0x4093E00C`, and `0x4093E010` also returned zero.

The bytes before the cave are ordinary A32 text ending in `bx lr`; the bytes at `0x4093E000` do not yield a plausible sustained Thumb function stream. A trial T32 decode produced only `0x52` bytes before an undecoded word and included data-like `vtbl`/`vdup` encodings and repeated structured records. This is evidence against treating the internal Thumb masks as actual consumers, not proof of the resource's format.

### 8.2 Reader-form scan scope

The consumer scan tested:

- all **3,727,616** A32 aligned positions for `LDR`/`LDRD`/`STRD` literal and computable `ADR`/`ADD`/`SUB` PC targets;
- all **7,455,232** T32 halfword positions for 16-bit `LDR` literal and `ADR`;
- all **7,455,231** T32 halfword positions for 32-bit `LDR`, `LDRB`, `LDRH`, `LDRSB`, `LDRSH`, `LDRD`, and `STRD` literal forms, with positive and negative offsets;
- all **14,910,461** byte offsets for absolute address words, with alignment recorded.

For the first `[0x4093E000,0x4093E100)` interval, the only PC-relative mask hit was internal to the data:

```text
T32_ADR_16: file=0x93E018 word=0xA018 target=0x4093E07C
```

Its surrounding bytes are the same non-code structured block, so it was classified as a data mask, not a reader. No A32 or T32 literal-load target hit occurred in this interval.

Two absolute values appeared, both unaligned:

```text
file=0x14AEDE value=0x4093E022 alignment=2
file=0x5A82D6 value=0x4093E021 alignment=2
```

They were manually classified as false positives spanning adjacent A32 arithmetic instructions, not stored pointers:

```text
0x4014AEDC: bytes 91 8c 22 e0  -> 0xE0228C91, mla r2, r1, ip, r8
0x4014AEE0: bytes 93 40 64 e0  -> 0xE0644093, mls r4, r3, r0, r4
; bytes at unaligned 0x14AEDE are 22 e0 93 40

0x405A82D4: 0xE0214193, mla r1, r3, r1, r4
0x405A82D8: 0xE0234093, mla r3, r3, r0, r4
; bytes at unaligned 0x5A82D6 are 21 e0 93 40
```

These two examples do not prove every unaligned candidate elsewhere is false.

### 8.3 Wider reference interval and first later pointer

For `[0x4093E000,0x40944000)`, there were:

- no A32 literal/`ADR` readers;
- no T32 32-bit literal-load readers;
- 72 internal 16-bit `LDR`-literal mask hits and 81 internal 16-bit `ADR` mask hits, all within the resource-like block and classified as data;
- four raw direct-branch targets into the interval (`B=1`, `BL=2`, `BLX=1`), all at sites surrounded by non-code data rather than plausible A32 instruction streams;
- 26 absolute address hits, all unaligned.

A reference histogram over the whole image suffix found that the first aligned absolute target after `0x4093E000` is at page `0x40965000`, specifically:

```text
file=0x90D16C / VA 0x4090D16C: value 0x40965C00, alignment=0
```

The pointer's target has the same resource-like word patterns as the earlier block. Its surrounding table contains alternating zero and pointer-valued entries. This is evidence that **later data is reached through an index/pointer table**. It is not evidence of a direct reference to `0x4093E000` itself.

For the entire interval `[0x4093E000,0x40965000)`, the absolute scan found:

```text
address_hits=176 alignment_counts={1: 10, 2: 155, 3: 11}
address_aligned_hits=0
bit0_set_hits=91 alignment_counts={1: 4, 2: 84, 3: 3}
bit0_set_aligned_hits=0
```

The external PC-relative reader scan over that same interval found one raw candidate:

```text
file=0xAF2704 word=0x725F6964 target=0x4096270C
context=25642025645d0a00444556232564207664695f7269736520202020202020706f733d5b25
```

The context contains an ASCII format string (`... DEV#%d vdi_rise ... pos=[% ...`); the word is the bytes `64 69 5f 72` (`"di_r"`) within that string, not an executed `SUB` instruction. After classification, no genuine external literal reader was found in these forms.

### 8.4 Why (e) cannot pass

The consumer of the later table entry `0x40965C00` was not resolved. No direct A32 literal or absolute reference to its containing table range `[0x4090D000,0x4090D200)` was found either, leaving caller-supplied/base-plus-index access as a plausible mechanism. Without that consumer's data flow, the audit cannot establish whether reads are confined to addresses at or above each resource base.

In particular, the following remain possible and untested as runtime behaviors:

- a pointer loaded from an unaligned packed table;
- a base computed by arithmetic not using `MOVW`/`MOVT`;
- `LDR Rd,[base,index]` with a negative or sufficiently large positive index;
- a generic sequential reader starting below `0x4093E000` and spanning the padding;
- access by another core or DMA engine using a descriptor not present as an in-image pointer.

Therefore the correct result is **no genuine reader found in the stated static scans**, not “no reader exists,” and certainly not a proof that no consumer can read below `0x4093E000`.

## 9. Card 5 — PASS for statically resolved low destinations

The exact target is `[0x4093DB1C,0x4093E000)`.

The sealed tranche-1 fill was:

```text
[0x40E37C00,0x40E68880)
```

It does not intersect the target. The other resolved copy/fill destinations from the tranche-1 low scan were:

```text
[0x3F000000,0x3F000674)       copy loop 0x40000604
[0x3F00E000,0x3F00E000)       zero-length copy loop 0x40000650
[0x3F00E000,0x3F00E700)       zero loop 0x4000066C
[0x40000C80,0x40000E80)       helper call 0x4000088C
[0x40000E80,0x40000EA4)       helper call 0x4000089C
```

The resolved IRQ counter and fixed high structure destinations lie at `0x40D5DC58` or in higher `0x40E…` regions, not in the cave. The new intersection script checked 16 resolved ranges/points in total.

Command:

```sh
.venv/bin/python3 research/audits/t474_cave_boot.py
```

Final output:

```text
synthetic_intersection_control_detected=True expected=True
resolved_destination_count=16 intersection_count=0
scope=tranche-1 selected low A32 code 0x1718/0x2000 bytes; dynamic/indirect destinations excluded
```

A separate whole-image absolute-word scan over the **full** cave, not just the 212-byte subrange, found:

```text
address_hits=0 address_aligned_hits=0
bit0_set_hits=0 bit0_set_aligned_hits=0
```

Thus there is no stored absolute pointer to any byte of the full cave in this image, at any byte offset. This supports the static non-intersection result but still does not cover runtime-computed destinations.

## 10. Commands and reproducible outputs

Principal commands, all from repository root:

```sh
.venv/bin/python3 research/audits/t474_cave_scan.py controls
.venv/bin/python3 research/audits/t474_cave_scan.py scan
.venv/bin/python3 research/audits/t474_cave_scan.py words 0x4093E000 0x4093E200 --width 4
.venv/bin/python3 research/audits/t474_cave_scan.py disasm 0x4014AEC0 0x4014AF10
.venv/bin/python3 research/audits/t474_cave_scan.py disasm 0x405A82C0 0x405A8300
.venv/bin/python3 research/audits/t474_cave_consumers.py layout 0x4093C000 0x40944000
.venv/bin/python3 research/audits/t474_cave_consumers.py target-scan 0x4093E000 0x4093E100
.venv/bin/python3 research/audits/t474_cave_consumers.py target-scan 0x4093E000 0x40944000
.venv/bin/python3 research/audits/t474_cave_consumers.py reader-scan 0x4093E000 0x40965000
.venv/bin/python3 research/audits/t474_cave_consumers.py absolute-scan 0x4093E000 0x40965000
.venv/bin/python3 research/audits/t474_cave_consumers.py absolute-scan 0x4093DB1C 0x4093E000
.venv/bin/python3 research/audits/t474_cave_consumers.py absolute-histogram 0x4093E000 0x40E38400 --limit 96
.venv/bin/python3 research/audits/t474_cave_consumers.py patterns 0x4093E000 0x40E38400
.venv/bin/python3 research/audits/t474_lowscan.py
.venv/bin/python3 research/audits/t474_cave_boot.py
```

Every invocation of these scripts first verifies the APP size and SHA-256. Capstone 5.0.7 was used for independent decode controls; no Ghidra result is claimed in this tranche.

### Script hashes

```text
290ea2082d79c1a99ad2f0775c8d8b03754eb3d61695c7cfb17a1406f0e2d141  research/audits/t474_cave_scan.py
c66ed242d12a7b6e24f04a5ff0bcf70bc4ef94afb874a686ccf9d19f8ea815e5  research/audits/t474_cave_consumers.py
3a7d473d0feab7ad0f810ddcfb004a080b8570e2d8fb8714865c76372c1b5b0f  research/audits/t474_cave_boot.py
```

## 11. Method and blind spots

- **Raw masks are not executed code.** Every A32/T32 position was tested to avoid missing unaligned Thumb code and data-resident pointers. This intentionally produces data false positives. Only target hits were promoted for manual classification.
- **Code/data classification was local and bounded.** It used surrounding A32 coherence, Thumb coherence, repeated resource structure, and ASCII context. No whole-image executable-code map was created.
- **Register-offset addressing:** `LDR Rd,[base,index]`, negative indices, and base-plus-index tables were not exhaustively evaluated. PC-register forms with unencoded source values remain unresolved.
- **Runtime-computed pointers:** literal/pointer scans cannot find a pointer produced only in a register, returned by a function, read from device state, or supplied by an earlier loader.
- **Indirect control flow:** direct branch scans do not cover `BX`/`BLX Rx`, computed jump tables, or callback invocation. Raw direct hits were not treated as proof of execution.
- **Data extent:** the precise semantic extent of the resource beginning at `0x4093E000` was not established. `[0x4093E000,0x40965000)` is a reference-analysis interval derived from the first aligned-pointer histogram result, not a claim that the resource ends there.
- **Unaligned tables:** two unaligned hits were proven to be opcode spans, but not every unaligned candidate in the wider interval was disproved. Packed unaligned pointers remain possible.
- **Other cores/DMA:** no conclusion covers independent masters, descriptors, caches, or runtime bus transactions.
- **Boot scan reuse:** Card 5 reuses the auditor's own tranche-1 selected low A32 coverage (`0x1718` of `0x2000` bytes). Dynamic destinations and unselected data/code ambiguity remain excluded.
- **Runtime evidence:** no firmware execution, emulation, camera access, or RAM readback was performed. “Zero in the file” and “no resolved write” are not equivalent to “zero or untouched at application entry.”

## 12. Claims requiring reconciliation / next bounded check

1. **Qualify any broad Card-4 “fully unreferenced” promotion.** The 212-byte subrange passes the enumerated static scans, but (e) remains inconclusive.
2. **Explain later table pointers before calling the entire following block unreferenced.** In particular, `0x4090D16C -> 0x40965C00` is a concrete aligned table entry into the same resource-like format.
3. **Do not turn Card 5 into a runtime safety claim.** It establishes only non-intersection of statically resolved low destinations.
4. **Reconcile a stronger interpretation of 4(a).** If it includes all runtime register values, rather than statically resolvable PC-relative forms, that stronger sub-claim is inconclusive.

**Single best next experiment (offline):** trace the consumer of the pointer-table region containing `0x4090D16C`, including its caller-supplied table base and index arithmetic, and determine whether the `0x40965C00` pointer is ever dereferenced with a negative or backward-spanning offset. That directly addresses the open part of (e) without executing firmware.

---

**Seal statement:** This is the completed first-pass blind tranche-2 report. No subsequent non-blind reconciliation has been incorporated.
