# Executable candidates in FPUPDATE.DAT 2.00 — in-place verification (T-012)

**Task:** T-012 (legacy-claim verification). **Grade basis:** `AGENTS.md` — CONFIRMED / PROVISIONAL / UNKNOWN / DETECTED.
**Input:** `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B (`0x9E1D66A`), SHA-256
`3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` — re-verified in this task before any
analysis (PASS; would have stopped on mismatch).
**Constraints observed:** read-only, in place. Nothing extracted, no file written except this report and
`scripts/disassembly/`. No REA, no Ghidra, no execution of any byte of firmware. Original mtimes unchanged
(`Nov 11 09:30:15 2026` on all four images, before and after).
**Legacy claims verified against:** owner transfer from `yiweig/fujifilm-firmware-playground` @ `1eb5f4d3…`
(`analysis/output/firmware-regions.json`, `analysis/updater-image-layout.md`) — links only; that repository was
not cloned, fetched, or ingested.

All ranges below are absolute source byte offsets, `[start, end)`, hex, end-exclusive.

---

## 0. Summary

| Candidate | Claimed range | Length | SHA-256 (recomputed) | Verdict |
|---|---|---|---|---|
| **A — "packaged updater"** | `[0x200, 0xA2C00)` | 666,112 (`0xA2A00`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | **PASS** |
| **B — "main camera application"** | `[0x8FE3D20, 0x9E1C120)` | 14,910,464 (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | **PASS** |

Both ranges are **ARM A32 (32-bit), little-endian**, and both are delimited by *container structures*
independently of the legacy hashes: A starts at the end of the 0x200-byte container header and ends exactly at
`SUNP BURN HDR 1`; B starts at header slot `0x1C` and ends exactly at header slot `0x24`, which is the first byte
of `SUNP BURN HDR 3`. This is the strongest single result: the legacy ranges are *not* arbitrary windows that
happen to hash correctly — they are the container's own component boundaries.

Architecture evidence (positive): a 7-entry branch vector table at each image base whose targets are all
4-aligned and in-range; startup code that reads the CP15 Main ID register (`mrc p15,0,r1,c0,c0,5`) and then
branches on its low bits to size the stack; `msr cpsr_c`/`cps`/banked `sp_*` writes; and 6,352 / 5,493
in-image absolute pointer literals at base `0x40000000` versus 34 / 79 at the nearest competing base.
Negative controls on the identical bytes kill big-endian, Thumb-2 and AArch64 with numbers (§4.2–4.5).

Not settled: the legacy's **absolute** base `0x40000000` is strongly supported by pointer statistics but was
not proven by following a single pointer to a dereference (§5); ARMv7 vs ARMv8-A in A32 mode is not
discriminated by these bytes (§7).

---

## 1. Method and tooling

- `scripts/disassembly/verify_exec_candidates.py` (SHA-256 `3442cb840e4e63589d2aaf90cd8f69d43d1b4597f91d729e4c8ff9646807f6a8`),
  Python 3.14.6, deterministic (two runs byte-identical, 214 lines of output), read-only, bounds-checked.
- Disassembler: **Capstone 5.0.7** Python bindings (`Cs(CS_ARCH_ARM, CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN)` etc.),
  already installed in the environment; nothing was installed for this task.
- Manual decode of A32 branch encodings was implemented independently of Capstone
  (`cond=1110, bits27:25=101, L, imm24`; `target = pc + 8 + (imm24 << 2)`) and agrees with Capstone on every word
  in §3–§4.
- Second, unrelated toolchain for both range hashes: `dd`/`tail|head` piped to `shasum -a 256` (see `tool-reproduction.md`).
- Full command log, versions and the negative controls on the *hashing* step: `research/disassembly/tool-reproduction.md`.

---

## 2. Candidate A — "packaged updater", `[0x200, 0xA2C00)`

### 2.1 Range verification

| Check | Result |
|---|---|
| Length arithmetic | `0xA2C00 − 0x200 = 0xA2A00 = 666,112` — matches claim |
| SHA-256 (Python `hashlib`, in-memory over exact range) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` — **matches** |
| SHA-256 (second toolchain: `dd bs=512 skip=1 count=1301 \| shasum -a 256`) | identical |
| Shifted-range control (`[0x204, 0xA2C00)`) | `2fd5b752…752c9` — differs, so the hash is sensitive to the start offset |

### 2.2 First 16 words (LE reading) and manual decode

```
[0x00200] 0xEA0000CE  cond=0xE 101 L=0 imm24=0xCE   B   -> file 0x540   runtime 0x40000340
[0x00204] 0xEA00008F  B -> file 0x448  runtime 0x40000248
[0x00208] 0xEA000092  B -> file 0x458  runtime 0x40000258
[0x0020C] 0xEA000099  B -> file 0x478  runtime 0x40000278
[0x00210] 0xEA00009C  B -> file 0x488  runtime 0x40000288
[0x00214] 0xEA0000A0  B -> file 0x49C  runtime 0x4000029C
[0x00218] 0xEA0000B9  B -> file 0x504  runtime 0x40000304
[0x0021C] 0xE24EE004  sub lr, lr, #4          (handler body starts here)
[0x00220] 0xE88D4009  stm sp, {r0, r3, lr}
[0x00224] 0xE3A00007  mov r0, #7
[0x00228] 0xEA00009C  B -> file 0x4A0  runtime 0x400002A0
[0x0022C..0x0023C] 0x00000000 ×5
```

Arithmetic check, word 0: `0x200 + 8 + (0xCE << 2) = 0x200 + 8 + 0x338 = 0x540` (file offset).
Under the legacy mapping *package start = runtime base*: `0x40000000 + 0x340 = 0x40000340` — **exactly** the
claimed runtime target. The +8 PC bias is present, so the decode is not a coincidence: a base-0 mapping
(file 0 → `0x40000000`) would have produced `0x40000540` and the legacy number would be wrong by `0x200`.

The claimed target is 4-aligned and inside the image; all seven branch entries are 4-aligned and in `0x448–0x540`.

**"Begins at 0x200, not 0x540" — PASS, with a clarification.** `0x200` is the image base (vector/dispatch
table); `0x540` is the **reset handler entry point**, reached by the word-0 branch. Both statements are true at
once; the legacy correction is right in the sense that an extractor starting at `0x540` would drop the vector
table, the handler stub, the `DRAM CODE` banner and the image identity. Section 2.3 shows `0x200` is also the
container's own boundary.

### 2.3 Boundary check against container structures (legacy-independent)

| Boundary | Observation |
|---|---|
| `0x200` (start) | first byte after the fixed 0x200-byte container header (`[0x000,0x200)`, `"SUNP BURN FILE\0\0"` + slots) |
| `0xA2C00` (end) | header slot `0x14` → bytes `"SUNP BURN HDR 1"` — first byte after A |
| A's last 16 bytes | all zero |

So A occupies the entire gap between the container header and HDR1. This was *not* in the legacy claim set and
is independent corroboration of the range.

### 2.4 Reset handler (positive architecture evidence)

First 12 instructions at file `0x540` / runtime `0x40000340`:

```
0x40000340  mrc  p15, #0, r1, c0, c0, #5   ; read CP15 Main ID Register (MIDR)
0x40000344  movw sp, #0
0x40000348  movt sp, #0x3f01               ; sp = 0x3F010000
0x4000034C  tst  r1, #1                    ; test MIDR bit 0
0x40000350  subne sp, sp, #0x800           ; conditional stack adjustment
0x40000354  sub  r3, sp, #0x400
0x40000358  msr  cpsr_c, #0xd2             ; switch to SVC mode, IRQ/FIQ masked
0x4000035C  mov  sp, r3
0x40000360  add  r3, r3, #0x400
0x40000364  sub  r3, r3, #0x410
0x40000368  sub  r3, r3, #0x10
0x4000036C  cps  #0x11                     ; switch to FIQ mode
```

`MRC p15` (CP15), `MSR CPSR_c`, `CPS`, and mode-specific stack setup are 32-bit ARM privileged instructions with
a **semantically coherent sequence**: read the CPU ID, branch on its variant bits, then establish per-mode
stacks. `MOVW/MOVT` are ARMv6T2-or-later encodings. This is the strongest positive evidence for A32 (see §7 for
why it does not separate v7 from v8-A).

### 2.5 Cross-version check (cheap re-verification of a settled claim)

All four images, range `[0x200, 0xA2C00)`:

| Image | File size | Range SHA-256 (prefix) | word0 | Reset (file / runtime) | Match |
|---|---|---|---|---|---|
| 1.01 | 162,254,474 | `4bdcdb060c89dcaa…` | `0xEA0000CE` | `0x540` / `0x40000340` | yes |
| 1.20 | 163,727,242 | `4bdcdb060c89dcaa…` | `0xEA0000CE` | `0x540` / `0x40000340` | yes |
| 1.30 | 163,630,698 | `4bdcdb060c89dcaa…` | `0xEA0000CE` | `0x540` / `0x40000340` | yes |
| 2.00 | 165,795,434 | `4bdcdb060c89dcaa…` | `0xEA0000CE` | `0x540` / `0x40000340` | yes |

Range hash, first instruction and reset target are identical in all four versions — consistent with
`findings/confirmed.md` item 4 and with the "frozen loader" reading.

---

## 3. Candidate B — "main camera application", `[0x8FE3D20, 0x9E1C120)`

### 3.1 Range verification

| Check | Result |
|---|---|
| Length arithmetic | `0x9E1C120 − 0x8FE3D20 = 0xE38400 = 14,910,464` — matches claim |
| SHA-256 (Python `hashlib`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — **matches** |
| SHA-256 (second toolchain: `tail -c +$((0x8FE3D20+1)) … \| head -c 14910464 \| shasum -a 256`) | identical |
| Trailing bytes after range | `0x154A`; the `0x500` trailer starts at `0x9E1D16A` (header slot `0x10`) |
| Header slot `0x1C` | `0x08FE3D20` — equals B's start (claim verified, not assumed) |

### 3.2 Boundary check against container structures (legacy-independent)

| Boundary | Observation |
|---|---|
| `0x8FE3D20` (start) | header slot `0x1C` (previously described in our map only as a "branch-table-pattern region") |
| `0x9E1C120` (end) | header slot `0x24` → first byte of `"SUNP BURN HDR 3"` |
| HDR3 identity | `0x9E1C120 + 0x20 + 21×0x70 = 0x9E1CA70` = header slot `0x28` (`"DRAMPAR3V"`) — holds |

So B is **exactly** the span from slot `0x1C` to slot `0x24`, and the next structure after it is HDR3 whose own
identity chain reaches slot `0x28`. This is an independent boundary corroboration of the legacy range, and it
also explains the T-001 observation of a "branch-table-pattern region" at the `0x1C` target.

### 3.3 First 16 words (LE) and vector table

```
[0x8FE3D20] 0xEA0003AE  B   -> file 0x8FE4BE0  runtime 0x40000EC0   vec0 reset
[0x8FE3D24] 0xEA000089  B   -> file 0x8FE3F50  runtime 0x40000230   vec1
[0x8FE3D28] 0xEA000090  B   -> file 0x8FE3F70  runtime 0x40000250   vec2
[0x8FE3D2C] 0xEA00009B  B   -> file 0x8FE3FA0  runtime 0x40000280   vec3
[0x8FE3D30] 0xEA0000A6  B   -> file 0x8FE3FD0  runtime 0x400002B0   vec4
[0x8FE3D34] 0xEA0000B2  B   -> file 0x8FE4004  runtime 0x400002E4   vec5
[0x8FE3D38] 0xEA000620  B   -> file 0x8FE55C0  runtime 0x400018A0   vec6
[0x8FE3D3C] 0xE24EE004  sub lr, lr, #4                             vec7 is code, not a branch
[0x8FE3D40] 0xE58D0010  str r0, [sp, #0x10]
[0x8FE3D44] 0xE14F0000  MRS r0, SPSR                               privileged
[0x8FE3D48] 0xE58D0008  str r0, [sp, #8]
[0x8FE3D4C] 0xE28D0014  add r0, sp, #0x14
[0x8FE3D50] 0xE8A0400E  stm sp, {r0, r3, lr}                     (SRS-class store)
[0x8FE3D54] 0xE3A01007  mov r1, #7
[0x8FE3D58] 0xEA0000AB  B -> file 0x8FE400C  runtime 0x400002EC
[0x8FE3D5C] 0x00000000
```

Word 0 arithmetic: `0x8FE3D20 + 8 + (0x3AE << 2) = 0x8FE4BE0`, runtime `0x40000EC0` — **exactly** the claimed
reset-vector target. All seven branch entries compute to 4-aligned targets inside `[0x40000000, 0x40E38400)`;
the first seven words are plain `B` and there are no `LDR pc, [pc, #imm]` vector entries in this table (the
eighth word is handler code).

The layout (7 branches at `+0x00..+0x18`, then handler code at `+0x1C`) is **identical in structure** to
candidate A's head, and both stubs begin with the same CP15 MIDR read and the same `sp = 0x3F010000` constant
(§2.4, §3.5). Same BSP lineage, different executables.

### 3.4 Markers (exact offsets, occurrence counting)

Full-file byte search, not line counting:

| Marker | Occurrences | Offset | Relative to B start | Runtime (package mapping) |
|---|---|---|---|---|
| `SPCA6500 V000` | **1** (whole file) | `0x8FE3D60` | `+0x40` | `0x40000040` |
| `DRAM CODE` | **2** (whole file) | `0x8FE3D6E` | `+0x4E` | `0x4000004E` |
| `DRAM CODE` | (second occurrence) | `0x510` | — (inside **A**, `+0x310`, runtime `0x40000310`) | n/a |

Context at B (`+0x38..+0x60`):

```
+0x38: 0xe8a0400e 0xe3a01007 0xea0000ab 0x00000000  "SPCA6500 V000\0"  "DRAM CODE\0\0"
```

So the two markers are contiguous NUL-terminated ASCII at `+0x40` and `+0x4E`, immediately after the vector
stub code and a zero word — an image banner block, not a string embedded mid-code. B's first 0x50 bytes are
code, then data; Capstone's linear sweep correctly stops inside the string at `0x40000050` (`"AM C"` read as
`0x43204D41`), which is itself evidence that this is a code/data boundary and not dense code.

**Scope note (new observation, not a contradiction):** `DRAM CODE` also occurs at A+0x310. It is therefore *not*
unique to B; the legacy claim that B contains it is correct, but the string alone cannot identify B. The
`SPCA6500 V000` string is unique in 2.00 (1 occurrence, inside B).

### 3.5 Reset handler (positive architecture evidence)

```
0x40000EC0  mrc  p15, #0, r1, c0, c0, #5   ; CP15 MIDR
0x40000EC4  movw sp, #0
0x40000EC8  movt sp, #0x3f01               ; sp = 0x3F010000
0x40000ECC  ands r1, r1, #3                ; MIDR[1:0]
0x40000ED0  sub  sp, sp, r1, lsl #11       ; stack offset 0/2K/4K/6K from MIDR bits
0x40000ED4  sub  r3, sp, #0x700
0x40000ED8  sub  r2, sp, #0x800
0x40000EDC  sub  r3, r3, #0x10
0x40000EE0  msr  sp_irq, r3                ; banked register writes
0x40000EE4  msr  sp_fiq, r2
0x40000EE8  msr  sp_abt, r2
0x40000EEC  msr  sp_und, r2
```

The MIDR value **feeds a computation** (`ands` then `sub sp, sp, r1, lsl #11`) that sizes the initial stack by
CPU variant — a dependency that random bytes do not produce. Banked `sp_irq/sp_fiq/sp_abt/sp_und` writes exist
only in A32 with the banked-register MSR encoding.

---

## 4. Architecture coherence

### 4.1 Positive evidence (256-instruction windows, Capstone 5.0.7)

| Window | decoded | undef | branches | in-range | 4-aligned | indirect | calls | privileged | push/ldm/stm |
|---|---|---|---|---|---|---|---|---|---|
| A start (`0x200`) | 256 | 0 | 27 | 25 | 25 | 2 | 3 | **11** | 10 |
| A reset (`0x540`) | 256 | 0 | 35 | 23 | 30 | 5 | 11 | **5** | 8 |
| B start (`0x8FE3D20`) | 20 | 0 | 8 | 8 | 8 | 0 | 0 | **1** | 1 |
| B reset (`0x8FE4BE0`) | 256 | 0 | 39 | 21 | 34 | 5 | 14 | **4** | 11 |

(B start stops after 20 instructions because the next word is ASCII `"AM C"` — a genuine data island, not a
decode failure; the window is reported as decoded, not padded.)

Interpretation, with the strength of each piece stated:

1. **Structural** (strong): a 7-entry table of `B` instructions at both image bases, every target 4-aligned and
   inside the image; the 8th entry is handler code. Two independent images share this exact layout.
2. **Semantic** (strong): boot stubs read CP15 MIDR, use its bits to size stacks, write `CPSR`/`CPS` and banked
   mode stacks. The instructions form a meaningful data-flow chain.
3. **Statistical** (strong): 6,352 / 5,493 `ldr`-literal values fall inside `[0x40000000, base+len)` versus
   34 / 79 at the nearest competing base and 0 / 2 at two arbitrary bases (§5).
4. **Decoder agreement** (moderate): my hand-written A32 branch decoder and Capstone agree on every word
   examined. "0 undefined instructions" is **weak** evidence on its own — most 32-bit words decode as some A32
   instruction — so it is not relied on.

### 4.2 Negative control 1 — big-endian A32 (`CS_MODE_BIG_ENDIAN`) on the same bytes

| Window | decoded | branches | in-range | result |
|---|---|---|---|---|
| A start | 4 (stops `0x40000010`) | **0** | 0 | 7-entry vector table gone |
| A reset | 14 (stops `0x40000378`) | **0** | 0 | boot stub gone after 14 instructions |
| B start | 20 | 2 | 2 | word 0 = `cdpge p0, #0, c0, c3, c10, #7` — coprocessor nonsense, not a branch |
| B reset | 8 (stops `0x40000EE0`) | **0** | 0 | banked-MSR block gone |

Word 0 read big-endian is `0xCE0000EA`: `cond=0xC` (GT) with bits 27:24 `= 1110`, i.e. coprocessor-space
`CDP` with coprocessor 0 — an **architecturally UNDEFINED** encoding, not a branch. Under BE the claimed targets
`0x40000340` / `0x40000EC0` are unreachable at instruction 0. The 2 BE "branches" counted in B's first 20 words
are incidental (`blls #0x400003bc` and one other), none of them the claimed reset target; this is a good
illustration that "in-range" alone is weak and the **claimed-target** test is the discriminating one.

Under ARM LE the same bytes give 7 of the first 8 words as branches in both images (the 8th word is handler
code), every target 4-aligned and in-range, with word 0 landing exactly on the claimed reset address.

### 4.3 Negative control 2 — Thumb-2 LE from byte 0

| Window | decoded | branches | in-range | privileged |
|---|---|---|---|---|
| A start | 256 | 6 | 6 | **0** |
| A reset | 11 (stops `0x40000358`) | 5 | **1** | **0** |
| B start | 256 | 18 | 14 | **0** |
| B reset | 15 (stops `0x40000EE0`) | 8 | **1** | **0** |

Under Thumb the first seven words become `lsls r6, r5, #0xe; and.w r0, r0, sb, lsl #2; …` — no branches, so the
vector table disappears; and **every privileged instruction vanishes** (0 vs 11/5/1/4), i.e. the entire
CP15/CPSR/banked-stack story is unsayable in Thumb. At the claimed reset addresses only 11 (A) / 15 (B)
instructions decode before an invalid word, and 4 of 5 (A) / 7 of 8 (B) branches leave the image.

### 4.4 Negative control 3 — AArch64 LE

| Window | decoded | branches |
|---|---|---|
| A start | 7 (stops `0x4000001C` on `0xE24EE004`) | **0** |
| A reset | **0** (first word `0xEE101FB0` is invalid) | **0** |
| B start | 7 (stops `0x4000001C`) | **0** |
| B reset | **0** (first word invalid) | **0** |

The `MRC`/`MSR` words are not AArch64 instructions at all (`MRS` in AArch64 uses a different encoding), so the
reset handlers fail to decode from their **first instruction**. The seven vector branches become `ands`.

### 4.5 Verdict on coherence

A32 little-endian is the only tested interpretation under which the image head is a coherent vector table and
the reset handler is a coherent privileged boot sequence. Under BE, Thumb-2 and AArch64, word 0 is not a branch
(`cdpge` / `lsls` / `ands`) so the claimed reset address is unreachable from the first instruction, and the
seven-word branch table collapses (Thumb and AArch64: zero branches in the first 7 entries; BE: one incidental
conditional branch, none at the claimed target).

---

## 5. Load base `0x40000000` — evidence and limits

Branch arithmetic fixes only *relative* offsets once a base is chosen. The absolute base was tested on primary
evidence: absolute pointers inside the images.

**Test:** resynchronising linear sweep of the first 512 KiB of each image; collect every `ldr rX, [pc, #imm]`
literal value; count how many fall inside `[candidate, candidate+image_length)` (identical window size for every
candidate, so counts are directly comparable).

| Candidate base | A in-image literals (distinct) | B in-image literals (distinct) |
|---|---|---|
| **`0x40000000`** | **6,352** (3,258) | **5,493** (2,981) |
| `0x3F000000` | 34 (10) | 79 (39) |
| `0x50000000` | 0 | 2 (1) |
| `0x20000000` | 0 | 2 (1) |
| random expectation | ~1.5 | ~32 |

That is a ~4,000× (A) and ~170× (B) excess at `0x40000000` over chance, and orders of magnitude above the
competing bases. Some literals point at unmistakable code (`0x40000888` → file `0xA88` = `push {r3, r4, r5, lr}`,
a function prologue; `0x40000200` → `mov r0, #0x10000000`); others point at zero words, consistent with data/BSS
pointers. The `0x3F000000` hits are only ~10 / ~39 distinct values clustered in a narrow band
(`0x3F000200`–`0x3F004FBC`), several of them unaligned (e.g. `0x3F00404A`) — the signature of IEEE-754 float
constants near 0.5, not of an image full of absolute addresses.

**Residual alternative:** a table of data constants that happen to be drawn from a 666 KB-wide window of the
32-bit space. Implausible because real constants cluster at a few values (as the `0x3F00xxxx` band does: 10 / 39
distinct), whereas these are 3,258 / 2,981 distinct values spread across the whole image. Not formally excluded.

**Attempted falsifier that failed to discriminate (recorded honestly):** I tested whether a literal's loaded
register is used as a base register within the next four instructions — 6.6% (A) / 12.3% (B) for in-range
literals versus 60% for out-of-range literals. The control rate being *higher* shows the instrument is dominated
by misdecoded data islands, so it is **not** usable as evidence either way. This is why the base grade is
"strong/PROVISIONAL" rather than CONFIRMED.

**Do not overstate:** `0x40000000` is consistent with every branch target and strongly supported by pointer
statistics, but no single pointer has been followed to a demonstrated dereference. The `sp = 0x3F010000`
constant is the only other absolute address in the boot path; it is just under 16 MiB below the proposed base and is
consistent with a DRAM region spanning `0x40000000` with stacks placed below it, but it neither proves nor
refutes the base. No memory map beyond "image linked at 0x40000000 (assumed), stack top 0x3F010000" is claimed.

---

## 6. Per-claim verdict table

| # | Claim (legacy) | Verdict | Evidence | What would change it |
|---|---|---|---|---|
| A1 | Range `[0x200, 0xA2C00)` | **PASS** | length `0xA2A00`; hash matches via two toolchains; boundaries = container header end / HDR1 | a differing byte in the range |
| A2 | Length 666,112 | **PASS** | arithmetic + hash | — |
| A3 | First word `0xEA0000CE` | **PASS** | read at `0x200` | — |
| A4 | Reset target runtime `0x40000340` = file `0x540` | **PASS** | `0x200+8+0xCE*4 = 0x540`; `0x40000000+0x340 = 0x40000340`; 4-aligned, in-range | a base mapping other than package-start (would shift by `0x200`, but the legacy numbers are self-consistent) |
| A5 | Base `0x40000000` | **PASS (strong, statistical)** | 6,352 vs 34/0/0 in-image pointer literals | following a pointer to a real dereference failing; or a competing base showing comparable density |
| A6 | "Executable begins at `0x200`, not `0x540`" | **PASS** | `0x200` is the image base / vector table, `0x540` the reset entry; extractor must start at `0x200` | — (clarification, not a contradiction) |
| A7 | Same range/hash in other 3 versions | **PASS** | 4/4 identical hash, word0, reset target | — |
| B1 | Range `[0x8FE3D20, 0x9E1C120)` | **PASS** | hash matches (2 toolchains); start = slot `0x1C`, end = slot `0x24` = HDR3 | — |
| B2 | Length 14,910,464 | **PASS** | `0xE38400`; arithmetic | — |
| B3 | Markers present | **PASS** | `SPCA6500 V000` ×1 @ `0x8FE3D60` (+0x40); `DRAM CODE` ×2, one @ `0x8FE3D6E` (+0x4E) | — (note: `DRAM CODE` is not B-unique) |
| B4 | Reset vector `0x40000EC0` | **PASS** | `0x8FE3D20+8+0x3AE*4 = 0x8FE4BE0`; `+0xEC0` = `0x40000EC0`; 4-aligned, in-range | — |
| B5 | Vector-table coherence | **PASS** | 7 `B` entries, all targets 4-aligned in-range; word7 = handler code, not a branch | a target outside the image |
| B6 | Base `0x40000000` | **PASS (strong, statistical)** | 5,493 vs 79/2/2 | as A5 |
| B7 | Header slot `0x1C` = `0x8FE3D20` | **PASS** | read directly; equals B start | — |
| B8 | End coincides with next container structure | **PASS (new)** | slot `0x24` → `SUNP BURN HDR 3` at exactly `0x9E1C120`; HDR3 identity → slot `0x28` | — |
| C1 | Executables are 32-bit ARM | **PASS (strong)** | vector tables + CP15/MIDR/CPSR/banked-SP boot stubs + pointer density; BE/Thumb/A64 controls fail numerically | a competing decode producing a coherent vector table + privileged boot stub |
| C2 | Little-endian | **PASS (strong)** | BE word0 = `0xCE0000EA` = UNDEFINED CDP-to-p0, not a branch; at most 1 of 7 table entries is an incidental branch, none at the claimed target | — |
| C3 | Specifically **ARMv7** | **INCONCLUSIVE** | `movw/movt` ⇒ ≥ARMv6T2; `cps`, banked MSR consistent with v7; **v8-A in A32 mode is not excluded** by any instruction seen | a v7-only instruction, or a v8-only A32 feature, in a wider decode |
| C4 | Ghidra `ARM:LE:32:v7` is adequate | **PASS (as a working assumption)** | all decoded startup instructions are legal A32 under v7; no mis-decode observed in our decode | a v8-only encoding appearing at startup |

**Contradictions with the legacy claims: none.** Two refinements: (i) the legacy's absolute base and target
numbers are only self-consistent under the *package-start* mapping, which should be stated explicitly in any
extraction manifest; (ii) `DRAM CODE` is not unique to B.

---

## 7. What remains unresolved

1. **ARMv7 vs ARMv8-A (A32).** These bytes contain nothing that distinguishes them. The legacy warning (Ghidra's
   v8 selection mis-decodes some privileged startup instructions) is a tooling note, not evidence; our Capstone
   decode shows no such mis-decode under A32 at all. A wider decode looking for A32 encodings that exist
   only in ARMv8-A (e.g. `ERET`) could settle it later, but it does not block extraction.
2. **Absolute base proof.** Statistical only (§5). The clean falsifier is to follow one literal to a dereference
   inside decoded code.
3. **What A and B do.** Out of scope here by instruction; no function was named, no call graph built. The
   presence of `mrs r0, spsr` and banked stack setup is *consistent with* an exception-based RTOS but does not
   identify ThreadX or any AMP arrangement — those legacy §5 claims are **not verified** and remain future T-015
   material.
4. **A's trailer/gap semantics** (`0x154A` after B, `0x500` trailer) are T-013/H4 territory, untouched here.

---

## 8. Minimal extraction proposal (draft only — nothing extracted)

Not approved, not performed. Requires explicit owner/coordinator approval of input, output path and scope, per
`AGENTS.md`.

**Proposed output directory:** `firmware/extracted/2.00/`

| # | Source range (2.00) | Output file | Size | SHA-256 to record | REA language | Load base |
|---|---|---|---|---|---|---|
| 1 | `[0x8FE3D20, 0x9E1C120)` | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | `ARM:LE:32:v7` | `0x40000000` (image start → base; **assumption**, see §5) |
| 2 | `[0x200, 0xA2C00)` | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | `ARM:LE:32:v7` | `0x40000000` |

**Extractor requirement (legacy warning confirmed):** for the updater, extraction **must begin at `0x200`**, not
`0x540`. Starting at `0x540` would silently drop the vector table, the handler stub, the `DRAM CODE` banner and
the image identity, and would produce a file whose base `0x40000000` would be wrong by `0x200`. For B, start at
`0x8FE3D20` (header slot `0x1C`).

**Manifest fields to record per file:** source path, full-file SHA-256, exact `[start,end)`, output size and
SHA-256, tool + command, and the base mapping ("image byte 0 ↔ `0x40000000`").

**First targeted REA question (B, higher value):**
> With language `ARM:LE:32:v7` and base `0x40000000`, disassemble the reset routine at `0x40000EC0`. Resolve the
> callees of its first 64 instructions (the `BL` targets after the CP15/stack setup) and report: callee
> addresses, whether each callee lies inside B, what the first basic block of each does, and which callee looks
> like the C-runtime / OS entry. Record callers/callees, address, evidence and confidence per function.

Rationale: it is bounded, falsifiable, and answers "what is this image" without whole-firmware decompilation. It
also directly tests the load-base assumption (callee addresses must be in-range) and would settle §7.2 if a
literal is followed to a dereference.

**Second (small):** disassemble A at `0x40000340` and identify the updater's first external interaction (the
callee(s) reached from the boot stub), to confirm A is a self-contained updater rather than a stub that jumps
into B.

---

## 9. Reproduction

```
python3 scripts/disassembly/verify_exec_candidates.py
```

Deterministic; prints every number cited above (214 lines). Full tool log, exact commands, second-toolchain
hashes and the negative controls on the hashing step: `research/disassembly/tool-reproduction.md`.

**Files intentionally not produced:** `research/disassembly/function-index.md` — no function was mapped or named
in this task (explicit budget limit: "do not map functions"), so there is nothing to index. On architecture, this
report (§§4–7) is the current assessment; no separate `architecture-assessment.md` is needed until the extraction
in §8 is approved and a real Ghidra/REA pass can say more than the four points above.
