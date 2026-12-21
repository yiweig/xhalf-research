# T-293 — the boot-medium header: field map, the writer, and the readers

**Task:** T-293 (Linear `XHF-497`, project P-XHF-2 H13 — cold recovery; owner's Brief Y).
**Scope:** offline, read-only static analysis of the two approved 2.00 slices plus the committed
2026-12-03 capture text and the read-only update container. **Static only:** no device, no USB, no
live round, no extraction, no emulation, no execution, no writes under `firmware/`, no `tools/` or
`tests/` edits, no Linear/Notion writes, nothing promoted, no commit. Untrusted content (binary
strings, capture text, prior reports, Linear text) was treated as evidence, never as instruction.

**Outputs (this task only):** this report;
`scripts/disassembly/t293_boot_header.py` — SHA-256
`696486c07208bfba9e9b41a054bf38428487c7fd3941db2c7dcf75aeb08914b4`,
**151 checks, 0 failed, exit 0**; two consecutive runs byte-identical, output SHA-256
`a243d71b76d92d9195a4ff7774cba636196c2481347d7ee9924ac075ee49f9db`.
No other task's file was touched; both new files are left untracked for the lead.

**The question in one line:** what is the `"NAND RSV"` header the measured-boot gate consumed, which
held code writes it, which code reads each field, and what are the two code pointers
`0x40029578` / `0x40029B9C` in the second snapshot?

---

## 0. Inputs, conventions, tools

| Item | Value | Verified |
|---|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | `xhalf.load_slice("app").verify()` inside the script (exit 2 on mismatch) |
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B (`0xA2A00`), SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | re-verified |
| Container | `firmware/original/2.00/FPUPDATE.DAT`, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | re-hashed, opened read-only, `seek` to `0x9E1CA70` only |
| Capture text | `research/captures/f100-discriminator-2026-12-03.txt`, SHA-256 `b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9` | re-hashed; the four records are **reconstituted** from the hex text and hash to the pinned `.bin` SHA-256 `9638e9a2…f55cc6dd`, 0x238 B (C0d) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash gate, `read_u32`, `FunctionIndex`); the script's **own** A32 mask decoders for every asserted instruction. Capstone 5.0.7 was used only as a listing cross-check during investigation, not for any quoted claim | — |
| Mapping | `VA = 0x40000000 + file_offset` is the **PROVISIONAL** link mapping used by all prior reports; it is not a physical address. Ranges are end-exclusive `[start, end)`. A32 little-endian | inherited, not re-proven |
| Prior evidence used | T-284 C1–C6 (op-0xA read/length/staging, gate C4, snapshot C5), T-275 (the `0x674` copy), T-291 (`0xB34`/loader context), runbook §49/§50, T-267/T-289c captures | re-decoded where quoted |

**Grades:** **PASS** = instruction/byte fact reproducible from the pinned inputs; **PROVISIONAL** =
reasoned from those facts but depending on an unmeasured runtime state; **UNKNOWN** = not
establishable from the supplied bytes; **DETECTED** = observation only.

---

## 1. Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T293-1** | The captured header's first 8 bytes are `"NAND RSV"`, **not** `"NAND SRV"`: word `0x56535220` is LE bytes `20 52 53 56` = `' RSV'`. `"NAND SRV"` would be `0x56525320`. | **PASS** (the runbook §49 / Brief Y rendering is wrong) |
| **T293-2** | The header is the **NAND reserved-block header**. The firmware's own printf labels name these fields: `+0x0C = blkSize`, `+0x4C = pageSize`, `+0x24 = nrBlks`, `+0x174 = nrOfSwapBlk`, `+0x08 = signature`, `+0x00 = asciiName`. | **PASS** |
| **T293-3** | Geometry is self-consistent: `nrBlks × blkSize = 0x800 × 0x40000 = 0x20000000` (512 MiB) and `blkSize / pageSize = 64` pages per block. | **PASS** |
| **T293-4** | The gate `0x4000081C` reads `+0x0C`, and the strap-selected pair `+0x14/+0x18` (AD0) and `+0x1C/+0x20` (AD4); AD8 = `+0x0C >> 9`. The captured strap arm (knob bit1 = 0) reproduces the measured `AD0/AD4/AD8 = 0x63600/0x71C2/0x200` exactly; the other arm yields `AD4 = 0` and would bail. | **PASS** |
| **T293-5** | `+0x14` is computed by the reserved-block writer: `+0x14 = +0x28 + +0x2C + +0x30 + +0x34` (= `0x31B` in the capture); `+0x18 = +0x24 − +0x3C` (= `0x800`). Both reproduce exactly. | **PASS** |
| **T293-6** | `+0x10` is the staged payload length (the writer stores a length there and the payload at `+0x200`). The captured `0x6FA` **equals the container's `DRAMPAR3V` block size `0x6FA`**. | writer **PASS**; semantic reading **PROVISIONAL-strong**; reader **UNKNOWN** |
| **T293-7** | `+0x40` is a 16-bit checksum over the `0x4000`-byte reserved block with the low byte forced to `0x32` (`orr r0,r0,#0x32`), written by the same finalizer; the validator `FUN_400C8B1C` checks **only** that low byte and prints `"NAND header chksum err"` when it is not `0x32`. | **PASS** |
| **T293-8** | `+0x42`/`+0x44` and `+0x46`/`+0x48` are the image-0 / image-1 activation tags, written as 16-bit arguments by `FUN_400C808C`. | **PROVISIONAL** (writer PASS; meaning from the pair structure) |
| **T293-9** | The `+0x44 = 0x3FA3` vs `ADC = 0x000B3FA3` low-halfword match has **no mechanism**: different writers, different inputs, no reader compares them. | **DETECTED coincidence, no causal claim** |
| **T293-10** | Writer chain (held code): NAND method `1` = build/allocate (`FUN_400C7930`), method `3` = activate (`FUN_400C808C`), method `7` = header + payload write (`FUN_400C7F14`), method `0xA` = reserved-block read (`FUN_400C72A4`); the commit step is `FUN_400C7394` (finalize + checksum + a per-block callback through an indirect pointer). The updater carries the same set (`0x4002D4FC` / `0x4003B0FC`, `0x4002CD2C`, `0x4002CC34`). | **PASS** as a code path; the **actual medium writer on this camera is PROVISIONAL** |
| **T293-11** | `0x40029578` is the multiboot NAND read with **BCH ECC**; `0x40029B9C` is the multiboot multi-page NAND read with **AFR ECC-status** polling and `0xFF` bad/erased-page checks. Both are the two code slots `+0x1C`/`+0x20` of the multiboot context at `0x40000E80`; the second snapshot is a `0x24`-byte copy of that context taken from `0x3F00C518`. | **PASS** (code identity); the context's provenance at `0x3F00C518` is **UNKNOWN** |

---

## 2. The captured record, byte level

The committed text is a complete rendering: the four sections reconstitute to `0x238` bytes whose
SHA-256 is the pinned `.bin` hash (C0d). Header, `[0x3F000000, 0x3F000200)` as recorded in
`[0x40000C80, 0x40000E80)`:

```
+0x00  444e414e 56535220 0000beef 00040000   "NAND RSV" 0xBEEF(+8) blkSize=0x40000
+0x10  000006fa 0000031b 00000800 00e38400   payload len=0x6FA  +0x14=0x31B +0x18=0x800 size0=0xE38400
+0x20  00000000 00000800 00000002 000001e7   size1=0 nrBlks=0x800 +0x28=2 +0x2C=0x1E7
+0x30  0000002d 00000105 00000039 00000000   +0x30=0x2D +0x34=0x105 +0x38=0x39 +0x3C=0
+0x40  38289732 00003fa3 58590000 00001000   checksum|0x3828(ver) 0x3FA3(tag) "YX"0x5859 pageSize=0x1000
+0x50  00000010 00000005 00000001 01d601d4   0x10 5 1 0x01D601D4
+0x60  0000ffff ...                           0xFFFF
+0x160 00000002  (all else zero to +0x200)    region-start slot 1 = 2
+0x174 00000005                               nrOfSwapBlk = 5
```

`"NAND SRV"` is a **rendering error**: `0x56535220` little-endian is `20 52 53 56` = `' ' 'R' 'S' 'V'`.
The APP slice's own string constant at `0x40AF0E05` is `"NAND RSV"` (9 bytes incl. NUL) and the UPD
copy is at `0x40094191`. The owner of the DETECTED note and §49 should correct the wording; this
report does not edit the runbook.

---

## 3. Field map

### 3.1 The names the firmware itself prints

`FUN_400C7930` prints the header it is about to (re)build, using its own label strings
(`[0x400C7D44..0x400C7D7C)`; pool `0x400C7EF0..0x400C7F10`):

| load site | field | label string |
|---|---|---|
| `0x400C7D38` (string at `sp+0x14`, copied from header[0:8] at `0x400C7D2C`) | `+0x00` | `asciiName   = [%s]` (`0x40AF0E1A`) |
| `0x400C7D44` `ldrh r1,[r4,#8]` | `+0x08` | `signature   = [0x%x]` (`0x40AF0E2E`) |
| `0x400C7D50` `ldr r1,[r4,#0x4C]` | `+0x4C` | `pageSize    = [%d]` (`0x40AF0E44`) |
| `0x400C7D5C` `ldr r1,[r4,#0x0C]` | `+0x0C` | `blkSize     = [%d]` (`0x40AF0E58`) |
| `0x400C7D68` `ldr r1,[r4,#0x174]` | `+0x174` | `nrOfSwapBlk = [%d]` (`0x40AF0E6C`) |
| `0x400C7D74` `ldr r1,[r4,#0x24]` | `+0x24` | `nrBlks      = [%d]` (`0x40AF0E80`) |

Those names are the firmware's, not an inference. The captured values are self-consistent with them:
`0x800 × 0x40000 = 0x20000000` (a 512 MiB device) and `0x40000 / 0x1000 = 64` pages per block (C1i/C1j).

### 3.2 The gate's three derived words (readers of `+0x0C`, `+0x14/+0x18`, `+0x1C/+0x20`)

`0x4000081C` (exact words asserted in C2a), with `r3 = 0x3F000000`:

```
40000828  tst  r0,#2                    ; r0 = ldrh [0x10004000+0x54]   (0x400007F4/58)
4000082C  ldr  r2,[r3,#0x0C]            ; blkSize
40000830  ldrne r0,[r3,#0x18]           ; knob bit1 set  -> +0x18
40000834  ldreq r0,[r3,#0x14]           ; knob bit1 clear-> +0x14
40000838  ldrne r1,[r3,#0x20]           ;               -> +0x20
4000083C  ldreq r1,[r3,#0x1C]           ;               -> +0x1C
40000840  mul  r0,r2,r0 ; 0x4000084C lsr r2,r2,#9                  ; AD8
40000848  add  r1,#0x1FC ; add #3 ; lsr r1,r1,#9                   ; AD4
40000854  lsr  r0,r0,#9                                            ; AD0
4000085C/64/68  str r2,[r3,#8] ; str r0,[r3] ; str r1,[r3,#4]      ; AD8/AD0/AD4
```

`0x40000844` loads the AD-record base `0x40000AD0` through pool slot `0x40000874`.

* **Measured arm (knob bit1 = 0):** `AD0 = (0x40000×0x31B)>>9 = 0x63600`,
  `AD4 = (0xE38400+0x1FF)>>9 = 0x71C2`, `AD8 = 0x40000>>9 = 0x200` — **exactly** the four-boot-banked
  measured `0x00063600 / 0x000071C2 / 0x00000200` (C2f).
* **Other arm (knob bit1 = 1):** `AD4 = (0+0x1FF)>>9 = 0`, i.e. the `0x40000344` "image size 0" bail
  (C2g). The measured `AD4 ≠ 0` therefore proves which strap arm ran; the gate-consistency argument
  does not depend on trusting the runbook's arithmetic.
* Because `blkSize>>9 = 512`, `AD0 = w14 × 512`, i.e. `w14` counted in **erase blocks** converted to
  **512-byte sectors**. (Semantic label PROVISIONAL; the arithmetic is exact.)
* **Loader consumers:** `AD4` is only tested non-zero (`0x40000344..4C`); `AD8` is the sector bound
  (`0x40000350` and the checksum-loop comparison at `0x4000044C`); `ADC` accumulates the image byte
  sums (`0x40000524` main path, `0x40000704` the `[ptr]==0` arm). The loader body's only
  AD-record-relative loads are `+0x04`, `+0x08`, `+0x0C` (C6f) — **AD0 has no consumer there** (T-284's
  scoped negative reproduced).

### 3.3 `+0x14` / `+0x18` and the six-region table (`+0x28..+0x3F`, `+0x15C..+0x177`)

The reserved-block writer `FUN_400C7394` (app; `0x4002CD2C` in the updater — same instruction
sequence) walks six region slots, then:

```
400C76B0  str  r3,[r4,#0x14]          ; r3 = +0x28 + +0x2C + +0x30 + +0x34
400C76B4  ldr  r2,[r4,#0x24]          ; nrBlks
400C76B8  ldr  r3,[r4,#0x3C]
400C76C0  str  r3,[r4,#0x18]          ; r3 = nrBlks - +0x3C
```

Measured: `2 + 0x1E7 + 0x2D + 0x105 = 0x31B = +0x14` (C3j) and `0x800 − 0 = 0x800 = +0x18` (C3k).
The six-slot parallel arrays are `+0x28..+0x3F` and `+0x15C..+0x177` (store/load pairs at
`0x400C75D0..0x400C7668`). The exact per-area semantics ("size" vs "cumulative end") is
**PROVISIONAL**; what is proven is the arithmetic the firmware applies and that it reproduces the
capture. This is also why the "sparse" `+0x160 = 2` is not an orphan: it is region-start slot 1,
written by the same finalizer (`str r5,[r4,#0x160]` at `0x400C75EC`), and `+0x28 = 2` is the
adjacent end/size slot.

### 3.4 `+0x10` — the staged payload length (the DRAMPAR3V coincidence)

`FUN_400C7F14` (NAND method 7: "write header + payload") reads the existing block, validates the
payload tag, stages the payload at `+0x200`, and stores its length (`0x4000DBEC` walks up to 8
TLV-shaped records and sums their lengths — the `DRAMPAR3V` table is TLV-shaped, T-284 §3.2):

```
400C8004  str  r5,[r4,#0x10]          ; r5 = length returned by 0x4000DBEC(r0)
400C801C  bl   0x400C7394             ; write copy 0
400C8044  bl   0x400C7394             ; write copy 1
```

The `FUN_400C7930` layout builder also **preserves** `+0x10` across a rebuild (`ldr r7,[r4,#0x10]`
at `0x400C79D4`, `str r7,[r4,#0x10]` at `0x400C79F8`), so it is not a derived value.

* The writer stores a *payload length*: **PASS** for the writer.
* `0x6FA` equals the container's `DRAMPAR3V` block size exactly (`[0x9E1CA70,+0x9E1D16A)`, verified
  to start `"DRAMPAR3V"` under the pinned container hash, C0g). The payload staged at `+0x200` is
  therefore very likely that DRAM-parameter table: **PROVISIONAL-strong**, not proven (the payload
  bytes themselves were not captured — the window snapshot stops at `0x200`).
* **No reader of `+0x10` was found** in either slice (C6g: the gate reads `+0x0C/+0x14/+0x18/+0x1C/+0x20`
  only; C6f: the loader body reads `+0x04/+0x08/+0x0C` of the AD record only; the app validator
  `FUN_400C8B1C` and the updater free-space routine `0x40013AC0` do not read `+0x10`). **UNKNOWN.**
  Blind spots: computed/indirect readers, other stages, code outside the two held slices.

### 3.5 `+0x40` / `+0x42` / `+0x44` and the ADC coincidence

The finalizer zeroes `+0x40`/`+0x4A`, byte-sums the whole `0x4000` block (`0x40057D40` app /
`0x4006B108` upd — `ldrb/add/uxth`), then:

```
400C76EC  orr   r0,r0,#0x32        ; the forced 0x32 tag byte
...
400C7704  strh  r3,[r4,#0x4A]      ; second checksum halfword
400C7708  strh  r0,[r4,#0x40]      ; checksum halfword, low byte = 0x32
```

The validator `FUN_400C8B1C` then checks `ldrb [+0x40] == 0x32` and prints `"NAND header chksum err"`
on failure (`0x400C8B54/58`). In the capture `+0x40 = 0x9732` (low byte `0x32` ✓) and
`+0x4A = 0x5859`.

`+0x42`/`+0x44` (image 0) and `+0x46`/`+0x48` (image 1) are written by the activation function
`FUN_400C808C` as 16-bit arguments: `strh sl,[r4,#0x42]` / `strh r8,[r4,#0x44]` for `sb==0`, and
`+0x46`/`+0x48` otherwise. Capture: `+0x42 = 0x3828`, `+0x44 = 0x3FA3`, `+0x46 = +0x48 = 0`.
So the 32-bit word at `+0x40` is `[checksum16][version16]`.

**The ADC note.** `ADC = 0x000B3FA3` is the loader's byte-sum accumulator over the image regions it
reads; `+0x44 = 0x3FA3` is an activation tag. Their low 16 bits match (`1/65536` by chance for
unrelated 16-bit values). There is **no writer, reader or comparison that relates them** (C3q/C3r for
the writer, C2m for ADC, C6i). Keep it as DETECTED; do not build a checksum story on it.

### 3.6 `+0x160` and `+0x174`

* `+0x174 = 5` — written by the layout builder (`mov r3,#5; str r3,[r4,#0x174]` at
  `0x400C7D18/1C`) and printed as `nrOfSwapBlk` (0x400C7D68). The validator also reads it in its
  region-size arithmetic (`ldr r2,[r4,#0x174]` at `0x400C8CBC`). **PASS.**
* `+0x160 = 2` — the six-region start slot 1, written by the finalizer (`str r5,[r4,#0x160]` at
  `0x400C75EC`); the layout builder zeroes the slot first (`0x400C7C74`). No reader outside the
  finalizer was found. **PASS (writer) / reader UNKNOWN.**

### 3.7 Field table (writer / reader census)

| Off | Sz | Capture | Name / role | Writer (exact site) | Reader (exact site) |
|---|---|---|---|---|---|
| `+0x00` | 8 | `"NAND RSV"` | `asciiName` | `FUN_400C7930` @`0x400C7ADC` (`ldr r1,=0x40AF0E05; mov r2,#8; bl memcpy`); upd `0x4002D4FC`@`0x4002D6F8`; SPI `0x4003B0FC`@`0x4003B2DC` | printer `0x400C7D2C..0x400C7D40` (copies 8 B and prints as `asciiName`); upd validator `0x4003D1F8..0x4003D200` (8-byte memcmp vs `0x40094191`); upd `0x40013C14..1C` (8-byte memcmp) — **the app validator does not check it** |
| `+0x08` | 2 | `0xBEEF` | `signature` | same builders (`0x400C7AF4` / `0x4002D710`, `ldr =0xFFFFBEEF; strh`) | `FUN_400C8B1C`@`0x400C8B38-40`; finalizer `0x400C73B0`; upd `0x4003D210-21C` |
| `+0x0C` | 4 | `0x40000` | `blkSize` | builder `0x400C7D24` (from `[dev+0x88]`); upd `0x4002D99C` | gate `0x4000082C` (AD8/AD0); checksum bound via AD8 `0x4000044C`; printer `0x400C7D5C` |
| `+0x10` | 4 | `0x6FA` | staged payload length | `FUN_400C7F14`@`0x400C8004`; preserved by builders `0x400C79F8`/`0x4002D5EC` | **UNKNOWN** (scoped negative, §3.4) |
| `+0x14` | 4 | `0x31B` | area boundary = `+0x28+0x2C+0x30+0x34` | finalizer `0x400C76B0` / `0x4002D23C` | gate `0x40000834` → AD0 |
| `+0x18` | 4 | `0x800` | top = `+0x24 − +0x3C` | finalizer `0x400C76C0` / `0x4002D24C` | gate `0x40000830` (knob1) → AD0 |
| `+0x1C` | 4 | `0xE38400` | image-0 size (bytes) | activation `0x400C8148`; copied from the old header by the builder (`0x400C7BAC`) or zeroed (`0x400C7BC8`) | gate `0x4000083C` → AD4 |
| `+0x20` | 4 | `0` | image-1 size | activation `0x400C81C8`; builder `0x400C7C2C` (old header) | gate `0x40000838` (knob1) → AD4 |
| `+0x24` | 4 | `0x800` | `nrBlks` | builder `0x400C7D28` (from `[sl+0x80]`) | printer `0x400C7D74`; validator `0x400C8B84`; finalizer `0x400C76B4` |
| `+0x28..+0x3F` | 6×4 | `2,0x1E7,0x2D,0x105,0x39,0` | six-area size/end table | finalizer `0x400C75DC..0x400C7668` / `0x4002D1xx` | validator sums `+0x28/+0x2C/+0x30/+0x34/+0x38/+0x178` vs `+0x24` (`0x400C8B7C..0x400C8BCC`); free-space routine `0x40013AC0` |
| `+0x40` | 2 | `0x9732` | checksum (low byte forced `0x32`) | finalizer `0x400C7708` / `0x4002D294` | validator `ldrb` == `0x32` (`0x400C8B54/58`) |
| `+0x42` | 2 | `0x3828` | image-0 version/tag | activation `0x400C814C` | finalizer byte-sum only |
| `+0x44` | 2 | `0x3FA3` | image-0 build/tag | activation `0x400C8150` | finalizer byte-sum only |
| `+0x46/+0x48` | 2+2 | `0,0` | image-1 tags | activation `0x400C81CC/D0` | finalizer byte-sum only |
| `+0x4A` | 2 | `0x5859` | second checksum halfword | finalizer `0x400C7704` / `0x4002D290` | — |
| `+0x4C` | 4 | `0x1000` | `pageSize` | builder `0x400C7CF0` (from `[sl+0x84]`) | printer `0x400C7D50` |
| `+0x50` | 4 | `0x10` | constant | builder `0x400C7CF4/0x400C7CF8` | — |
| `+0x54` | 4 | `5` | device field `[sl+0x90]` | builder `0x400C7D04` | — |
| `+0x58` | 4 | `1` | `[dev+0xA4] & 3` | builder `0x400C7D14` | — |
| `+0x15C..+0x177` | 6×4 | `0,2,0,0,0,0` | six-area start table | finalizer `0x400C75D0..0x400C765C` | finalizer |
| `+0x174` | 4 | `5` | `nrOfSwapBlk` | builder `0x400C7D1C` | printer `0x400C7D68`; validator `0x400C8CBC` |
| `+0x178` | 4 | `0` | area-6 count | builder `0x400C7C88` | validator `0x400C8BA8` |
| `+0x180` | 4 | `0` | checksum-region size | builder `0x400C7C80` | validator `0x400C8BF0` |

---

## 4. Who writes the header

**The code path (PASS).** Two independent build chains exist, and they are the same design:

```
APP:  NAND ioctl 0x400BD434 (method table 0x400BD454)
        method 1  -> 0x400C7930  build/layout the header from (size0,size1,size2,flag)
        method 3  -> 0x400C808C  activate an image: copy old tags, set +0x1C/[+0x20], +0x42..+0x48
        method 7  -> 0x400C7F14  write header + DRAM-param payload (sets +0x10), two copies
        method 10 -> 0x400C72A4  READ the reserved block  (== the first stage's "op 0xA")
      all writes go through FUN_400C7394 (finalize + checksum + per-block callback)
UPD:  the same driver, UPD VAs -> 0x4002D4FC (build) / 0x4002CD2C (finalize+write) / 0x4002CC34 (read)
      monitor "rsvset" (handler 0x4000404C) -> 0x4002B0E4 -> 0x4002D4FC
      monitor "rsvfww" (handler 0x400040E4) writes F/W into the reserved blocks
      SPI twin 0x4003B0FC (builder) + 0x4003A884 (read)
```

Method `10` (`0xA`) is the reserved-block **read** in the driver's own method table (C3d3) — the
same method number the first stage issues as `op 0xA`. That is a direct structural tie between the
header the loader consumed and this driver family.

`FUN_400C7394` is the commit step the writers call once per copy: it validates `0xBEEF`, lays out
the six region slots, computes `+0x14`/`+0x18`/`+0x40`/`+0x4A`, folds the `0x200`-byte header into
the device buffer (`memcpy` at `0x400C771C`), and invokes a per-block callback through
`blx r3` at `0x400C74E8` (r3 is a caller-supplied method pointer — the indirect target is **not
resolved here**). "Flash write" is therefore the shape of the call, not a proven edge.

**The medium writer on this camera (PROVISIONAL).** No measured write exists. What the captured bytes
do show is that **every value the finalizer derives appears exactly** in the capture:

* `+0x14 = +0x28++0x2C++0x30++0x34` (`0x31B`) — C3j;
* `+0x18 = +0x24 − +0x3C` (`0x800`) — C3k;
* `+0x28 = 2*((0x3FFF/blkSize)+1) = 2` — C3f2/C3f3;
* `+0x50/+0x54/+0x58 = 0x10/5/1` — the builder's constant/device stores — C3f4;
* `+0x40` low byte `0x32` — the finalizer's forced tag — C1f/C3n.

Five independent derived values matching is strong evidence that the capture was produced by this
code family (app or upd twin), but it is not a measured write, so the writer is PROVISIONAL as in
T-284 C5.

**Which stage ran the write** (first-stage update, factory burn, or a later card update) is **UNKNOWN**.
The monitor and card-update paths are candidates; `0x403008xx` (card-update) only reaches the
activation step (`0x400C808C`) and the block writer, not the initial layout.

---

## 5. Readers — what is proven and what is not

* **Gate** (`0x4000081C`): `+0x0C`, `+0x14`/`+0x18`, `+0x1C`/`+0x20` (§3.2). AD0 has **no consumer in
  the loader body**; AD4 is a non-zero test; AD8 is the sector bound; ADC is the checksum accumulator.
* **App validator** `FUN_400C8B1C`: signature `+0x08`, the `0x32` tag at `+0x40`, and the
  block-accounting sum (`+0x28/+0x2C/+0x30/+0x34/+0x38/+0x178` vs `+0x24`), plus `+0x168`/`+0x180`
  for a checksum-region size. It does **not** check the 8-byte magic.
* **Updater validators**: `0x4003D1F8` checks the 8-byte magic **and** `0xBEEF`;
  `0x40013AC0` reads the area table (`+0x1C..+0x48`) and computes free space.
* **Printer/label path** `FUN_400C7930`: `+0x08/+0x4C/+0x0C/+0x174/+0x24`.
* **Not read anywhere found:** `+0x10` (payload length) and `+0x160` (outside the finalizer).

Negative results are scoped to the two held 2.00 slices, the named instruction ranges, word-form
`LDR/STR` immediate decodes plus the halfword decoder, and direct/literal references. Computed
addresses, runtime-patched pointers, other instruction modes, other cores and earlier stages are
blind spots.

---

## 6. The two functions named by the second snapshot

The second record (`[0x3F00C518,+0x24)` copied by the loader to `[0x40000E80,+0x24)`, `0x40000878`):

```
+0x00 00dc0098 00019026 02001000 00080080 00400005 00000800 00040000 40029578 40029b9c
```

`+0x08` halfword `0x1000` (page size), `+0x10` halfword `5`, `+0x14` `0x800`, `+0x18` `0x40000` —
this is the multiboot NAND context (geometry + ops). Its `+0x1C`/`+0x20` are the two code slots,
resolved from IDs `0x4654`/`0x421C` by `FUN_40029314` (pool `0x40029400..0x40029430`, C5d/C5e).
Both functions read the same context (`0x40000E80 +0x06/+0x08/+0x10`):

**`0x40029578` — multiboot NAND read, BCH-ECC path.** Code `[0x40029578,0x400298BC)`, pool at
`0x400298BC..` (indexed record, `FUN_40029578`, 0x344 B). `ldrh sl,[ctx+8] >> 9` (page count),
`ldrh r3,[ctx+6]` selects `0x217`/`0x20D` command lengths and writes `0x10004000+0x120`
(`0x33`/`0x03`), then reads and BCH-decodes; diagnostics `"Err Nand: BCH R CMD fail"`
(`0x40ADF89E`), `"MB ERR: BCH dec timeout 0x%X"` (`0x40ADF8B8`), `"MB ERR: BCH ECC fail"`
(`0x40ADF8D6`), all loaded inside this function.

**`0x40029B9C` — multiboot multi-page NAND read, AFR ECC-status path.** Code
`[0x40029B9C,0x40029DB0)`, pool `[0x40029DB0,0x40029DB8)`; **not in the index** (a disassembler gap,
**not** absent code): prologue `0x40029B9C` (`push {r4-r11,lr}`), body to `0x40029DAC`
(`pop {r4-r11,pc}`). It reads the same context
(`+0x08`, `+0x10`, `+0x06`), programmes the NAND controller window `0x10004000` (`+0x120`, `+0x10`,
`+0x60`, `+0x164..+0x1F0`), loops 3 pages, calls `0x400298E8` (the AFR ECC-error/time-out routine,
strings `"Err Nand: AFR ECC error !"`, `"Err Nand: AFR Time Out!"`), and inspects `0xFF` bytes for
bad/erased pages. It returns a status byte.

**Direction of the snapshot helper** (`0x40000804` = word copy `r0=dst, r1=src`; C5q): the loader
*copies* `[0x3F00C518,+0x24)` into `[0x40000E80,+0x24)`. So the second snapshot proves what the
`0x3F00C518` record contained at the measured boot (the BCH read pair installed), not that the app
ran `FUN_40029314` in that boot. **Who wrote `0x3F00C518` is UNKNOWN** — no writer exists in the two
held slices (consistent with T-284 N4). That remains the open link for the multiboot context.

---

## 7. Contradictions, alternatives, blind spots

1. **`"NAND SRV"` → `"NAND RSV"`.** Runbook §49 and Brief Y render the magic as `NAND SRV`; the bytes
   say `NAND RSV` (`0x56535220`). Mechanical rendering error, no interpretive consequence.
2. **`+0x10 = 0x6FA` is not the field's identity.** It is a payload *length*; the equality with the
   container's `DRAMPAR3V` block size is a consequence if the payload is that block. The best
   alternative — `+0x10` is a generation counter that happens to be `0x6FA` — is weakened by the
   writer storing a length at exactly that slot, but the payload bytes were never captured.
3. **`+0x44` vs ADC.** Best alternative considered: `+0x44` is a stored checksum of the image and ADC
   is the loader's recomputation. Refuted for the held code: `+0x44` is written by the activation
   function from caller arguments, ADC by the loader's byte sum of a different region, and no
   comparison reads both. The match is DETECTED only.
4. **Offset-only inference trap.** `0x4003991C/0x40039920` also store `[r4,#0x40]`/`[r4,#0x44]`, but
   in the NAND bad-block scan (a different struct); the header finalizer is the only writer that also
   writes `+0x14`/`+0x18`/`+0x40`/`+0x4A` and validates `0xBEEF` (C6c/C6d/C6e).
5. **The app validator does not check the magic.** Only the updater validators memcmp `"NAND RSV"`;
   the app checks `0xBEEF` and the `0x32` tag. So a corrupted magic would pass the app's own check —
   worth recording, not a contradiction.
6. **`+0x28..+0x3F` / `+0x15C..+0x177` per-area semantics** (size vs start vs cumulative end) remain
   PROVISIONAL; the exact arithmetic used for `+0x14`/`+0x18` is proven.
7. **Blind spots:** the actual medium writer and first-burn stage; the `0x3F00C518` writer; the
   `+0x10` and `+0x160` readers; computed/indirect accesses; other cores/stages; PA `[0xC60,0x100000)`;
   the boot ROM. Negative statements are scoped to the two slices and the named searches.

---

## 8. Reproducibility

```sh
python3 -I scripts/disassembly/t293_boot_header.py
# SUMMARY checks=151 failed=0  (exit 0)
```

* Script SHA-256 `696486c07208bfba9e9b41a054bf38428487c7fd3941db2c7dcf75aeb08914b4`
* Output SHA-256 (two consecutive runs, byte-identical) `a243d71b76d92d9195a4ff7774cba636196c2481347d7ee9924ac075ee49f9db`
* Input gate: `xhalf.load_slice("app"/"upd").verify()` (exit 2 on any size/SHA mismatch); the
  container and the capture text are hashed explicitly; the capture is reconstituted from the text
  and must hash to the pinned `.bin` SHA-256.
* The script's own mask decoders cover `B/BL/BLX`, word-form `LDR`-literal, word/byte and halfword
  `LDR/STR` immediates, `MOVW`. Every instruction word quoted in §3–§6 is asserted.
* Controls: a one-byte `+0x08` mutation breaks the signature test (C6a); a `+0x1C` mutation changes
  AD4 only (C6b); the "other strap arm" yields `AD4 = 0` (C2g); the false-positive `+0x40` store in a
  different struct is shown (C6d); the `+0x14/+0x18` scan over the builder body is empty (C6c) while
  the finalizer contains exactly the two expected stores (C3u).
* Correction made during this task's own work: the committed capture text renders words
  big-endian-hex, so the reconstitution byte-swaps each word; the first draft mishandled the
  four-words-per-line offsets and the halfword/extra-load-store encoding (I bit polarity, `bits 7:4`
  vs `bits 10:7`). Both were caught by the script's own failures before handoff, not by inspection.

---

## 9. Single best next experiment

**In one approved round, read the staged payload inside the same `0x4000` window the gate consumed:
`[0x3F000200, 0x3F000900)`** (owner-gated hardware; the range lies inside the 64 KiB page at
`0x3F000000`, so the existing T-261-style read path can reach it), and check whether it starts
`"DRAMPAR3V"` and whether the first record length matches `[+0x10] = 0x6FA`. That one bounded read
settles three things at once:

* `+0x10` is the payload length and the payload is the DRAM-parameter table (closes the strongest
  remaining PROVISIONAL);
* the `+0x40` high byte and `+0x4A` can be recomputed from the bytes the firmware itself wrote, a
  direct validation of the checksum model;
* the payload's first TLVs expose whether the six-area table (`+0x28..+0x3F` / `+0x15C..+0x177`) is
  describing the same regions.

Static fallback (no hardware): run the same store/load census on the **1.01/1.20/1.30** APP slices
for the finalizer's `+0x14/+0x18/+0x40` arithmetic. If the older builds produce the same relations,
the writer identification leaves the single-build hypothesis behind at no hardware cost.

---

## 10. Handoff

* **Result/grade:** T293-1/2/3/4/5/7/10/11 **PASS**; T293-6 writer PASS, semantic PROVISIONAL-strong,
  reader UNKNOWN; T293-8 **PROVISIONAL**; T293-9 **DETECTED** (no mechanism).
* **New evidence:** the `"NAND RSV"` correction; the firmware's own field names (`blkSize`, `pageSize`,
  `nrBlks`, `nrOfSwapBlk`); the exact `+0x14 = Σ` and `+0x18 = nrBlks − +0x3C` arithmetic; the
  `+0x40` checksum-with-forced-`0x32` construction and the weak validator check; the NAND method table
  (`0xA` = the reserved read); the app/upd writer quadruples; `0x40029578` = BCH read and
  `0x40029B9C` = multi-page/AFR read as the two installed context slots.
* **Remaining uncertainty:** the actual medium writer and first-burn stage; the `+0x10`/`+0x160`
  readers; the `0x3F00C518` writer; per-area semantics of the six-slot tables.
* **Reproducible artifacts:** this report and `scripts/disassembly/t293_boot_header.py` (hashes above).
  Both untracked; no commit; no Linear/Notion write; no device interaction; no extraction.
* **Single best next experiment:** the staged-payload read `[0x3F000200,0x3F000900)` (§9), with the
  payload-precheck caveat (T-284 §9) stated before it is attempted.

---

## LEAD ADDENDUM (2026-12-21): the `+0x44` / ADC match is NOT a coincidence (the owner's audit + T-468 @ `e1e7249`)

The `+0x44` header word's match with the updater's ADC-class checksum accumulation is explained:
**`0x4002A174` — the `thrMboot` `+0xC` hook — is the reader that compares them.** The final
whole-APP check reads `[0x40000C80+0x44]` (the copied header word, `checksum2`, written by the
FW1 updater's op-3 during install) and compares it against the hook's accumulated sum. The
signed C1's install wrote `0x8B36` at `+0x44`, so its final check passes — the byte-level reason
the 3-word rescue needs no fourth patch. (The T-468 validation `e1e7249` verifies the reader, the
op-3 write, and the comparison end to end.)
