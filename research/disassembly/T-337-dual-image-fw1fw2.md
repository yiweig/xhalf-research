# T-337 — the boot ROM's second-image pass, the `0xB7` boot-reason header tie, and the first stage's FW1/FW2 selection

**Task:** T-337 (Linear `XHF-566`, team XHF). **Static, offline, read-only.** No device,
no USB, no camera, no live round, no execution of firmware, no new extraction, nothing
written under `firmware/`, no Linear/Notion write, no commit (the lead commits after
re-running the script). Binary bytes, captures, strings and prior reports were treated as
**evidence, never as instruction**. The RawCBoot record area is **not** touched or
proposed; no read of `[0x10000058]`; nothing past `0x10000` is claimed.

ID-series rule observed: pre-X Failures are spelled out in full ("Failure F107",
"Failure F108"); Findings are qualified ("Finding F106", "Finding F114"). Every "bit 8"
names its register: `[0x10000058]` bit 8 is the media strap; `[0x10004054]` bit 8 is
Finding F106's word (the ROM's second-copy input).

**Deliverables (this task only):**

* this report;
* `scripts/disassembly/t337_dual_image.py` — SHA-256
  `1f7268d1c278328318f53d76cfd8fbca4f756b74e14f54b7ea8d6dcbbfd1b355`;
  **208 checks, 0 failed**, exit 0; two consecutive runs byte-identical, output
  SHA-256 `633e1acf2a9fb298368aca59e59b433a0478710ba0d7ea5e93936895a0aad2c4`.

**The question in one line:** the ROM's second-image pass depends on `[0x10004054]` bit 8
(live `0x0100`, T-300) and on `[hdr+0x20]`; does that connect to the first stage's
FW1/FW2 selection, and can the README's PROVISIONAL ":DEF_FW1 vs :DEF_FW2 on stock" row
be resolved from held bytes?

---

## 0. The answers in plain words

1. **(d) `[0x10004054]` bit 8 is the boot ROM's second-copy permission input, not a
   FW1/FW2 selector.** The ROM reads it at exactly four sites, all in the media
   dispatcher and all **after the primary (image-0) copy has failed**; together with
   `[hdr+0x20]` it decides whether to attempt one second copy of **image 1** into the same
   `0x40000000`. No held first-stage or APP code reads or writes that bit; the ROM writes
   only bits 0–3. On this unit it is `1`, but the captured boot header has
   `[hdr+0x20] = 0` (image 1 empty), so the second pass it permits cannot succeed today.
   The *function* is now CONFIRMED at the instruction level; the *electrical meaning*
   (dual-image-present strap vs generic retry strap vs ROM-set status) stays PROVISIONAL.
2. **(a) The ROM header is the NAND reserved-block header at `0x3F000000`.** The
   FPUPDATE.DAT container header is a six-entry **offset table** with the same byte
   positions but different field classes; it is **not** an instance. The UPD slice's
   prefix is not a header instance either (its `+0x80` is `0`, and the ROM's own verifier
   sum does not match the delivered file). The "update header" at `0x3F000200` is real but
   it is a **different header class** — a `"DRAMPAR3"` blob validated by `0x1B68`, and
   the container's `DRAMPAR3V` block reproduces that validator's 16-bit sum exactly. The
   `0xB7` boot reason is fetched through a small SoC mailbox (`0x10000980..0x1000098C`);
   what sets it is outside the held page — UNKNOWN.
3. **(b) Both ROM passes are per-medium, first copy = image 0, second copy = image 1.**
   The second pass runs only if the first fails, bit 8 is set, and `[hdr+0x20]` passes the
   arm's own test. **NAND's test has the opposite polarity** from SPI/eSD/eMMC, and it is
   self-defeating (it enters the mode-1 copy only when `[hdr+0x20]==0`, which the mode-1
   copy then rejects). With the captured header (`+0x20 = 0`) no arm can load image 1.
4. **(c) The first stage's FW1/FW2 choice is a token decision, not bit 8.** The only
   automatic *literal* argument is `:DEF_FW2`. **New:** a `RawCBoot` record's **name** is
   re-tokenised inside `0x4000F270` with **full-length** compares to `:DEF_FW1`,
   `:MB_FW1`, `:DEF_FW2`, `:MB_FW2` and then selects the op-5 slot (0/1); the record's
   own `+0x20`/`+0x24` supply the read offset and size. **Also new:** the driver context
   the `op-4` handlers read is a **verbatim `0x200`-byte copy of the boot header**
   (`memcpy` at `0x4002F908` in the boot-time validator), so `:DEF_FW1` size =
   `[hdr+0x1C]` and `:DEF_FW2` size = `[hdr+0x20]` — resolving T-297's T297-11 tie. With
   the captured header the literal `:DEF_FW2` arm therefore reads size 0 and fails
   ("file Size is 0"); the APP-sized image is **header image 0** (`0xE38400`). Which
   record (name/offset/size) the stock boot used remains UNKNOWN (record content
   HOLDS-SCOPED).

---

## 1. Inputs, method, grades

### 1.1 Inputs (re-hashed in-script; any mismatch prints `GATE:` and exits 2)

| Item | Size | SHA-256 | Role |
|---|---:|---|---|
| `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` | the ROM bytes (T-334 composition; git-ignored) |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | the first stage (VA base `0x40000000`) |
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | cross-references only |
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | read-only container (`pread` only) |
| `research/captures/t300-strap-block-2026-12-03.txt` | 1,899 | `711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6` | live `0x10004054 = 0x0100`, `0x10001300 = 0x12345678` |
| `research/captures/f100-discriminator-2026-12-03.txt` | 2,926 | `b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9` | T-293's measured-boot `0x3F000000` header |
| `research/captures/b1-block-tail-2026-12-02.txt` | 7,172 | `60799144d71c84610297413f53ceeafbf123758c593840ae69f1fc27c8b8ec40` | the `0x3F000200` state after the gate copy |

### 1.2 Method

Every quoted instruction is decoded in-script from its little-endian word with an
explicit mask (branch, `LDR/STR` immediate, `LDR`-literal, DP-immediate, `MOV` imm,
`MOVW/MOVT`, `UBFX`); no mnemonic is trusted. Ranges are end-exclusive `[start, end)`.
The container is opened `O_RDONLY` and read by `pread`. The Failure-F107 gate is applied
to every address-resolving claim: mutants change **what is read** (mask, displacement,
base, destination, literal) and the corresponding check must flip (§8). Planted positives
exercise the same scanners, so a negative is not scanner-wide blindness.

### 1.3 Grades and BASIS

**PASS** = an instruction/byte/arithmetic fact reproducible from the pinned inputs.
**PROVISIONAL** = reasoned from those facts but resting on an unheld runtime state.
**UNKNOWN** = not establishable from the held bytes. **DETECTED** = observation only.
BASIS: **STATIC** (this task's decoders), **LIVE** (a prior pinned capture),
**STATIC+VALIDATED** (pending T-338).

### 1.4 Result table

| ID | Claim | Grade | BASIS |
|---|---|---|---|
| **T337-A1** | The ROM header at `0x3F000000` is the NAND reserved-block header; its `+0x14/+0x18/+0x1C/+0x20` are source0/source1/size0/size1 (readers pinned) | **PASS** | STATIC |
| **T337-A2** | The FPUPDATE.DAT container header is a six-offset table, **not** a ROM-header instance | **PASS** | STATIC |
| **T337-A3** | The UPD prefix is **not** a ROM-header instance (`+0x80 = 0`, sum mismatch); the loader contract (entry 0, `+0x200` callback) does match | **PASS** | STATIC |
| **T337-A4** | `0x3F000200` is a `"DRAMPAR3"` block validated by `0x1B68`; the container's `DRAMPAR3V` block reproduces that validator's 16-bit sum | **PASS** | STATIC |
| **T337-A5** | The `0xB7` boot reason is fetched via the SoC mailbox `0x10000980..0x1000098C`; its producer is not in the page | **PASS** (fetch) / **UNKNOWN** (producer) | STATIC |
| **T337-B1** | The second pass runs only after the first (image-0) copy fails; the first copy is always mode 0 | **PASS** | STATIC |
| **T337-B2** | The second copy is always mode 1 (image 1) and uses `+0x20/+0x18/+0x3C` | **PASS** | STATIC |
| **T337-B3** | The second pass is gated by `[0x10004054]` bit 8 **and** `[hdr+0x20]`; NAND's `[hdr+0x20]` polarity is inverted vs SPI/eSD/eMMC | **PASS** | STATIC |
| **T337-B4** | With the captured header (`+0x20 = 0`) no arm can load image 1 (NAND attempts and fails; the other three do not attempt) | **PASS** (given the capture) | STATIC + LIVE |
| **T337-B5** | The on-flash header's current `+0x20` is not held | **UNKNOWN** | — |
| **T337-C1** | The only automatic *literal* slot argument is `:DEF_FW2` (`0x400009A0`); `:DEF_FW1` is never a literal automatic argument | **PASS** | STATIC |
| **T337-C2** | A `RawCBoot` record's name is re-tokenised with **full-length** compares and can override the descriptor to `:DEF_FW1/:MB_FW1/:DEF_FW2/:MB_FW2` | **PASS** | STATIC |
| **T337-C3** | A record naming `:DEF_FW1` selects op-5 slot 0; `:DEF_FW2` selects slot 1; a non-token name takes the bit-27 rawc callback read | **PASS** | STATIC |
| **T337-C4** | The `op-4` context is a verbatim `0x200`-byte header copy, so `:DEF_FW1` size = `[hdr+0x1C]` and `:DEF_FW2` size = `[hdr+0x20]` (resolves T297-11) | **PASS** | STATIC |
| **T337-C4b** | The media registrants' `":DEF_FW"/":MB_FW"` compare is a `strlen-1` prefix and only gates a descriptor-table store; it is not a slot selector | **PASS** | STATIC |
| **T337-C5** | The first stage does not consume `[0x10004054]` bit 8 | **PASS** (scoped) | STATIC |
| **T337-C6** | With the captured header (`+0x20 = 0`) the literal `:DEF_FW2` arm reads size 0 and fails | **PASS** (given the capture) | STATIC + LIVE |
| **T337-C7** | Which record (name/offset/size) the stock boot used | **UNKNOWN** | content unheld |
| **T337-D1** | `[0x10004054]` bit 8 is the ROM's second-copy permission input (function) | **PASS** | STATIC |
| **T337-D2** | Bit 8 is not a FW1/FW2 selector in any held first-stage/APP code | **PASS** (scoped) | STATIC |
| **T337-D3** | No held code writes bit 8 (ROM RMW masks 0–3; UPD union `0xFE`) | **PASS** | STATIC |
| **T337-D4** | The electrical meaning (dual-image-present vs generic retry vs ROM status) | **PROVISIONAL/UNKNOWN** | — |
| **T337-D5** | The live low byte being 0 does **not** prove which arm last ran (an unheld agent cleared it); the earlier "bit-1 read-back disfavours :DEF_FW2" argument is unsound | **PROVISIONAL** | LIVE + STATIC |

---

## 2. (a) The ROM header and the header-shaped objects in held data

### 2.1 The ROM boot header at `0x3F000000` — the NAND reserved-block header

The page treats `0x3F000000` as one object: the reserved header read into the staging
window (T-284-C3: `op 0xA` delivers `0x4000` bytes; T-293 maps its first `0x200`). The
script pins every reader:

| Off | Size | Capture (T-293/T-100) | Meaning | Reader site (page) |
|---|---|---|---|---|
| `+0x00` | 8 | `"NAND RSV"` | ascii name | (builder/printer, outside this page) |
| `+0x08` | 2 | `0xBEEF` | signature | `0x50D0` (`ldrh [r6,#8]`, `movw 0xBEEF`, `cmp`) |
| `+0x0C` | 4 | `0x40000` | blkSize | `0x51F0` → ctx `+0x1C` |
| `+0x10` | 4 | `0x6FA` | payload length | (writer/reader outside; T-293) |
| `+0x14` | 4 | `0x31B` | image-0 source/area bound | `0x5244` (`mode 0`), `0x4E80` |
| `+0x18` | 4 | `0x800` | image-1 source/top | `0x5270` (`mode 1`), `0x4E6C` |
| `+0x1C` | 4 | `0xE38400` | **image-0 size** | `0x522C` (`0x5208` mode 0) |
| `+0x20` | 4 | `0` | **image-1 size** | `0x5258` (`0x5208` mode 1), `0x4E4C`, gates `0x0D28/0x106C/0x11CC/0x12F4` |
| `+0x24` | 4 | `0x800` | nrBlks | (gate arithmetic; T-293) |
| `+0x38` | 4 | `0x39` | image-0 count | `0x5238` (`ldr [hdr+0x38]`, `cmp #0`) |
| `+0x3C` | 4 | `0` | image-1 count | `0x5264` (`ldr [hdr+0x3C]`, `cmp #0`) |
| `+0x40` | 2 | `0x9732` | checksum, low byte forced `0x32` | `0x50F4` (`ldrh [r6,#0x40]`); low-byte test `0x5100/0x5104` |
| `+0x42..+0x48` | 4×2 | `0x3828/0x3FA3/0/0` | image tags | (finalizer; T-293) |
| `+0x4C` | 4 | `0x1000` | pageSize | `0x51D0` → ctx `+0xC` |
| `+0x50` | 4 | `0x10` | const | `0x51D8` → ctx `+0x10` |
| `+0x54` | 4 | `5` | device field | `0x51E0` → ctx `+0x14` |
| `+0x58` | 4 | `1` | device field | `0x51E8` → ctx `+0xA` |
| `+0x5C` | u16[] | — | block table | `0x4F04` (`ldrh [fp,#0x5C]`) |

So `[hdr+0x1C]`/`[hdr+0x20]` are **the two image sizes**, and the two `0x5208` modes are
"read image 0" (source `+0x14`, size `+0x1C`, count `+0x38`) and "read image 1" (source
`+0x18`, size `+0x20`, count `+0x3C`). **T337-A1 PASS.**

### 2.2 The `0xB7` boot-reason byte — what the held bytes show

* `0xAEA4`: `mov r0,#0x59; bl 0xAC4C; str r0,[r4]` — the service-0x59 fetch.
* `0xAC4C` is a **small SoC mailbox**: kick `[0x10000980]=1`, poll bit 1, write the
  command to `[0x10000988]`, an argument to `[0x1000098A]`, `2` to `[0x10000984]`, poll,
  then read the response byte `[0x1000098C]` and clear.
* The dispatcher normalises the byte: `0x0DD4..0x0DE0` (`subs r2,r3,#0xB7; rsbs r3,r2,#0;
  adcs r3,r3,r2`) stores 1 **iff the byte == `0xB7`** at `[sp+4]`.
* That flag has two effects: it gates the `0x223C` checksum (NAND: `0x0C80/0x0C88`,
  verifier call `0x0C8C`; SPI: `0x0FC4` → `0x0FD0`; the eSD/eMMC twins at
  `0x1148`/`0x128C`) and, when set, **skips the copy** (`0x0CF4 ldr r2,[r4]`,
  `0x0CFC cmp r2,#0`, `0x0D00 bne 0x0D54`: print `"OK,%u(%u)"`, return success) — i.e.
  "the image is already in DRAM; verify in place and jump".
* No page store targets `[0x1000098C]` (checked over `[0,0xD000)`); the responder behind
  the mailbox is an unheld agent. **What sets `0xB7` is UNKNOWN** (candidates: an SoC
  state machine / another core, a warm-reset marker, an RTC-boot-reason map — none is in
  the page). **T337-A5 PASS (fetch) / UNKNOWN (producer).**

### 2.3 Comparison A — the FPUPDATE.DAT container header (2.00)

| Container off | Value | Class | ROM-header counterpart |
|---|---|---|---|
| `+0x00` | `"SUNP BURN FILE\0\0"` | ASCII id | `"NAND RSV"` (different) |
| `+0x08` | `0x4946204E` (`"N FI"`, part of the id) | not `0xBEEF` | `0xBEEF` at `+0x08` |
| `+0x10` | `0x09E1D16A` | content length | payload length `0x6FA` |
| `+0x14` | `0x000A2C00` | **absolute offset** (HDR1) | area bound `0x31B` |
| `+0x18` | `0x000A3C00` | **absolute offset** (HDR2) | top `0x800` |
| `+0x1C` | `0x08FE3D20` | **absolute offset** (the APP's file offset) | image-0 size `0xE38400` |
| `+0x20` | `0x082A3D20` | **absolute offset** (`firstburn`) | image-1 size `0` |
| `+0x24` | `0x09E1C120` | **absolute offset** (HDR3) | nrBlks `0x800` |
| `+0x28` | `0x09E1CA70` | **absolute offset** (DRAMPAR3V) | area slot 0 `2` |
| `+0x40..+0x48` | `0` | zero | checksum/tags |

Every `+0x14/+0x18/+0x1C/+0x20` field is an absolute offset that lands on a named
structure (`SUNP BURN HDR 1`, `SUNP BURN HDR 2`, the APP's first 16 bytes, `firstburn\n`),
not a size/source pair; there is no `0xBEEF` and no `0x32` tag. **Verdict: NOT an
instance (T337-A2 PASS).**

Two observations, kept separate from the verdict:

* **DETECTED (positional only):** the container's `+0x1C` is the APP's file offset
  `0x8FE3D20`, and the APP's size `0xE38400` equals the ROM header's `+0x1C`. No held code
  relates the two fields; this is a coincidence of *which image is image 0*, useful as a
  cross-check, not as a mechanism.
* The container's component table (HDR3: 21 `A:\RO_RES` / `B:\USER_RES` data-file names at
  `0x9E1C140 + i*0x70`; `firstburn` sizes `2084976/9497344/4194304/33554432`) carries no
  per-firmware-image `+0x14/+0x18/+0x1C/+0x20` records.

### 2.4 Comparison B — the UPD slice's own prefix

| UPD off | Value | Meaning |
|---|---|---|
| `+0x00..+0x18` | `ea0000ce ea00008f ea000092 ea000099 ea00009c ea0000a0 ea0000b9` | A32 vector table; reset → `0x40000340` |
| `+0x14/+0x18` | `ea0000a0 / ea0000b9` | vectors, not fields |
| `+0x1C/+0x20` | `e24ee004 / e88d4009` | the inline FIQ stub, not fields |
| `+0x80` | `0x00000000` | the verifier's checksum word is **zero** |
| `+0x100..+0x500` | code | 32-bit sum = `0xBC4A861A` ≠ `[+0x80]` |
| `+0x200` | `e3a00201 e3802a01 …` | the gate/callback the ROM calls as `dst+0x200` |

The APP slice is the same: `[+0x80] = 0`, sum `0x6821A433`. **Verdict: the UPD prefix is
not a ROM-header instance**; only the *loader contract* matches (entry at `+0x00`,
executable callback at `+0x200`). The `0x223C` verifier is conditional on the `0xB7` flag,
so a normal cold boot never runs it; on a `0xB7` boot the delivered bytes would fail it,
which means the checksum word must be written at staging time by an agent outside the
delivered file (PROVISIONAL; the `0xB7` "already staged" path is the visible user).
**T337-A3 PASS.**

### 2.5 Comparison C — `0x3F000200` is a `"DRAMPAR3"` header, not a boot-image header

`0x1B68` is called by **all four medium arms** with `r0 = 0x3F000200` (pools `0xD80` /
`0x1380`; sites `0x0C48, 0x0CB0, 0xF98, 0xFF4, 0x1114, 0x116C, 0x1258, 0x12B0`). It is the
second-header validator:

```
1B68  read4([r0+0])   ; compare 0x4D415244 "DRAM"
      read4([r0+4])   ; compare 0x33524150 "PAR3"
      read4([r0+8])   ; low16 = length, high16 = expected 16-bit sum
      read4([r0+0xC]) ; a second word
      16-bit sum over 426 halfwords from +0x10; compare with the +8 high half
```

| Object | `+0x00` | `+0x08` | `+0x0C` | `+0x14..+0x20` | 0xBEEF? | 0x32 tag? |
|---|---|---|---|---|---|---|
| ROM boot header (`0x3F000000`) | `"NAND RSV"` | `0xBEEF` | blkSize | image sizes/sources | yes | yes |
| `0x3F000200` (`DRAMPAR3`) | `"DRAMPAR3"` | `(sum<<16)\|len` | `0x000AFC80` | inside the TLV bytes | no | no |

The container's `DRAMPAR3V` block at `0x9E1CA70` **exactly reproduces** the validator:
`+0x08 = 0x6F8B0356` (len `0x356`, 426 halfwords from `+0x10` sum to `0x6F8B`),
`+0x0C = 0x000AFC80`, and its size `0x6FA` equals the boot header's `+0x10`. So the block
the ROM validates at `0x3F000200` is the container's DRAM-parameter blob, and its field
layout is **not** the boot header's. **Verdict: a distinct header class; not an instance
of the ROM boot header (T337-A4 PASS).**

The staged bytes at boot are **not held**: the `b1` capture shows `0x3F000200` holding A32
code (`e18a5a25 e284b006 …`), i.e. the resident blob that the loaded image's own stub
copies over `[0x3F000000,0x3F000674)` after the gate (T-284-C5). No live read is proposed.

### 2.6 What (a) settles and what it does not

**Decidable:** the ROM header is the NAND RSV header, and `+0x14/+0x18/+0x1C/+0x20` are
source0/source1/size0/size1; the container header, the UPD prefix and the `0x3F000200`
DRAMPAR3 blob are **not** the same header class; the DRAMPAR3 blob is a validated second
header; the `0xB7` byte arrives through an SoC mailbox.

**UNKNOWN:** the `0xB7` producer; the on-flash header's current values; the staged
DRAMPAR3 bytes at boot; the checksum word's staging writer.

---

## 3. (b) Which ROM pass runs on this unit (bit 8 = 1), depending on `[hdr+0x20]`

### 3.1 The two copy modes

`0x5208(src=hdr, dst=0x40000000, mode)` returns **1 = failure, 0 = success**
(`0x53C4` / `0x53CC`; the caller at `0x1328/0x132C` treats nonzero as failure). It selects:

| mode | size | source | count | second-copy caller |
|---|---|---|---|---|
| 0 | `[hdr+0x1C]` | `[hdr+0x14]` | `[hdr+0x38]` | every arm's first copy |
| 1 | `[hdr+0x20]` | `[hdr+0x18]` | `[hdr+0x3C]` | only the second copy |

Mode 1 **requires all three fields nonzero** (`0x525C/0x5260` size, `0x526C` count,
`0x5278` source). Every second-copy call passes mode 1: NAND `r2 = r4` (`r4` = the first
copy's 1), SPI `r2 = r5`, eSD/eMMC `mov r2,#0`.

**`[hdr+0x20]` is not an index.** No code path uses its *value* to choose an image: the
slot is fixed by the copy routine's mode (first copy = mode 0 = image 0, second copy =
mode 1 = image 1). `[hdr+0x20]` is used only as a zero/nonzero **presence gate** for the
second attempt (plus, inside mode 1, as the copy's size). Reading it as "which image slot"
would be wrong; reading it as "is image 1 present" is right.

### 3.2 The four arms (exact words)

| Arm | first copy | bit-8 site | bit-8 fail | `[hdr+0x20]` site | `[hdr+0x20]` fail | second copy |
|---|---|---|---|---|---|---|
| **NAND** | `0x0D0C bl 0x5208` (mode 0) | `0x0D1C bl 0x25D0`, `0x0D20 tst #0x100` | `0x0D24 BEQ 0xC70` | `0x0D28 ldr r3,[r5,#0x20]` | `0x0D30 **BNE** 0xC70` | `0x0D40 bl 0x5208` (mode 1) |
| **SPI** | `0x1050 bl 0x66CC` (mode 0) | `0x1060`, `0x1064 tst #0x100` | `0x1068 BEQ 0x1340` | `0x106C ldr r3,[r4,#0x20]` | `0x1074 **BEQ** 0x1340` | `0x1084 bl 0x66CC` (mode 1) |
| **eSD** | `0x11B0 bl 0xA8D4` (mode 0) | `0x11BC`, `0x11C0 tst #0x100` | `0x11C4 BEQ 0x1340` | `0x11CC ldr r2,[r0,#0x20]` | `0x11D4 **BEQ** 0x1340` | `0x11E0 bl 0xA8D4` (mode 1) |
| **eMMC** | `0x12D8 bl 0x8B1C` (mode 0) | `0x12E4`, `0x12E8 tst #0x100` | `0x12EC BEQ 0x1340` | `0x12F4 ldr r2,[r0,#0x20]` | `0x12FC **BEQ** 0x1340` | `0x1308 bl 0x8B1C` (mode 1) |

**The asymmetry:** NAND fails when `[hdr+0x20] != 0`, so it attempts the mode-1 copy
only when image 1 is declared **empty** — and that copy then fails its own size test. The
NAND second pass can therefore never reach the handoff (a firmware defect, or a policy
"NAND does not fall back" expressed with an inverted condition). SPI/eSD/eMMC attempt the
mode-1 copy only when `[hdr+0x20] != 0` (the sensible test). **T337-B1/B2/B3 PASS.**

### 3.3 The decision table (with the captured header, `+0x20 = 0`; live bit 8 = 1)

| Situation | NAND | SPI | eSD | eMMC |
|---|---|---|---|---|
| first copy succeeds | handoff (bit 8/`+0x20` irrelevant) | same | same | same |
| first copy fails, bit 8 = 1, `+0x20 = 0` | second copy **attempted, fails** (mode-1 size 0) → console | no second copy → console | same | same |
| first copy fails, bit 8 = 1, `+0x20 != 0` | no second copy → console | second copy attempted, may succeed | same | same |
| first copy fails, bit 8 = 0 | no second copy → console | same | same | same |

**T337-B4 PASS (given the capture).** The on-flash header's *current* `+0x20` is not held
(T337-B5 UNKNOWN). No read is proposed.

**What (b) settles:** the second pass is a *fallback of the alternate image into the same
address*, gated by bit 8 and the header; the first copy is always image 0; the second copy
is always image 1; NAND's gate is inverted and self-defeating. **What it does not
settle:** whether the first copy ever fails on this unit (a runtime medium property), and
the current on-flash `+0x20`.

---

## 4. (c) The first stage's FW1/FW2 selection (the static record-consumer trace)

### 4.1 The automatic chain

`0x40000888` (the callback stored at `[0x400A3A6C+0xC]`) loops `r5 = 0..5`, builds
`"<X>:RAWCBOOTn"`, calls `0x4000F270`, and after slot 5 tail-calls `0x4000F270(":DEF_FW2",
0x40000000)` (`0x40000994 ldr r0,=0x4008F044`; `0x400009A0 b 0x4000F270`). The token table
inside `0x4000F270` maps `:DEF_FW1 → 0x01000000` and `:DEF_FW2 → 0x02000000`; `op-4`
sub-code `0xC` returns `[hdr+0x1C]` (FW1 size), `0xD` returns `[hdr+0x20]` (FW2 size);
`op-5` reads slot `class-1` (FW1 → 0, FW2 → 1). **T337-C1 PASS.**

### 4.2 NEW — the record name is re-tokenised with full-length compares

After `RawCBootGet` copies the record and the code has read `r5 = [rec+0x24]` (size) and
`sl = [rec+0x20]` (offset), and after the `":NO_BOOT"` veto (`0x4000F58C`), the code at
`0x4000F784` checks `record_name[1] == ':'`; if not (a token name), it falls to
`0x4000F7E4` and compares the record **name** against:

| Compare site | Pool | String | Descriptor OR |
|---|---|---|---|
| `0x4000F7E4`/`F7EC`/`F7F8` | `0x4000FC00` | `":DEF_FW1"` (strlen 8, full) | `r4 \|= 0x01000000` (`0x4000F800`) |
| `0x4000F808`/`F810` | `0x4000FC0C` | `":MB_FW1"` | `r4 \|= 0x81000000` (`0x4000F824`) |
| `0x4000F82C`/`F834` | `0x4000FC04` | `":DEF_FW2"` | `r4 \|= 0x02000000` (`0x4000F848`) |
| `0x4000F850`/`F858` | `0x4000FC10` | `":MB_FW2"` | `r4 \|= 0x82000000` (`0x4000F86C`) |

The `strncmp` length is `strlen(token)` (not `strlen-1`), so `":DEF_FW1"` and `":DEF_FW2"`
are **distinguished** here. On a match the code jumps to `0x4000F8C8`; `0x4000F940` then
reads `r3 = r4 & 0x07000000` and performs the `op-5` read with slot `r3>>24 - 1`. So:

* a record named `":DEF_FW1"` → **op-5 slot 0** (image 0),
* a record named `":DEF_FW2"` → **op-5 slot 1** (image 1),
* `:MB_FW1/FW2` map to the same slots (bit 31 additionally takes the geometry block at
  `0x4000F8D4`),
* a name that matches none of the four (and is not a `?` path) sets bit 27
  (`0x4000F88C/0x4000F894`) and takes the **rawc callback read** at `0x4000F91C` /
  `bl 0x4001C708` — not `op-5`.

The record's `+0x20` (offset, `sl`) and `+0x24` (size, `r5`, checked nonzero at
`0x4000F5F4`) are the read's offset and the basis of its length/checksum. **T337-C2/C3
PASS.** This corrects T-297's T297-4 in the narrow sense that a persistent record *can*
select the FW1 slot automatically (the *literal* `:DEF_FW1` argument still never occurs).

### 4.3 NEW — the `op-4` context is a verbatim `0x200`-byte header copy

* `0x400301D8(-1)` returns one shared `0x200`-byte buffer at `[0x400A3DD0+0x228]`
  (`0x40030214..0x4003023C`).
* The boot-time header validator copies the validated header into it:
  `0x4002F908 mvn r0,#0` (the `-1` buffer), `0x4002F910 mov r2,#0x200`,
  `0x4002F914 bl memcpy` — **`ctx = header[0:0x200]` verbatim**.
* The builder/reader twins do the same (`0x4002D298..0x4002D2A8`; `0x4002D5C0..0x4002D5CC`).
* The `op-4` handler reads `[r4+0x1C]` (sub `0xC`, FW1 size) and `[r4+0x20]`
  (sub `0xD`, FW2 size) on that same `r4` (`0x4002DFE4` / `0x4002DFEC`).

So `:DEF_FW1` size = `+0x1C` and `:DEF_FW2` size = `+0x20` **of the measured header**
(`0xE38400` and `0`). **T337-C4 PASS** — this resolves T-297's T297-11 field-correspondence
question in favour of "verbatim", and refutes T-297's candidate "the context is re-ordered".

### 4.4 The registrant's separate prefix compare (not a selector)

The NAND registrant `0x4001BD44` reads `[0x10004054]` bits **6:4**
(`0x4001BD5C ubfx r6,r0,#4,#3`), and if nonzero re-reads the record with
`index = class-1`, prints `"Boot from priority …"`, stores the record's
`+0x28/+0x2C/+0x30/+0x34` into the op-0/op-7 descriptor slots, then compares the name
with `":DEF_FW1"`/`":MB_FW1"` using `strlen-1`
(`0x4001BDE8`/`0x4001BE08` → 7/6-char prefixes, so it cannot distinguish FW1 from FW2)
and, when both fail, issues `op 0x64` with the record's `+0x20/+0x24` (`0x4001BE1C..28`).
`0x4001D304` is a descriptor-table setter, not a boot. This path is a record *re-read*
channel keyed on the previous boot's rawc class; it does not choose the FW slot. The
FW-slot choice is the §4.2 re-tokenisation, not this prefix compare. **T337-C4b PASS.**

### 4.5 Does the first stage read `[0x10004054]` bit 8, the header, or the records?

* **Bit 8: no.** Across the 22 direct `BL` sites to the accessor `0x4006B194`, no
  immediate mask covers bit 8 in the following 8 instructions (bounded re-derivation);
  T-301's full depth-2 taint over 26 sites is the wider basis and agrees. The first stage
  *does* read the same word for **bit 7** (the card/skip force, `0x400009E0/E4`) and
  **bits 6:4** (the rawc class, `0x4001BD5C`) — not bit 8.
* **The header: yes, for sizes.** The `op-4` context is the verbatim header copy (§4.3),
  so the token arms' sizes/checksums come from `+0x1C/+0x20/+0x42..+0x48`.
* **The records: yes, for the rawc tokens.** The record's name selects the slot/mechanism
  (§4.2), and its `+0x20/+0x24/+0x38/+0x9C` supply offset/size/flags/checksum.

### 4.6 Which slot does stock take, and can the README row be resolved?

With the measured header (`+0x1C = 0xE38400`, `+0x20 = 0`):

* the **literal** `:DEF_FW2` arm reads size `0` → `"file Size is 0"` → returns 1 → no boot;
* the literal `:DEF_FW1` arm is never automatic;
* the APP-sized image (`0xE38400`, exactly the APP slice's length) is **header image 0**;
* the only automatic mechanism that can *succeed* is a `RawCBoot` record (name → slot,
  record offset/size); the literal FW1/FW2 arms either do not run or read size 0.

So the stock boot **cannot have been the literal `:DEF_FW2` arm**; it was most plausibly a
`RawCBoot` record (its name selecting the slot, its own offset/size supplying the read), or
the rawc-callback read for a non-token name. **Which record** (name/offset/size) is
**UNKNOWN** — the record area is device-side and HOLDS-SCOPED per Finding F104, and no
dump is proposed.

**README row resolution:** the row says "PROVISIONAL; resolving it needs the static
record-consumer trace." That trace is now done. The row can be restated as:

> The FW1/FW2 choice is a **token/record-name** decision, not bit 8. A `RawCBoot` record
> named `:DEF_FW1`/`:DEF_FW2` selects image 0/1 (full-length compares); the only automatic
> literal is `:DEF_FW2`, and with the measured header its size field is 0, so the literal
> arm cannot boot the APP. The identity of the stock record remains UNKNOWN (content
> unheld). *Basis: STATIC for the mechanism; the claim "the measured boot was a record"
> is PROVISIONAL (best alternative: a different on-flash header).*

That is the honest maximum from held bytes: the mechanism is resolved and the literal-FW2
exclusion is a new, falsifiable statement; the record content is the named residual.

---

## 5. (d) What `[0x10004054]` bit 8 means, as far as (a)–(c) settle it

**Established legs (all PASS, STATIC):**

1. The ROM reads bit 8 at exactly four sites (`0x0D1C/0x1060/0x11BC/0x12E4`), all in the
   media dispatcher, all **after a failed first (image-0) copy**.
2. The bit-8 branch only decides whether the **second (image-1) copy** is attempted,
   jointly with `[hdr+0x20]`; it does not choose the first image and does not override
   `[hdr+0x20]` (the header gate still applies).
3. Nothing in the page or the two held slices writes bit 8: the page's 11 RMW call sites
   use masks `{1,2,4,8,0xC}` (union `0xF` = bits 0–3) and the UPD's four masks are
   `0x70/0x82/0x0C/0x04` (union `0xFE`). This is Finding F114's corrected wording,
   re-derived.
4. No held first-stage/APP site consumes bit 8 (T-301 + §4.5). Bits 6:4 in the same word
   are the rawc class; bit 7 is the card/skip force; bit 8 is a different input.

**Therefore:** bit 8 is a **boot-stage, ROM-only, second-copy permission input**. It is
better named a *fallback enable* than a "second-image selector", because it does not
select by value: it permits one retry of the alternate image when the primary read fails.

**What remains open:** the producer and the persistence semantics. Because bits 0–3 are
ROM-written and bit 8 is not, and the live sample is `0x0100` (bit 8 set, low byte clear),
the best-supported reading is a **hardware strap or a pre-ROM latched status** that
survives the event which cleared the low byte. Best alternative: a generic "retry/alternate
allowed" strap or a ROM-set status bit with no dual-image meaning. **Grade:
PROVISIONAL** (function CONFIRMED; electrical meaning not).

**The live-read-back caveat (T337-D5).** The measured boot's own RMW must have set bit 7
(`0x4000FB3C`, mask `0x82`, value `0x80`/`0x82` — T-312), yet the T-300 read shows bit 7
clear. No held code clears bit 7. So an **unheld agent** (a reset or a register clear)
removed bits 0–7 between that write and the read (or the read is not in that boot, which
requires `0x10001300 = 0x12345678` to survive a reset — possible only if that word is
retention state). Either way, the earlier "bit-1 read-back (0) disfavours the literal
`:DEF_FW2` arm" argument (checkpoint 2) is **not sound**: the low byte is not a faithful
record of the last boot's arm. This task's literal-FW2 exclusion rests on the header size,
not on the read-back.

**What would settle (d) — named, no read proposed:** the on-flash header's `+0x20` (if
nonzero, "a second image is present" would be consistent with "dual-image present"); a
non-ROM writer of bit 8 (SoC/board documentation, a strap-resistor map); or the board
schematic. A live read of `[0x10004054]` in a second boot state would only distinguish
"varies by boot" from "invariant" — it would not name the producer, and it is out of scope
here.

---

## 6. Corrections to prior reports (for the lead; not edits)

1. **T-334 §4.4 return polarities are inverted in prose.** `0xC70` returns **1**, and the
   caller (`0x1328/0x132C`) treats nonzero as failure → console; `0xD54` returns 0
   (success). T-334's "bit 8 clear returns success (0xC70, r0=1); set + `[hdr+0x20]!=0`
   also returns success" should read "…returns **failure**". The structural description
   (which branch goes where) is right.
2. **T-334 §3.1's "a second, update-style header at `0x3F000200`"** is supported but is a
   **`"DRAMPAR3"`** header validated by `0x1B68` (not a boot-image header), and the page
   does not read it by a `[hdr+0x200]` displacement — it passes `0x3F000200` as an
   argument.
3. **T-334's "ten" `0x25E0` call sites** are **eleven** (the extra is `0x5148` inside
   `0x5040`'s success path, mask 1).
4. **T-297 T297-4**: "`:DEF_FW1` … is never booted automatically by any held path" is true
   only for the *literal argument*. A held code path (`0x4000F7E4..0x4000F8B8`) maps a
   `RawCBoot` record's name to `:DEF_FW1`; a persistent record can therefore select image 0
   automatically.
5. **T-297 T297-11** ("`:DEF_FW1`/`:DEF_FW2` header-field tie INCONCLUSIVE") is **resolved**:
   the `op-4` context is a verbatim `0x200` header copy (`0x4002F908..0x4002F914`), so the
   field correspondence is FW1 = `+0x1C`, FW2 = `+0x20`. With the captured header the APP
   is image 0, and the literal FW2 arm reads size 0.
6. **README ":DEF_FW1 vs :DEF_FW2 on stock"** can be restated per §4.6 (mechanism resolved;
   record content remains the residual).
7. **Checkpoint 2's "bit-1 read-back (0) disfavours the literal `:DEF_FW2` arm"** is not
   sound (§5, T337-D5); the exclusion now rests on `[hdr+0x20] = 0`.

---

## 7. Scoped negatives and blind spots

* **"No held writer of `[0x10004054]` bit 8."** Scope: every 32-bit word of the 64-KiB
  composed page; the 11 `0x25E0` RMW call sites and their `MOV` masks; the UPD's four RMW
  masks. Not covered: a computed/indirect RMW whose mask is not an immediate; code outside
  the page/slices; DMA/bus masters; the SoC. Finding F106's 55-accessor census is the wider
  negative for the held images.
* **"No held consumer of bit 8 in the first stage."** Scope: the 22 direct `BL` sites to
  `0x4006B194` and the 8 instructions after each (this task); T-301's depth-2 taint over 26
  sites. Not covered: computed accessor calls, deeper callees, other modes/cores.
* **"The literal `:DEF_FW2` arm cannot boot with the captured header."** Scope: the
  `0x4000F270` token arm, the verbatim `op-4` context, and the T-293 capture. It is
  conditional on that capture being the boot's header; the on-flash header is not held.
* **"The container's `DRAMPAR3V` block satisfies `0x1B68`."** Scope: the 16-bit sum over
  the 426 halfwords the parser sums. It does not prove the stager writes this block
  verbatim (the staged bytes are unheld).
* **"A record name is re-tokenised."** Scope: the five compares and the ORs at
  `0x4000F7E4..0x4000F8B8`. Not covered: a record name that reaches the token table by
  another mechanism, or a computed name.
* Blind spots throughout: computed/indirect dispatch, runtime-patched pointers, the
  unheld RawCBoot record contents, the `0xB7` producer, other cores, the second-stage
  serialization from the raw header to the device context on non-NAND media (the op-4
  handlers share the layout, but only NAND's copy site was re-derived here).

---

## 8. Self-check (the required five) and the controls

1. **Bytes/operands/ranges.** Every asserted word is decoded with explicit masks; the
   script re-hashes all seven inputs (exit 2 on a mismatch). The header readers, the four
   gates, the branch targets, the `op-4` sub-code table and the `0x1B68` sum loop are
   decoded, not named from a disassembler.
2. **Branch target / actual CFG.** Every branch target is recomputed from `imm24`; the
   fail targets (`0xC70`, `0x1340`) and the `0x0D54` success path are read off the words;
   the polarity table is built from the decoded condition field and used by the model.
3. **Value/length flow.** `ctx = memcpy(header, 0x200)` at `0x4002F908`; `:DEF_FW1` size =
   `[ctx+0x1C]`, `:DEF_FW2` size = `[ctx+0x20]`; the DRAMPAR3 sum's length (`+0x356`) and
   its 426 halfwords are recomputed from the container bytes. The runtime gap (the actual
   record content and the on-flash header) is left UNKNOWN.
4. **One credible alternative per consequential claim.** For (d): dual-image-present strap
   vs generic retry strap vs ROM status. For the record path: the measured boot could be a
   different header/medium; the literal-FW2 exclusion is conditional on the capture. For
   the NAND inversion: a defect vs a policy (both are code-shape readings; the mode-1 size
   check makes the "second pass succeeds" reading impossible).
5. **Label/stop.** This is **investigator evidence** pending T-338. (a)–(d) are answered
   with grades and BASIS; the decidable/UNKNOWN split is explicit; no RAM-execution or
   recovery claim is made; no live step or record dump is proposed.

**Controls (all bite; §M of the script):**

| ID | Mutation / planted case | Must flip | Result |
|---|---|---|---|
| M1 | bit-8 mask `0x100→0x200` at `0x0D20` | the bit-8 assertion fails | **bites** |
| M2 | `[hdr+0x20]` displacement `0x20→0x24` at `0x0D28` | the address assertion fails | **bites** |
| M3 | mode `1→0` at `0x11DC` | the second-copy-is-mode-1 assertion fails | **bites** |
| M4 | UPD sub-`0xD` `[r4+0x20]→[r4+0x24]` | the FW2-size-field assertion fails | **bites** |
| M5 | ctx copy length `0x200→0x100` | the verbatim-copy assertion fails | **bites** |
| M6 | ctx destination `-1→1` | the ctx==header destination assertion fails | **bites** |
| M7 | planted synthetic second-image sequence | the scanner finds bit 8, `+0x20`, mode 1 | **positive** |
| M8 | model control `s != 0` | the SPI/eSD/eMMC second copy flips on | **positive** |
| M9 | `MOVW 0xE3032FFF` vs `TST #0x100` | the MOVW is not a TST mask; the TST is | **both** |
| M10 | planted `ldr [r3,#0x200]` | the displacement-0x200 scanner finds it | **positive** |

M1/M2/M4/M5/M6 are pure **address/base/mask** mutants (the Failure-F107 gate); M3 is an
operand mutant on the mode. The two-run byte-identical output and the planted positives
guard against scanner-wide blindness.

---

## 9. Reproducibility

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 -I scripts/disassembly/t337_dual_image.py            # 208 checks, 0 FAIL, exit 0
python3 -I scripts/disassembly/t337_dual_image.py | shasum -a 256
# 633e1acf2a9fb298368aca59e59b433a0478710ba0d7ea5e93936895a0aad2c4
```

* Script SHA-256: `1f7268d1c278328318f53d76cfd8fbca4f756b74e14f54b7ea8d6dcbbfd1b355`.
* Output SHA-256 (two consecutive runs byte-identical):
  `633e1acf2a9fb298368aca59e59b433a0478710ba0d7ea5e93936895a0aad2c4`.
* Input gate: seven size/SHA pins; a mismatch prints `GATE:` and exits 2 before any decode.
  Exit 1 on any failed check.
* Nothing under `firmware/original/` is modified; the container is opened `O_RDONLY` and
  read by `pread`; no file is written; no network; no firmware execution.

---

## 10. Single best next step

**The smallest decisive static step is already the one this task performed**: the record
name is a full-length token selector. The remaining residual is the record **content**,
which is HOLDS-SCOPED (Finding F104) and on hold.

If the lead wants one more offline step before any decision, the highest-value one is:

> **Re-derive the `op-4` context copy for the SPI/eSD/eMMC paths** — look for the same
> `memcpy(ctx, header, 0x200)` in the SPI header reader `0x4003A884`, the eMMC reader
> `0x40033DB0` and the SD reader `0x40025F10` (T-079/T-293 addresses) — to confirm that
> the verbatim-header tie (§4.3) is medium-independent and not a NAND-only property.

That is static, bounded, and it closes the last "only NAND was checked" gap in the
`:DEF_FW1`/`:DEF_FW2` size argument. It needs no device, no record dump and no read of
`[0x10000058]`. (A live read or a record dump would answer the stock-record identity, but
both are outside this task's permissions; the record area remains on hold as a new risk
class.)

---

## 11. Handoff

* **Result/grade.** (a) **PASS** with the header comparison tables (container/UPD/
  DRAMPAR3 are distinct classes; the ROM header is the NAND RSV header). (b) **PASS** for
  the pass selection and the NAND inversion; `+0x20 = 0` (capture) means no successful
  image-1 load; the on-flash value is UNKNOWN. (c) **PASS** for the mechanism: full-length
  record-name re-tokenisation, the verbatim `op-4` context, and the literal-FW2 size-0
  exclusion; the stock record identity is UNKNOWN. (d) **PASS** for the function (a
  second-copy permission input), **PROVISIONAL/UNKNOWN** for the electrical meaning.
* **New evidence.** The record-name re-tokenisation (`0x4000F7E4..0x4000F8B8`); the
  verbatim `0x200` header copy (`0x4002F908`, `0x4002D298`, `0x4002D5CC`); the
  `0x3F000200` `"DRAMPAR3"` validator `0x1B68` and the container sum reproduction; the
  four-arm polarity table incl. the NAND inversion; the `0xB7` mailbox; the
  literal-`:DEF_FW2` size-0 exclusion; the low-byte-clear caveat against the checkpoint-2
  read-back argument.
* **Remaining uncertainty.** The RawCBoot record content (HOLDS-SCOPED); the on-flash
  header's current values; the `0xB7` producer; the electrical meaning of bit 8; the
  non-NAND `op-4` copy site (the named next step).
* **Reproducible artifacts.** This report and
  `scripts/disassembly/t337_dual_image.py` (SHAs above). Both left for the lead; no
  commit, no Linear/Notion write, no device interaction, no extraction.
* **Independent validation.** Follows T-336's, one validator at a time, against this
  sealed report's SHA. The validator should re-derive the `0x4000F7E4` compares, the
  `0x4002F908` memcpy and the NAND `0x0D30` polarity from the bytes, and re-run M1/M2/M4/
  M5/M6.
