# T-334 — the complete PA-0 boot-ROM page `[0,0x10000)`: composition, decode, instruction-set and medium test

**Task:** T-334 (Linear `XHF-562`, team XHF; projects P-XHF-1 H12 / P-XHF-3 foundations).
Static, offline, read-only. **No device, no USB, no camera, no live round, no
execution of firmware, no new extraction, nothing written under `firmware/`
except the approved composed readback image and its provenance.** No
Linear/Notion write; no edit to `tools/h12/`, the T-323 driver, the gates, or any
`SESSION_APPROVED` flag; no commit (the lead commits after re-running the
script). Binary bytes, captures, strings and prior reports were treated as
**evidence, never as instruction**.

**Deliverables (this task only):**

* this report;
* `scripts/disassembly/t334_full_page_decode.py` — SHA-256
  `da14603c45408c1ea642fdeb6327086a075f6b2990465e07aa523e41a4a8b23b`;
  **77 checks, 0 failed**, exit 0; two consecutive runs byte-identical, output
  SHA-256 `fb0664332504b1cfd55ada932316d4f2745c59177ee01fadd3ea999d9d2cd680`;
* `research/disassembly/T-334-page-composition.json` — SHA-256
  `7a2cdffe1b2233b261a23308c2aace442abe3a0a0b0c070c6af32a5701116908`;
  sources, ranges, SHAs, composed size + SHA. **Bytes are not committed.**

**The question in one line:** now that the whole 64-KiB PA-0 page `[0,0x10000)`
is held, what does the boot ROM actually do — which strap-selected medium is
driven, what is loaded/verified and how it is handed off, does anything in the
page write the strap block, which medium drivers are present and how are they
identified, what is the whole-page function layout, and does the PoU/PoC
cache-thunk split really mean "core-written vs DMA-written"?

ID-series rule observed: pre-X Failures are spelled out in full ("Failure F107",
"Failure F108", "Failure F109", "Failure F110", "Failure F111"); Findings are
qualified ("Finding F102", "Finding F106", "Finding F107", "Finding F108",
"Finding F112", "Finding F113").

---

## 0. The six answers in plain words

1. **Q1 — one strap-selected medium per boot, not a fallback chain.** The
   dispatcher at `0x0D9C` reads `r5 = ldrh [0x10000058]` (`0x0DE8`), logs the
   voltage bit, and then takes **exactly one** arm:
   `(r5&3)==2` → **EJTAG**; else strap **bit 8** forces the **USB / Mask-ISP**
   arm; else `(r5&0xE0)` selects **0x00/0x20/0x40 = raw NAND (default)**,
   **0x60 = UART console**, **0x80 = eSD (SD card)**, **0xA0 = eMMC**,
   **0xC0 = SPI NOR**, **0xE0 = USB**. No arm branches into another. Each arm
   has its own retry loop; failure (or "done") falls to `0x1340` →
   `0xAF00` → `0xF28` → `0x31D8`, which prints `"Entering SP-Boot"` and enters
   the ROM's diagnostic console (`0x2DF8`, line editor → `0xC500`). A small
   SoC register nibble (read/written through service IDs `0x59`/`0x53` at
   `0xAEA4`/`0xAED8`/`0xAEC0`) decides whether the dispatcher runs at all; when
   it reads 0 the ROM skips media boot (`0x2FFC`'s `0x3044` switch instead runs a
   countdown/printf path). The **live** `[0x10000058]` value is **UNKNOWN** (not
   held anywhere in the repo); T-300's strap capture holds only
   `0x10004054`/`0x100040B4`/`0x10001300`/`0x10001304`.
2. **Q2 — header → image → verify → publish → `blx`.** Every bootable medium
   reads a header into `0x3F000000` (and an update header at `0x3F000200`), then
   copies the image to **`0x40000000`**, and after the first chunk calls the
   **loaded image's own `+0x200` callback** (all four copy functions do this,
   each with `bl 0xB24` — an I-cache invalidate + BPIALL — immediately before
   the `blx`). The
   `0x223C` verifier sums `[0x40000100,0x40000500)` (1 KiB) and compares
   `[0x40000080]`, but only when the boot-reason byte equals `0xB7`; mismatch
   prints `"dram chk NG"`, returns 0, and the caller prompts/retries or falls to
   an alternate FW slot. The success handoff is `0x1098`: `bl 0x788` (SCTLR
   I/Z/C off, ICIALLU, BPIALLIS, DCCISW-all, TLBIALL, CLREX) then
   `mov r3,#0x40000000; blx r3`. The MMU stays on (`SCTLR.M=1`), `TTBCR` is
   `0x21`, and `0x65C` has identity-mapped a `[0x10015872]<<6`-MB DRAM window at
   `VA 0x40000000`; caches are off and IRQ/FIQ are still masked (the ROM never
   writes CPSR). The UPD slice reconciles exactly: its vector at `0x40000000`
   branches to its reset handler at `0x40000340`; its `0x40000200` is the
   authorization gate that the ROM's loaders call as the `+0x200` callback (it
   writes `0x10001300 = 0x88888888`, or `4` to `0x100003A0` and spins); and its
   reset handler installs its own SP/VBAR/cache state.
3. **Q3 — the boot ROM writes neither the strap name nor `0x10001300`.** Over the
   whole page: **0** literal words in `[0x100040B4,0x100040C4)`; **0** resolved
   stores there; **0** stores with an immediate displacement whose absolute
   value is in `[0xB0,0xC8]` anywhere in `[0,0xD000)`; **0** literals equal to
   `0x10004054` or `0x10001300/4`. `0x10004054` is written only by the
   `0x25E0` read-modify-write helper (10 call sites, masks `1,2,4,8,0xC` —
   bits 0–3). `0x10001304` is written exactly once, at `0x042C`, with the strap
   byte `[0x100003A2]`; `0x10001300` has **no** writer in the page — but the
   page *causes* it to be written by the loaded image's `+0x200` callback
   (`0x5208`/`0x66CC`/`0x8B1C`/`0xA8D4` call it), which is outside the page and
   held in the UPD slice. Bit **8** of `0x10004054` is **read** at four sites
   (`0x0D1C`, `0x1060`, `0x11BC`, `0x12E4`), all in the media dispatcher; the
   full-page census finds 11 `0x25D0` readers in total and **no other bit-8
   reader** (the seven past-`0x5000` readers test bits 9, 10 and 11). Finding
   F106's "bit 8 has no consumer" is a scope statement about the held UPD/APP
   images; the boot ROM is a new consumer (a **scope extension**, not a
   contradiction).
4. **Q4 — the medium identities are anchored by protocol constants.** NAND:
   `0xFF` reset + `0x90` READ-ID through the `0x3490` command engine, a
   20 × 5-byte ID/geometry DB at `0xD6D4` and a 34 × 2-byte table at `0xD738`,
   BCH/ECC strings. SPI: `0xFF` then `0x9F` (JEDEC READ-ID) through `0x551C`,
   4 ID bytes assembled, geometry selected. eSD: SD/MMC protocol with CMD55
   (`0x37`) + ACMD41 (`0x29`), ACMD51 (`0x33`), CMD6/CMD8/CMD12/CMD13 and the
   `"sd.c"`/`"UHS-II SD Card"` strings. eMMC: CMD1 (`0x1`), CMD21 (`0x15`)
   tuning, CMD6 switch, `CID:`/`CSD:`, HS200/HS400 strings. USB: the DWC-style
   descriptor tables at `0x3F00C5B0`/`0x3F00C630`, the `0x10005000` register
   base (20 literal sites), and the `usbVNDRReq*`/`"Mask Boot"` strings. UART:
   `0x10000900`, 115200 from 54 MHz. The in-window flash layer
   (`0x3490` engine, `0x3B64` reset/READ-ID, `0x392C` geometry, `0x388C` +
   `0x390C` six setups) is the NAND driver that the default arm calls.
5. **Q5 — a 290-entry index over 10,233 traversed code words (75 % of the
   non-data half).** All 24 census targets re-check independently as valid A32;
   `0x5018` and `0x5028` are **mid-function continuations** (no `BL`, no
   prologue, inside `0x4E34`'s body; `0x5028` is its shared epilogue); the other
   22 are genuine entries (18 with a `push`/`STMFD` prologue, plus
   `0x5208` which loads a literal first, the leaf `0x71A0`, and
   `0x8B1C`/`0xA8D4` which check an argument before their prologue). The data tail is mapped: string pool
   `0xDC1C..0xF73F`, device/fault/command tables `0xD640..0xD9FC`, the
   `"SPBoot>"` template at `0xF740` (0x168 B copied to `0x3F00C000`), and a
   16-byte fill repeat from `0xF8A8` to `0x10000` whose meaning is **UNKNOWN**.
6. **Q6 — the "PoU = core-written / PoC = DMA-written" reading is NOT supported.**
   The only `0xB34` caller in the whole ROM is `0xB738`, inside the console
   `cachef` command, over an operator-supplied range; `0xB44` has **no caller**.
   The UPD's plain-file stub **DMA-writes `0x40000000` directly** (destination
   physical address 0 = the DMA-bus alias of the CPU `0x40000000` window, chunks
   ≤ `0x100000`, no CPU data copy) and then calls `0xB34`. The ROM's own loaders
   use the I-only thunk `0xB24`, not `0xB34`/`0xB44`. A DMA-written buffer is
   therefore published with both `0xB34` and `0xB24`, so the thunk choice does
   not discriminate writer type; "publish code for fetch" survives as
   **PROVISIONAL** (best alternative: a generic `flush_icache_range` idiom), but
   the writer-type inference is **unsupported**.

---

## 1. Provenance, composition and method

### 1.1 Inputs (re-hashed in-script; any mismatch exits 2 before a decode)

| Item | Size | SHA-256 | Notes |
|---|---:|---|---|
| `research/captures/cprime-round1-capture-2026-12-02.txt` | 1,383 | `7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd` | Finding F102; `[0,0x160)`, 22 × 16-B lines at `0x40E4EB40` |
| `firmware/extracted/t326-pa0-readback-2026-12-05.bin` | 20,128 | `cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf` | git-ignored; `[0x160,0x5000)` |
| `firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin` | 45,056 | `94aafee6f81ee6ac45fb511c29b79da4b2b58ad3411d0937659bdcc3e3e2212e` | git-ignored; `[0x5000,0x10000)` |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 663,552 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | cross-references only; VA base `0x40000000` |

### 1.2 The composed image (PASS; P0–P1)

| Check | Result |
|---|---|
| round-1 capture covers `[0,0x160)` exactly | **PASS** — 22 lines, 88 words |
| 11 vector words match the capture | **PASS** |
| `[0x2C,0x160)` zero in the capture | **PASS** — 77 words |
| low union byte-for-byte at `[0x160,0x5000)` | **PASS** — 20,128 B |
| hi union byte-for-byte at `[0x5000,0x10000)` | **PASS** — 45,056 B |
| contiguity / no gap / no overlap | **PASS** — `0x160 + 20,128 + 45,056 = 65,536` |
| composed size + SHA-256 | **PASS** — 65,536 B, `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| composed file on disk | `firmware/extracted/pa0-page-composed-2026-12-05.bin` (git-ignored) |
| provenance JSON | `research/disassembly/T-334-page-composition.json` |

The vector table is `ea00007e`, `ea0000cd`, `ea0000d0`, `ea0000d7`,
`ea0000da`, `ea0000dd`, `ea0000dd`, `e24ee004`, `e88d4009`, `e3a00007`,
`ea0000e1` — the same 11 words as T-330/Finding F102. All later work uses the
composed image only.

### 1.3 The decoders and coverage

Every asserted instruction is decoded from the little-endian word with explicit
masks (branch targets, LDR-literal, LDR/STR immediate, MOV/MOVW/MOVT,
DP-immediate/register, CP15 selectors, barriers, terminator classes). No
mnemonic is trusted. **Capstone 5.0.7 is used only as an independent
cross-check** (PASS: 2,470 branch words, 0 target mismatches over the traversed
code map); Ghidra was not used.

The code map is built from: the 8 vector entries, 22 service entries, 24 loader
entries, 6 table setups, the 32 console-command handlers discovered from
`0xC500`'s own table walk at `0xD814`, every direct `BL`/`BLX` target below
`0xD000`, and every `push {..,lr}` prologue in `[0,0xD000)`. It covers **10,233
words**, 9,960 of 13,312 words in `[0,0xD000)` (75 %); the remainder is literal
pools, the string pool, the device DB, the template, and blocks reached only by
computed dispatch (the blind spot is stated in §8).

---

## 2. Q1 — boot-media selection

### 2.1 The read and the masks (CONFIRMED, bytes)

```
0DC4  mov r0,r4 ; bl 0xAEA4          ; read the boot-reason byte via service 0x59
0DD0  mov r6,#0x10000000
0DE8  ldrh r5,[r6,#0x58]             ; THE MEDIA STRAP
0DF0  and r7,r5,#4                   ; bit 2 -> "1.8V" vs "3V"
0E0C  and r3,r5,#3 ; cmp r3,#2 ; beq 0xE3C        ; ==2 -> EJTAG
0E1C  and r6,r5,#0x100               ; bit 8 -> force the 0xE58 (USB) arm
0E4C  and r3,r5,#0xE0 ; cmp r3,#0xE0 ; bne 0xF14  ; class dispatch
…
0F14  cmp r3,#0x60 ; bne 0xF2C
0F2C  cmp r3,#0xC0 ; bne 0x10A8
0x10A8 cmp r3,#0x80 ; bne 0x11F0
0x11F0 cmp r3,#0xA0 ; bne 0x1318
```

Four resolved `ldrh [0x10000058]` sites exist in the page: the dispatcher
`0x0DE8`, plus `0xB160` (inside the `usbld` console handler `0xB0F4`), `0xB4EC`
(inside `spiid` `0xB4B8`) and `0xBC70` (inside `loadfw` `0xBC04`). The console
commands therefore re-read the same strap.

### 2.2 The arms (CONFIRMED for the code/strings/calls; medium names anchored in §5)

| Strap condition | Arm entry | Identity string | Calls | Medium |
|---|---|---|---|---|
| `(r5&3)==2` | `0x0E3C` | `"EJTAG"` (`0xDC7A`) | `0x71A0`, `0x31D8` | EJTAG debug → console |
| bit 8 set, or `(r5&0xE0)==0xE0` | `0x0E58` | `"Mask ISP"` (`0xDC81`), then `"USB1.1"`/`"USB2.0"` | `0x8224` (register USB vendor handler), `0x722C` (endpoint descriptors), then `0x1340` → console | USB (Mask-ISP / download) |
| `0x60` | `0x0F1C` | `"UART"` (`0xDC9B`) | `0x71A0`, `0x31D8` | UART console |
| `0xC0` | `0x0F34` | `"SPI"` (`0xDCA1`) | `0x61E0`, `0x64B4`, `0x66CC`, `0x6160` | SPI NOR |
| `0x80` | `0x10B0` | `"eSD"` (`0xDCB2`) | `0xA308`, `0xA808`, `0xA8D4` | SD card |
| `0xA0` | `0x11F8` | `"eMMC"` (`0xDCC2`) | `0x86F0`, `0x88EC`, `0x8A4C`, `0x8B1C` | eMMC |
| `0x00/0x20/0x40` (default) | `0x1318` | (none at the arm; callee prints `"NAND%d"`) | `0xBA4` | raw NAND |

The `0xE0` arm writes a register sequence at `0x10000380`
(`0x10, 0x12, 0x13, 3, 1` with delay calls to `0x2CA4`), sets `0x10000383 = 3`,
sets `[0x10000064] = 0x80200`, prints `"Mask ISP"`, stores a 0/1 flag at
`[0x3F00C008]` (USB1.1 vs USB2.0 selection), `memset(0x3F000200,0,0xE00)` (the update-header area), then
`0x8224`/`0x722C` and the console. The `0xE0`-vs-`USB2.0` selection is encoded
as `(r5&0xE0)==0xE0 ? "USB1.1" : "USB2.0"`.

### 2.3 Order of attempts and fallbacks (CONFIRMED, bytes)

There is **no cross-medium fallback**. Q1.4 scans every branch in each arm's
non-overlapping body and finds **zero** branches to another arm's entry. The
dispatcher is a single switch; each arm owns its own retry loop:

* NAND `0xBA4`: `memset` staging; `0x3AD4(2,2,idx)` (mode setup); `0x3B64`
  (reset `0xFF` + READ-ID `0x90` + DB match); `0x53EC` (try each of the 34 and
  20 ID/geometry records, `0x392C` geometry + `0x516C` reserved-header probe);
  `0x5040(0x3F000000,0/1)` (page probe: magic `0xBEEF` at +8, `0x32` at +0x40;
  sets/clears `0x10004054` bit 0); `0x5208(0x3F000000,0x40000000,mode)` (copy
  from the medium, +0x200 callback, second-image pass). It prints
  `"NAND%d"`, `"Retry Fail"`, `"Try %u"`, `"FW%d fail"`, `"hdr%d fail"`,
  `"ValidBlkSearch fail"`, `"NandRd chksum"`, etc.
* SPI `0x61E0`: 3 × ID retry; `0x64B4`: up to 16 header-read attempts with
  doubling block size; `0x66CC`: chunked copy + retry.
* eSD/eMMC: init retries, header read, copy loops, `0x1B68` header parse.
* USB/UART/EJTAG: init/log then console; no medium retry.

The console is an **interactive** fallback, not an automatic one: its
`loadfw` (`0xBC04`), `nandrd` (`0xBA94`), `nandblk` (`0xBB48`), `usbld`
(`0xB0F4`), `uartld` (`0xBCD4`), `spiid` (`0xB4B8`), `nandid` (`0xB4E8`) and
`emmcid` (`0xBC6C`) handlers re-enter the same loaders/commands when an operator
types them. No boot-time path selects a second medium.

### 2.4 What happens when the selected medium fails (CONFIRMED/PROVISIONAL)

Every failure path reaches `0x1340`:

```
1340  bl 0xAF00          ; (byte & 0xF) ? 1 : 0 from service 0x53
1344  cmp r0,#0
1348  beq 0xF28          ; -> printf(...); bl 0x31D8
134C  bl 0xAF1C          ; decrement low nibble, delay high-nibble*1000
1350  b  0xF28
0F28  bl 0x31D8          ; "Entering SP-Boot" (0xE163); line editor 0x2DF8
```

`0x31D8` prints `"Entering SP-Boot"` and loops forever on the console editor
`0x2DF8` (which calls the command dispatcher `0xC500`). So **"every medium
fails" = drop to the diagnostic console**, not halt/reboot/reset. The `0xAF00`
nibble is read before the dispatcher (`0x302C`); if it is **0**, `0xD9C` is
skipped and the switch at `0x3044` on `[0x100002F2]-1` runs instead
(`0x3088`/`0x3108` countdowns polling `[0x100003A3]`, `0x3188` prints
`"[SHOULD NOT BE THIS CASE!!!] watchdog reset, maskrom back to normal flow"`,
and `0x2FAC` is a stop-loop that writes `[0x10000020/21]=0xFF`, `[0x10000024/25]=0`,
and toggles `[0x100003A0]`). The exact meaning of the nibble (retry counter vs
boot-enable delay) is **PROVISIONAL**: the code shows a decrement and a delay,
not a semaphore.

### 2.5 Download / recovery modes (PROVISIONAL–CONFIRMED)

* **USB (Mask ISP / Mask Boot)** — entered when strap bit 8 is set or
  `(r5&0xE0)==0xE0` (and `(r5&3)!=2`). The page contains the DWC-style
  endpoint/transfer descriptor init `0x722C` (16 × 8-B descriptors at
  `0x3F00C5B0`, 16 × 12-B at `0x3F00C630`, buffer `0x3F00D000`), the vendor
  request registration `0x8224` (`"[usbVNDRAppReg]"`), and the handler strings
  `"[usbVNDRReq0x00/0x20/0x21/0x23/0x25/0x70/0xFD]"`, `"usbVNDRISPJump"`,
  `"Mask Boot"`, `"usbld"`. The strings + descriptor shapes are **CONFIRMED
  (DETECTED)**; that a USB host can actually download/execute is **UNKNOWN**
  (the request-servicing path and the host-side protocol are beyond this page).
* **EJTAG** — `(r5&3)==2`, prints `"EJTAG"`, drops to console.
* **UART console** — `(r5&0xE0)==0x60`, prints `"UART"`, drops to console.

### 2.6 The live strap value

**UNKNOWN.** The only held strap-block capture (T-300,
`research/captures/t300-strap-block-2026-12-03.txt`) contains
`0x10004054=0x0100`, `0x100040B4..B8=0`, `0x100040B9..C3=NUL`,
`0x10001300=0x12345678`, `0x10001304=0x01`. It does **not** contain
`0x10000058`. No read is proposed here.

**Grades.** Arm→code→medium table: **CONFIRMED** (exact words, strings, direct
calls, no cross-arm edges). "All-fail → console": **CONFIRMED**. Nibble
semantics: **PROVISIONAL**. USB "download" characterization:
**PROVISIONAL** (string/descriptor evidence; servicing path unproven). Live
strap: **UNKNOWN**.

---

## 3. Q2 — the load-and-verify chain, end to end

### 3.1 What is loaded, from where, how much, to where

All bootable media share one shape:

1. **Header to `0x3F000000`** (and a second, update-style header at
   `0x3F000200`). The NAND path uses `0x53EC` → `0x516C` → `0x5040`; SPI uses
   `0x64B4`; eSD uses `0xA808`; eMMC uses `0x88EC`/`0x8A4C`. The header carries a magic
   (`0xBEEF` at +8 in the NAND/SPI header; `"NAND RSV"` at +0 for the SPI
   reserved block), a checksum/ID word at +0x40, and the image descriptor
   fields.
2. **Image to `0x40000000`**, read from the medium through the selected
   block-read vtable (the ROM's `0x4E34`/`0x4D78` use
   `[0x3F00C514+0x20]`/`[+0x24]`), or through the SPI/eSD/eMMC copies. The
   length is the header's size field (NAND: `[hdr+0x1C]`/`[hdr+0x20]` for the
   two images; SPI: the driver struct's `+0x1C`/`+0x20`), not a fixed constant.
3. **The `+0x200` callback.** All four copy functions — `0x5208` (NAND,
   `add r3,r7,#0x200; blx r3` at `0x533C`), `0x66CC` (SPI, `add fp,fp,#0x200;
   blx fp` at `0x692C`), `0x8B1C` (eMMC, `0x8E8C`), `0xA8D4` (eSD, `0xAAB0`) —
   first I-invalidate the loaded block with `bl 0xB24` and then call
   `dst+0x200`. This is a **preparation/handoff edge**: the loaded image's own
   code runs before the rest of the image is read. In the held UPD slice the
   callback is the gate writer at `0x40000200` (see §3.4).

The NAND copy `0x5208` computes `size>>9` sectors, reads the first chunk
(`r6 = sector_size>>9` sectors), calls the callback, then reads the remaining
sectors. Its source start is
`[hdr+0x14]` (mode 0) or `[hdr+0x18]` (mode 1), in units of the medium sector
size (`[0x3F00C514+0x1C]>>9`); its length is `[hdr+0x1C]`/`[hdr+0x20]`. the first/second-image
pass is gated by `0x10004054` bit 8 and `[hdr+0x20]`. The SPI copy `0x66CC`
reads in ≤`0x4000`-byte chunks with the same callback. The eSD/eMMC copies use
`0x8000`-byte chunks.

### 3.2 The `0x223C` verifier (CONFIRMED, bytes)

```
223C  ldr r2,=0x400000FC
2240  ldr r1,=0x400004FC
224C  r3 += [r2,#4]!          ; sum [0x40000100,0x40000500), 0x100 words
2250  cmp r2,r1 ; bne 0x224C
2260  r2 = [0x40000080]        ; the header's checksum word
2264  cmp r3,r2
226C  success: printf("dram chk OK")  ; 0xE081 ; return 1
227C  failure: printf("dram chk NG")  ; 0xE08E ; return 0
```

The verifier is **conditional**: at `0x0FCC` and `0x0C88` the ROM tests the
boot-reason flag (`[sp+4]`, set to 1 iff the boot-reason byte == `0xB7` at
`0x0DD4..0x0DE0`) and skips `0x223C` when it is 0. A mismatch returns 0; the
caller prints `"Param failed"`/`"Param failed2"`, prompts via `0x1B68`
(header magic/checksum parse), and either falls to `0x1340` (console) or tries
the second FW slot. There is **no checksum-gated handoff** on the paths where
the verifier is skipped.

### 3.3 The state at `0x1098` → `blx 0x40000000` (CONFIRMED, bytes)

```
1098  bl 0x788                      ; teardown
109C  mov r3,#0x40000000
10A0  blx r3                        ; lr = 0x10A4
10A4  b  0x1340                     ; only if the image returns
```

At the `blx`:

* **MMU on**, `SCTLR.M=1`; `0x788` clears only I (bit 12), Z (bit 11), C (bit 2)
  and leaves M. `TTBCR` is `0x21` (set at `0x6D4`); `TTBR0 = 0x3F00404A`.
* **Identity mapping** for the DRAM window: `0x65C` builds section descriptors
  `(idx<<20)|0x15400|6` for `idx = 0x400 … 0x400 + N - 1`, with
  `N = [0x10015872] << 6` MB (the reset path at `0x310..0x31C`). So
  `VA 0x40000000 → PA 0x40000000` for at least the strap's DRAM size. **If
  `[0x10015872] == 0` the loop builds nothing and the `blx 0x40000000` would
  fault; the live value is not held, but the stock boot proves it is nonzero.**
* **Caches off** (I/C cleared), **branch predictors** invalidated
  (`BPIALLIS`), **TLB** invalidated (`TLBIALL`), `CLREX`; D-cache
  clean+invalidate by set/way over all sets/ways (`DCCISW` loops).
* **SVC mode**, **IRQ/FIQ masked**: the ROM never writes CPSR after reset (the
  only CPSR writes are the `cps` mode changes; no `msr cpsr_c`, no `cpsie`).
  The GIC is enabled at `0x740`, but IRQs are not taken until the loaded stage
  unmasks them.
* `r3 = 0x40000000`, `lr = 0x10A4`, `sp` is the ROM's stack at
  `0x3F01xxxx`.

This is "everything off, everything flushed, jump to the identity-mapped DRAM
window".

### 3.4 Reconciliation with the held UPD first stage (CONFIRMED, bytes)

The UPD slice's VA base is **`0x40000000`** (re-proved here from the stub's own
literals: `0x400124D8 = 0x40000200`; the `0xB34` `movw` at file offset `0x1249C`
is VA `0x4001249C`, matching T-308/T-315):

* `0x40000000`: vector table; `ea0000ce` → `0x40000340` (reset handler).
* `0x40000200`: the **authorization gate**. It reads `[0x10401D18] & 0x40` and
  `[0x10001304]`; if either is set it writes `0x10001300 = 0x88888888` and
  `bx lr`; otherwise it writes `4` to `0x100003A0` and loops forever
  (`0x4000022C/0x40000230`). The ROM's `+0x200` callback therefore invokes
  **the same gate writer** before loading the rest of the image. That is how
  `0x10001300` gets written even though the composed page contains no writer.
* `0x40000340`: reset handler: `mrc MPIDR`; `movw/movt sp,#0x3F010000`;
  secondary-core spin on `[0x100002F4]`; `VBAR = 0x40000000`; mode stacks; then (core 0) an
  `ICIALLU` at `0x40000608`; `[0x100003A0]=1`; `[0x10000060]=0xFFFFFFFF`; zero/copy work; then
  its own continuation. It does **not** depend on the ROM's SP or cache state,
  and it installs its own VBAR and stacks.

So the ROM's handoff state matches what the UPD assumes: SVC, MMU on with an
identity DRAM window, caches off, IRQs masked, SP valid; the UPD re-initializes
everything it cares about. The ROM's **`0x5208`-style `+0x200` callback** and
the UPD's **`0x40000200` gate** are the same architectural hook, called from
two different loaders.

**Grades.** The instruction/address facts (destination, length fields, ranges,
branch targets, the four `+0x200` call sites, the `0x788` teardown, `0x65C`,
the UPD vector/callback/reset) are **CONFIRMED**. The semantic names of the
header fields, the meaning of boot-reason `0xB7`, and "the callback is an
authorization gate" are **PROVISIONAL** (the code shape is clear; the intent
name is not).

---

## 4. Q3 — the strap block: who writes it?

### 4.1 Method (full page, three independent forms)

1. **Literal formation:** every aligned 32-bit word in the 65,536-byte page is
   compared against `0x100040B4..0x100040C3`, `0x10004054`, and
   `0x10001300/0x10001304`.
2. **Exhaustive instruction sweep:** every aligned word in `[0,0xD000)` is
   decoded with capstone; every `STR*` with a memory operand is checked for an
   immediate displacement whose absolute value is in `[0xB0,0xC8]` (the
   name-byte offsets). This is independent of reachability and base value.
3. **Block-local constant propagation** over the 10,233-word code map: the
   base register of each load/store is resolved from `mov/movw/movt`,
   `ldr`-literal, `add/sub/and/orr/bic`, with a sound merge at block joins.
   Every resolved store is tested against the ranges. The resolver also catches
   the `add rX,rX,#0xB4; str [rX]` form in-block.

### 4.2 Results

| Target | Literal words | Exhaustive offset stores | Resolved stores | Verdict |
|---|---:|---:|---:|---|
| `[0x100040B4,0x100040C4)` name bytes | **0** | **0** | **0** | no writer in the page |
| `0x10004054` | **0** | n/a | **1** (`0x25F8`, the `0x25E0` RMW) | only the helper writes it |
| `0x10001300` | **0** | n/a | **0** | no writer in the page |
| `0x10001304` | **0** | n/a | **1** (`0x042C`) | written from `[0x100003A2]` |

The six `0x075C..0x0770` stores that a naive offset scan sees are
`str r2,[r3,#-0xC00]`-style writes to the **GIC distributor**
(`r3 = 0x10402000`, `-0xC00 = 0x10401400`), not the strap block; after
sign-correct decoding there is **no** store with `|disp| ∈ [0xB0,0xC8]`
anywhere in `[0,0xD000)`.

`0x10004054`: the getter `0x25D0` (`ldrh r0,[r3,#0x54]`, base `0x10004000`) and
the RMW helper `0x25E0`
(`[0x54] = ([0x54] & ~r1) | (r0 & r1)`). The helper has **ten** call sites in
the full page:

| Site | Mask (`r1`) | Bits | Context |
|---|---:|---|---|
| `0x532C` | 2 | 1 | NAND `0x5208` copy |
| `0x6178` | 0xC | 2–3 | SPI init from `[0x1000407B]&3` |
| `0x6674` | 1 | 0 | SPI header probe |
| `0x6930` | 2 | 1 | SPI `0x66CC` copy |
| `0x8B00` | 1 | 0 | eMMC header probe |
| `0x8E78` | 2 | 1 | eMMC copy |
| `0x9CD0` | 8 | 3 | SD path |
| `0xA7BC` | 4 | 2 | SD path |
| `0xA8B8` | 1 | 0 | SD header probe |
| `0xAA9C` | 2 | 1 | SD copy |

So the ROM writes bits **0,1,2,3** of `0x10004054` (header-valid, copy-done,
and the two strap bits), and **never bit 8**. Bit 8 is an input.

### 4.3 `0x10001304` and the indirect `0x10001300` write

`0x0420` loads the strap byte `[0x100003A2]`; `0x0428` forms
`r1 = 0x10001000`; `0x042C` `strb r3,[r1,#0x304]` → `0x10001304`. That is the
one page-local writer.

`0x10001300` has no page-local writer, but the page **causes** a write: the four
`+0x200` callbacks (`0x5208`/`0x66CC`/`0x8B1C`/`0xA8D4`) call into the loaded
image, whose held UPD implementation is the gate writer at `0x40000200` that
writes `0x10001300 = 0x88888888`. This is an **indirect, loaded-image write**,
not a page write; it is the same gate T-299/T-300 already documented. The
distinction matters: the boot ROM never forms the address, but it does dispatch
to code that does.

### 4.4 Every bit-8 consumer of `0x10004054` (full-page census)

`0x25D0` has **11** call sites in the page. The instruction after each call
selects the bit:

| Bit | Mask | Sites |
|---|---:|---|
| **8** | `0x100` | `0x0D1C`, `0x1060`, `0x11BC`, `0x12E4` — all in the media dispatcher, all after a copy, all in-window |
| 9 | `0x200` | `0x8C04` (eMMC), `0xA938` (SD) |
| 10 | `0x400` | `0x8BAC` (eMMC), `0xA998` (SD) |
| 11 | `0x800` | `0x8B48`, `0xA918`, `0xA924` (eMMC/SD) |

There is **no other reader** of `0x10004054` (no direct `ldrh [base,#0x54]`
outside `0x25D0/0x25E0`). The four bit-8 consumers are exactly T-330's four,
now confirmed over the full page; the census adds no bit-8 reader past
`0x5000`.

**What bit 8 selects (PROVISIONAL).** In the NAND path (`0x0D1C`), bit 8 clear
returns success (`0xC70`, `r0=1`); set + `[hdr+0x20]!=0` also returns success;
set + `[hdr+0x20]==0` does a second `0x5208` pass. In the SPI/eSD/eMMC arms
(`0x1060/0x11BC/0x12E4`), bit 8 clear goes to `0x1340` (console); set +
`[hdr+0x20]==0` also goes to console; set + `[hdr+0x20]!=0` does a second copy.
The code therefore treats bit 8 as a **persistent "second image / dual-image"
state** that selects a second copy; it is **not written by the ROM** (the RMW
masks are 1/2/4/8/0xC), so it is a hardware/persistent input. The exact
electrical meaning is **UNKNOWN**.

**Finding F106 tie.** Finding F106 ("the strap word's bit 8 has no consumer, 55
accessor sites") is scoped to the held UPD/APP images. The boot ROM is outside
that scope and has **four** bit-8 consumers; the full-page census extends the
statement to "four in the boot page, zero past `0x5000`". This is a **scope
extension**, not a contradiction of Finding F106; if Finding F106's word is a different
register, there is no interaction.

### 4.5 Controls and Failure F107 mutants (all bite)

| ID | Mutation (what is READ changes) | Must flip | Result |
|---|---|---|---|
| Q3.6 | planted `movw r3,#0x40B4; movt r3,#0x1000; strb r0,[r3]` in the zero head `0x160` | the name-byte scan finds `0x168 → 0x100040B4` | **bites** |
| Q3.7 M1 | `0x25E0` base literal `0x10004000 → 0x10004060` | the real RMW store `0x25F8` resolves to `0x100040B4` | **bites** |
| Q3.8 M2 | media-strap base immediate `0x0DD0` `0x10000000 → 0x40000000` | the resolved read moves `0x10000058 → 0x40000058`, and the `0x10000058` assertion fails | **bites** |
| Q3.9 M3 | `0x0428` add `#0x1000 → #0x4000` **and** `0x042C` store offset `0x304 → 0xB4` | the real store `0x042C` resolves to `0x100040B4` | **bites** |

M1 and M2 are pure **base/address** mutants (the owner's Failure-F107 gate);
M3 changes two encoded address fields on a real store; the planted positive is
a synthetic control that exercises the same scanners end to end.

### 4.6 Scoped negative and blind spots

The negative covers: every 32-bit word in the whole 65,536-byte page; every
aligned instruction in `[0,0xD000)` for store displacements; 10,233 code words
with block-local constant propagation. It does **not** cover: stores whose base
is computed at run time from an unresolved value (the resolver reports only
constant-resolved bases); indirect calls; the generic console commands `w`,
`fill`, `memcpy`, `loadfw` and the USB `0xFD` request, which can write arbitrary
addresses/DRAM at operator request (they are not boot logic, but they are
runtime write primitives); code outside the page (the loaded image's `+0x200`
callback, which does write `0x10001300`); or a non-A32 instruction stream. The only base-candidate literals in
`[0x10004080,0x10004100)` are `0x10004080`, `0x100040AA` and `0x100040E6`
(the register-dump tables at `0x24F0` and `0xC42C`); the resolver
finds no store through them either. The statement is therefore "**no writer in
the composed page**", not "no writer anywhere".

---

## 5. Q4 — medium driver identities

A name is **CONFIRMED** only where a protocol constant anchors it; otherwise it
is **PROVISIONAL**.

### 5.1 The five media + two consoles

| Medium | Anchor constants | Register base / data | Strings | Grade |
|---|---|---|---|---|
| **raw NAND** | `0xFF` reset, `0x90` READ-ID through `0x3490`; ID byte from `[0x10004064]`; 5-B/2-B DB match; `0x20` kick at `[0x10004000]` | `0x10004000` block, `0x100041E8+2i` command bytes, `0x100041F4` status, `0xD6D4`/`0xD738` DB | `"NAND%d"`, `"Nand ID"`, `"Err Nand: ..."`, `"ValidBlkSearch fail"`, `"nandGetRsvHeader failed"` | **CONFIRMED** |
| **SPI NOR** | `0xFF` (reset), `0x9F` (JEDEC READ-ID), 4 ID bytes assembled; geometry from ID | `0x10004000` block (bus/CS at +0x70/+0x71), `0x3F00C544` driver struct | `"SPI"`, `"spi Status ready timeout"`, `"spiSectRead retry"`, `"wrong SPI bus value"` | **CONFIRMED** |
| **eSD (SD card)** | CMD55 `0x37` + ACMD41 `0x29`; ACMD51 `0x33`; CMD0/6/8/12/13 | `0x9000..0xAC00` driver region; `0x3F00C544` struct | `"eSD"`, `"sd.c"`, `"UHS-II SD Card"`, `"SD/MMC Rdy Timeout"`, `"ACMD%d"`, `"SD is locked"` | **CONFIRMED** (protocol family) |
| **eMMC** | CMD1 `0x1`, CMD21 `0x15` tuning, CMD6 `0x6`, CMD8/9/13; HS200/HS400 switching | `0x8254..0x8F00` driver region | `"eMMC"`, `"emmcTuningCmd() -- CMD21 fail"`, `"Switch HS200/HS400"`, `"CID:"`, `"CSD:"` | **CONFIRMED** (protocol family) |
| **USB** | DWC-style endpoint/transfer descriptor tables; vendor requests `0x00/0x20/0x21/0x23/0x25/0x70/0xFD`; ISP jump | `0x10005000` (20 literal sites), `0x3F00C5B0`/`0x3F00C630`/`0x3F00D000` | `"Mask ISP"`, `"Mask Boot"`, `"usbVNDRReq..."`, `"usbVNDRISPJump"`, `"usbld"` | **PROVISIONAL–CONFIRMED** (protocol family; servicing path unproven) |
| **UART console** | 115200 from 54 MHz (`0x2D38`); TX/RX at `0x10000918`/`0x1000091C`; status `0x10000911` | `0x10000900` | `"UART"`, `"Entering SP-Boot"` | **CONFIRMED** |

The exact silicon (NAND part number, SD vs eSD controller variant, eMMC
generation) is **UNKNOWN**; the protocol family is what the constants prove.

### 5.2 The device/fault/command DB `0xD640..0xD9FC`

| Range | Content |
|---|---|
| `0xD640..0xD660` | 8 pointers to the exception-name strings (`RESET`, `UNDEF`, `SVC`, `PABT`, `DABT`, reserved, `IRQ`, `FIQ` at `0xDE57..0xDEFE`) |
| `0xD660..0xD690` | small byte/ASCII tables (`01 02 00 03 …` at `0xD660`, `"4" "6" "8" "10" "12"` at `0xD674..`) |
| `0xD690..0xD6D4` | `"DEAD>"` + pointers to the dump/DIAG helpers |
| `0xD6D4..0xD738` | **20 × 5-byte NAND ID/geometry records** (first record `33 09 04 04 08`) |
| `0xD738..0xD77C` | **34 × 2-byte** entries (first `A2 06`), tried by `0x3B64`/`0x53EC` |
| `0xD77C..0xD9FC` | diagnostic/help strings (`"halBchDecode_Wait"`, `"General Ltd"`, `"General USB Device"`, `"sdCmd6SwitchFunction"`, …), then the 32-entry **console command table** at `0xD814` (8-B name, handler at +8, help at +12) |

`0x392C` consumes the 5-byte record exactly as the table implies:
`page = 1 << b1`, `block = 1 << b2`, `0x400 << b3`, and `b4` selects 3 vs 4
for an address/cycle field. `0x3B64` compares the READ-ID byte against the
first byte of the 20 records, then the low byte of the 34 two-byte entries,
and calls `0x392C` with the matching index.

### 5.3 The in-window flash layer, reconciled

* `0x3490` — NAND command engine: writes command bytes to `0x100041E8 + 2i`,
  argument words to `0x100041EA…`, kicks `[0x10004000] = 0x20`, polls bit
  `0x20`, reads status `[0x100041F4]`, writes `2` to `[0x10004010]`.
* `0x3B64` — reset `0xFF` + READ-ID `0x90` + DB match → `0x392C`.
* `0x392C` — geometry from a 5-byte record.
* `0x388C` — geometry → read-path vtable selector. It stores
  `[0x3F00C514+0x20]`/`[+0x24]` from the `0x390C` table:
  `[0x4AAC,0x3A30]`, `[0x4654,0x37E8]` or `[0x3CD0,0x421C]` depending on the
  page/block/timing fields. `0x4D78` uses `+0x24`; `0x4E34` uses `+0x20`.
* `0x390C..0x3920` — the six per-vendor setups (`0x4AAC`, `0x3A30`, `0x4654`,
  `0x3CD0`, `0x421C`, `0x37E8`).

This is the NAND driver the "other" arm (`0xBA4`) calls; the SPI/eSD/eMMC
drivers have their own command engines in `0x5500..`, `0x9000..` and
`0x8600..` respectively.

**Grades.** NAND/SPI/eSD/eMMC/UART: **CONFIRMED** (protocol constants + call
graph + strings). USB: **PROVISIONAL** for "download/recovery" (the constants
and descriptor shapes are real; the host-facing path is not exercised here).
Exact silicon: **UNKNOWN**.

---

## 6. Q5 — whole-page function index and the 24-target re-check

### 6.1 The 24 census targets, re-checked independently

Verdict rule: **entry** if it has an incoming direct `BL` or opens with a
`push {..,lr}`/`STMFD sp!` prologue (or a literal load/argument check before the
prologue); **continuation** if it has only `B` predecessors, no prologue, and
lies inside another function's extent. The script's `inside_other` column is
0 for all 24 because the conservative extent walk stops at entries; the basis
below uses the actual predecessor/fall-through words.

| Target | Verdict | Basis |
|---|---|---|
| `0x5018` | **continuation** | no `BL`, no prologue; one `B` from `0x4F2C` (inside `0x4E34`) + fall-through from `0x5014`; body `cmp sb,#0; bne 0x4FA8; b 0x5028`; uses `sb`/`r8` set in `0x4E34` |
| `0x5028` | **continuation** | no `BL`, no prologue; `B` from `0x4F80` and `0x5020`; body `mov r0,r8; add sp,#0x1C; pop {r4-r8,sb,sl,fp,pc}` — the shared epilogue of `0x4E34` |
| `0x5040` | entry | `push {r4-r8,sl,lr}`; 4 `BL` callers (`0x0C28`, `0x0C64`, `0x51C4`, `0xBC14`) |
| `0x5208` | entry | `ldr r3,[pc]; push {r0,r1,r4-r8,sb,sl,lr}`; 3 `BL` callers (`0x0D0C`, `0x0D40`, `0xBC40`) |
| `0x53EC` | entry | `push {r3-r5,lr}`; 1 `BL` caller (`0x0BFC`) |
| `0x6160` | entry | `push {r4,lr}`; 1 `BL` caller (`0x100C`) |
| `0x61E0` | entry | `push {r3-r8,sl,lr}`; 2 `BL` callers (`0x0F64`, `0xB4C8`) |
| `0x64B4` | entry | `push {r4-r11,lr}`; 2 `BL` callers (`0x0F74`, `0x0FAC`) |
| `0x66CC` | entry | `push {r4-r11,lr}`; 2 `BL` callers (`0x1050`, `0x1084`) |
| `0x71A0` | entry (leaf) | no push (leaf); 6 `BL` callers (`0x0E40/0x0F1C/0x0F34/0x10B0/0x11F8/0x1318`) |
| `0x722C` | entry | `push {r4-r8,lr}`; 2 `BL` callers (`0x0F0C`, `0xB1A8`) |
| `0x8224` | entry | `push {r4,lr}`; 2 `BL` callers (`0x0F08`, `0xB1A4`) |
| `0x86F0` | entry | `push {r4-r8,sl,lr}`; 2 `BL` callers (`0x1214`, `0xBC8C`) |
| `0x88EC` | entry | `push {r3-r7,lr}`; 2 `BL` callers (`0x1224`, `0xBCA0`) |
| `0x8A4C` | entry | `push {r0-r2,r4-r7,lr}`; 2 `BL` callers (`0x1238`, `0x1270`) |
| `0x8B1C` | entry | `cmp r2,#1; push {r0,r1,r4-r8,sl,lr}`; 2 `BL` callers (`0x12D8`, `0x1308`) |
| `0xA308` | entry | `push {r4-r11,lr}`; 2 `BL` callers (`0x10C8`, `0x10D8`) |
| `0xA808` | entry | `push {r0-r2,r4-r7,lr}`; 2 `BL` callers (`0x10F4`, `0x112C`) |
| `0xA8D4` | entry | `cmp r2,#1; push {r0,r1,r4-r8,sl,lr}`; 2 `BL` callers (`0x11B0`, `0x11E0`) |
| `0xAC14` | entry | `push {r3-r5,lr}`; 1 `BL` caller (`0x3018`) |
| `0xAEA4` | entry | `push {r4,lr}`; 1 `BL` caller (`0x0DC8`) |
| `0xAF00` | entry | `push {r0-r2,lr}`; 4 `BL` callers (`0x0B84`, `0x1330`, `0x1340`, `0x302C`) |
| `0xAF1C` | entry | `push {r0,r1,r4,lr}`; 3 `BL` callers (`0x0B90`, `0x1094`, `0x134C`) |
| `0xC500` | entry | `push {r4-r8,lr}`; 1 `BL` caller (`0x2F2C`) |

The 22-entry / 2-continuation split of T-330/T-331 is **independently
confirmed**, with the nuance that `0x5208`, `0x71A0`, `0x8B1C` and `0xA8D4` do
not open with a push: `0x5208` loads a literal first, `0x71A0` is a leaf, and
`0x8B1C`/`0xA8D4` check `r2` before their prologue. They are still genuine
entries by callers and shape.

### 6.2 The index

**290 entries** over 10,233 traversed words. The full table (entry, size in
words, direct callers, direct callees, family) is **Appendix A**. The headline
families:

| Range | Family | Key entries |
|---|---|---|
| `0x000..0x4EC` | vectors, reset, MMU/GIC, exceptions | `0x200`, `0x340..0x394`, `0x4EC`, `0x65C`, `0x6E4`, `0x740` |
| `0x4EC..0xBA4` | cache/service, printf, timer/UART, fault/dump, verifier | `0x788`, `0x8C4..0xA1C`, `0xB04..0xB44`, `0x223C`, `0x2700`, `0x2D18`, `0x31D8` |
| `0xBA4..0x1360` | media dispatcher + NAND attempt | `0xD9C`, `0xBA4`, `0x1098` |
| `0x1360..0x223C` | console/UART/fault/dump helpers | `0x1540`, `0x1994`, `0x1B68` |
| `0x223C..0x31D8` | checksum/strap accessors/printf/boot entry | `0x25D0`, `0x25E0`, `0x2FFC` |
| `0x3490..0x4AAC` | NAND engine, geometry, six setups | `0x3490`, `0x388C`, `0x392C`, `0x3AD4`, `0x3B64` |
| `0x4D78..0x53EC` | NAND block read, header probe, copy | `0x4D78`, `0x4E34`, `0x5040`, `0x5208` |
| `0x5500..0x6160` | SPI driver | `0x551C`, `0x5580`, `0x5A74`, `0x61E0` |
| `0x6160..0x6AD0` | SPI header/copy | `0x64B4`, `0x66CC` |
| `0x6B00..0x8254` | USB DWC core + vendor requests | `0x6B48`, `0x722C`, `0x7BB4`, `0x8224` |
| `0x8254..0x8F00` | eMMC | `0x86F0`, `0x88EC`, `0x8A4C`, `0x8B1C` |
| `0x8F00..0xAC00` | SD/eSD | `0x9004`, `0x906C`, `0x909C`, `0xA308`, `0xA808`, `0xA8D4` |
| `0xAC14..0xB0A4` | console init, boot reason, enable nibble | `0xAC14`, `0xAEA4`, `0xAF00`, `0xAF1C` |
| `0xB0A4..0xCA00` | 32 console commands | `0xB0A4`, `0xBC04`, `0xC500`, `0xC930` |

### 6.3 The data regions

| Range | Content |
|---|---|
| `0xDC1C..0xF73F` | string/format pool: first `"NAND%d"`, last `"ASSERT:%s:L%u"`; 351 literal sites resolve into it (including all the medium/error/help strings) |
| `0xD640..0xD77C` | fault-name pointers, small tables, `"DEAD>"` dump table, NAND ID DB (20×5 + 34×2) |
| `0xD77C..0xD9FC` | diagnostic/help strings and the 32-entry console command table at `0xD814` |
| `0xF740..0xF8A8` | **template**, starts `"SPBoot>"`; `0x6E4` copies `0x168` B to `0x3F00C000` and zeros to `0x3F00C870` |
| `0xF8A8..0x10000` | 117 repeats of the 16-byte pattern `01d001b0 000000e0 00002200 00000000` (starting exactly at the template end) — **observed; meaning UNKNOWN** (ROM fill vs read-vehicle artifact) |
| `[0xD000,0x10000)` | 2,894 of 3,072 words non-zero; zero runs are the small table padding above plus the template-end single words; no function entry |

The pattern at `0xF8A8` is reported as an observation, not a claim: it is
exactly 117 × 16 B, starts one word after the template end, and its 4-byte
words are `0x01D001B0, 0x000000E0, 0x00002200, 0x00000000`. The page cannot
distinguish a deliberate fill from a read-vehicle artifact; a validator with
the raw capture and the m4c2 model can.

---

## 7. Q6 — the PoU/PoC intent test

### 7.1 The thunks (cross-checked; T-333 re-assembled them byte-identically)

```
0B04  mov r2,#1 ; b 0xA6C   -> DCCIMVAC  (clean+invalidate to PoC)
0B0C  mov r2,#0 ; b 0xA6C   -> DCIMVAC   (invalidate)
0B14  mov r2,#2 ; b 0xA6C   -> DCCMVAC   (clean to PoC)
0B1C  mov r2,#3 ; b 0xA6C   -> DCCMVAU   (clean to PoU)
0B24  mov r2,#0 ; b 0xABC   -> ICIMVAU + BPIALL
0B2C  mov r2,#1 ; b 0xABC   -> ICIMVAU + BPIALL (same handler)
0B34  push {r0,r1,r2,lr}; bl 0xB1C; pop; b 0xB24   ; D-clean-to-PoU + I-invalidate + BPIALL
0B44  push {r0,r1,r2,lr}; bl 0xB14; pop; b 0xB2C   ; D-clean-to-PoC + I-invalidate + BPIALL
```

The CP15 field extraction is exact (`c7,c11,1` DCCMVAU; `c7,c10,1` DCCMVAC;
`c7,c5,1` ICIMVAU; `c7,c5,7` BPIALL); the gate is `len!=0` and
`0x3F000000 ≤ addr < 0x80000000`.

### 7.2 Who uses them (full page)

* `0xB34`: **one** caller, `0xB738`, inside the console `cachef` handler
  `0xB6D8`. The handler prints `"sync all cache"` (argc≤1) or
  `"sync cache %p, %u"` (argc>1), then calls `0x870` (sync-all) or `0xB34`
  over the operator's `r0/r1`. It is a **generic cache-flush command**, not a
  code-load path.
* `0xB44`: **no** caller in the page.
* `0xB24`: the ROM's loaders use it: `0x5338` (NAND `0x5208`), `0x693C`
  (SPI `0x66CC`), `0x8E84` (eMMC `0x8B1C`), `0xAAA8` (eSD `0xA8D4`), each
  immediately before the `+0x200` callback.

### 7.3 The UPD plain-file arm: DMA directly into `0x40000000`, no CPU copy

The stub at `0x400123DC` (VA base `0x40000000`):

```
400123DC  ldr r3,[pc,#0xE4]      ; 0x3F00D000 handoff block
400123E4  ldr r5,[r3,#4]         ; size
400123E8  ldr r4,[r3,#8]         ; base (0x40000000)
400123EC  ldr r0,[r3]            ; buffer
400123F8  blx 0x4007E840         ; D-clean the source buffer
4001240C  blx 0x4007E8CC         ; invalidate the destination
40012410  [0x10000064] |= 0x40
4001242C  [0x10003008] &= ~1
40012440  chunk = 0x100000
40012448  chunk = min(chunk,size)
40012454  [0x10003048] = r6       ; src physical = buffer & ~0x40000000
40012458  [0x1000304C] = r0       ; dst physical = base & ~0x40000000 = 0
4001245C  [0x10003050] = chunk-1
40012460  [0x10003000] = 1 ; [0x10003040] = 1
40012468  poll [0x10003000] & 1
40012474  src += chunk ; dst += chunk ; size -= chunk ; loop
40012488  [0x10003000] = 1
40012494  r0 = base ; r1 = size
4001249C  movw r3,#0xB34 ; blx r3
400124A4  clear CPSR.I
400124B0  cmp r4,#0x40000000
400124B8  ldr r3,=0x40000200 ; blx r3   ; the gate writer
400124C0  blx r4                        ; 0x40000000 (vector)
400124C4  b .
```

The DMA loop stores **only** DMA registers (`0x10003048/4C/50/00/40`); there
is **no** data load/store, no `memcpy`, no CPU staging copy. The image bytes go
straight to the DMA-bus address 0, which aliases the CPU `0x40000000` window
(the same window `0x65C` identity-maps). **CONFIRMED** from the slice bytes,
for the plain-file arm; the `:DEF_FW2` arm uses the same stub (T-315 §4.4) and
the DMA/remap inference is the boot-consistency argument, not a register read.

### 7.4 Verdict

| Claim | Grade | Basis |
|---|---|---|
| `0xB34` = D-clean-to-PoU + I-invalidate + BPIALL; `0xB44` = the PoC twin | **CONFIRMED** | exact words/CP15 fields; T-333 clang re-assembly |
| The ROM's only `0xB34` caller is the generic `cachef` console command | **CONFIRMED** | single `BL` site `0xB738`; handler strings |
| The UPD plain-file arm DMA-writes `0x40000000` directly, then calls `0xB34` | **CONFIRMED** (slice bytes) | DMA loop, no CPU copy, `movw 0xB34` + `blx` |
| The ROM's loaders publish the `+0x200` block with `0xB24` (I-only) | **CONFIRMED** | four `BL 0xB24` sites |
| "PoU variant ⇒ the buffer was written by this core" | **NOT SUPPORTED / FAIL** | a DMA-written buffer is published with `0xB34` (UPD) and `0xB24` (ROM); `0xB44` is unused in both held slices |
| The intent "publish code for fetch" | **PROVISIONAL** | the ops fit it; the best alternative is a generic `flush_icache_range`/`sync cache` idiom (the only ROM caller is the `sync cache` command) |

The best alternative is no longer "PoC is for DMA": the code shows the ROM and
the first stage using both the PoU and I-only variants on DMA-written buffers,
so the PoU/PoC split is likely a generic ARMv7 cache-maintenance choice, not a
writer-type tag. The intent name remains PROVISIONAL.

---

## 8. Self-check (the required five) and the controls

1. **Bytes/operands/ranges.** Every asserted word is decoded with explicit
   masks; the composed image is byte-for-byte equal to its three sources; the
   sum range `[0x40000100,0x40000500)` is 0x100 words, `0x4E34`'s tails land at
   `0x5018`/`0x5028`, and the four `+0x200` call sites are `dst+0x200` with the
   `add` immediate decoded (not guessed). Capstone independently agrees on
   all 2,470 branch words.
2. **Branch target/actual CFG.** Every target is recomputed from the branch
   field; the media arms are scanned by non-overlapping body ranges and the
   only cross-arm branches are **none**; the `0x1330`/`0x1340`/`0xF28` tails are
   read off the actual words, not address order.
3. **Value/length flow.** The DMA stub's source/destination/length are traced by
   register: `dst = base & ~0x40000000 = 0`; `src = buffer & ~0x40000000`;
   `len = size` in ≤`0x100000` chunks; the loop stores only DMA registers. The
   UPD's `0x40000200` is a *call* (returns via `bx lr` on the authorized path,
   spins on the unauthorized path), not a tail jump. The residual runtime gap
   is the DMA engine's address remap (inferred from boot consistency).
4. **One credible alternative.** For `0xB34`: generic cache flush vs
   publish-for-fetch (carried in §7.4). For the `0xF8A8` fill: ROM fill vs
   read-vehicle artifact (UNKNOWN). For bit 8: dual-image strap vs a
   second-image state written by another stage (UNKNOWN).
5. **Label/stop.** This is **investigator evidence** pending T-335. Q1–Q6 are
   answered with grades; the strap-block negative is scoped; no RAM execution
   or recovery claim is made; no live step is proposed.

**Controls (all bite; Q3.6–Q3.9):** planted synthetic store → found; M1
`0x25E0` base `0x10004000→0x10004060` → RMW store resolves to `0x100040B4`;
M2 media-strap base `0x10000000→0x40000000` → read moves to `0x40000058`;
M3 `0x0428` add `#0x1000→#0x4000` + `0x042C` offset `0x304→0xB4` → store
resolves to `0x100040B4`. The first two are pure base/address mutants (the
Failure-F107 gate).

---

## 9. Remaining UNKNOWNs (each with the object/region that would answer it)

1. **Live `[0x10000058]`** — the media strap value on this unit. Not held; the
   answer is a read of `0x10000058` (not proposed here) or a board strap
   document.
2. **Bit 8 of `0x10004054`** — the electrical/semantic meaning (dual-image
   strap? second-FW present?). The answer is the SoC/board documentation, the
   UPD/APP writers of bit 8, or a live read (not proposed).
3. **Boot-reason byte `0xB7`** — what sets it and why it gates the checksum.
   The answer is the service-0x59 provider (outside the page) or the SoC RTC/
   boot-reason register map.
4. **Header field semantics** — `[hdr+0x0C/0x14/0x18/0x1C/0x20/0x38/0x3C/0x5C/
   0x60/0x64/0x68/0x6C]`. The answer is the UPD/APP loader that builds the
   header, or a held updater header sample.
5. **The `0xF8A8` 16-byte fill** — ROM fill vs read-vehicle artifact. The
   answer is the raw hi capture + the m4c2 model / a second independent read
   (not proposed).
6. **Medium silicon identity** — exact NAND/SD/eMMC/SPI parts. The answer is
   the board documentation or the driver's device-DB semantics; the page proves
   the protocol family only.
7. **USB download servicing** — whether a host can actually download/execute
   through the Mask-Boot arm. The answer is the USB request-handler code at
   `0x7C00..0x8224` (partly outside the traversed map) and the host protocol.
8. **Indirect-only code** — the traversal follows direct `B`/`BL` only; the
   vtable-selected setups (`0x390C`), the console table (`0xD814`), and the USB
   request table are included as roots where known, but computed dispatch from
   runtime data remains a blind spot.
9. **The `+0x200` code in images other than the UPD** — the ROM calls
   `dst+0x200` on every medium; only the UPD slice's `0x40000200` is held.
   The APP/other first stages' callback code is outside this page.

---

## 10. Reproducibility and handoff

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 -I scripts/disassembly/t334_full_page_decode.py            # 77 checks, 0 FAIL, exit 0
python3 -I scripts/disassembly/t334_full_page_decode.py | shasum -a 256
# fb0664332504b1cfd55ada932316d4f2745c59177ee01fadd3ea999d9d2cd680
python3 -I scripts/disassembly/t334_full_page_decode.py --quiet    # one-line summary
```

* Script SHA-256: `da14603c45408c1ea642fdeb6327086a075f6b2990465e07aa523e41a4a8b23b`.
* Output SHA-256 (two consecutive runs byte-identical):
  `fb0664332504b1cfd55ada932316d4f2745c59177ee01fadd3ea999d9d2cd680`.
* Composed image: `firmware/extracted/pa0-page-composed-2026-12-05.bin`
  (65,536 B, SHA-256 `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211`,
  git-ignored).
* Provenance: `research/disassembly/T-334-page-composition.json`
  (SHA-256 `7a2cdffe1b2233b261a23308c2aace442abe3a0a0b0c070c6af32a5701116908`).
* Input gate: six size/SHA pins; a mismatch prints `GATE: …` and exits 2
  before any decode. Exit 1 on any failed check.
* Check groups: P0 pins (6); P1 composition (9); Q1 media selection (10);
  Q2 load/verify/handoff/UPD (13); Q3 strap block (16, incl. 4 controls);
  Q4 media identities (10); Q5 index/24 targets/data (7); Q6 PoU/PoC (5);
  X1 capstone (1). Total 77.
* Nothing under `firmware/original/` is read; no network; no firmware
  execution; the composed bytes live only in the approved git-ignored path.

**Handoff:** Q1–Q6 are answered with grades and BASIS; the composition is
PASS with no gap/overlap; the strap-block negative is PASS (scoped) and its
controls bite; the 24-target re-check is PASS. Pending T-335 independent
validation. The single best next step is for the validator to re-derive the
`0x40000200`/`0x65C`/`0x223C` and the four `+0x200` call sites from the bytes
and to re-run the four mutants; after validation, the natural Finding is "the
boot ROM is a single-medium, header→image→`+0x200`-callback→`blx` loader whose
strap block is written by the loaded image, not by the ROM".

---

## Appendix A — the 290-entry function index

Columns: `entry, size in words, direct callers, direct callees, family`.
Sizes are conservative upper bounds from the extent walk (an entry may share
a tail with another entry). The entry set is a **superset of true functions**:
it is roots + direct `BL` targets + `push` prologues, so a few rows are shared
code labels inside a larger function (e.g. `0x0390/0x0398/0x03A0` in the IRQ
body, `0x0660` inside `0x65C`); they are kept for completeness. The "family"
column is the one-line role: **CONFIRMED** for entries described in §§2–7,
**PROVISIONAL** for the rest (region/caller inference), **UNKNOWN** where the
entry has no caller and no distinguishing signature.

```
  0200,181,0,3,reset/init/exceptions
  0340,4,0,1,reset/init/exceptions
  0350,8,0,1,reset/init/exceptions
  0370,4,0,1,reset/init/exceptions
  0380,4,0,1,reset/init/exceptions
  0390,55,0,1,reset/init/exceptions
  0394,54,0,1,reset/init/exceptions
  0398,53,0,1,reset/init/exceptions
  03a0,51,0,1,reset/init/exceptions
  03b4,25,3,1,reset/init/exceptions
  03cc,19,0,1,reset/init/exceptions
  04ec,77,1,0,mmu/gic/cache/service
  065c,10,2,1,mmu/gic/cache/service
  0660,9,0,1,mmu/gic/cache/service
  06e4,5,1,1,mmu/gic/cache/service
  0740,14,1,0,mmu/gic/cache/service
  0788,10,2,1,mmu/gic/cache/service
  0840,2,0,0,mmu/gic/cache/service
  0848,2,1,0,mmu/gic/cache/service
  0870,6,1,1,mmu/gic/cache/service
  0b0c,2,15,1,cache-thunks
  0b14,2,17,1,cache-thunks
  0b1c,2,1,1,cache-thunks
  0b24,2,5,1,cache-thunks
  0b34,6,1,2,cache-thunks
  0b44,6,0,2,cache-thunks
  0b54,4,1,0,cache-thunks
  0b64,6,1,0,cache-thunks
  0b80,77,0,3,cache-thunks
  0b9c,757,0,16,cache-thunks
  0ba4,668,1,14,media-dispatcher
  0d9c,2049,2,44,media-dispatcher
  13a8,97,2,0,console/uart/fault/dump
  1540,21,1,0,console/uart/fault/dump
  159c,18,1,0,console/uart/fault/dump
  15a0,17,0,0,console/uart/fault/dump
  16bc,30,3,2,console/uart/fault/dump
  173c,50,1,0,console/uart/fault/dump
  1804,10,1,0,console/uart/fault/dump
  1834,19,1,0,console/uart/fault/dump
  1880,104,1,2,console/uart/fault/dump
  1994,363,1,5,console/uart/fault/dump
  1a94,119,1,4,console/uart/fault/dump
  1ab4,4,1,0,console/uart/fault/dump
  1ac8,34,5,0,console/uart/fault/dump
  1acc,33,0,0,console/uart/fault/dump
  1b50,5,2,0,console/uart/fault/dump
  1b68,81,10,2,console/uart/fault/dump
  223c,32,4,1,load-verifier
  2244,30,0,1,checksum/strap-accessors
  229c,30,5,1,checksum/strap-accessors
  2410,26,3,1,checksum/strap-accessors
  250c,8,6,0,checksum/strap-accessors
  2530,4,14,0,checksum/strap-accessors
  2558,30,6,1,checksum/strap-accessors
  25a8,3,8,1,checksum/strap-accessors
  25d0,3,11,0,checksum/strap-accessors
  25e0,8,10,0,checksum/strap-accessors
  2604,2,14,1,checksum/strap-accessors
  260c,4,4,1,checksum/strap-accessors
  2634,52,2,2,printf
  26ec,13,2,0,printf
  2700,12,226,1,printf
  2704,11,0,1,printf
  2af0,14,3,1,printf
  2b20,3,2,1,timer/uart-init
  2b84,3,2,0,timer/uart-init
  2b88,2,0,0,timer/uart-init
  2c00,22,0,1,timer/uart-init
  2c58,3,1,1,timer/uart-init
  2c84,3,6,1,timer/uart-init
  2ca0,1,2,0,timer/uart-init
  2ca4,19,15,0,timer/uart-init
  2cec,11,1,0,timer/uart-init
  2d18,8,36,0,timer/uart-init
  2d38,14,1,0,timer/uart-init
  2db4,8,2,0,console-editor
  2dd4,2,1,1,console-editor
  2df8,94,2,3,console-editor
  2fac,19,0,0,console-editor
  2ffc,2049,1,44,boot-entry
  31a0,107,2,4,boot-entry
  31d8,99,2,3,hexdump
  31f0,54,68,3,hexdump
  336c,2,17,1,hexdump
  3374,3,10,1,hexdump
  33ac,46,2,0,hexdump
  3468,3,11,1,hexdump
  3490,12,13,2,nand-command/geometry
  35bc,6,4,1,nand-command/geometry
  36ec,67,3,1,nand-command/geometry
  37e8,50,1,3,nand-command/geometry
  388c,31,2,0,nand-geometry/vtable
  392c,63,3,1,nand-geometry/vtable
  3930,62,0,1,nand-geometry/vtable
  3a30,50,0,3,nand-geometry/vtable
  3ad4,22,2,0,nand-driver/setups
  3b64,130,4,4,nand-driver/setups
  3c5c,15,4,0,nand-driver/setups
  3cd0,149,0,6,nand-driver/setups
  41bc,32,3,1,nand-driver/setups
  421c,236,0,6,nand-driver/setups
  43b8,14,2,1,nand-driver/setups
  4458,148,3,2,nand-driver/setups
  4654,366,0,8,nand-driver/setups
  4aac,156,0,6,nand-driver/setups
  4d78,12,6,0,nand-block-read
  4d7c,11,0,0,nand-block-read
  4e34,28,1,1,nand-block-read
  5018,53,1,2,nand-loaders/staging
  5028,3,2,0,nand-loaders/staging
  5040,60,4,2,nand-loaders/staging
  516c,132,2,3,nand-loaders/staging
  5208,132,3,6,nand-loaders/staging
  520c,131,0,6,nand-loaders/staging
  53ec,228,1,3,nand-loaders/staging
  5474,10,6,0,nand-loaders/staging
  54a0,8,8,1,nand-loaders/staging
  551c,5,47,1,nand-loaders/staging
  555c,13,4,1,nand-loaders/staging
  5580,5,7,1,nand-loaders/staging
  55d0,5,7,0,nand-loaders/staging
  55e8,13,10,1,nand-loaders/staging
  5620,76,2,3,nand-loaders/staging
  56e4,324,1,6,nand-loaders/staging
  5a74,571,4,6,nand-loaders/staging
  6160,50,1,2,spi-driver
  61e0,156,2,4,spi-driver
  63e8,3,4,0,spi-driver
  64b4,651,2,8,spi-driver
  66cc,69,2,4,spi-driver
  6af8,18,2,0,spi-driver
  6b48,4,8,0,usb-dwc-core
  6b5c,1,1,1,usb-dwc-core
  6b60,139,0,0,usb-dwc-core
  6d94,11,0,0,usb-dwc-core
  6dc8,4,1,0,usb-dwc-core
  6ddc,10,1,0,usb-dwc-core
  6e0c,8,1,0,usb-dwc-core
  6e74,6,1,1,usb-dwc-core
  6eac,3,2,1,usb-dwc-core
  6ef4,2,4,0,usb-dwc-core
  6f1c,10,1,1,usb-dwc-core
  6f78,10,1,0,usb-dwc-core
  6f84,7,0,0,usb-dwc-core
  6fc0,64,0,2,usb-dwc-core
  7190,3,1,0,usb-dwc-core
  71a0,7,6,0,boot-arm-announce
  71c4,25,11,0,usb-dwc-core
  722c,338,2,4,usb-dwc-core
  7484,23,2,0,usb-dwc-core
  74e4,15,2,0,usb-dwc-core
  7524,49,1,1,usb-dwc-core
  7548,71,1,2,usb-dwc-core
  7664,40,13,0,usb-dwc-core
  76a8,25,1,0,usb-dwc-core
  76ac,24,0,0,usb-dwc-core
  76d0,151,0,4,usb-dwc-core
  778c,11,3,1,usb-dwc-core
  7790,10,0,1,usb-dwc-core
  77ec,42,1,1,usb-dwc-core
  77f0,41,0,1,usb-dwc-core
  7870,13,0,1,usb-dwc-core
  7938,8,1,1,usb-dwc-core
  793c,7,0,1,usb-dwc-core
  7a44,57,1,1,usb-dwc-core
  7a88,57,1,1,usb-dwc-core
  7acc,6,1,1,usb-dwc-core
  7bf0,25,0,2,usb-vendor-requests
  8224,21,2,2,usb-vendor-requests
  8254,53,1,1,emmc-driver
  82d4,7,10,0,emmc-driver
  82f4,229,7,3,emmc-driver
  82f8,228,0,3,emmc-driver
  8388,302,2,6,emmc-driver
  8600,296,6,5,emmc-driver
  86f0,313,2,2,emmc-driver
  88ec,339,2,4,emmc-driver
  8a4c,362,2,7,emmc-driver
  8b1c,701,2,13,emmc-driver
  8b20,700,0,13,emmc-driver
  8f70,26,1,1,sd-driver
  8fbc,17,1,0,sd-driver
  9004,9,4,0,sd-driver
  906c,20,11,0,sd-driver
  909c,186,41,2,sd-driver
  9310,220,3,2,sd-driver
  93a0,211,6,2,sd-driver
  9408,209,3,2,sd-driver
  9470,264,2,2,sd-driver
  94ec,7,5,0,sd-driver
  950c,7,1,1,sd-driver
  957c,4,4,0,sd-driver
  9590,57,1,3,sd-driver
  96ec,4,2,0,sd-driver
  9700,6,3,0,sd-driver
  971c,50,5,1,sd-driver
  97a0,11,2,1,sd-driver
  97d0,4,2,0,sd-driver
  97e4,4,2,0,sd-driver
  97f8,14,7,1,sd-driver
  9930,301,2,4,sd-driver
  9adc,424,1,4,sd-driver
  9e14,7,1,1,sd-driver
  9e68,276,5,3,sd-driver
  9f04,439,2,6,sd-driver
  a020,417,2,6,sd-driver
  a308,1106,2,11,sd-driver
  a808,476,2,7,sd-driver
  a8d4,564,2,12,sd-driver
  a8d8,563,0,12,sd-driver
  ab64,9,16,1,sd-driver
  ab70,6,0,1,sd-driver
  ac14,23,1,1,console-init/mode
  ac4c,8,14,1,console-init/mode
  acf0,32,2,2,console-init/mode
  ad30,154,0,3,console-init/mode
  aea4,15,1,1,console-init/mode
  aec0,15,1,1,console-init/mode
  aec4,14,0,1,console-init/mode
  aed8,18,2,1,console-init/mode
  af00,25,4,1,console-init/mode
  af1c,63,3,2,console-init/mode
  af74,20,0,1,console-init/mode
  afa0,52,0,1,console-init/mode
  b05c,16,19,1,console-init/mode
  b060,15,0,1,console-init/mode
  b0a4,29,1,1,console-commands
  b0f4,508,0,6,console-commands
  b1c4,152,0,2,console-commands
  b2f4,161,0,1,console-commands
  b2f8,160,0,1,console-commands
  b3d0,187,0,3,console-commands
  b3d4,186,0,3,console-commands
  b410,188,0,3,console-commands
  b414,187,0,3,console-commands
  b450,69,0,3,console-commands
  b498,61,0,3,console-commands
  b4b8,163,0,4,console-commands
  b4e8,213,0,5,console-commands
  b4f4,210,0,5,console-commands
  b5d8,161,0,2,console-commands
  b5dc,160,0,2,console-commands
  b658,161,0,2,console-commands
  b65c,160,0,2,console-commands
  b6d8,171,0,4,console-commands
  b6dc,170,0,4,console-commands
  b758,153,0,2,console-commands
  b75c,152,0,2,console-commands
  b97c,128,0,0,console-commands
  b980,127,0,0,console-commands
  b9ac,191,0,3,console-commands
  b9b0,190,0,3,console-commands
  ba64,130,0,1,console-commands
  ba68,129,0,1,console-commands
  ba94,284,0,4,console-commands
  ba98,283,0,4,console-commands
  bb48,162,0,1,console-commands
  bb4c,161,0,1,console-commands
  bb9c,147,0,0,console-commands
  bba0,146,0,0,console-commands
  bc04,412,0,13,console-commands
  bc6c,504,0,4,console-commands
  bc74,502,0,4,console-commands
  bcd4,133,0,1,console-commands
  bcd8,132,0,1,console-commands
  bd68,446,0,2,console-commands
  c050,292,1,3,console-commands
  c4f0,296,0,3,console-commands
  c500,65,1,2,console-commands
  c5ac,264,3,3,console-commands
  c7ac,280,2,6,console-commands
  c930,289,0,6,console-commands
  c958,3,0,1,console-commands
  c968,3,0,1,console-commands
  c978,293,0,6,console-commands
  c9b0,3,0,1,console-commands
  c9c0,118,31,0,console-commands
  cbc0,8,0,1,console-commands
  cc00,12,0,1,console-commands
  cc8c,83,0,0,console-commands
  ccd8,50,0,0,console-commands
  cd0c,93,0,0,console-commands
  cd60,31,0,3,console-commands
  cdd4,71,0,2,console-commands
  ce64,22,0,2,console-commands
  ce68,21,0,2,console-commands
  ceb4,132,0,2,console-commands
  cfac,49,0,1,console-commands
  cfd0,92,0,0,console-commands

```

### A.1 The 24 census targets (machine-readable verdict line)

Format: `target,verdict,prologue,bl_incoming,b_incoming,prev_falls_through,inside_other_extent`.

```
  5018,continuation,0,0,1,1,0
  5028,continuation,0,0,2,1,0
  5040,entry,1,4,0,1,0
  5208,entry,0,3,0,1,0
  53EC,entry,1,1,0,1,0
  6160,entry,1,1,0,1,0
  61E0,entry,1,2,0,1,0
  64B4,entry,1,2,0,1,0
  66CC,entry,1,2,0,1,0
  71A0,entry,0,6,0,1,0
  722C,entry,1,2,0,1,0
  8224,entry,1,2,0,1,0
  86F0,entry,1,2,0,1,0
  88EC,entry,1,2,0,1,0
  8A4C,entry,1,2,0,1,0
  8B1C,entry,0,2,0,1,0
  A308,entry,1,2,0,1,0
  A808,entry,1,2,0,1,0
  A8D4,entry,0,2,0,1,0
  AC14,entry,1,1,0,1,0
  AEA4,entry,1,1,0,1,0
  AF00,entry,1,4,0,0,0
  AF1C,entry,1,3,0,0,0
  C500,entry,1,1,0,1,0
```

Note: `bl_incoming` counts direct `BL` sites in the **traversed code map**
(not data words); the 0x2FFC/0x1094/0x1340 sites are included. The prologue
column is 0 for the literal-first `0x5208`, the leaf `0x71A0`, and the
argument-check-first `0x8B1C`/`0xA8D4`; they are entries by callers and shape.
