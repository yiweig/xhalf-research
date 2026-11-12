# T-031 — Does the supplied firmware implement an in-memory executable load-and-handoff route?

Analyst A, clean-room, independent. Static/offline only. **No REA, no Ghidra, no shared DB, no
emulation, no device action.** No existing research, findings, board, or other-agent output was read.

## Inputs (hash-verified before analysis)

| label | path | size | SHA-256 | original range |
|---|---|---|---|---|
| UPD | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666112 = 0xA2A00 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | `[0x000200,0x0A2C00)` |
| APP | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14910464 = 0xE38400 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | `[0x8FE3D20,0x9E1C120)` |

Both hashes and sizes reproduce the assignment exactly. Offset mapping used throughout:
**UPD `orig = f + 0x200`**; **APP `orig = f + 0x8FE3D20`** (`f` = slice-relative file offset).

Tools: Python 3 + Capstone 5.0.7 (`CS_ARCH_ARM`, ARM/Thumb, little-endian), own byte/word parsers.
Scripts (analyst-authored, deterministic, read-only): `scripts/disassembly/t031_discover.py`,
`t031_fn.py`, `t031_handoff.py`, `t031_defuse.py`.

## 1. Architecture assessment

**CONFIRMED (A32 little-endian; ARMv7-A encodings in actual use).** Two independent images both open
with an 8-word exception vector table whose entries are `b` words, followed by the canonical
`sub lr,lr,#4 / str r0,[sp,#0x10] / mrs r0,SPSR / ldmia r0,{r1,r2,r3,lr} / msr spsr_cxsf,r2` return
trampoline. Beyond generic A32, ARMv7-only forms appear inside coherent CP15 sequences, so this is not
an artefact of disassembling data:

- `dsb sy` / `dmb sy` / `isb sy` (`0xF57FF04F`/`0xF57FF05F`/`0xF57FF06F`) interleaved with CP15 ops
  (UPD f=0x81D44+); `clrex` (UPD f=0x514, APP f=0xE37C04).
- `movw/movt`, `udiv`, `ubfx`, `bfi`, `cps`, `cpsid`, `mrs ip,apsr` (UPD f=0x3B0, 0x5C8; f=0x82060).
- v7 CP15 register layout used consistently: `c12,c0,0`=VBAR, `c2,c0,2`=TTBCR, `c7,c6,1`=DCIMVAC,
  `c7,c14,1`=DCCIMVAC, `c7,c10,1`=DCCMVAC, `c7,c11,1`=DCCMVAU, `c7,c5,1`=ICIMVAU, `c7,c5,7` (paired
  per I-line), `c7,c5,0`=ICIALLU, `c8,c7,0`=TLBIALL.

**Negative architecture evidence (honest):** no ELF/PE/gzip/LZMA/zstd/uImage/squashfs container was
found (magic scan `[D]`); the `5d 00 00` hits are coincidental byte runs, not proven LZMA streams. A
MMU is definitely present (TTBR0/TTBCR/DACR/SCTLR programmed), so "physical == 0x40000000" is *not*
established. No ARM-mode `smc`, and `mov pc,rN` occurs twice in APP (0xA50BB0, 0xAA07B0) with
unverified reachability.

**PROVISIONAL (link base).** Both slices are consistent with **VA = 0x40000000 + slice offset**, but
this is an inference about *link* addresses, not a demonstrated physical map:

- UPD f=0x3B0–0x3B8: `movw r3,#0; movt r3,#0x4000; mcr p15,0,r3,c12,c0,0` → **VBAR = 0x40000000**,
  and the vector table genuinely sits at f=0.
- UPD boot init computes BSS as `[0x400A2980,0x400CB980)` (f=0x44C–0x468); image end is
  `0x40000000+0xA2A00 = 0x400A2A00`. BSS starting 0x80 before image end is self-consistent.
- APP f=0x1028 `ldr r3,[pc,#8]` loads literal at f=0x1038 = `0x4000103C`, and f=0x103C is a real
  `push {r4,lr}` prologue. APP f=0x5C holds `0x4000148C`, again a self-consistent pointer.

**UNKNOWN:** which physical DRAM/alias 0x40000000 resolves to; whether the two images ever coexist
(both are linked at 0x40000000, which suggests they are mutually exclusive boot alternatives rather
than co-resident programs).

## 2. Candidate screening (5)

| # | candidate region (UPD unless noted) | mechanism | verdict |
|---|---|---|---|
| C1 | f=0x3D0–0x3E8 mailbox | `bx r1`, target read from SoC reg `0x100002F0` | **real computed transfer, no load** |
| C2 | f=0xD80–0x1100 card ISP | builds `D:\firmware.brn`, opens it | **most promising, unresolved** |
| C3 | f=0x81C28–0x82190 cache/MMU lib | complete v7 cache + MMU control | **enabling primitive only** |
| C4 | f=0x438–0x4D4 boot init | self-rewrite of vector page + flush | **not a load** (see §3.2) |
| C5 | f=0x8B000–0x9A000 "loader II" strings | `relocate block`, `pdram/fwSegment` | **FAIL — NAND diagnostics** |

Discarded on evidence, not on absence of keywords: C5's `relocate block %d [%x] -> [%x]` and
`pdram[0x%x]fw[%d]fwSegment[%d]offset[%d]` sit in the NAND test/defect-management message block
(neighbours: `Test_NandR [Block ID]`, `[ECC b] [mode]`, `andRW`, `Test_NandWrite`), i.e. bad-block
relocation, **not** code-segment relocation.

## 3. The one route followed: C2 card ISP, plus C1 as the transfer primitive

### 3.1 Verified boot skeleton (UPD)

```
f=0x340  reset: MIDR/MPIDR read, per-mode stacks (SVC/IRQ/ABT/UND), sp=0x3F010000
   |     f=0x3B0 movw r3,#0 ; f=0x3B4 movt r3,#0x4000 ; f=0x3B8 mcr p15,0,r3,c12,c0,0
   |     word 0xEE0C0F30 -> VBAR = 0x40000000
   |     MPIDR[1:0] != 0 -> secondary path at f=0x3D0
   v
f=0x408  mcr p15,0,r0,c7,c5,0 = ICIALLU (word 0xEE070F15) ; SoC writes 0x1000003A0 / 0x10000060
   v
f=0x438  zero BSS [0x400A2980,0x400CB980) ; invalidate D-range ; vector-page self-rewrite ; D+I flush
   v
f=0x430  mov r0,#0 ; b f=0x13CC          (next stage; not followed in budget)
```

### 3.2 The `0xC0000000 → 0x40000000` "copy" is not a copy

Initial linear reading suggested a relocation from a `0xC…` alias into 0x40000000. Exact instruction
words refute it (f=0x4A0–0x4BC, orig `[0x6A0,0x6BC)`):

```
0xE281C103  add  ip, r1, #0xC0000000      ; r1 = 0x40000000 (pool f=0x4E4)
0xE0830001  add  r0, r3, r1               ; r3 = 0x40000000 + n
0xE2800103  add  r0, r0, #0xC0000000      ; => r0 == r3  (0x80000000+0xC0000000 wraps)
0xE5900000  ldr  r0, [r0]                 ; read  [0x40000000+n]
0xE4830004  str  r0, [r3], #4             ; write [0x40000000+n]  (SAME word)
0xE1500002  cmp  r0, r2                   ; r2 = 0x4000031C (pool f=0x4E8)
0x1AFFFFF8  bne  ...
```

`src == dst` identically. This is a **vector-page self-rewrite** (touch each of the first 0x31C bytes,
then `bl 0x8202C` = clean/invalidate D + `flush_icache_range` over `[0x40000000,0x4000031C)`), i.e.
coherence refresh around `VBAR`, **not** a source→destination image load. No control transfer enters
the rewritten range: execution continues at f=0x430 → `b 0x13CC`.

### 3.3 C1 — computed transfer with a hardware-sourced target

Exact words, f=0x3D0–0x3E8 (orig `[0x5D0,0x5E8)`):

```
0xE3A00201  mov  r0, #0x10000000
0xE59012F0  ldr  r1, [r0, #0x2F0]     ; target from memory-mapped SoC register
0xE3510000  cmp  r1, #0
0x0320F002  wfeeq
0x0AFFFFFB  beq  ...                  ; spin until nonzero
0xE24FE01C  sub  lr, pc, #0x1C        ; resume address
0xE12FFF11  bx   r1                   ; <-- computed control transfer
```

and f=0x3F0–0x404 publishes this core's own entry:

```
0xE3A01201  mov  r1, #0x10000000
0xE3A00201  mov  r0, #0x40000000
0xE58102F4  str  r0, [r1, #0x2F4]
0xF57FF04F  dsb sy ; 0xF57FF042 sev ; 0xE12FFF1E bx lr
```

This is a **secondary-core release mailbox**. It is a genuine transfer to a register-provided address
with no copy and no cache/MMU preparation, but the target is supplied by another agent writing
`0x100002F0`. In UPD no code writes `0x100002F0` (only reads here); controllability is **UNKNOWN**.

### 3.4 C2 — card ISP: what is proven, what is not

Proven (CONFIRMED, instruction-level): a boot-source decision function at f≈0xD80–0x1100 reads a strap
`ldrh r1,[0x10000058]; and r3,r1,#0xe0` and branches on `0x00/0x20/0x40/0x60/0x80/0xA0/0xC0` to
per-media init (`0x2BDE8`, `0x1BE6C`, `0x1DBE8`, `0x1BAA8`, `0x1D7F0`, …). It then builds the literal
path `D:\firmware.brn` byte-by-byte in a stack buffer (f=0xF60–0xFA8 writes `'.','b','r','n'`), and
f=0x1004–0x1038 performs an extension guard:

```
ldrb r3,[r4,#-0xd] ; cmp r3,#0x2e  ('.')
ldrb r3,[r4,#-0xc] ; cmp r3,#0x62  ('b')
ldrb r3,[r4,#-0xb] ; cmp r3,#0x72  ('r')
ldrb r3,[r4,#-0xa] ; cmp r3,#0x6e  ('n')
bl   0x9CA0 ; bl 0xFC70            (open/stat candidate)
```

Adjacent messages (DETECTED, string evidence only): `cardISP fail %x`, `FW boot error %x`,
`card file %s`, `file not exist`, `skip load FW`, `* Press 'Enter' to continue *`.

**Not proven / UNKNOWN:** the destination buffer of the file read, and any subsequent control
transfer. No `bx`/`blx`/`ldr pc` appears in the disassembled windows 0xD80–0x1280; the function reached
at f=0x1150 is a print + init-chain (`0x23EC,0x34CC,0x3068,0xB8A8,0x43B0,…`) returning to `0x9C80`.
The load→jump link was not located within budget.

### 3.5 Cache/MMU preparation available (C3)

UPD f=0x81C28–0x82190 (orig `[0x81E28,0x82390)`), a complete v7 library:

| entry | purpose (tentative, from instruction semantics only) |
|---|---|
| 0x81C28 / 0x81C4C | D-cache all: clean+invalidate / invalidate by set/way |
| 0x81C70 / 0x81C94 / 0x81CB8 / 0x81CDC | clean-all variants (two stride groups) |
| 0x81D00 | combined clean-all then invalidate-all (`f=0x4D0` tail-branch target) |
| 0x81D44 | `ICIALLU` (word `0xEE070F15`) |
| 0x81D54 | `ICIALLUIS` (`0xEE070F11`) |
| 0x81DB8 / 0x81E08 / 0x81E58 / 0x81EA8 | by-VA: invalidate / clean+invalidate / clean / clean-to-PoU |
| 0x81EF8 | range dispatcher (`ldr pc,[pc,r3,lsl#2]`), wrappers 0x8200C(t=1), 0x82014(t=0), 0x8201C(t=2) |
| 0x81F68 | I-cache range invalidate (`ICIMVAU` + `c7,c5,7` per line) + `dsb`/`isb` |
| 0x8202C | clean/invalidate D range then `b 0x81F68` |
| 0x4EC / 0x53C / 0x5C4 | MMU+caches off (`SCTLR` bits 12,11,2,0 cleared; `TLBIALL`; `ACTLR=0x6000`); L1 section table; ACTLR tuning |

**Call-graph fact (CONFIRMED, method-bounded):** `0x81F68` (I-cache range invalidate) has **0 direct
ARM `BL` callers**; it is reached once, by the tail branch at f=0x4D0 from the vector-page refresh.
`0x81D44` (`ICIALLU`) has exactly 2 `BL` callers: f=0x504 and f=0x13D0, both early boot.
Thumb-2 callers were not exhaustively ruled out (see limitations).

### 3.6 The shell does not close the gap

The UPD contains a hardware/driver test CLI. Enumerated verbs (string evidence plus handlers):
`dump`, `fill`, `search` (memory `[b/w/h/l] <saddr> [+] <eaddr> <data>`, with
`addr/data value error`, `[ERR]End addr lower than start addr`, `bus error (or alignment)`),
`help`, `spitest`, `qpiert`, `dtrtest`, `dtqpitest`, `spiscan`, `dkrw`, `dktbl`, `dkrd`, `dkwr`,
`dkdet`, `dkrmv`, `dkcpy`, `dkimg`, `dkfc`, `dkerase`, `dkvfs`, `dkboot <size> <offset> <string>`,
`dkcmd <mode>`, `uartfw <filename> <buf address>`, `dkburner`. **No `go`/`run`/`call`/`jump`/`exec`
verb exists.** Also `CORE#%x DEAD`, `Program dead @[%.8x]%.8x SP` (supervisor), and
`not enough parameters, try \`help'`.

`uartfw <filename> <buf address>` is a real arbitrary-buffer data ingress (file → chosen RAM address),
but no execution of that buffer was found.

The shell's cache helpers are **D-cache only** — decisive against self-made code coherence:

```
f=0x2094  "wb %p with size 0x%x"          -> b 0x8201C   (clean+invalidate D by VA)
f=0x2100  "invalidate %p with size 0x%x"  -> b 0x82014   (clean D by VA)
```

Both align addr/size to 0x40 and bail out if misaligned. Neither touches the I-cache.

### 3.7 Indirect-transfer survey

UPD contains 4522 ARM-mode indirect-branch words (1637 excluding `bx lr`/`pop`/`ldm`), 94 CP15 ops,
148 flush-library call sites. Filtering "flush call within 0x100 bytes of a computed transfer" gives
20 hits; **all 20** are `bl 0x82014` (clean-D-by-VA) inside 512-byte page write loops followed by an
ops-table/driver callback, e.g. f=0x316A4 `ldr r2,[sp,#0x1c]; cmp; blx r2` after
`bl 0x881B4(r0,r1,0x200)`. Per the task's own rule these are callbacks, **not** handoff evidence.
Typical ops-table form: f=0x2AF28 `ldr r3,[r4,#0x44]; …; blx r3`. No `ldr pc,[computed]` in UPD (0) and
no `mov pc,rN` (0).

## 4. Route diagram (strongest route = C2 card ISP, with C1 as the only verified computed transfer)

```
 [hardware strap 0x10000058 bits 7:5]
        |  (boot source select)
        v
 UPD f=0xD80 decision / media init  ---- UNKNOWN ---->  ? read file into buffer ?
        |  builds "D:\firmware.brn"                          (destination address NOT established)
        |  guard: extension == ".brn"                        |
        |  bl 0xFC70 (open/stat)                              |  (bytes on SD card, no ESP write)
        v                                                     v
 UPD f=0x1004 ext-check  --FAIL/ok-->  f=0x1150 print+init   [D-cache clean 0x82014 only]
        |                                                     |
        |  UNKNOWN                                             X   <-- no I-cache maintenance on this path
        v
   ??? control transfer ???   <-- NOT OBSERVED

 Separately verified, NOT connected to the above:
   SoC reg 0x100002F0 --ldr--> r1 --bx--> (target)      [UPD f=0x3D4..0x3E8]  INDIRECT RESOLVED
   0x40000000 vector page --self-rewrite--> same page --D+I flush--> b 0x13CC   [f=0x4A4..0x4D0] DATA FLOW (self)
   shell fill/dump  --D-cache only--> memory            [f=0x2094/0x2100]     DATA FLOW
   uartfw <file> <buf address> --bytes--> [buf]          [string only]         DATA FLOW (UNKNOWN detail)
```

Edge legend: `---` DIRECT call/branch, `==>` INDIRECT RESOLVED target, `-->` DATA FLOW,
`? / ???` UNKNOWN.

## 5. Claims

| ID | claim | grade | result |
|---|---|---|---|
| T031-A1 | Both slices are A32 LE and contain ARMv7-A-only encodings used coherently | CONFIRMED | PASS |
| T031-A2 | UPD link base is 0x40000000 (VBAR + BSS-start ≈ image-end) | CONFIRMED (link, not physical) | PASS |
| T031-A3 | APP link base is 0x40000000 (self-referential literal at f=0x1038) | CONFIRMED (link, not physical) | PASS |
| T031-A4 | Physical mapping of 0x40000000; whether both images coexist | UNKNOWN | INCONCLUSIVE |
| T031-B1 | A complete v7 cache/MMU control library exists in UPD at `[0x81E28,0x82390)` orig | CONFIRMED | PASS |
| T031-B2 | I-cache range invalidate (0x81F68) is reachable only from boot vector refresh (f=0x4D0) | CONFIRMED (ARM BL scan; Thumb not exhaustive) | PASS |
| T031-B3 | The f=0x4A4 loop is a genuine cross-space image copy | **FALSE** (words prove src==dst) | FAIL |
| T031-C1 | A computed control transfer from a SoC-register-provided address exists (`bx r1`, f=0x3E8) | CONFIRMED | PASS |
| T031-C2 | That address is external/attacker-controllable | UNKNOWN (no writer of 0x100002F0 in UPD) | INCONCLUSIVE |
| T031-D1 | Card ISP selects media from strap 0x10000058 and constructs `D:\firmware.brn` with a `.brn` guard | CONFIRMED | PASS |
| T031-D2 | Card ISP loads those bytes to a DRAM destination | not established | INCONCLUSIVE |
| T031-D3 | Card ISP transfers control into the loaded bytes | not observed | INCONCLUSIVE (best lead) |
| T031-E1 | Shell provides `dump`/`fill`/`search` + `uartfw <file> <buf address>` arbitrary-buffer ingress | CONFIRMED (strings + handlers) | PASS |
| T031-E2 | Shell has any execute-at-address verb | **not found** | FAIL (bounded) |
| T031-E3 | Shell cache helpers can make freshly written code coherent | **FALSE** — D-cache only (0x82014/0x8201C) | FAIL |
| T031-F1 | `relocate block %d [%x] -> [%x]` / `fwSegment` strings indicate code-segment relocation | **FALSE** — NAND defect management | FAIL |
| T031-G1 | A load-then-execute route for replacement bytes, without persistent modification | — | **INCONCLUSIVE** (none demonstrated) |

## 6. Method-bounded negatives (do not read as proof of absence)

- All scans are 4-aligned linear sweeps. Thumb-2 code exists in UPD (`[F]` flagged clean windows at
  0x90000 and 0xA0000) and my Thumb sweeps over the string region decode ASCII as instructions
  (`0x74614600` = `"FAt"`), so Thumb-resident handoff code would be missed. `bx r4` sites at
  f=0x961E4/0x96212/0x96240 with `ldr r4,[r6,#0x14]` are plausible but unverified.
- 1637 computed transfers in UPD were not exhaustively traced to their defining loads; only
  flush-adjacent ones were. An ops-table slot could in principle be filled with a buffer address.
- `bl`-only xref counts ignore tail branches (`b`) and function-pointer tables; T031-B2 is therefore
  "no `BL` caller", corroborated by the single `b` from f=0x4D0.
- No dataflow solver was used; "no load" means no such call was found in the traced regions.

## 7. Unambiguous evidence required to show future execution of genuinely replaced bytes

Statically, all five must hold for one contiguous route (no payload, no device action implied):

1. **Ingress**: a read from SD/UART/file into a buffer, with the buffer address and length derived from
   the file/request (not a fixed global).
2. **Destination**: a store of those bytes to a destination that is either the same buffer or a
   header/argument-supplied address, with the write extent provable.
3. **Coherence**: I-cache maintenance over the written range (any of: `ICIALLU`, `ICIMVAU`,
   `c7,c5,7`, or a call to a routine containing them) **or** documentary proof the I-cache is off /
   non-existent for that region.
4. **Transfer**: `bx rN` / `blx rN` / `ldr pc,[…]` where `rN` (or the loaded word) traces by dataflow to
   the destination of step 2 or to an entry-point field of the parsed header — not to a fixed address,
   a stack callback argument, or an ops-table slot of existing code.
5. **Trigger**: the route is reachable without a persistent write (SD file present, UART session, shell
   verb), and its guards (strap value, extension, button timing) are satisfiable.

Absent step 3 or step 4, an "execute replacement bytes" claim is not supported regardless of strings.

## 8. Smallest missing evidence, per viable route

| route | smallest missing evidence |
|---|---|
| C2 card ISP (**best**) | the call chain from f=0xD80/f=0x1004 to the file-read routine, and the read's destination-buffer argument; then whether any path reaches a computed transfer with that address |
| C1 mailbox | a writer of SoC register `0x100002F0` anywhere in either slice, plus which core/agent can write it |
| C2b shell | any verb or internal call that transfers control to a shell-supplied address (none found) |
| C4 boot | nothing — refuted (src==dst self-rewrite) |

## 9. One highest-information read-only experiment (not yet run)

**Trace the card-ISP file read.** Concretely: find all callers of the open/stat at f=0xFC70 and of the
read helpers at f=0x9CA0 / f=0x88230 / f=0x874E8, then backward-slice the destination argument at each
call site; if any destination is (a) not a fixed global and (b) followed by a branch to it, that closes
D2+D3. Cost: ~4 targeted disassembly/xref calls; needs no new extraction and no device action.
A second, cheaper check: scan both slices for any `str` to `0x100002F0` to settle C1's controllability.

## 10. If a future physical test is ever proposed (NOT performed here)

Prerequisites: owner approval; hardware identification of the debug/UART path; a documented recovery
path (the images are linked at the same base, so a bad load may be unrecoverable without a programmer);
confirmation that the unit is not a production sample. Risks: bricking, NAND writes at
`dkburner`/`dkerase`, and the fact that this CLI also exposes persistent-storage erase commands.
Success criterion would be observing a control transfer to a RAM address whose bytes were supplied
externally, with the I-cache invalidated over that range. Failure criterion: any observed transfer to
an existing-code address, or a persistent write before execution. **No such test was performed.**

## 11. Reproduction

```sh
shasum -a 256 firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
               firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
python3 scripts/disassembly/t031_discover.py firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin 0x40000000
python3 scripts/disassembly/t031_fn.py dis firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin 0x3D0 0x20
python3 scripts/disassembly/t031_fn.py dis firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin 0x4A0 0x24
python3 scripts/disassembly/t031_fn.py blscan firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin 0x81F68,0x8202C
python3 scripts/disassembly/t031_handoff.py firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin 0x40000000 \
   0x81C28,0x81D44,0x81F68,0x8200C,0x82014,0x8201C,0x8202C 0x100 strict
python3 scripts/disassembly/t031_defuse.py firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin 0x8B000 0x9A000 0x40000000 0x30 thumb
```

Note: `t031_discover.py`'s `svc` and `ldr pc,[..]` patterns use masks that are too permissive/too
strict respectively (documented mistake, corrected in later scripts); `svc` counts and the `ldr pc`
zero are unreliable in that output and were not relied on.

## 12. Result

**INCONCLUSIVE on the task question.** No route in these two slices demonstrates
"bytes from storage/mailbox → DRAM destination → cache/MMU/ABI preparation → transfer of control into
those bytes". What is established is a set of *individually real but uncomposed* mechanisms: a
register-targeted `bx` (secondary-core release), a complete ARMv7 cache/MMU library whose I-cache
range invalidate is reached only at boot, a card-ISP file-selection path with a `.brn` guard that I
could not trace to a load-and-jump, and a debug shell that can write arbitrary RAM and move files from
UART into a chosen buffer but has no execute verb and only D-cache maintenance. The single best lead
is the card-ISP read path (§8, §9).
