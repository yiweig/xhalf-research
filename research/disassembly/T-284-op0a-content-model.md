# T-284 — The op-0xA content model, and which boot mechanism writes `[0x3F000000, 0x3F000674)`

**Task:** T-284 (Linear `XHF-484`), disassembly-analyst. Static, read-only, offline: no device
interaction, no emulation/execution, no writes under `firmware/`, no extraction, no Linear/Notion
writes, no commit. `firmware/original/` was opened read-only and the container was hashed before
any byte was interpreted. Nothing here is promoted — the lead owns canonical grades after
independent validation.

**Script:** `python3 -I scripts/disassembly/t284_op0a_content_model.py` → **53 checks, 0 failed,
rc 0** (rc 1 on a self-check failure, rc 2 on a pinned-input/hash problem). Two consecutive
`--summary` runs are byte-identical (output SHA-256 `708d160395…5c3e6d`). Script SHA-256
`664dbd419ebae41f6ecf61221e602ffdd7443588023dd9c2e15c020ae4de3c3f`.

---

## 0. Inputs, conventions, result

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified by `xhalf.load_slice("app").verify()` on every run) |
| First stage / updater | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B (`0xA2A00`), SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` (re-verified) |
| Containers | `firmware/original/2.00/FPUPDATE.DAT`, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`; read in place (`f.seek`+`read`), nothing extracted |
| Captures | `research/captures/coldboot-stage3-capture-2026-12-02.txt` (SHA-256 `daec6cec…a5652ce0`); `research/captures/boundedread-stage3b-capture-2026-12-01.txt` (SHA-256 `7e07280a…aa3ee0ad`). **These are the T-261/T-262 payload's own output block at `0x40E4EB00`, not a direct window dump**: `+0x30` = "READ" tag, `+0x34` = source VA, `+0x38` = length, `+0x3C` = `L2[0]` descriptor, `+0x40` = the copied bytes. Read accordingly. |
| Index | `research/tooling/firmware-2.00-app-index.json` SHA-256 `323f6ed0…b322a5` (verified; used only for orientation — every claim below is a raw-word fact) |
| Mapping | `VA = 0x40000000 + slice_offset` is **PROVISIONAL**; PA is separate. Ranges are end-exclusive `[start, end)`. |
| Prior validated evidence used (not re-derived) | T-079/T-080 (`op 0xA` = media reserved-header read for all four key-1 drivers); T-267/T-270 (block identity, format, per-build source literals); T-275/T-277 (the single `0x3F000000` copy in the updater, the composition edge, the per-build literals); T-045 (boot-buffer partitioning, stub execution) |

### Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T284-C1** | **Issuance chain.** The `op 0xA` site `[0x4000FB40,0x4000FB58)` is in the card/raw boot function `0x4000F270` (`dev = 0x4001A874(1)`, method `[dev+0x60]`). It is reached on both the plain-file path (`vfsRead` at `0x4000FA68`) and the raw pseudo-path (`device op 5` at `0x4000FACC`), and it is the common continuation at `0x4000FB24` (the `:DEF_FW2` mask arm `0x4000FB28/34`). The automatic call is `0x400009A0 → 0x4000F270(":DEF_FW2", 0x40000000)`; the monitor `boot <file> [addr]` is the second caller (`0x40009DDC`, T-275). | **PASS** |
| **T284-C2** | **Buffer lifecycle.** `bufA = malloc(0x10000)` → `[0x400A2CB8+4]` (`0x4000F614/0x4000F678`). `op 0xA` writes `bufA+0x800`, `len = -1`. The task `0x4000F1B0` — created *after* the read (`0x4000FBAC` → `0x40082474`, entry pool `0x4000FC68 = 0x4000F1B0`) — copies exactly `[bufA+0x800, bufA+0x4800) → [0x3F000000, 0x3F004000)` (`0x4000F1F0..0x4000F204`). The stub later occupies `bufA[0,0x800)` (`0x400122C4`), i.e. the header region and the executable stub are disjoint. | **PASS** |
| **T284-C3** | **What `op 0xA` delivers.** A fixed **`0x4000`-byte (0x20 × 0x200) read of the boot medium's reserved header**, not an image or blob read. SD (verified here): `arg2 == -1` → selector `0x4006B194() & 1`; if the selector is 0 the read starts at sector 0, if 1 it starts at the device-derived reserved base `([dev+0x28]*[dev+0xC]) >> 10`; `sd_read(lba, 0x20 blocks, buf)`, success only if exactly `0x4000` bytes (`subs r0,r4,#0x4000; movne r0,#1`). NAND/eMMC/SPI (`0x4002CC34` / `0x40033DB0→0x40033004` / `0x4003A884`) are the same `0x4000` reserved-header reads per T-079/T-080. The staged content is consumed as a **boot descriptor**: the gate converts `+0xC/+0x14..+0x20` into 512-byte counts, and the loader checksums 512-byte-granular regions of the *loaded image* before accepting it. | **PASS** (read/length/offset; the header's vendor field layout is PROVISIONAL) |
| **T284-C4** | **Gate consumer `0x4000081C`.** `r2=[0x3F00000C]`; by bit 1 of `ldrh [0x100045B4]`, `(r0,r1) = ([+0x14],[+0x1C])` or `([+0x18],[+0x20])`; then `AD0=(r2*r0)>>9`, `AD4=(r1+0x1FF)>>9`, `AD8=r2>>9`, `ADC=0`, stored at `0x40000AD0..0x40000ADC`. The loader bails if `AD4 == 0` (`0x40000344..4C`), bounds on `AD8` (`≥ 0xBAC`, `0x40000350..60`), and uses `ADC` as its checksum accumulator (`0x40000524`, `0x40000704`). `AD0`'s consumer is not in the loader body (scoped negative). | **PASS** (instruction-accurate) / AD0 consumer **UNKNOWN** |
| **T284-C5** | **(a) vs (b): (b) is not the writer of the resident block — it writes the gate's input descriptor; (a) is the writer.** Immediately before copying the blob, the loader calls `0x40000878` (`0x400005E8`) and **snapshots the staged window** (`0x200 B` from `0x3F000000` → `0x40000C80`; `0x24 B` from `0x3F00C518` → `0x40000E80`; `[0x40000ADC]` → `0x40000C40`). It then copies `[0x40E37C00,0x40E38274) → [0x3F000000,0x3F000674)`. A staging copy that already contained the blob would make the snapshot redundant, and the staged words are demonstrably parsed as sizes (`AD8` for the blob head = `0x77009F` sectors ≈ 4.0 GB, i.e. 267× the 14.9 MB image — not an image bound). | **(b) FAIL as the block's writer; (a) PASS as the mechanism; (a) as the *measured-boot* writer PROVISIONAL** |
| **T284-C6** | **Resident content is APP bytes.** The cold-boot capture's `[0x3F000080, 0x3F0001E0)` is byte-identical to `APP 0xE37C80` (blob `+0x80`); the 2026-12-01 capture's `[0x3F000000, +0x160)` has `word0 = 0`, `word1 = 0x4950432D ("IPC-")` and its `[+0x80, +0x160)` is again the blob. The block SHA-256 is `d84750d2…79a6b` (0x674 B); the container's `DRAMPAR3V` block (`0x6FA` B at `0x9E1CA70`) is a different object. The head `[0,0x80)` is the APP's IPC mailbox (lock word at `0x3F000000`, magic compared at `0x3F000004` by `0x40052A48+`), i.e. an **overlay written after the block**. | **PASS** |

**One-sentence result:** `op 0xA` delivers the boot medium's 16 KiB reserved header (sector 0 or the reserved base on
SD) into `bufA+0x800`; the boot task stages it to `0x3F000000` for the loaded APP's loader, whose
gate parses it as a strap-selected descriptor and whose checksum validates image sectors — and
that loader then snapshots the header and writes the `0x674`-byte APP blob over the same window.
The staging copy is the gate's input, not the block.

---

## 1. T284-C1 — the op-0xA issuance chain

### 1.1 The site, instruction-accurate (UPD `[0xFB40,0xFB58)`, container `[0x00FD40,0x00FD58)`)

```
4000F28C  EB002D78  bl   0x4001A874        ; r8 = dev = key-1 descriptor
4000F298  ...                              ; strcmp(path, ":RAWCBOOTn"/":DEF_FWn")
...
4000FA68  EB00C333  bl   0x4004073C        ; vfsRead(fd, bufB, size)   [file path]
4000FAB4  E598C060  ldr  ip,[r8,#0x60]     ; dev method slot
4000FAB8  E3A00005  mov  r0,#5             ; op 5 = firmware read      [pseudo path]
4000FABC  E5961010  ldr  r1,[r6,#0x10]     ; bufB
4000FAC0  E1A02009  mov  r2,sb             ; size
4000FACC  E12FFF3C  blx  ip
...
4000FB24  E2040407  and  r0,r4,#0x7000000  ; common continuation
4000FB28  E3500402  cmp  r0,#0x2000000     ; :DEF_FW2
4000FB34  03A00082  moveq r0,#0x82         ; (clock/power argument)
4000FB40  E5961004  ldr  r1,[r6,#4]        ; bufA
4000FB44  E5983060  ldr  r3,[r8,#0x60]
4000FB48  E3A0000A  mov  r0,#0xA
4000FB4C  E2811B02  add  r1,r1,#0x800      ; bufA + 0x800
4000FB50  E3E02000  mvn  r2,#0             ; -1 = device default
4000FB54  E12FFF33  blx  r3
4000FB58  E3500000  cmp  r0,#0             ; only a log message
4000FB60  E59F00F8  ldr  r0,[pc,#0xf8]     ; "Header read error\n"
```

There is no conditional branch between `0x4000FB40` and `0x4000FB54`; the call is unconditional on
every path that reaches it (T-079 C1, T-080 claim 1 — both validated).

### 1.2 When it runs

* **Automatic path (no monitor):** the boot decision function `0x400009C4` (media registration +
  boot attempt) ends with `0x40000994 ldr r0,=0x4008F044 (":DEF_FW2")`, `0x40000998 mov r1,#0x40000000`,
  `0x400009A0 b 0x4000F270`. T-093 records the same tail call; T-275 §2.1 records the same pair of
  callers.
* **Manual path:** the monitor `boot <file> [addr]` handler `0x40009D84` tail-calls `0x4000F270`
  (`0x40009DDC`), defaulting `addr` to `0x40000000` (`0x40009D98`, T-275).
* **`:DEF_FW2` is a raw-flash pseudo-path, and `op 0xA` still runs on it.** `r4` is either a small
  VFS fd (file) or a pseudo base (`:RAWCBOOT0..5` = `0x10000000..0x60000000`, `:DEF_FW1/:DEF_FW2` =
  `0x01000000/0x02000000`). For the pseudo case the image is read with device `op 5`
  (`0x4000FAB8..CC`), and both paths converge on `0x4000FB24`; the `cmp #0x2000000 / moveq 0x82` at
  `0x4000FB28/34` exists precisely to distinguish `:DEF_FW2` in that block. So the staging is part of
  the *normal boot selection* code, not only a card/file boot.

This does not by itself prove that `0x400009C4` runs on a stock power-on (the pre-existing
`0x10001300`/strap/path question recorded by T-267/T-275 stands); it does prove that when the
first stage boots, `op 0xA` runs on the raw-flash default path too.

---

## 2. T284-C2 — the buffer lifecycle

```
4000F5FC  ldr  r3,=0x400A2CB8 ; boot struct
4000F60C  str  r5,[r3,#0xC]   ; size = vfsFileSizeGet / pseudo size
4000F614  mov  r0,#0x10000
4000F618  bl   0x4007F6DC     ; malloc(0x10000)
4000F670  ldr  r1,=0x400A2CB8
4000F678  str  r0,[r1,#4]     ; bufA = malloc(0x10000)
...
4000FB40  ldr  r1,[r6,#4]     ; r6 = 0x400A2CB8
4000FB4C  add  r1,r1,#0x800   ; op-0xA destination = bufA + 0x800
...
4000FBAC  bl   0x40082474     ; task create: name "boot" (0x400914F0),
                              ;   entry 0x4000F1B0 (pool 0x4000FC68), prio 1, stack 0x10000
```

Task entry (runs after the read; the entry is published only at `0x4000FBA0` and consumed at
`0x4000FBAC`, i.e. after `0x4000FB54`):

```
4000F1F0  E5941004  ldr  r1,[r4,#4]     ; r4 = 0x400A2CB8
4000F1F4  E3A0043F  mov  r0,#0x3F000000
4000F1F8  E2811B02  add  r1,r1,#0x800   ; source bufA+0x800
4000F1FC  E3A02901  mov  r2,#0x4000
4000F200  EB01E3EB  bl   0x400881B4     ; byte memcpy(dst,src,len)
```

Then `0x4000F234..0x4000F248` publishes `{image=bufB, bufA, len, entry, 3}` to `0x4001219C`,
which copies the `0x800`-byte static stub into **`bufA[0,0x800)`** (`0x400122C4`: `mov r1,#0x800`,
`mov r0,r6`=bufA), publishes the handoff at `0x3F00D000`, and executes the buffer base (T-045 §3).
So `bufA` is partitioned: `[0,0x800)` = executed stub, `[0x800,0x4800)` = the `op 0xA` header.
The staging copy happens *before* the stub overwrites `[0,0x800)`, and the header at `+0x800` is
never executed.

Composition (verified here, the T-275 edge):

```
400124B0  cmp  r4,#0x40000000
400124B4  bne  0x400124C0
400124B8  ldr  r3,[pc,#0x18]   ; pool 0x400124D8 = 0x40000200
400124BC  blx  r3              ; loaded image's own +0x200 stub
4000022C  b   0x40000338       ; APP loader
```

---

## 3. T284-C3 — what the firmware expects `op 0xA` to deliver

### 3.1 Length and offset (SD handler, instruction-accurate)

```
40025F38  E3740001  cmn  r4,#1              ; arg2 == -1 ?
40025F40  EB011493  bl   0x4006B194         ; strap / boot index
40025F44  E2004001  and  r4,r0,#1           ; selector: 0 -> sector 0
40025F48  E3540000  cmp  r4,#0
40025F4C  15962000  ldrne r2,[r6]           ; (non-zero) device-derived sector
40025F54  15924028  ldrne r4,[r2,#0x28]
40025F58  1592300C  ldrne r3,[r2,#0xC]
40025F5C  10040394  mulne r4,r4,r3
40025F60  11A04524  lsrne r4,r4,#0xA
40025F70  E3A02020  mov  r2,#0x20           ; 0x20 blocks
40025F74  E1A03005  mov  r3,r5             ; bufA+0x800
40025F7C  EBFFEA7D  bl   0x40020978         ; sdRead(dev, lba, 0x20, buf)
40025F90  E2540901  subs r0,r4,#0x4000      ; 0x20*0x200
40025F94  13A00001  movne r0,#1             ; fail unless exactly 0x4000
```

Dispatch: word at `0x4001B858` = `0x4001B93C` (the `op 0xA` arm for the SD driver), and the stub at
`0x4001B93C` loads `(arg1,arg2)` from the saved vararg block and calls `0x40025F10`.

* **Length:** `0x4000` bytes on every one of the four key-1 drivers (SD verified above; NAND
  `0x4002CC34`, eMMC `0x40033DB0→0x40033004`, SPI `0x4003A884` per T-079 §5 / T-080 claim 3, both
  validated). `0x4000` is exactly the staging copy length, not `0x674`.
* **Offset:** the *medium's* reserved header — SD sector 0, or the device-computed reserved base
  `([dev+0x28]*[dev+0xC])>>10` when the strap selector is 1; the media reserved area for
  NAND/eMMC/SPI. In no case is the offset derived from the APP image, its size, or its tail
  (T-275 §1.2's validated negative: no APP/image constant exists in the updater at all).

### 3.2 Expected content — a boot descriptor, not the blob

Two consumers read the staged window:

1. **The gate** `0x4000081C` (APP) converts three words into 512-byte counts (§4).
2. **The loader** validates a checksum over 512-byte-granular ranges of the **loaded image**:

```
40000470  mov  r3,#0
40000474  lsl  r0,r0,#9            ; sector index -> byte offset
40000478  lsl  r1,r1,#9
4000047C  add  r0,r0,#0x40000000   ; image base
40000488  ldrb ip,[r0,r3]          ; byte sum
4000048C  add  r3,r3,#1
40000490  add  r2,r2,ip
40000494  cmp  r3,r1
40000498  bne  0x40000488
40000574  ldr  r3,[pc,#0x23c]       ; = 0x88888888
40000578  cmp  r7,r3               ; "no checksum" sentinel
4000057C  beq  0x400005E8          ;   -> accept, snapshot + copy
40000580  ...
40000598  cmp  r1,r2               ; stored checksum vs computed
4000059C  beq  0x400005E8          ;   -> accept
400005A0  ...                      ; else "cksum: %04x != %04x" -> error/reboot
```

So the staged object is a **header/descriptor** (sizes + a stored checksum) that gates and validates
the blob copy. It is neither the `0x674` blob nor the container's `DRAMPAR3V` parameter table (the
latter is `0x6FA` B, starts `"DRAMPAR3V"`, and is a TLV register-sequence table — T-267 S4; its
bytes are not the resident block, and its first `0x24` bytes are TLV records, not this layout).

**Independent confirmation of the contract:** the APP's own host-driven loader (state-6 body
`0x401E1F40`) does exactly the same thing with the same constants:

```
401E1F7C  ldr  r3,[r0,#0x60]
401E1F80  ldr  r1,[r4,#0x20]     ; the 0x10000 buffer
401E1F84  mov  r0,#0xA
401E1F88  add  r1,r1,#0x800
401E1F8C  mvn  r2,#0
401E1F90  blx  r3
401E1FAC  mov  r2,#0x4000
401E1FB0  add  r1,r1,#0x800
401E1FB8  mov  r0,#0x3F000000
401E1FBC  blx  r3
```

Same `+0x800`, same `0x4000`, same destination, same `len = -1`: a fixed device-header contract, not
an image-sized or blob-sized transfer.

---

## 4. T284-C4 — the gate consumer `0x4000081C`

Exact body (APP `[0x4000081C,0x40000874)`), re-read and asserted by the script:

```
4000081C  push {r3,lr}
40000820  bl   0x400007F4          ; knob = ldrh [0x100045B4]  (0x10004000+0x5B4)
40000824  mov  r3,#0x3F000000
40000828  tst  r0,#2
4000082C  ldr  r2,[r3,#0xC]        ; w0C
40000830  ldrne r0,[r3,#0x18]      ;   bit1 -> w18
40000834  ldreq r0,[r3,#0x14]      ;   else  -> w14
40000838  ldrne r1,[r3,#0x20]      ;   bit1 -> w20
4000083C  ldreq r1,[r3,#0x1C]      ;   else  -> w1C
40000840  mul  r0,r2,r0
40000844  ldr  r3,=0x40000AD0
40000848  add  r1,r1,#0x1FC
4000084C  lsr  r2,r2,#9
40000850  add  r1,r1,#3
40000854  lsr  r0,r0,#9
40000858  lsr  r1,r1,#9
4000085C  str  r2,[r3,#8]          ; AD8 = w0C >> 9
40000860  mov  r2,#0
40000864  str  r0,[r3]             ; AD0 = (w0C * wX) >> 9
40000868  str  r1,[r3,#4]          ; AD4 = (wY + 0x1FF) >> 9
4000086C  str  r2,[r3,#0xC]        ; ADC = 0
40000870  pop  {r3,pc}
```

What it derives and what it gates:

| Word | Formula | Consumer |
|---|---|---|
| `0x40000AD4` (AD4) | `(w1C_or_w20 + 0x1FF) >> 9` | **the loader's bail**: `0x40000344 ldr r1,[r6,#4]; cmp #0; beq 0x40000768` → prints `(2)ASSERT:image size 0` (string table `0x40000A00`, index 2), **no copy** |
| `0x40000AD8` (AD8) | `w0C >> 9` | sector bound: `r7 = AD8<<9`, rejected if `< 0xBAC` (`0x40000350..60`, error `(1)ASSERT:backdoor image exceeds`); compared against image sector indices (`0x4000044C`) |
| `0x40000ADC` (ADC) | `0` | checksum accumulator (`0x40000524 r2 += [r3,#0xC]; str r2,[r3,#0xC]`) |
| `0x40000AD0` (AD0) | `(w0C * wX) >> 9` | not read in the loader body (only `[r6,#4]`, `[r6,#8]`, `[r6,#0xC]` appear) — scoped negative |

The loader's error strings name the two conditions: index 2 (`0x40000768`) is
`"(2)ASSERT:image size 0"` for the `AD4 == 0` bail, and index 1 (`0x40000770`) is
`"(1)ASSERT:backdoor image exceeds"` for the `AD8` bound (string table `0x40000A00`, asserted by the
script). The bail message thus identifies `AD4` as the **image size in 512-byte units** — a semantic
confirmation of the descriptor reading. So the gate is a **descriptor parser with a
zero/plausibility test**, not a signature check:
a zero head makes `AD4 = 0` and the loader refuses with "image size 0"; the media header makes it non-zero and the loader
proceeds to checksum and copy. This is exactly why the pre-copy staging copy matters: on the
composition path it *is* the gate's input.

---

## 5. T284-C5 — (a) vs (b), with byte-level support

### 5.1 The two mechanisms, in execution order on the composition path

```
updater 0x4000F270 (:DEF_FW2, entry 0x40000000)          [C1]
  ├─ device op 5: image -> bufB                            (0x4000FACC)
  ├─ device op 0xA: 0x4000 B of medium reserved header -> bufA+0x800   [C3]
  └─ create task 0x4000F1B0                                (0x4000FBAC)
        ├─ (b) memcpy(0x3F000000, bufA+0x800, 0x4000)      (0x4000F1F0)   <-- staging
        ├─ stub -> bufA[0,0x800); DMA image -> 0x40000000  (0x400122C4; stub)
        └─ entry==0x40000000 -> blx 0x40000200             (0x400124B0)
              └─ b 0x40000338                              (0x4000022C)
                    ├─ gate 0x4000081C parses the staged header   [C4]
                    ├─ bail if AD4 == 0                        (0x40000344)
                    ├─ checksum image sectors (or 0x88888888)  (0x40000474..9C)
                    ├─ snapshot 0x200 B of the staged window   (0x400005E8 -> 0x40000878)
                    └─ (a) copy [0x40E37C00,0x40E38274) -> [0x3F000000,0x3F000674)  (0x400005F0..3C)
```

### 5.2 Why (b) is not the writer of the block

1. **(b)'s payload is a media header, by construction.** `op 0xA` reads `0x4000` bytes from the
   medium's reserved area (SD: sector 0, or the device-computed reserved base) with a device-defined
   default offset; the read length is fixed and the same on all four drivers (T-079/T-080,
   validated). The blob is `0x674` bytes at
   the APP image's BSS start (BSS base `[0x40000B1C] = 0x00E37C00`), not a sector-0 object.
2. **(b)'s length is the header length.** `0x4000` equals `0x20 × 0x200` **exactly**; the blob
   length `0x674` appears nowhere in the updater (T-275 §1.2, validated). A transfer designed to
   move the blob would not be sized 16 KiB.
3. **The loader treats the staged window as data it must preserve.** The single caller of
   `0x40000878` is `0x400005E8`, immediately before the copy loop. It saves `0x200` bytes of the
   staged window to `0x40000C80`, `0x24` bytes from `0x3F00C518` to `0x40000E80`, and
   `[0x40000ADC]` to `0x40000C40`. If the staged content were the blob it is about to write, this
   snapshot would be a copy of bytes already available in the image's BSS (and then zeroed by the
   BSS wipe at `0x40000684..0x400006C0`).
4. **The staged words are consumed as sizes.** The gate's `>>9` conversions and the loader's
   `sector<<9 + 0x40000000` checksum loop are size/bound semantics. Applied to the blob's own head
   (words `0xEE013F10` at `+0xC`, `0xF57FF06F/0xEE083F17` at `+0x14/+0x18`), the gate yields
   `AD8 = 0x77009F` sectors ≈ 4.0 GB (267× the 14.9 MB image) and `AD4 = 0x7ABFF9`/`0x71D01E`.
   Those are not image bounds; they are what code words look like when read as sizes. (For
   contrast: a zero head gives `AD4 = 0`, the measured bail state; the container's `DRAMPAR3V`
   head gives `AD8 = 0x57E` sectors = `0xAFC00` B, a plausible size.)
5. **The measured content is APP bytes and the writer must have them in RAM.** The cold-boot
   capture `[0x3F000080,+0x160)` is byte-identical to APP `0xE37C80` (the blob at `+0x80`), and the
   `0x674` block exists exactly once in each APP image and in no other held component (T-267 S2,
   validated). On the composition path the APP image *is* at `0x40000000`, and the loader carries
   the per-build source literal (`0x40E37C00` for 2.00; `0x40D77A00`/`0x40D7EE80`/`0x40D87400` for
   1.01/1.20/1.30 — T-275 C4). A medium header would have to embed the APP's BSS blob
   verbatim at offset 0, in the reserved area of every device; no held code writes the reserved
   header from the APP, and the blob's per-build *image offset* is carried only by the loader's own
   per-build literal.

### 5.3 Residual alternatives (stated, not hidden)

* **The staged header literally embeds the blob at offset 0.** Then (b) would also write the block,
  and (a) would redundantly rewrite identical bytes. Not excluded by content alone; contradicted by
  §5.2 items 1–4 (a header simultaneously parsed as sizes and snapshotted as a 0x200-byte record).
  This is the one loophole in the "(b) FAIL" grade, and it is exactly what §7's discriminating
  experiment measures.
* **An unheld boot-ROM stage writes the block.** It would need the blob's bytes; the per-build
  offset and the per-build loader literal make a fixed-ROM copy fail for at least one of the four
  supplied builds (1.20 places the blob at `end−0x780`). Weakened, not excluded (the ROM is unheld).
* **(a) does not run on a stock boot** (the `0x10001300`/strap/path gate, or the gate/checksum
  fail). But then the resident content could not be the APP blob (the header is not the blob), so
  the measured every-boot residency (F97) would be unexplained by any held mechanism.

**Grade:** T284-C5 as written — `(b) FAIL as the block's writer` (scoped to the loophole above);
`(a) PASS as the mechanism` (every link DIRECT or DATA FLOW except the two pre-existing
first-stage-execution unknowns); `(a) as the writer on the measured boot` **PROVISIONAL** — it is the
only held mechanism that can produce those bytes.

### 5.4 Consequence for F92/F95/F97 and T267-S1n

F97 (CONFIRMED: the block is written on every boot) plus this content model mean the
composition path is the leading *normal-boot* explanation: boot stage → `:DEF_FW2`/file boot →
`op 0xA` header → task staging → stub → `loaded_image+0x200` → `0x40000338` gate → blob copy. That
runs against T267-S1n's "evidence leans against a normal boot running the APP loader", and it means
the "boot-stage writer" is the APP's own loader *as executed by the first stage's composition*, not
a foreign code source. It remains an inference: the first stage's execution on a stock power-on is
not measured here.

### 5.5 H12-relevant aside (bounded)

The `0x3F000000` window is *shared*: `[0,0x80)` is the APP's IPC mailbox (`0x40052A48` locks
`[0x3F000000]` and compares the magic at `[0x3F000004]` with `0x4950432D`), `0x3F004000` is the L1
table, `0x3F00D000` the handoff, and `[0x3F000000,0x3F000674)` the DRAM-param blob. Any payload
that executes at `0x3F000000` therefore lands on the IPC lock/magic words. The magic's *writer* is
not in either held slice (only the compare literal `0x40052AE4` exists; no `movw/movt` pair builds
`0x4950432D` — scoped negative), so the mailbox creator is an unheld/other-core stage.

---

## 6. T284-C6 — resident content vs the staged header (byte level)

| Observation | Bytes | Result |
|---|---|---|
| Cold-boot capture, source `0x3F000080`, len `0x160` | data `[+0x40,+0x1A0)` | `== APP [0xE37C80, 0xE37DE0)` — exact (`sha256 870e3715…`) |
| 2026-12-01 capture, source `0x3F000000`, len `0x160` | data `[+0x40,+0x1A0)` | `word0 = 0`, `word1 = 0x4950432D`, then mailbox fields; `[+0x80,+0x160)` `== APP [0xE37C80, …)` |
| APP blob `[0xE37C00,0xE38274)` | 0x674 B | `sha256 == d84750d2…79a6b` (the established block) |
| Container `DRAMPAR3V` `[0x9E1CA70,0x9E1D16A)` | 0x6FA B | starts `"DRAMPAR3V"` (`0x4D415244 0x33524150 0x56`), not the block |

Reading the two captures together: the block *is* at `0x3F000000` (its `+0x80` is at `0x3F000080`),
and its `[0,0x80)` was later replaced by the IPC mailbox. That is consistent with the loader's copy
(`[0x3F000000,0x3F000674)`) followed by the mailbox overlay, and it is independent evidence that
the resident tail is APP-carried bytes.

---

## 7. Scoped negatives and blind spots

| ID | Statement | Scope |
|---|---|---|
| N1 | "(a) is the writer on a normal boot" | Inference from F97 + the content model. The first stage's own execution (`0x10001300`, strap, predecessor path) is not measured; the boot ROM is unheld. |
| N2 | `AD0` has no consumer in the loader | Only the three struct offsets `[r6,#4]/[r6,#8]/[r6,#0xC]` appear in `[0x40000338,0x40000768)`; a consumer outside that extent or via a copied pointer is not excluded. |
| N3 | The mailbox magic `0x4950432D` has no writer in the held slices | Literal census: one occurrence (`0x40052AE4`, the compare); A32 `movw/movt` pair scan: none. A computed/byte-wise build, another core, or the boot ROM is not excluded. |
| N4 | `0x3F00C518` (the `0x24`-byte snapshot source) has no writer in the held slices | Same census; a computed store is not excluded. This is the one *content* branch that leaves the slice. |
| N5 | The `op 0xA` header's vendor field layout | Only SD's handler was re-derived here; NAND/eMMC/SPI rest on T-079/T-080 (validated). The *meaning* of the descriptor fields beyond "sizes/bound/checksum" is PROVISIONAL. |
| N6 | Instruction-set scope | A32/LE as established; no Thumb path was needed or assumed in these functions. The loader's checksum regions are indexed via the BSS table at `0x40000B00`, whose producer is out of scope. |

---

## 8. Reproduction, corrections, proposed grades

```
python3 -I scripts/disassembly/t284_op0a_content_model.py            # 53 checks, 0 failed, rc 0
python3 -I scripts/disassembly/t284_op0a_content_model.py --summary  # one line per check
```

* Script SHA-256 `664dbd419ebae41f6ecf61221e602ffdd7443588023dd9c2e15c020ae4de3c3f`; two
  consecutive `--summary` outputs byte-identical (SHA-256 `708d160395…5c3e6d`).
* Inputs are hash-gated before decoding (`xhalf.load_slice(...).verify()`; the container and both
  captures are hashed explicitly); a mismatch raises and exits 2.
* Sensitivity controls in the run: a one-byte mutation of the captured tail breaks the
  capture↔slice equality (mutation control); every quoted branch target is recomputed from the raw word rather
  than copied; the gate is re-implemented and run on three heads (zero → `AD4=0`; blob →
  `AD4=0x7ABFF9/0x71D01E`, `AD8=0x77009F`; `DRAMPAR3V` → `AD8=0x57E`).

**Corrections made in this task's own work before handoff:** (i) the first draft asserted the
`:DEF_FW2` string with a malformed slice (`b":DEF_FW2\n"[:8] + b"2"`) — corrected to the exact
9-byte `b":DEF_FW2\x00"`; (ii) the first draft compared the `DRAMPAR3V` magic with 8 bytes, but it is
9 (`"DRAMPAR3V"`) — corrected. Both were caught by the script's own run, not by inspection. (iii) I
initially read the two captures as direct window dumps; they are the payload's output block at
`0x40E4EB00` (tag at `+0x30`, source at `+0x34`, data at `+0x40`), and the comparison was re-keyed
accordingly. (iv) I first repeated T-267's shorthand that the `AD4 == 0` bail leads to the
"can't recovery" string; the actual target is the table at `0x40000A00`, index 2 =
`"(2)ASSERT:image size 0"`, which the script now asserts (index 1 is
`"(1)ASSERT:backdoor image exceeds"`). No other agent's file was touched.

**Proposed canonical wording (not applied):**

> **T284-C1/C2:** In the held first stage, `0x4000F270` issues `(*(dev+0x60))(0xA, bufA+0x800, -1)`
  on both the file and the raw (`:RAWCBOOTn`, `:DEF_FW1/:DEF_FW2`) paths, after the image read and before the
  copy/jump task `0x4000F1B0`; the task copies exactly `0x4000` bytes from `bufA+0x800` to
  `0x3F000000`. `bufA` is `malloc(0x10000)`, with `[0,0x800)` holding the executable stub.
> **T284-C3:** `op 0xA` is the boot medium's reserved-header read: `0x4000` bytes (`0x20 × 0x200`),
  SD sector 0 or the device-computed reserved base, the media reserved area for NAND/eMMC/SPI. It is a descriptor read, not an
  image or blob read; the same `+0x800`/`0x4000`/`0x3F000000` contract appears in the APP's own
  state-6 body.
> **T284-C4:** `0x4000081C` converts the staged header's strap-selected words `+0xC`, `+0x14/+0x18`,
  `+0x1C/+0x20` into `AD0/AD4/AD8` (512-byte counts) and zeroes `ADC`; the loader bails when
  `AD4 == 0` and uses `AD8` as a sector bound and `ADC` as a checksum accumulator.
> **T284-C5:** The staging copy is the gate's input, not the block. Immediately before its own copy,
  the loader snapshots `0x200` bytes of the staged window (plus `0x24` bytes from `0x3F00C518`) and
  then copies `[0x40E37C00,0x40E38274) → [0x3F000000,0x3F000674)`. (b) is refuted as the block's
  writer; (a) is the mechanism and the leading writer on a measured boot (PROVISIONAL pending one
  runtime check).

---

## 9. Single best next experiment

**Read the loader's own snapshot after a normal boot: `[0x40000C80, 0x40000CE0)`** (and, same
round, `[0x40000AD0, 0x40000AE0)`). It is the firmware's *own record* of what was staged at
`0x3F000000`, so it decides (a) vs (b) without depending on the later mailbox overlay:

* `[0x40000C80,+0x200)` = the APP blob's first `0x200` bytes **and** `AD4`/`AD8` derived from code
  words ⇒ the staged content was the blob, i.e. (b) (and the snapshot loophole in §5.3 is real).
* `[0x40000C80,+0x200)` = a descriptor whose `+0xC/+0x14/+0x1C` bytes reproduce `AD0/AD4/AD8`, with
  `AD4 ≠ 0` ⇒ the gate ran on a real header ⇒ (a), and T267-S1n flips.

Practical caveat, stated before it is attempted: the current T-261 payload **pre-checks that `src`
lies inside the 64 KiB page at `0x3F000000`**, so this read needs a payload variant that permits
`0x40000xxx` — a new owner-gated round, not a flag change. That VA is identity-mapped RW in the
runtime L1 map (`L1[0x400] = 0x40015406`, section base `0x40000000`, AP `001` = PL1 RW; T-272
`l1-map-complete.json`), so the read itself does not depend on an unmapped address. A cheaper static complement is to find the producer of the `0x24`-byte block at
`0x3F00C518` (no writer in either slice — the trail exits at an unheld stage; the next evidence
source would be a boot-ROM/low-memory image. A live read of `0x3F00C518` itself is available
**today** with the unmodified tool (`--memread-c --src 0x3f00c518 --len 0x24`): it lies inside the
permitted 64 KiB page and inside the `len ≤ 0x160` round limit. That read would characterise the
second snapshot source but would not by itself show whether the snapshot ran.

---

## 10. Handoff (for the research lead)

* **Result/grade:** C1 **PASS** (issuance chain, file + `:DEF_FW2` raw path); C2 **PASS** (buffer
  lifecycle and the `0x800` partition); C3 **PASS** (length `0x4000`, sector-0/reserved-base default, descriptor
  semantics; header field layout PROVISIONAL); C4 **PASS** (gate instruction-accurate; AD0 consumer
  UNKNOWN); C5 **(b) FAIL as the block's writer / (a) PASS as the mechanism, PROVISIONAL as the
  measured-boot writer**; C6 **PASS** (resident content = APP blob at `+0x80`, head = IPC mailbox).
* **New evidence:** the gate's exact arithmetic and its four output words; the loader's
  **pre-copy snapshot** of the staged window (`0x400005E8 → 0x40000878`, `0x200 + 0x24` bytes);
  the loader's image-sector checksum loop and the `0x88888888` sentinel; the SD `op-0xA` handler's
  `0x20 × 0x200` read with the `subs r0,r4,#0x4000` exact-length test; the APP's state-6 twin with
  the identical `+0x800`/`0x4000`/`0x3F000000` contract; the capture-vs-slice byte equality; the
  IPC mailbox lock/magic at `0x3F000000/0x3F000004`.
* **Remaining uncertainty:** whether the first stage's boot decision runs on a stock power-on
  (unchanged, now load-bearing); the medium header's field meaning and its producer; the writer of
  `0x3F00C518` and of the IPC magic (both outside the held slices); the boot ROM.
* **Reproducible artifacts:** this report and
  `scripts/disassembly/t284_op0a_content_model.py` (53 checks, hashes above). Nothing promoted; no
  Linear/Notion write; no device interaction; no extraction; no commit.
* **Single best next experiment:** the `[0x40000C80, 0x40000CE0)` snapshot read (§9), with the
  payload pre-check caveat stated up front.
