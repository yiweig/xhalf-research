# T-315 (Linear `XHF-532`) — closing the H13/T-308 model gaps: heap bound, `0xB34`, alignment+handoff, failure tail

**Task:** T-315 (Linear `XHF-532`). **Role:** investigator. **Scope:** static, offline, read-only,
**DESCRIBE ONLY**. No live round, no card, no `.brn`, no device, no NAND/RTC/COLDDATA write, no
Linear/Notion writes, no commit. The prior reports (T-297, T-302, T-308, T-309, T-311, T-312, T-161,
T-191, T-292, T-296) were treated as **hypotheses to re-derive**, not as proof.

**Status:** investigator evidence, pending independent validation. Nothing here is promoted; the
lead owns canonical grades.

---

## 0. Provenance and reproduce

| Item | Value |
|---|---|
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B (`0xA2A00`), SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` — verified fail-closed (exit 2 on mismatch) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — verified |
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` — hashed read-only, **never** treated as a flat image and never parsed here |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice pin + address translation). **No disassembler is used by the script**: every quoted instruction is a raw-word assertion and every immediate/field is decoded by the script's own mask arithmetic. Capstone 5.0.7 was used interactively only to orient the listing and every quoted word was then re-read from the slice. |
| Script | `scripts/disassembly/t315_h13_model_gaps.py`, SHA-256 `d080054ad585aeb0ed981be1fd7960293020b521563d60d523e372b659f655a3` |
| Run | `python3 -I -B scripts/disassembly/t315_h13_model_gaps.py` → **60 checks, 0 failed, 15/15 mutants bite, exit 0**; two consecutive runs byte-identical; output SHA-256 `ea0e13b9f2afad165e9b558285868e8c03d1c18abf857e93b2319ce24638dc0f` |
| Pins | 300 UPD + 19 APP exact decision words (`P0`), all verified before any model runs |

Conventions: `VA = 0x40000000 + slice offset` (PROVISIONAL link mapping, inherited); A32
little-endian; ranges end-exclusive `[start, end)`; `S = 0x400A2CB8` (T-308's state block).

The one input that is **not** in the bytes is the DRAM-size strap field `F` (5 bits at
`0x10015872`). Every `F`-dependent result is reported as a function of `F`; the hardware-record
hypothesis (2 × NT5CC256M16ER-EK = 1 GiB, `research/icatch/photo-inspection.md`) enters only as a
labelled example (`F = 16`, see G1.6) and is **not** required by any check.

---

## 1. Bottom line

| Gap | Question | Verdict |
|---|---|---|
| **G1** | Does the card-path allocation sequence succeed for `0xE38400` bytes, and what is the maximum image size? | **PASS (DIRECT + DATA FLOW, parameterised on `F`)** — heap data base `0x4012BA00`, usable `F*0x2000000 − 0x12BE40`, demand `0x1B5ED80` (1.925× the file); fits for every `F ≥ 1` on a fresh heap and for `F ≥ 2` after the one-set leak of a failed `:DEF_FW2`. Max raw file: `0xFF3000` at `F=1` … `0x1EFF2800` at `F=31`. |
| **G2** | Is `blx 0xB34` reached on the plain-file path, and what executes? | **PASS for the chain (reached unconditionally; target PA `0xB34`; not the image).** The *effect* stays **INCONCLUSIVE**: the ROM/low-page bytes are not in either slice. |
| **G3** | Alignment asserts, DMA chunking, cache maintenance, CPU/MMU/IRQ state — same as `:DEF_FW2`? | **PASS.** Asserts are satisfied by construction; 15 chunks; D-clean src + D-invalidate dst (set/way, filtered) and **no** I-cache op on the image; the APP is entered in the same state as `:DEF_FW2`, with three named differences. |
| **G4** | Failure tail, and is the RTC once-guard already set? | **PASS.** No reboot/retry/halt — the dispatch returns and the monitor is created. The once-guard `[0x400B9C84+4]` is **clear** on this path (single writer, single reader, the other two callers unreachable), so the RTC init **does** run: `0xD0←0`, `0xC0←0` always, plus on the invalid arm `5←3, 0←0x0F, 0←0x0D, 0x57←0, 0x59←0`. It **never** writes the time bytes `RTC[0x10..0x15]`, so it cannot reset the clock. |

One-line result: the plain-file model survives all three named open items and the persistence
question, with the file-size bound now *derived* rather than assumed: the card path needs ≈ 2× the
file size, which the APP comfortably meets on any DRAM strap the first stage can see, and meets
after a leaked failed boot only if the stage's DRAM view is ≥ 64 MiB.

---

## 2. G1 — the heap bound

### 2.1 The boot chain to the heap (DIRECT)

| Edge | Word | Evidence |
|---|---|---|
| reset → C main | `0x40000434 EA0003E4` → `0x400013CC` | `G1.0` |
| C main → mem-init | `0x400013F8 EA020384` → `0x40082210` | `G1.0` |
| mem-init → guard | `0x40082210 E59F3004` / `E5830000` → `[0x400BB81C]`, then tail `0x40082218 EA000853` → `0x4008436C` | `G1.0` |
| init thread → heap init | `0x400843A0 EBFFF79E` → `0x40082220` | `G1.0` |
| heap init | `0x40082244 EAFFF62C` → `0x4007FAFC` (pool create) | `G1.0` |
| main → media dispatch | `0x40001390 EBFFFD8B` → `0x400009C4` (the card path's caller); the epilogue `0x40001398 EAFFFD15` → `0x400007F4` (monitor) | `G1.0` |

So the heap is created **before** the media dispatch, hence before `0x4000F270`.

### 2.2 Heap base and limit (DIRECT, both literals read from the image)

```
0x40000480  E59F0058   ldr  r0,[pc,#0x58]      ; slot 0x400004E0
0x400004E0  400CB980                           ; <- free-region base
0x40000484  EB00009E   bl   0x40000704         ; [0x400BB860] = 0x400CB980
```

```
0x4000043C  E59F3090   ldr  r3,[pc,#0x90]      ; slot 0x400004D4 = 0x10015000
0x40000444  E5D34872   ldrb r4,[r3,#0x872]     ; DRAM-size strap byte
0x4000044C  E204401F   and  r4,r4,#0x1f        ; 5-bit field F
0x40000450  E1A04D04   lsl  r4,r4,#0x1a
0x4000047C  E1A040A4   lsr  r4,r4,#1           ; dram = F << 25  = F * 32 MiB
0x40000488  E2440B01   sub  r0,r4,#0x400       ; reserve 1 KiB at the top
0x4000048C  E2800101   add  r0,r0,#0x40000000
0x40000490  EB00009F   bl   0x40000714         ; [0x400BB42C] = free_top
```

`free_top = 0x40000000 + F*32 MiB − 0x400`.

### 2.3 Pool geometry (DATA FLOW, `0x4007FAFC` → `0x4007FACC` → `0x40084AFC` → `0x40084BC8`)

The two "custom" pool descriptors `P[0]` (block table) and `P[1]` (memCusBig size) are **zero** at
init: their only writers (`0x4007F5EC` → `[P+0]`, `0x4007F5FC` → `[P+4]`) have neither a `B`/`BL`
caller nor a 32-bit word reference anywhere in the UPD slice, and the early boot zeroes the whole
`[0x400A2980,0x400CB980)` region (which contains `0x400BB7C4`). So only two pools are created:

* `memSmall`: size `= align64([0x400A2464]) + 8 = align64(0x60000)+8 = 0x60008` (the size word
  `0x60000` is static image data: `0x400A2464 00060000`; its only other reference is the dead setter);
  block at `0x400CB980`, data at `align_down(0x400CB980+0x73, 0x40) = 0x400CB9C0`, end `0x4012B9C8`.
* `memBig`: block at `0x4012B9C8`, **data start `align_down(0x4012B9C8+0x73,0x40) = 0x4012BA00`**,
  size `= free_top − 0x4012BA00 − 0x38`, free bytes `= size − 8`.

Note the two different roundings, both re-derived from the words: the pool **size** is rounded up
(`0x4007FBA4 E282203F` / `0x4007FBA8 E3C2203F` / `0x4007FBAC E2822008`), the data **start** is
rounded down (`0x4007FAD0 E2815073` / `0x4007FADC E3C5503F` — `bic`, not `bic`-up). The `0x38`
tail is `0x4007FBD8 E2422038`.

Therefore **usable memBig = `free_top − 0x4012BA40` = `F*0x2000000 − 0x12BE40` bytes.**

### 2.4 Allocator behaviour and per-allocation cost (DIRECT)

`0x4007F6DC` (the pointer `0x4000F618/0x4000F62C/0x4000F66C/0x4000F708` call) selects a pool and
calls `0x4007F620(size, memBig, memSmall, 0x8000, 0)`:

* size ≤ `0x8000` → try `memSmall` first (`0x4007F624 E1500003`, `0x4007F62C/630`, `0x4007F660/668`);
* then, if `memBig != NULL`, `0x4007F690..0x4007F6B0` tries `memBig`;
* the request is `r7−8` with `r7 = align128(align64(size)+0x40)` (`0x4007F634 E280703F`,
  `0x4007F63C E3C7703F`, `0x4007F644 E28770BF`, `0x4007F658 E3C7707F`, `0x4007F668 E2472008`);
* the pool core `0x40084BC8` is first-fit from `[pool+0x14]`, splits when the remainder is `> 0x13`
  (`0x40084CC4 E061C006`, `0x40084CC8 E35C0013`), and debits `request + 8` bytes
  (`0x40084D04 E2411008`, `0x40084D0C E5830004`, `0x40084D10 E5806008`);
* the returned pointer is aligned up to 64 (`0x4007F6C8/CC`), so **user = block + 0x40** and every
  block stays 64-aligned.

**cost(n) = align128(align64(n) + 0x40)**; a `0x10000` burn chunk costs **`0x10080`**, not `0x10000`.

### 2.5 The card-path sequence and the answer (DATA FLOW)

`0x4000F614 E3A00801` `mov r0,#0x10000` … `0x4000F65C E1500009` `cmp r0,sb` /
`0x4000F660 3AFFFFF0` `blo` — allocate `0x10000` chunks until the returned pointer is
`≥ load+size`; then `0x4000F664` frees the **last** chunk, `0x4000F668/66C` allocates the `0x10000`
`imem` buffer (reusing it), `0x4000F6F4..700` computes `align512(size)` and `0x4000F708`
allocates the image buffer.

For `size = 0xE38400`:

| Quantity | Value |
|---|---|
| user pointer of chunk 0 | `0x4012BA40` |
| target (`load+size`) | `0x40E38400` |
| chunks allocated | **210** (last user pointer `0x40E422C0` ≥ `0x40E38400`; the previous is `0x40E32240`) |
| demand | **`0x1B5ED80` = 28,700,032 B = 1.925 × the file** |
| usable at `F=16` | `0x1FED41C0` (535.7 MB) → **fits**, 5.4 % used |
| max raw file | `0xFF3000` (F=1) / `0x1FF4A00` (F=2) / `0xFFF4E00` (F=16) / `0x1EFF2800` (F=31) |

**Does it succeed?** Yes for every `F ≥ 1` on a fresh heap (`0xFF3000` > `0xE38400`), and yes at
`F ≥ 2` with one leaked set. It fails only for `F = 1` **and** a leaked set (32 MiB DRAM view).

### 2.6 Bound per T-302 B1 failure arm (DATA FLOW + named UNKNOWNs)

The allocations happen **before** the arm split (`0x4000F778` `bl 0x400007C0`, then
`0x4000F77C E35B0000` `cmp fp,#0`), so every previous `0x4000F270` call that got past the size
query has already consumed a set. The rejection branches skip the only success-path free:

```
0x4000FB08 EA000032  b 0x4000FBD8     ; checksum mismatch  -> past 0x4000FBD4
0x4000FB20 EA00002D  b 0x4000FBDC     ; read-count mismatch-> past 0x4000FBD4
0x4000FBD0 E5950010  ldr r0,[r5,#0x10]
0x4000FBD4 EB01BF15  bl 0x4007F830    ; free(image buffer) -- success path only
```

| Arm (T-302 B1, my reading of the letters) | Prior state at the card path | Card-path demand |
|---|---|---|
| (a) bad NAND RSV header — auto-boot chain never entered | **fresh** heap | `0x1B5ED80` |
| (b) every `:RAWCBOOTn` absent (`RawCBootGet` fails, no alloc) and `:DEF_FW2` fails at the size query | **fresh** heap | `0x1B5ED80` |
| (c) `:DEF_FW2` image-checksum mismatch (the stock broken-main case) | one leaked set for the on-device FW2 size (≈ `0xE38400`; the exact device size is a PROVISIONAL device fact) | `2 × 0x1B5ED80 = 0x36BDB00` |
| (d) `:DEF_FW2` op-5 read short/failed | one leaked set (same) | `2 × 0x1B5ED80` |
| (e) crash inside the running APP | no card path at all (no fall-through) | n/a |
| extra: a `:RAWCBOOTn` record that exists and fails its read/checksum | + one set per such record (device state, **UNKNOWN**) | +`0x1B5ED80` each |

So the only failing configuration is `F = 1` (32 MiB view) combined with (c)/(d)/(extra).

---

## 3. G2 — the `0xB34` call

### 3.1 It is reached, unconditionally, on the plain-file path (DIRECT)

The stub `[0x400123DC, 0x400124C8)` (copied to `imem` by `0x40068ED0` at `0x400122F4` and executed
from there) does, in order: read the handoff block `0x3F00D000` (`0x400123DC E59F30E4`,
`0x400123E4 E5935004` size, `0x400123E8 E5934008` base, `0x400123EC E5930000` buffer), clean the
source (`0x400123F8 blx` → `0x4007E840`), invalidate the destination (`0x4001240C blx` →
`0x4007E8CC`), DMA in `≤0x100000` chunks (`0x40012440..0x40012484`), set `[0x10003000]=1`
(`0x40012488/8C`), then:

```
0x40012494  E1A00004   mov  r0,r4        ; r0 = base (0x40000000)
0x40012498  E1A01005   mov  r1,r5        ; r1 = size (even)
0x4001249C  E3003B34   movw r3,#0xb34
0x400124A0  E12FFF33   blx  r3           ; -> 0xB34, ARM state, lr = 0x400124A4
```

`0x40012484 1AFFFFEF` branches **back** into the DMA loop; the fall-through at `0x40012488` is
straight line to `0x400124A0`. No branch in `[0x40012488,0x400124A4)` skips the call.

### 3.2 What executes: PA `0xB34` (DIRECT for the mapping, boot-consistency for the content)

`0x4000F778 EBFFC410` `bl 0x400007C0` runs on **both** arms (before the `cmp fp,#0` split) and
writes the low-window mapping:

```
0x400007C0  F57FF05F   dmb
0x400007C4  E59F2020   ldr  r2,[pc,#0x20]    ; slot 0x400007EC
0x400007C8  E59F3020   ldr  r3,[pc,#0x20]    ; slot 0x400007F0 = 0x3F004000
0x400007CC  E5832000   str  r2,[r3]          ; L1[0]
0x400007EC  0001D406                         ; section
0x400007D8  EE083F37   mcr  p15,0,r3,c8,c7,1 ; TLB invalidate
0x400007DC  EE073FD5   mcr  p15,0,r3,c7,c5,6 ; BPIALL
```

Decoded `0x0001D406`: type `10` = section; base `[31:20] = 0` → **PA 0**; `XN(bit4)=0`; AP =
`AP[2](bit15)=1, AP[1:0](bits11:10)=01` → `0b101` = **PL1 read-only / PL0 no access**;
`TEX[2:0](14:12)=101, C(3)=0, B(2)=1`; domain 0. So **VA `0xB34` → PA `0xB34`**, executable at PL1,
in a read-only device window.

Why this is **not** the loaded image (three independent supports, one decisive):

1. **Boot consistency (decisive).** The DMA writes to the *DMA-bus* address
   `base & ~0x40000000 = 0` (`0x4007E8C0 E3C40101`), while the entry is the CPU VA `0x40000200`
   (`0x400124D8 40000200`). If bus address 0 were PA 0, the entry `blx 0x40000200` would execute
   ROM rather than the image and **no held boot could ever work** — including the normal
   `:DEF_FW2` boot, which runs this exact stub and this exact call. So bus 0 must alias the CPU
   window `0x40000000` (image at PA `0x40000000`), and VA `0` is a different physical page.
2. The word at **file offset `0xB34` is data** in both slices (`G2.7`): UPD `0x40000B34 = 93A0300C`
   (a cond=`LS` `mov`), APP `0x40000B34 = 00005791` (a cond=`EQ` `muleq`). An image-relative
   reading would execute a run of `cond=EQ` data words (`0x0000xxxx`), whose effect depends on Z and
   which contains no prologue and no service body.
3. T-292's census independently finds **no held code writes PA 0**, both held VA-0 descriptors are
   PL1 read-only, and the low page's content is temporal (earlier stage). The call's arguments are a
   `(start,len)` pair, which is T-161's by-MVA cache-maintenance shape.

Grade: **PASS (reached; target PA `0xB34`; args (`0x40000000`, `size`); not image bytes)**.
**INCONCLUSIVE** for the effect: the bytes at PA `0xB34` are in no held slice (T-161 C8's strong
hypothesis is an I-cache/BPI invalidate over the range; not established here).

---

## 4. G3 — alignment, chunking, cache, and the handoff state

### 4.1 The 64-byte asserts are satisfied by construction (DIRECT)

Both wrappers perform the same three tests before any CP15 op:

```
0x4007E844  E1A07F20   lsr  r7,r0,#0x1e     ; top bits of start
0x4007E848  E3570001   cmp  r7,#1           ; must be 01 (0x40000000..0x7FFFFFFF)
0x4007E85C  E310003F   tst  r0,#0x3f        ; start must be 64-byte aligned
0x4007E864  E2463001   sub  r3,r6,#1        ; end-1
0x4007E868  E1A03F23   lsr  r3,r3,#0x1e
0x4007E86C  E3530001   cmp  r3,#1           ; end-1 must also be in the 01 window
0x4007E8B0  EB0015B6   bl   0x40083F90      ; failure -> printf + bkpt #0 at 0x40083FA0
```

(In the invalidate wrapper the same tests sit at `0x4007E8E8` / `0x4007E8F4`.) Because malloc
returns `block+0x40` with `block` 64-aligned and inside the heap, the start is always 64-aligned;
and for every `F ≤ 31` the buffer and `buffer+size−1` stay inside `0x40000000..0x7FFFFFFF`
(`G3.2`: for `F=16`, buffer `0x4013BAC0`, end `0x40F73EBF`). A failure would `bkpt` — an arithmetic
`PASS`, not a runtime claim.

### 4.2 DMA chunking (DIRECT)

```
0x40012440  E3A03601   mov  r3,#0x100000
0x40012448  E1530001   cmp  r3,r1
0x4001244C  21A03001   movhs r3,r1           ; chunk = min(1 MiB, remaining)
0x40012450  E243E001   sub  lr,r3,#1
0x40012454  E5826048   str  r6,[r2,#0x48]    ; src
0x40012458  E582004C   str  r0,[r2,#0x4c]    ; dst
0x4001245C  E582E050   str  lr,[r2,#0x50]    ; len-1
0x40012460/68/6C      start + poll [r2]&1
0x40012474/78/7C      advance src/dst, len -= chunk
```

`0xE38400` → **15 chunks**: 14 × `0x100000` + 1 × `0x38400`.

### 4.3 Cache maintenance (DIRECT)

* Source clean: `0x4007E8BC bl 0x4008201C` (mode 2) → dispatcher `0x40081EF8`; `len > 0x60000`
  (`0x40081F10 E3510806`) takes the set/way path `0x400820F4`, whose inner op is
  **`0x4008212C EE073F5A` = `mcr p15,0,r3,c7,c10,2` (DCCSW)**, filtered to lines in the range.
* Destination invalidate: `0x4007E948 bl 0x40082014` (mode 0) → `0x40082098`, inner op
  **`0x400820D0 EE073F56` = `mcr p15,0,r3,c7,c6,2` (DCISW)**, same filter.
* The **stub buffer** gets a complete sync (`0x40082024` mode 3 then `0x40081F68`:
  `0x40081FAC EE070F35` ICIMVAU + `0x40081FB0 EE070FF5` BPIMVA).
* The **image** gets **no** I-cache maintenance at all: the stub body `[0x400123DC,0x400124C8)`
  contains **zero** CP15 accesses. The image's I-side link is whatever `0xB34` does (G2).

### 4.4 State at `0x40000200` vs the normal `:DEF_FW2` handoff (PASS)

Same code, same arguments, same state — with three named differences:

| Item | File arm | `:DEF_FW2` arm |
|---|---|---|
| `[S+0]` (descriptor) | fd ∈ [1,22] | `0x2000000` |
| boot task tests (`0x4000F1D0` `cmp r3,#0` bge; `0x4000F20C` `tst r3,#0x8000000`) | bit31 = 0, bit27 = 0 | bit31 = 0, bit27 = 0 → **same path** |
| `[0x10004054]` RMW (`0x4000FB30/34/38`: value `0x80` vs `0x82`, mask `0x82`) | bit 7 set, bit 1 **cleared** | bits 7 and 1 **set** |
| everything after (`op 0xA` into `[S+4]+0x800`, block stores, task create, `0x4001219C`, stub) | identical code | identical code |
| CPU/MMU/IRQ | no SCTLR/TTBR/TTBCR write in the task/handoff/stub (`SCTLR/TTBR/TTBCR` scan: 0 hits); `cpsid i` at `0x4001231C`, GIC quiesce `0x4007F5A4` at `0x40012324`, then CPSR.I cleared at `0x400124A4..AC` | **identical** |

So the APP is entered in the same architectural state either way; the residual differences that
could matter to the APP are (i) `[0x10004054]` bit 1, (ii) a card-file handle left open on
rejection (T-309 D-5), and (iii) a different image-buffer address (invisible to the APP).

---

## 5. G4 — the failure tail and the RTC once-guard

### 5.1 The tail (DIRECT)

`0x4000107C E3A01000` / `0x40001080` / `0x40001084 EB003879` calls `0x4000F270` with `r1 = 0`; the
return is printed (`0x40001088/8C/90`) and control **falls through** into the shared block:

```
0x40001094  EB01D382   bl 0x40075EA4        ; power-up / clock enable
0x400010A8  E5C30105   strb r0,[r3,#0x105]  ; [0x10005105] = 0
0x400010AC  E5821030   str  r1,[r2,#0x30]   ; [0x10000030] = 8
0x400010B0  E5821034   str  r1,[r2,#0x34]   ; [0x10000034] = 8   (module-reset pulse, T-309)
0x400010B8  E5C32100   strb r2,[r3,#0x100]  ; [0x10005100] = 2
0x400010BC  EB021909   bl 0x400874E8        ; DRAM write-monitor channel config
0x400010C0  EB01A0AB   bl 0x40069374        ; RTC init
0x400010C4  EA000006   b  0x400010E4        ; dispatch epilogue -> 0x400007F4 (monitor)
```

No `store` to `[0x1000003C]` in the block (the card-ISP *success* reset trigger at `0x40001064/6C`
is on another path), no `bkpt`, no retry, no `vfsWrite`/ISP call. After the dispatch returns,
`0x400007F4` creates the `"Cmd"` monitor. **Tail = one pass, then the monitor.**

### 5.2 The once-guard is **clear** here (PASS, scoped)

```
0x40069378  E59F30E0   ldr  r3,[pc,#0xe0]    ; slot 0x40069460 = 0x400B9C84
0x4006937C  E5D35004   ldrb r5,[r3,#4]       ; <- the ONLY read of the guard byte
0x40069380  E3550000   cmp  r5,#0
0x40069384  1A000033   bne  0x40069458       ; already set -> return 0, no writes
0x40069388  E3A02001   mov  r2,#1
0x4006938C  E5C32004   strb r2,[r3,#4]       ; <- the ONLY write of the guard byte
```

* Single writer / single reader: a whole-slice scan finds the guard byte `[0x400B9C84+4]` read only
  at `0x4006937C` and written only at `0x4006938C` (`G4.3`).
* Exactly three `B`/`BL` callers of `0x40069374`: the failure block `0x400010C0` and the *internal*
  sites of the two time getters, `0x40065AC8` and `0x40065BC4` (`G4.4`).
* The time subsystem has **no reachable entry** in this image: `0x40065A60`'s only caller is
  `0x4007B620` (inside `0x4007B5F0`); `0x4007B5F0` is reached only from `0x40065A84` (inside
  `0x40065A60` itself), `0x4007AEB8` (inside `0x4007AEA8`) and `0x4007B7F8` (inside `0x4007B7EC`);
  `0x4007AEA8`'s only callers are three tail-branch thunks — `0x40042030` (= `time(NULL)`,
  `mov r0,#0; b 0x4007AEA8`), `0x40065B6C`, `0x40065C50` — and `0x4007B5F0`'s third external
  caller sits inside `0x4007B7EC` (`gettimeofday`-shaped), which itself has no caller. **No 32-bit
  word anywhere in the slice (byte-aligned scan) names any of the seven entries**; `0x40065B90` has
  no `B`/`BL` caller at all (`G4.5`).

So, *scoped to the UPD slice and to direct/literal-referenced calls*, the failure block's call is the
**first** call → the guard is clear → the init's writes happen. Blind spots: computed/indirect
targets (none found as a literal word), and any code outside the slice.

### 5.3 What the init writes, and why it cannot reset the clock (DIRECT + register map)

`0x4006934C` = "read RTC[4]; if bit1 clear return 0; else return read(RTC[2])". With that value in
`r4`:

| Arm | Writes (in order) |
|---|---|
| `r4 < 0` (mailbox timeout) | none (the guard is already set, nothing else written) |
| `r4 == 0` (RTC[4] bit1 clear, **or** the value read from RTC[2] is 0) | `RTC[5]←3`, `RTC[0]←0x0F`, `RTC[0]←0x0D`, `RTC[0x57]←0`, `RTC[0x59]←0`, then `RTC[0xD0]←0`, `RTC[0xC0]←0` |
| `r4 > 0` | read `RTC[5]` into the shadow `[0x400A231F]`, then `RTC[0xD0]←0`, `RTC[0xC0]←0` |

The stored time is **`RTC[0x10..0x15]`**: the APP's own time-write API writes that 6-byte block
(`0x40028414 E3A01010` `mov r1,#0x10`, `0x40028418 E3A02006` `mov r2,#6`) and commits it with
`RTC[0xB0]←1` (`0x40028458 E3A000B0`, `0x4002845C E3A01001`, `0x40028460 bl 0x40057484`); the init
**never** addresses `0x10..0x15` in any arm (`G4.7`, and the mutant M15 demonstrates that changing
one write index to `0x10` would flip that verdict). Its control endpoint `RTC[0] = 0x0D` is
exactly the firmware's at-rest value (the APP sets `RTC[0]=0x0D` at `0x40028428/2C`), so the init is
idempotent in its end state.

`RTC[0xC0]`/`RTC[0xD0]` are power-state/control registers, not clock registers: the APP's own
cleanup writes both to 0 (`0x40041290 E3A000D0` + `0x40041298 bl 0x40057484`;
`0x400412BC E3A000C0` + `0x400412C4 bl`), and its RTC dispatcher selects `0xD0`/`0xC0`
(`0x40041590`, `0x400415A0`); neither index appears in the time-write API (`G4.8`).
`RTC[0x57]`/`RTC[0x59]`/`RTC[5]` are alarm/scratch class (PROVISIONAL: the APP clears `0x53..0x59`
in a loop and writes `RTC[5]` as the alarm value; T-191's census).

**Persistence answer:** the failure tail's only persistent-capable effect is an RTC register write
whose endpoint is the firmware's normal at-rest control/power-state, with the stored time untouched.
It therefore **cannot reset the clock** and does not explain a changed time. Two residuals:
(i) whether zeroing `0xC0`/`0xD0` perturbs the RTC chip's power/backup behaviour is a datasheet /
runtime fact — **UNKNOWN**; (ii) the *sub-case* where `RTC[4]` bit1 is set but `RTC[2]` reads 0 also
takes the "invalid" arm (the check at `0x400693AC/0x400693B8` is on the *return value*, not on the
validity bit) — harmless for the time bytes, but it means the alarm/control writes can occur on a
valid-clock boot too.

---

## 6. F107 read-mutant battery (15/15 bite)

Each mutant changes **what is read** (address, base, displacement, literal or data word), not the
branch condition. `PASS` = a reported verdict value changed (or the model refused).

| ID | Gap | Mutation (what is read) | Observed change |
|---|---|---|---|
| M1 | G1 | heap-base literal `0x400004E0`: `0x400CB980` → `0x400CC980` | `data_big 0x4012BA00→0x4012CA00`, `usable 0x1FED41C0→0x1FED31C0`, `max 0xFFF4E00→0xFFF3E00` |
| M2 | G1 | pool-size **data** word `[0x400A2464]`: `0x60000` → `0x600000` | `memSmall 0x60008→0x600008`, `data_big 0x4012BA00→0x406CBA00`, `usable →0x1F9341C0` |
| M3 | G1 | strap displacement `0x40000444`: `#0x872` → `#0x873` | the strap read becomes unmapped → the model **refuses** instead of returning the same `F` |
| M4 | G1 | burn-chunk literal `0x4000F614`: `0x10000` → `0x20000` | `chunks 210→106`, `need 0x1B5ED80→0x1B7B980`, `max 0xFFF4E00→0xFFEB400` |
| M5 | G2 | `movw r3,#0xb34` → `#0xb24` at `0x4001249C` | `target 0xB34→0xB24` |
| M6 | G2 | L1[0] section **base** `0x400007EC`: PA `0` → PA `0x100000` | `pa 0→0x100000`, `pa_target 0xB34→0x100B34` |
| M7 | G2 | default load base `0x4000F278`: `0x40000000` → `0x80000000` | `base 0x40000000→0x80000000`, `entry 0x40000200→0x80000200` |
| M8 | G3 | alignment assert `0x4007E85C`: `tst r0,#0x3f` → `#0x7f` | `a_mask 0x3F→0x7F` |
| M9 | G3 | DMA chunk cap `0x40012440`: `0x100000` → `0x200000` | `chunk_cap 0x100000→0x200000`, `chunks 15→8` |
| M10 | G3 | stub clean-wrapper literal `0x400124CC`: `0x4007E840` → `0x4007E8CC` | `clean_wrap` becomes the invalidate wrapper |
| M11 | G3 | stub size slot `0x400123E4`: `[r3,#4]` → `[r3,#8]` | `size 0xE38400→0x40000000`, `size_disp 4→8` |
| M13 | G4 | guard displacement `0x4006937C`: `[r3,#4]` → `[r3,#5]` | reads an unmapped byte → model refuses |
| M14 | G4 | guard base literal `0x40069460`: `0x400B9C84` → `0x400B9C80` (with `0x400B9C80+4` pre-set) | the init is **skipped** (`already-set`) instead of writing |
| M15 | G4 | RTC write index `0x40069428`: `0xD0` → `0x10` | the init would write the **first time byte** → the "cannot reset the clock" verdict flips |
| M16 | G4 | arm-selector read index `0x40069350`: `4` → `5` | a different register selects the arm → different write set |

Two earlier draft mutants that did **not** bite were removed rather than kept as decoration (an
`add #0x3f→#0x3e` arithmetic mutant, whose effect is masked by the 0x80 alignment, and a base mutant
whose value the model was not reading); M4 and M7 replace them.

---

## 7. Scoped negatives and blind spots

| Negative | Scope | Blind spots |
|---|---|---|
| The two custom pool descriptors are zero at heap init | whole UPD slice: `B`/`BL` callers **and** 32-bit word occurrences of `0x4007F5EC`/`0x4007F5FC` = 0; the early boot zeroes the containing region | computed/indirect targets; code outside the slice |
| The RTC init is not reached before the failure block | whole UPD slice: guard byte single-reader/single-writer; 3 callers; the time subsystem's entries have 0 word references and 0 reachable callers | computed targets (none found), a jump table of `B` instructions, other stages/cores |
| No I-cache maintenance on the image in the stub | `[0x400123DC,0x400124C8)`: **0** CP15 accesses | the `0xB34` service itself (G2) |
| No reset/halt/retry on the failure tail | the block `[0x40001094,0x400010C8)`: no store to `[0x1000003C]`, no `bkpt`, no branch out | what the monitor does afterwards (interactive/payload) |
| No flash/NAND/SD write on the failure tail | the block's direct callees are `0x40075EA4`, `0x400874E8`, `0x40069374` (T-308 A1–A3 closure + this task's block census) | callees' internals, device-op tables other than NAND, the monitor |
| The 0x60000 memSmall size is not overwritten before init | its only references are the init read and the dead setter | none found |
| The heap bound assumes the small-pool allocations fit in `0x60008` | bounded: if a small allocation misses `memSmall`, malloc falls back to `memBig` (extra demand; the bound is then *lower*) | the boot's small allocations were not enumerated |

---

## 8. Corrections to prior statements (new evidence)

1. **T-308 Q1.6 / §3 "heap window UNKNOWN; the cap is the heap"** — now derived:
   `usable = F*0x2000000 − 0x12BE40`, data start `0x4012BA00`, cost `align128(align64(n)+0x40)`.
   T-308's assumed model window (`0x40400000..0x7F000000`, bump, 64-byte alignment) under-counted the
   burn loop: 166 chunks (T-308) / 203 (T-309) for `0xE38400`; the real geometry gives **210**
   because the heap starts lower (`0x4012BA40`) and each chunk costs `0x10080`.
2. **T-308 §3 row 1 / T-309 checklist #9 "`0xB34` target UNKNOWN"** — narrowed: the call is
   **unconditionally reached** on the plain-file arm with `(0x40000000, size)`, and the target is
   **PA `0xB34`** (VA 0 → PA 0, PL1 RO, executable). "Unknown" now applies only to the *bytes/effect*
   at PA `0xB34`, not to the target's identity. T-161 C6's reservation is upheld and strengthened by
   the boot-consistency argument (§3.2).
3. **T-308 §2 item 7 / T-309 "malloc alignment PROVISIONAL"** — now DIRECT: the wrapper's final
   `align64(block+8)` and the pool's 64-aligned blocks give `user = block+0x40`, so the asserts hold
   by construction; the residual value is *which address*, not *whether aligned*.
4. **T-309's D-3 (GIC quiesce) and D-5 (leaked handle/buffers)** stand; this report adds that the
   quiesce is **not** a file-arm-only state (the `:DEF_FW2` arm takes the same path), and that the
   leak is what creates the 2× demand in arms (c)/(d).
5. **T-308 Q3 "no CP15 reads / no MPIDR"** — upheld for the chain, and now also shown for the stub
   body (0 CP15 accesses) — the CP15 work on the image is entirely the two wrappers' D-cache ops.
6. **T-191's "RTC power state" label for `0xC0`/`0xD0`** — consistent with the independent decode
   here; this report adds that the *init* zeroes them on its first call (including from the failure
   tail) and never touches the time bytes.
7. **T-302 B1's lettering** — I re-derived the arms by mechanism. My (a)–(e) mapping in §2.6 is my
   reading of the letters; the *mechanisms* (no auto-boot / fresh-vs-leaked heap) are what the
   evidence supports.

No prior statement is contradicted; the T-311/T-312 adjudications (bit-7 write-vs-read, the
`0x10004054` arm-dependent value) are used as given and re-pinned at `0x4000FB30/34/38`.

---

## 9. Self-check

1. **Bytes/operands/ranges:** 319 decision words pinned (300 UPD + 19 APP) and verified before any
   model executes; every immediate/field is decoded from the word by the script's own mask
   arithmetic (`imm32`, `lsr`/`lsl` fields, section-bit decode), and the `P0` gate fails closed if a
   byte moves. Ranges are end-exclusive; the F270 body is `[0x4000F270,0x4000FBE8)` ending at the
   single epilogue `pop` `0x4000FBE4` (`S1`).
2. **Branch targets:** every decision edge is recomputed from `imm24` (`S2`): `0x4000F778→0x400007C0`,
   `0x4000F660→0x4000F628`, `0x40012484→0x40012448`, `0x400124B4→0x400124C0`,
   `0x40069384→0x40069458`, `0x400693B8→0x400693D8`, plus the five boot-chain edges in `G1.0`.
3. **Source→destination/value flow:** the load address is the `moveq r1,#0x40000000` literal
   (`0x4000F278`), stored at `[sp,#0x1c]` and into the handoff block `[+8]`; the length is the file
   size; DMA `src = buffer & ~0x40000000`, `dst = 0`, `len = size-even` in ≤1 MiB chunks. Runtime
   pointer gaps are named: the heap's `free_top` depends on the strap `F`; `PA 0xB34` is not in the
   slices; the fd/handle range is taken from T-309 (1..22).
4. **One credible alternative interpretation** and why it fails: "PA 0 is the image" (G2.6/S5);
   "the failure tail reboots or halts" (S4); "the record checksum mismatch continues" (T-308
   correction 1, unchanged). Two draft mutants that did not bite were removed (§6).
5. **Label fit:** PASS for the chain/arithmetic claims; INCONCLUSIVE for the `0xB34` effect and the
   RTC `0xC0/0xD0` chip semantics; the `F`-dependent numbers are stated as a function of the one
   input that is not in the bytes.

---

## 10. Proposed H13 wording (for the lead; PROVISIONAL → CONFIRMED-static where stated)

> **H13, bounded static statement.** For the stock 2.00 APP slice (`main-app_0x8FE3D20-0x9E1C120.bin`,
> SHA-256 `80350bd2…f1d923`) supplied as a bare file at the default card path on a blank-strap unit,
> the first stage's generic loader `0x4000F270` applies **no content test at all** — no magic,
> version, length field, checksum, signature or entry field — and its acceptance is fully determined
> by: the name missing the seven token families, a successful `vfsOpen`, a nonzero size, a single
> full `vfsRead`, and heap space. That heap space is now derived, not assumed: the first stage's
> memBig pool starts at `0x4012BA00` with `F*0x2000000 − 0x12BE40` usable bytes (F = the 5-bit DRAM
> strap at `0x10015872`, in 32 MiB units for this stage), each allocation costs
> `align128(align64(n)+0x40)`, the burn loop reserves the load range in 210 chunks for `0xE38400`,
> and the total demand is `0x1B5ED80` (1.925× the file), so the APP fits for **every** `F ≥ 1` on a
> fresh heap and for `F ≥ 2` after the one leaked set left by a failed `:DEF_FW2` attempt. The
> handoff is the stock handoff: the same task, the same `0x4001219C`, the same imem stub, the same
> 15-chunk DMA to the DMA-bus address 0 (= the CPU's `0x40000000` window), the same D-clean/D-invalidate,
> the same `blx 0xB34(0x40000000, size)` into PA `0xB34`, and the same entry `0x40000200` in the same
> CPU/MMU/IRQ state as the normal `:DEF_FW2` boot — the descriptor word differs (fd vs
> `0x2000000`) but both of the boot task's tests on it are negative, and the only remaining state
> difference is the `[0x10004054]` bit-1 value.
> On a failure the loader returns into the shared block `0x40001094..C4` (no reboot, no retry, no
> halt, no flash write); that block's RTC init `0x40069374` runs with its once-guard clear and zeroes
> `RTC[0xD0]`/`RTC[0xC0]` (plus, on the invalid arm, `0,…,5,0x57,0x59`), but it never writes the time
> bytes `RTC[0x10..0x15]`, so **it cannot change the clock**.
>
> **What this does not establish (each with its missing input):** (i) that the APP *runs* when
> entered this way — the entry executes 0x40000000 below its link address and no held stage has ever
> taken this path; missing input: an on-device or emulated trace of the entry. (ii) the `0xB34`
> service's effect — the target (PA `0xB34`) is identified but its bytes are in no held slice;
> missing input: the low-page/boot-ROM dump or a runtime capture at `0xB34`. (iii) the RTC chip's
> semantics for `0xC0`/`0xD0`; missing input: the RTC datasheet or a register-level experiment
> (owner-gated). (iv) the DMA engine's address map — inferred from the boot's own consistency
> (`blx 0x40000200` must execute the image), not read from a register; missing input: the DMA/remap
> configuration. (v) any *recovery* claim: "passes `0x4000F270`" is not "recovers", and the
> post-failure state is a monitor with the RTC power-state registers zeroed and `[0x10004054]` bit 7
> set, whose usability as a recovery route is **UNKNOWN**.

---

## 11. Single best next step

**Resolve the `0xB34` effect with the smallest possible new input:** search the held set for a
`(start,len)` cache-maintenance routine at a *low* address that could be the target of the 0xB34
call — specifically, check whether the APP's own identity map or the UPD's early boot ever executes
PA 0 code that is *in the slices* (i.e. does the 1 MiB section at PA 0 ever alias the image's first
megabyte at some stage?), and cross-check T-292's captured PA-0 vector page against the first 1 MiB
of either slice. If that is negative, the only decisive input is the low page itself (a ROM dump or a
runtime capture at `0xB34`), which is an owner-gated data request, not a live experiment.

Second (independent, no new input): re-run the G1 model with `F` read from the *live* strap in a
future owner-approved session only to replace `F` in a report — no card, no boot.

---

## 12. Files

* `research/disassembly/T-315-h13-model-gaps.md` (this report).
* `scripts/disassembly/t315_h13_model_gaps.py`, SHA-256
  `3775a54984f3f2642e34e08c523a9706c3050b3abb8dc12f6e27b50c8c835436`;
  run output SHA-256 `ea0e13b9f2afad165e9b558285868e8c03d1c18abf857e93b2319ce24638dc0f`
  (60 checks, 0 failed, 15 mutants, two runs byte-identical, exit 0; exit 2 on a missing or
  hash-mismatched input).
