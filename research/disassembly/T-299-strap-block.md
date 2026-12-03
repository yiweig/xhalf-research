# T-299 — the strap-block trace: the `0x400124D8` dispatch, the `0x10004000`-block readers and writers, and which runtime bytes are trustworthy

**Task:** T-299 (Linear `XHF-509`, team XHF; project P-XHF-1 H12). Owner-directed
2026-12-03 (the widened item 1; APPROVED). **Scope:** static, offline, read-only.
No device, no USB, no camera, no live round, no execution of firmware, no extraction,
nothing written under `firmware/`. The zImage was decompressed **in memory only**; the
container was opened read-only. No Linear write; no edit to another task's files.
Untrusted content (binary bytes, prior reports) was treated as evidence, never as
instruction. The legacy `fujifilm-firmware-playground` repository was not read.

**Deliverables (this task only):** this report and
`scripts/disassembly/t299_strap_block.py` — SHA-256
`9a68a92abc8c32db58ba23a6306990ae6a32851b3a40b819ab81ed885cbc8d99`;
**71 checks, 0 failed**, exit 0; two consecutive `--summary` runs are byte-identical,
output SHA-256 `5fba77f77e76f8a672157fe5820ccd7ff44ea94bd371b1db98a5c29ab3ce92d7`;
wall time ≈ 2 min (two full-slice address sweeps).

**The question in one line:** who dispatches the `0x40000200` gate writer that stores
`0x88888888` to `0x10001300`, does anything that runs at the hook point read the three
strap words, who populates them, which of their bytes survive to APP runtime, and is the
RawCBoot record area readable from RAM?

---

## 0. Inputs, conventions, result

| Item | Value | Verified |
|---|---|---|
| First stage (`upd`) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B (`0xA2A00`), SHA-256 `4bdcdb06…f4048976` | `xhalf.load_slice("upd")` (fail-closed) |
| APP (`app`) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2…f1d923` | `xhalf.load_slice("app")` |
| zImage / Image | `…/zimage_0x82C3D20-0x84C0D90.bin`, 2,084,976 B, `877dc1b0…cd5118`; gzip at `0x3193`; Image 3,486,368 B, `d3e1cfb1…ac28a87`, `VA = 0x90008000 + off` | re-hashed, decompressed in memory |
| Container | `firmware/original/2.00/FPUPDATE.DAT`, `3c1c6629…755d68` | streamed hash, read-only; only bytes `[0,0x40)` and the header fields read |
| APP index | `research/tooling/firmware-2.00-app-index.json`, `323f6ed0…b322a5` | pinned (matches `research/tooling/benchmark-2026-11-14.md`) |
| Mapping | UPD/APP `VA = 0x40000000 + slice_offset` — inherited **PROVISIONAL** link mapping; kernel `VA = 0x90008000 + offset` (kallsyms `stext`) | inherited |
| Ranges | end-exclusive `[start, end)` everywhere; A32 (UPD/APP) and Thumb-2 (kernel) little-endian | — |

**Grades.** **PASS** = an instruction/byte fact reproducible from the pinned inputs (a
census PASS is a scoped census PASS, §7). **PROVISIONAL** = reasoned from those facts but
depending on an unmeasured runtime or hardware state. **UNKNOWN** = not establishable
from the held bytes.

### Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T299-1** | **The "dispatch word" at `0x400124D8` is not a table entry: it is pool word 5 of the small loader stub `0x400123DC…0x400124C4`.** The stub loads it with `ldr r3,[pc,#0x18]` (`0x400124B8`) and calls it with `blx r3` (`0x400124BC`), guarded by `cmp r4,#0x40000000` / `bne` (`0x400124B0/B4`). There is **no table walk and no index**. | **PASS** |
| **T299-2** | **The stub is executed only as a RAM copy.** `0x4001219C` DMA-copies `0x800` B from alias address `0x123DC` (= `0x400123C0 & ~0x40000000`, plus `0x1C`) into the `ctx+4` buffer and `blx r6` (`0x40012358`); the code at `0x400123DC` is never executed in place. | **PASS** |
| **T299-3** | **The chain is: boot function `0x4000F270` → static context `0x400A2CB8` → thread "boot" `0x4000F1B0` → `0x4001219C(pispBuf,pimemBuf,size,pbaseBuf,3)` → copied stub → DMA → `blx dest`.** The default destination is `0x40000000` (`moveq r1,#0x40000000` at `0x4000F278`). | **PASS** |
| **T299-4** | **The gate writer `0x40000200` runs iff the destination base is exactly `0x40000000`** — i.e. on the normal `:DEF_FW2`/`RawCBoot` APP handoff and on a monitor `boot <file> 0x40000000`. It writes `0x10001300 = 0x88888888` **only if** `[0x10401D18] & 0x40` is set **or** `[0x10001304] != 0`; otherwise it writes `4` to `0x100003A0` and spins forever. | **PASS** (mechanism/reachability); the two runtime auth words **UNKNOWN** |
| **T299-5** | **The APP carries a second, complete copy of the same stub** (`0x401ED070…0x401ED158`, pool `0x401ED15C…0x401ED174`) **and its own `0x40000200`**, which writes `0x10001300 = 0x12345678` (`movw #0x5678`/`movt #0x1234`) and branches to `0x40000338`. | **PASS** |
| **T299-6** | **Readers.** The APP reads `0x10004054` at 4 sites (two accessor bodies, one RMW read+write pair) with **26 direct `BL` callers** of the read accessor, consuming bits 0, 1, 2, 4, 7 and `[6:4]`. The APP has **zero loads** of `0x10001300` and **zero loads** of `[0x100040B4,0x100040C4)`. The Linux Image forms **none** of the three addresses by literal or `MOVW`/`MOVT`. | **PASS** (scoped census) |
| **T299-7** | **Writers.** **No held image writes `[0x100040B4,0x100040C4)`.** `0x10001300` has exactly **two** held writers: UPD `0x40000240` (`0x88888888`) and APP `0x40000228` (`0x12345678`). The strap bytes are populated by an **unheld actor**; an 11-byte NUL-terminated file name in that range argues for SRAM-backed boot-ROM config, not plain MMIO. | **PASS** (negatives); **PROVISIONAL** (block nature) |
| **T299-8** | **Trustworthy bytes.** The strap bytes are never rewritten by held code after boot, so a live read **is** the cold-boot value (modulo the unheld boot ROM). `0x10004054` is rewritten at boot by the UPD selector (`0x4006B1A4`, `0x70`/`0x82`); the APP's write twin is unreferenced in this build. | **PASS** |
| **T299-9** | **RawCBoot residency.** **No RAM-resident copy** of the `0x1000`-byte record area exists. `RawCBootGet` allocates `0x1000`, reads through the `[0x400A3A6C]` callback, copies the `0x2A0` record out and frees; the NAND registrant's `0x2A0` buffer is freed before the boot callback. At APP runtime the UPD's static/heap area lies inside the APP image and is overwritten. | **PASS** |

**One-line result:** the `0x400124D8` "table" is the literal pool of a tiny RAM-copied
loader stub; the gate writer is the stub's last act on **every** handoff to an image based
at `0x40000000`, gated by two runtime auth words and writing `0x88888888` to
`0x10001300` (the APP has its own copy that writes `0x12345678`); nothing that runs after
boot reads the strap bytes, nothing in the held set writes them, and no RAM copy of the
RawCBoot record area survives the handoff.

---

## 1. Q1 — the dispatch trace (`0x400124D8` → `0x40000200`)

### 1.1 The word is a literal-pool slot, not a table row

`0x400124D8` holds `0x40000200`. It is the **fifth of five pool words**
`[0x400124C8, 0x400124DC)` that follow the stub body `0x400123DC…0x400124C4`:

| Pool VA | Value | Consumer (`ldr`) | Used as |
|---|---|---|---|
| `0x400124C8` | `0x3F00D000` | `0x400123DC` (`E59F30E4`) | descriptor base |
| `0x400124CC` | `0x4007E840` | `0x400123F4` (`E59F30D0`) | source alias/cache helper |
| `0x400124D0` | `0x4007E8CC` | `0x40012400` (`E59F30C8`) | destination alias helper |
| `0x400124D4` | `0x10003000` | `0x40012424` (`E59F20A8`), `0x40012488` (`E59F3044`) | DMA engine block |
| `0x400124D8` | **`0x40000200`** | **`0x400124B8` (`E59F3018`)** | **gate writer entry** |

Raw consumer words: `0x400124B8 = E59F3018` (`ldr r3,[pc,#0x18]`),
`0x400124BC = E12FFF33` (`blx r3`), then `0x400124C0 = E12FFF34` (`blx r4` = jump to the
destination) and `0x400124C4 = EAFFFFFE` (`b .`). The six `LDR`-literals in
`0x400123DC…0x400124C4` all resolve into this pool (script `P1.c`); there is no other
reader of `0x400124C8…0x400124DC` anywhere in the UPD, and the word `0x40000200` occurs
**only** at slice offset `0x124D8` (`P1.z`). No `B`/`BL`/`BLX(imm)` in either slice
targets `0x40000200` (`P1.aa`), and the 8-word vector table at `0x40000000` does not
route to it either (`P1.ab`: `0x40000340, 0x40000244, 0x40000250, 0x4000026C,
0x40000278, 0x40000288, 0x400002F0`, and the 8th slot is a non-branch stub).

### 1.2 The stub body, instruction by instruction

`0x400123DC` (all words read from the slice):

```
400123dc  e59f30e4  ldr  r3,=0x3F00D000        ; {src, len, dest, tag0, tag1}
400123e0  e92d4070  push {r4,r5,r6,lr}
400123e4  e5935004  ldr  r5,[r3,#4]            ; len
400123e8  e5934008  ldr  r4,[r3,#8]            ; dest  <-- the guard operand
400123ec  e5930000  ldr  r0,[r3]               ; src
400123f0  e1a01005  mov  r1,r5
400123f4  e59f30d0  ldr  r3,=0x4007E840
400123f8  e12fff33  blx  r3                    ; alias/cache over src,len -> r0 = src&~0x40000000
400123fc  e1a01005  mov  r1,r5
40012400  e59f30c8  ldr  r3,=0x4007E8CC
40012404  e1a06000  mov  r6,r0
40012408  e1a00004  mov  r0,r4
4001240c  e12fff33  blx  r3                    ; alias/cache over dest,len -> r0 = dest&~0x40000000
40012410  e3a03201  mov  r3,#0x10000000
40012414  e5932064  ldr  r2,[r3,#0x64]
40012418  e1a01005  mov  r1,r5
4001241c  e3822040  orr  r2,r2,#0x40
40012420  e5832064  str  r2,[r3,#0x64]         ; set bit 6 of 0x10000064 (clock/engine enable)
40012424  e59f20a8  ldr  r2,=0x10003000
40012428  e3a0c001  mov  ip,#1
4001242c  e5d23008  ldrb r3,[r2,#8]
40012430  e20330fe  and  r3,r3,#0xfe
40012434  e5c23008  strb r3,[r2,#8]
40012438  e3a03000  mov  r3,#0
4001243c  e1c234b4  strh r3,[r2,#0x44]
40012440  e3a03601  mov  r3,#0x100000
40012444  ea00000d  b    0x40012480
   loop:
40012448  e1530001  cmp  r3,r1
4001244c  21a03001  movhs r3,r1
40012450  e243e001  sub  lr,r3,#1
40012454  e5826048  str  r6,[r2,#0x48]         ; DMA source (alias)
40012458  e582004c  str  r0,[r2,#0x4c]         ; DMA destination (alias)
4001245c  e582e050  str  lr,[r2,#0x50]         ; length-1
40012460  e5c2c000  strb ip,[r2]               ; kick
40012464  e5c2c040  strb ip,[r2,#0x40]         ; kick
40012468  e5d2e000  ldrb lr,[r2]
4001246c  e31e0001  tst  lr,#1
40012470  0afffffc  beq  0x40012468          ; poll
40012474  e0866003  add  r6,r6,r3
40012478  e0800003  add  r0,r0,r3
4001247c  e0631001  rsb  r1,r3,r1
40012480  e3510000  cmp  r1,#0
40012484  1affffef  bne  0x40012448
40012488  e59f3044  ldr  r3,=0x10003000
4001248c  e3a02001  mov  r2,#1
40012490  e5c32000  strb r2,[r3]
40012494  e1a00004  mov  r0,r4
40012498  e1a01005  mov  r1,r5
4001249c  e3003b34  movw r3,#0x0b34
400124a0  e12fff33  blx  r3                    ; absolute call to 0x00000B34 (identity UNKNOWN)
400124a4  e10f3000  mrs  r3,apsr
400124a8  e203307f  and  r3,r3,#0x7f
400124ac  e121f003  msr  cpsr_c,r3
400124b0  e3540101  cmp  r4,#0x40000000       ; <-- the gate condition
400124b4  1a000001  bne  0x400124c0
400124b8  e59f3018  ldr  r3,=0x40000200
400124bc  e12fff33  blx  r3                    ; <-- the gate writer
400124c0  e12fff34  blx  r4                    ; <-- enter the new image
400124c4  eafffffe  b    .
```

The condition is therefore **`dest == 0x40000000`**, and nothing else: no index, no
table, no class check.

### 1.3 How the stub is entered (the RAM copy)

The stub cannot run in place, because the DMA it performs writes the image over
`0x40000000` (including the stub itself). `0x4001219C` (the "pispBuf/pimemBuf/pbaseBuf/size"
stage-transfer function) copies it:

```
400122c4  e3a01b02  mov  r1,#0x800            ; the stub is 0x800 bytes?
400122c8  e1a00006  mov  r0,r6                ; r6 = a1 = ctx+4 (0x10000 buffer)
400122cc  e59f30e0  ldr  r3,=0x4007E8CC
400122d0  e12fff33  blx  r3                    ; alias/cache -> sb = r6 & ~0x40000000
400122d4  e59f40dc  ldr  r4,=0x400123DC
400122d8  e1a0b000  mov  sb,r0
400122dc  e59f30d8  ldr  r3,=0x4007E958
400122e0  e3c4003f  bic  r0,r4,#0x3f
400122e4  e12fff33  blx  r3                    ; -> 0x123C0 (bit 30 cleared)
400122e8  e204403f  and  r4,r4,#0x3f          ; 0x1C
400122ec  e0801004  add  r1,r0,r4              ; 0x123DC
400122f0  e3a02b02  mov  r2,#0x800
400122f4  e1a0000b  mov  r0,sb
400122f8  e59f30c0  ldr  r3,=0x40068ED0
400122fc  e12fff33  blx  r3                    ; DMA-copy 0x800 B to the ctx+4 buffer
...
40012328..40012354  write 0x3F00D000 = {a0, a2, a3, [0x400A2F20], [0x400A2F24]}
40012358  e12fff36  blx  r6                    ; execute the copy at ctx+4
```

`0x4007E958` ends `bic r0,r4,#0x40000000`, so the DMA source is `0x123DC` in the
`0x0…0x3FFFFFFF` alias space while the CPU executes the copy through the `0x4…` alias
(cache invalidate at `0x40012308` → `0x4008202C`). Whether that alias is physical memory
or a bus-side alias is **not** established here (it does not affect any claim in this
report).

### 1.4 Where in the boot flow

| Link | Evidence (raw word) |
|---|---|
| automatic boot chain `0x40000888` → `:DEF_FW2` tail call | `0x400009A0 = EA003A32`; pool `0x400009C0 = 0x4008F044`, string `":DEF_FW2"` (`P1.ac`) |
| boot function `0x4000F270` | called from the chain (`0x4000097C`/`0x400009A0`) and from the monitor `boot` handler (`0x40009D84`, default address `0x40000000` at `0x40009D98 = E3A04101`) |
| context fill | `0x4000FB2C = E59F6108` → pool `0x4000FC3C = 0x400A2CB8`; `0x4000FB74 = E5864000` (+0), `0x4000FB78 = E5865014` (+0x14 size), `0x4000FB7C = E5863018` (+0x18 entry) |
| entry default | `0x4000F278 = 03A01101` (`moveq r1,#0x40000000`), `0x4000F288 = E58D101C` (`str r1,[sp,#0x1c]`), `0x4000FB6C = E59D301C` (`ldr r3,[sp,#0x1c]`) |
| `ctx+4` buffer | `0x4000F668 = E3A00801` (`mov r0,#0x10000`), `0x4000F678 = E5810004` (`str r0,[r1,#4]`) — a 64 KB allocation |
| thread create | `0x4000FBAC = EB01CA30` → `0x40082474`; pool `0x4000FC68 = 0x4000F1B0` (entry), `0x4000FC6C = 0x400914F0` (`"boot"`) |
| thread body | `0x4000F234/238/240/244 = E5941004/E5942014/E5940010/E5943018` (ctx+4, +0x14, +0x10, +0x18); `0x4000F248 = EB000BD3` → `0x4001219C` |

So the gate writer is invoked **on every cold boot that hands off to an image based at
`0x40000000`**: the normal `:DEF_FW2`/`RawCBoot` APP boot (T-297 row 2), and any monitor
`boot <file> 0x40000000` with the default address. It is **not** invoked for a card-file
boot to a different base, for the monitor-created fallback (`[0x10001300] == 0`), or for
the `.brn` card-ISP path (which never reaches this stub).

### 1.5 The gate writer `0x40000200` (body words)

```
40000200  e3a00201  mov  r0,#0x10000000
40000204  e3802a01  orr  r2,r0,#0x1000        ; 0x10001000
40000208  e3a03541  mov  r3,#0x10400000
4000020c  e3833a01  orr  r3,r3,#0x1000        ; 0x10401000
40000210  e5d31d18  ldrb r1,[r3,#0xd18]       ; 0x10401D18
40000214  e3110040  tst  r1,#0x40
40000218  1a000005  bne  0x40000234
4000021c  e5d21304  ldrb r1,[r2,#0x304]       ; 0x10001304
40000220  e3510000  cmp  r1,#0
40000224  1a000002  bne  0x40000234
40000228  e3a01004  mov  r1,#4
4000022c  e5c013a0  strb r1,[r0,#0x3a0]       ; 0x100003A0 = 4
40000230  eafffffc  b    .                     ; <-- error hang
40000234  e3802a01  orr  r2,r0,#0x1000
40000238  e3081888  movw r1,#0x8888
4000023c  e3481888  movt r1,#0x8888
40000240  e5821300  str  r1,[r2,#0x300]       ; 0x10001300 = 0x88888888
40000244  e12fff1e  bx   lr
```

This is an **authenticated-handoff marker**, not a plain write: the magic is written only
when `([0x10401D18] & 0x40) != 0` or `[0x10001304] != 0`; otherwise the boot **hangs**
before `blx dest`. The two conditions read a peripheral-mirror byte (`0x10401D18`, the
second peripheral window T-298 names) and a neighbour word of the marker itself
(`0x10001304`). Their runtime values are **UNKNOWN** here.

### 1.6 The APP carries the same stub and its own gate

The APP is not a passive consumer of `0x10001300`; it contains an identical stub at
`0x401ED070…0x401ED158` with pool `0x401ED15C…0x401ED174`:

```
401ed144  e3540101  cmp  r4,#0x40000000
401ed148  1a000001  bne  0x401ed154
401ed14c  e59f301c  ldr  r3,[pc,#0x1c]        ; pool 0x401ED170 = 0x40000200
401ed150  e12fff33  blx  r3
401ed154  e12fff34  blx  r4
401ed158  eafffffe  b    .
pool:     3F00D000  4002A7BC  4002A890  10003000  00000B34  40000200
```

and its `0x40000200` is a *different* 12-instruction function:

```
40000200  e3a00201  mov  r0,#0x10000000
40000204  e3802a01  orr  r2,r0,#0x1000        ; 0x10001000
40000208  e3803c51  orr  r3,r0,#0x5100        ; 0x10005100
4000020c  e3a01030  mov  r1,#0x30
40000210  e5c31004  strb r1,[r3,#4]           ; 0x10005104 = 0x30
40000214  e3a0101f  mov  r1,#0x1f
40000218  e5c01020  strb r1,[r0,#0x20]        ; 0x10000020 = 0x1f
4000021c  e5c01021  strb r1,[r0,#0x21]        ; 0x10000021 = 0x1f
40000220  e3051678  movw r1,#0x5678
40000224  e3411234  movt r1,#0x1234
40000228  e5821300  str  r1,[r2,#0x300]       ; 0x10001300 = 0x12345678
4000022c  ea000041  b    0x40000338
```

`0x40000338` is live code (it `bl 0x4000081C`, which reads `0x10004054`), but the entry
`0x40000200` itself is reached **only** through the APP's stub (`0x401ED14C`) — there is
no `BL`/`B` and no literal reference to `0x40000200` anywhere else in the APP. So the APP
can also write `0x10001300`, with a **different** magic, and only on a handoff to an
image based at `0x40000000`.

### 1.7 Q1 negative evidence and blind spots

* The word `0x40000200` occurs once in the UPD (`0x124D8`) and once, 4-byte aligned, in
  the APP (`0x1ED170`, the APP stub's pool slot); the other six APP occurrences are
  unaligned data.
* No `B`/`BL`/`BLX(imm)` in either slice targets `0x40000200`; no vector slot does.
* Blind spots: computed dispatch (none is needed to explain the observed references),
  other instruction modes, other cores, and the unheld boot ROM. The claim is that
  **within the held set** the only entry is the stub's tail, not that no other actor
  exists.

---

## 2. Q2 — readers of `0x10001300`, `0x10004054` and `[0x100040B4,0x100040C4)`

### 2.1 Method and controls

Two independent resolvers (script §"Address resolvers"):

* **`a32_census`** — path-sensitive constant walk from the 27,683 APP index entries (and
  the UPD's 30,866 branch-target/prologue seeds), following direct branches, dropping
  constants at calls; 974,925 APP instructions visited.
* **`a32_sweep`** — path-insensitive back-scan over every single-data-transfer word
  (`LDR/STR/LDRH/STRH/LDRB/STRB/LDRSB/LDRSH`), resolving the base register from its
  nearest defining write through `ldr`-literal / `mov(w/t)` / `add`/`sub`/`orr`/`and`/
  `bic`/`eor` chains.

Positive control: on the UPD both resolvers find every hand-listed boot-path site
(`0x400009D0`, `0x4000129C`, `0x400009EC…0x40000A08`, `0x40000D20/D24`, `0x40000F14/F7C`,
`0x4006B198/B1AC/B1BC`) — check `P2.a`. The same matcher is therefore live for the APP.

### 2.2 APP — `0x10004054`: read routinely (PASS)

| Site | Width | Instruction | Consumption |
|---|---|---|---|
| `0x400007F8` | 16 | `ldrh r0,[r3,#0x54]` | read accessor #1 (`0x400007F4`), sole caller `0x4000081C` (early init: derives DRAM geometry from `0x3F000000` using bit 1) |
| `0x40057DD0` | 16 | `ldrh r0,[r3,#0x54]` | read accessor #2 (`0x40057DCC`), **26 direct `BL` callers** |
| `0x40057DE4` | 16 | `ldrh r2,[r3,#0x54]` | RMW read half (`0x40057DDC`, `uxth`/`and`/`bic`/`orr`/`strh`) |
| `0x40057DF4` | 16 | `strh r2,[r3,#0x54]` | RMW write half — **no `BL` and no literal reference in the APP** |

The 26 callers (all direct `BL` → `0x40057DCC`) and the bits they consume:

| Bits tested | Sites |
|---|---|
| bit 0 (`#1`) | `0x40050038`, `0x40077784`, `0x40077CE0`, `0x40077D0C`, `0x4008B2D0`, `0x4008B418`, `0x4008B838`, `0x4008B864`, `0x400C72D4`, `0x400C740C`, `0x400C7D94`, `0x400C7DC0`, `0x400C8008`, `0x400C8034`, `0x400C8154`, `0x400C8180`, `0x400C8628` |
| bit 1 (`#2`) | `0x40029E68`, `0x4002A184`, `0x40560C94` |
| bit 2 (`#4`) | `0x4004B950`, `0x4004EA34` |
| bit 7 (`#0x80`) | `0x40560C88` |
| `[6:4]` (`#0x70`) | `0x400507C0` |
| bit 9 (`#0x200`) | `0x4004F8CC` |
| passed through as an argument | `0x40077758` |

So the running APP reads `0x10004054` **routinely** (flash/boot code, e.g.
`0x40560C88` reads bit 7 and bit 1 to build a flag word). A payload read of the same
halfword is **no new access pattern**.

### 2.3 APP — `0x10001300`: no load anywhere (PASS)

The APP has **zero** resolved loads of `[0x10001300,0x10001304)`. Its only access is the
**store** at its own gate (`0x40000228` = `P2.c2`, §1.6). The kernel has no access at all
(§2.5). A read of `0x10001300` at the hook point would therefore be a **new** access
pattern for the running firmware (though a plain word load from an identity Device
section).

### 2.4 APP — `[0x100040B4,0x100040C4)`: no access at all (PASS)

Both resolvers return **nothing** in the strap range for the APP — no loads and no
stores. The only held readers of those bytes are in the UPD:
`0x400009EC` (B4), `0x400009F4` (B5), `0x40000A00` (B6), `0x40000A08` and `0x40000D20`
(B7), `0x40000D24` (B8), `0x40000F14` (B9, name loop) and `0x40000F7C` (C1, extension
loop) — all 8-bit `LDRB`.

### 2.5 Kernel Image (Thumb-2): no constant formation (PASS, scoped)

* No 4-byte-aligned word anywhere in the 3,486,368-byte Image equals `0x10001300`,
  `0x10001304`, `0x10004054`, or any address in `[0x100040B4,0x100040C4)` (`P2.h`).
* No `MOVW`/`MOVT` pair (2-byte-aligned scan of all 1.7 M offsets) forms any value in
  `[0x10000000,0x11000000)` (`P2.i`).
* The four base constants that *do* appear as 4-byte words
  (`0x10000000` ×11, `0x10001000` ×5, `0x10400000` ×1, `0x10004000` ×0) all lie at or
  above `__start_rodata = 0x9021C000`, inside tables of **bit masks** (e.g.
  `0x90229134`: `0x10000000, 0x02000000, 0x80000000, 0x00100000, …`; `P2.j`, `P2.k`).
  They are data, not addresses.
* Blind spots: a device-tree-driven `ioremap` (the DTB is not in this Image), a computed
  pointer, and any code outside the Image (the boot ROM). The negative is about
  **constant address formation in this Image**.

### 2.6 Read-risk classification (the F99/§41 L1 decode)

The runtime TTBR0 map (F99 / Linear `XHF-482`, complete in
`research/captures/l1-map-complete.json`, annotated in
`research/disassembly/T-285-l1-annotation.json`, decoded in runbook §41 item 1 and
`T-285-4`) has five identity sections at L1 indices `0x100..0x104` with entries
`0x10010417 … 0x10410417`: base `0x10000000…0x10400000`, TEX=000, C=0, B=1, **S=1 →
Shareable Device memory**, AP `0b001` (PL1 RW / PL0 RW per the T-285 DISC-2 correction),
XN=1, PXN=1 (the `0b11` v7 encoding). `0x10004000` and `0x10001300` both sit in the
`0x100` section.

Consequences for a payload read:

* The window is **Device** memory: ARMv7 Device memory is non-speculative, so a plain
  `LDR`/`LDRB` cannot trigger a speculatively-fetched access; and it is **readable at
  PL1 and PL0** (`AP=001`), so the payload's privilege mode is not a barrier.
* Device memory forbids `LDM`/`LDRD`; the read must use single-register loads only.
* The residual hazard is not the mapping but the **address**: the same 4 KB block is the
  live NAND/flash controller register file (held writers touch `+0x00…0x13, 0x16, 0x20,
  0x30…0x54, 0x60…0x6B, 0x70…0x73, 0x7A…0x7C, 0x80…0x83, 0x88…0x8F, 0xA8…0xAC, 0xD0…0xE3`).
  An off-by-one into a read-sensitive NAND register is the only conceivable side effect;
  exact offsets from the pinned table (§4) remove it.
* `0x10004054` is already read by the APP 26 times per boot path (§2.2) — **no new risk**.
* `0x10001300` and the strap bytes are *not* read by anything that runs at the hook
  point; their risk rests on the memory-type argument above plus the observation that
  the strap bytes hold a **string** (§3), not a status register.

---

## 3. Q3 — writers and population

### 3.1 The container header

`FPUPDATE.DAT` begins `"SUNP BURN FILE\0\0"` followed by seven 32-bit fields
(`0x10: 0x09E1D16A, 0x14: 0x000A2C00, 0x18: 0x000A3C00, 0x1C: 0x08FE3D20,
0x20: 0x082A3D20, 0x24: 0x09E1C120, 0x28: 0x09E1CA70`) — a burn-file offset table
(UPD end `0xA2C00`, APP `0x8FE3D20…0x9E1C120`). There is **no configuration block**, no
address in `[0x10004000,0x10004100)`, and the container is data (it cannot write MMIO).

### 3.2 The UPD and APP write maps

No store in either held image resolves into `[0x100040B4,0x100040C4)` (`P3.a`/`P3.b`),
and the byte-coverage of all held writes into `[0x10004000,0x10004100)` leaves
`[0xB4,0xC4)` **uncovered in both images** (`P3.c`/`P3.d`; UPD gaps include
`[0xae,0xd0)`; APP gaps include `[0xae,0xd0)` and `[0xd1,0xe0)`). The control site
`0x10004054` **is** written by the UPD (`0x4006B1BC`), so the matcher is live
(`P3.e`).

### 3.3 The filename argument

The path builder reads the name and extension as **NUL-terminated strings**
(`P3.j…P3.m`):

```
40000f0c  e59f3204  ldr  r3,=0x100040B9
40000f10  e59f0204  ldr  r0,=0x100040C1      ; name-loop bound (8 bytes)
40000f14  e5d31000  ldrb r1,[r3]
40000f1c  e3510000  cmp  r1,#0
40000f24  0a000009  beq  0x40000F50          ; empty -> default "D:\firmware.brn"
40000f44  1afffff2  bne  0x40000F14          ; copy until bound or NUL
...
40000f68  e59f01b8  ldr  r0,=0x100040C4      ; extension-loop bound (3 bytes)
40000f70  e59f31a4  ldr  r3,=0x100040C1
40000f94  e3a02062  mov  r2,#0x62            ; 'b'
40000f9c  e3a02072  mov  r2,#0x72            ; 'r'
40000fa4  e3a0206e  mov  r2,#0x6e            ; 'n'
```

So `0x100040B9..0x100040C0` is an 8-byte name field and `0x100040C1..0x100040C3` a 3-byte
extension field, both treated as text. A filename string in a register block is not a
register: **the block behaves like a boot-ROM- or fixture-populated config/SRAM area**
inside the STORAGE aperture. That reading is **PROVISIONAL** (no held writer, no boot-ROM
image), but the string semantics are PASS from the UPD code.

---

## 4. Q4 — which bytes are trustworthy at runtime

### 4.1 Writes into `[0x10004000,0x10004100)` (deduplicated sites)

The full site lists are printed by `--summary`; the byte coverage is:

| Writer | Bytes written (offsets from `0x10004000`) | Count |
|---|---|---|
| UPD | `0x00–0x13, 0x16, 0x20, 0x30–0x3F, 0x48, 0x4C, 0x50–0x54, 0x60–0x64, 0x68–0x6B, 0x70–0x73, 0x7A–0x7C, 0x80–0x83, 0x88–0x8F, 0xA8–0xAC, 0xD0` | 177 sites |
| APP | the same register set (its own NAND/flash driver) plus `0xD0`, `0xE0–0xE3` | 246 sites |
| Neither | `0x14–0x16, 0x17–0x20, 0x24–0x30, 0x40–0x48, 0x53–0x54, 0x56–0x60, 0x65–0x68, 0x69–0x6B, 0x6C–0x70, 0x74–0x7A, 0x7D–0x80, 0x84–0x88, 0x8A–0x8B, 0x90–0xA8, 0xAB–0xAC, **0xAE–0xD0** (includes all of 0xB4–0xC4), 0xD1–0xE0, 0xE4–0x100` | — |

**The strap block `0x100040B4..0x100040C3` is in the "neither" set.** No held image
rewrites it after boot, so a live read of those 16 bytes **is** the cold-boot value
(modulo the unheld boot ROM and any hardware strap logic).

### 4.2 `0x10001300`

| Writer | Site | Value | Reached when |
|---|---|---|---|
| UPD | `0x40000240` (`E5821300`, word store) | `0x88888888` | the loader stub's `dest == 0x40000000` **and** the auth condition holds |
| APP | `0x40000228` (`E5821300`, word store) | `0x12345678` | the APP's own stub (`0x401ED14C`) hands off to an image based at `0x40000000` |
| Kernel | — | — | never |

So a live read at the hook point discriminates the last handoff:
`0x88888888` → the UPD gate ran; `0x12345678` → the APP's own stub ran; anything else →
neither (or an unheld writer). This is a **better** decode than the plan's "≠ 0".

### 4.3 `0x10004054`

Rewritten at boot by the UPD selector `0x4006B1A4`: bits `[6:4]` (boot descriptor class)
at `0x4000FA2C` with mask `0x70` (`0x4000FA28 = E3A01070`) and bits `0x82` at
`0x4000FB3C` with mask `0x82` (`0x4000FB38 = E3A01082`). The APP's write twin
`0x40057DDC` exists but is **unreferenced** in this build, so the APP does not change it.
A live read therefore shows the UPD-written boot descriptor, with the caveat that the
*unheld* software could also write it.

---

## 5. Q5 — is the RawCBoot record area RAM-resident at APP runtime?

**No RAM-resident copy exists.** The record geometry is exactly
`0x40 (header) + 6 × 0x2A0 = 0x1000`, and every copy is a transient heap buffer:

`RawCBootGet` (`0x4001C78C`):

```
4001c78c  e3500005  cmp  r0,#5                ; six slots
4001c7ec  e3a00a01  mov  r0,#0x1000
4001c7f0  eb018bb9  bl   0x4007F6DC           ; malloc(0x1000)   (allocator class)
...
4001c824  e5963000  ldr  r3,[r6]              ; [0x400A3A6C] = read callback
4001c83c  e12fff33  blx  r3                    ; read the 0x1000-byte area
4001c848  ...       strncmp(buf,"RawCBoot",8), checksum over 0x1000
4001c8c8  e0000790  mul  r0,r0,r7              ; index * 0x2A0
4001c904  e3a02e2a  mov  r2,#0x2a0
4001c914  eb01ae26  bl   0x400881B4           ; memcpy(caller_buf, area+idx*0x2A0+0x40, 0x2A0)
4001c92c  eb018bbf  bl   0x4007F830           ; free(0x1000 buffer)  (free class)
```

The NAND registrant does the same with a `0x2A0` buffer:
`0x4001BD6C → 0x4007F6DC` (malloc), `0x4001BD84 → 0x4001C78C`, `0x4001BE30 → 0x4007F830`
(free) — before it invokes the boot callback at `0x4001BE44`.

At APP runtime nothing survives: the UPD's BSS/static context (`0x400A2CB8`) and its heap
lie inside the APP image (`0x400A2CB8 < 0xE38400`), which the loader overwrites; the
`0x1000` and `0x2A0` buffers are freed before the handoff. The `0x3F000000` region holds
a *header* shadow (the stub copies `0x4000` bytes from `ctx+4+0x800` there,
`0x4000F1F0..0x4000F204`), not the record area.

**Therefore a RawCBoot dump from an APP-runtime payload would require calling the APP's
NAND driver (device op 4/5 through `0x4001A874(1)`), a new risk class** — as the task
statement anticipated. No address can be named.

---

## 6. Small function index (this task)

| VA | Role | Evidence | Confidence |
|---|---|---|---|
| `0x400123DC` | loader stub (DMA src→dest, auth call, gate, jump), executed as a RAM copy | §1.2 raw words; only reference is the DMA source computation `0x400122D4`/`0x400122F8` | HIGH |
| `0x4001219C` | stage-transfer: copies the stub into `ctx+4`, writes descriptor `0x3F00D000`, `blx` the copy | §1.3; printf "pispBuf/pimemBuf/pbaseBuf/size" | HIGH |
| `0x4000F270` | boot/ISP entry: fills `0x400A2CB8`, creates thread "boot" | §1.4 | HIGH |
| `0x4000F1B0` | thread "boot": reads the context, calls `0x4001219C` | `0x4000F248` | HIGH |
| `0x40000200` (UPD) | authenticated-handoff marker: `0x10001300 = 0x88888888`, else hang | §1.5 | HIGH |
| `0x40000200` (APP) | APP handoff marker: `0x10001300 = 0x12345678`, `0x10005104 = 0x30`, `0x10000020/21 = 0x1F` | §1.6 | HIGH |
| `0x4001C78C` | `RawCBootGet`: read 0x1000, verify, copy 0x2A0, free | §5 | HIGH |
| `0x40057DCC` (APP) | read accessor `ldrh [0x10004054]` | `0x40057DCC` body; 26 BL callers | HIGH |
| `0x40057DDC` (APP) | 16-bit RMW of `0x10004054`; **unreferenced** | same shape as `0x4006B1A4`; no `BL`/literal | HIGH (shape); reachability 0 in this build |
| `0x4006B1A4` (UPD) | 16-bit RMW of `0x10004054` (boot descriptor), masks `0x70`/`0x82` | T-298 §6; `0x4006B1BC` strh | HIGH (T-298) |

---

## 7. Negative controls and blind spots

* **Word-mutation control**: flipping one bit in the `0x400124B0` guard word makes the
  guard check fail (`P1.h`), so the asserted words are actually compared.
* **Matcher control**: the same sweep finds the UPD's 13 known boot-path sites, including
  the `strh` at `0x4006B1BC` (`P2.a`, `P3.e`); a matcher that silently missed `LDRH`
  (a prefilter bug found and fixed during this task) would have reported zero APP sites —
  the positive control is what caught it.
* **Census semantics**: `a32_census` under-approximates (drops constants at calls,
  conditional fall-throughs kept, unmodelled writes dropped). `a32_sweep` over-approximates
  locally (nearest defining write within 48 instructions, no control-flow check) but skips
  indexed addressing and any base built across a branch.
* **Blind spots**: computed/indirect addressing, `LDM`/`LDRD`-based access, code not
  reached from the index or a direct branch (≈60% of the APP slice is outside the index
  and outside the CFG walk; the sweep covers its bytes textually), the SquashFS plaintext
  (not decompressed), the unheld boot ROM and hardware straps, DMA/bus masters, and other
  cores.
* **`0x4000F1F0` DMA destination**: the alias arithmetic (`& ~0x40000000`) shows two
  address aliases exist; whether the low alias is physical memory is not established — no
  claim in this report depends on it.
* **`blx 0xB34`** at `0x4001249C` is an absolute call to `0x00000B34`; the callee's
  identity is **UNKNOWN** from the held bytes (it is not a PC-relative call). It is
  reported only as part of the stub's sequence, not interpreted.

---

## 8. Reproduction

```sh
shasum -a 256 firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin \
              firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
              firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin \
              firmware/original/2.00/FPUPDATE.DAT
python3 -I scripts/disassembly/t299_strap_block.py             # 71 checks, 0 failed, rc 0
python3 -I scripts/disassembly/t299_strap_block.py --summary   # deterministic tables
```

The script asserts `4bdcdb06…`, `80350bd2…`, `877dc1b0…`, `d3e1cfb1…`, `3c1c6629…` and
`323f6ed0…` before analysis; a mismatch exits 2. No file is written; the slices are opened
`O_RDONLY` through `xhalf.Slice`, the container is streamed read-only, and the kernel Image
exists only in memory.

---

## 9. Handoff

* **Result/grade:** all five sub-questions answered — **PASS** on the dispatch mechanism,
  the reader census, the writer negatives and the trustworthy-byte map; **PROVISIONAL**
  only on the *nature* of the `0x100040B4..C4` bytes (boot-ROM config vs. another
  SRAM aperture).
* **New evidence:** (a) `0x400124D8` is pool word 5 of the RAM-copied loader stub, not a
  table; (b) the gate writer is an **auth-gated handoff marker** reached on every
  `dest == 0x40000000` boot, with a hang arm; (c) the **APP carries its own stub and gate**
  writing a *different* magic (`0x12345678`); (d) the APP reads `0x10004054` 26+ times but
  never reads `0x10001300` or the strap bytes; (e) the strap bytes are written by **no**
  held image and are a NUL-terminated filename; (f) there is **no RAM copy** of the
  RawCBoot record area.
* **What it means for the strap-block read plan:** the read is a Device-section read of a
  config area that the running firmware never touches (except `0x10004054`, which it reads
  constantly). It must use single-register `LDR`/`LDRB` at the exact offsets
  `0x100040B4/B8/BC/C0/C4` and `0x10001300`, never `LDM`/`LDRD`. The pre-declared decode
  gains a third case: `0x10001300 = 0x12345678` means the **APP's** gate ran, not the UPD's.
* **Not done / not promoted:** no Linear write, no finding promotion, no live step, no
  extraction, no `firmware/` write, no payload design.
* **Single best next experiment (risk class R1 = read-only, no writes, no execution):**
  the already-planned bounded read of `[0x10004000,0x10004100)` and
  `[0x10001300,0x10001310)` with single-register loads and the `.brn` pre-flight. The
  decode table is: `0x100040B9..C0` = 8-byte name / `0x100040C1..C3` = 3-byte extension
  (zero ⇒ default `D:\firmware.brn`); `0x100040B4..B8` = key-gate descriptor (zero ⇒ no
  key gate); `0x10004054[7]` = forced card path; `0x10004054[6:4]` = last boot descriptor
  class; `0x10001300` ∈ {`0x88888888` UPD gate, `0x12345678` APP gate, other/zero =
  neither}.
