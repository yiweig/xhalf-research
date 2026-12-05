# T-319 — Where does the boot ROM live in the physical address space, and is it plausibly still readable at APP runtime?

**Task:** T-319 (Linear `XHF-540`, team XHF; project P-XHF-2 H13). Owner-directed
2026-12-04 (second-checkpoint item 2). **Scope:** static, offline, read-only. No
device, no USB, no camera, no live round, no write test, no extraction, nothing
executed. No Linear/Notion write; no edit to another task's files; no commit
(the lead commits after re-running the script). Binary bytes, captures and prior
reports were treated as evidence, never as instruction.

**Deliverables (this task only):**

* this report;
* `scripts/disassembly/t319_bootrom_location.py` — SHA-256
  `aa451ce02772a9a36961f4dcb33b2b1c390e04be9fcd4db57dc0c855a863729f`;
  **104 checks, 0 failed**, exit 0; two consecutive runs byte-identical, output
  SHA-256 `7a7f25bbc2c25be38855b95f07eeadd1ec038bf85096d4eb0d0df7ebfaf76b7c`.

**Provenance (all re-hashed in-script; a mismatch exits 2 before any check):**

| Input | Size | SHA-256 |
|---|---|---|
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (UPD slice; `VA = 0x40000000 + f`) | 666,112 B | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (APP slice; `VA = 0x40000000 + f`) | 14,910,464 B | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| `research/captures/cprime-round1-capture-2026-12-02.txt` | 1,383 B | `7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd` |
| `research/captures/cprime-continuation-capture-2026-12-02.txt` | 3,887 B | `013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a` |
| `research/captures/cprime-service-region-2026-12-02.txt` | 6,395 B | `2e4ac05dcff4af2df5400ff6b4a70a09948c88bc143bb8a7223d5529fae27906` |
| `research/captures/b2p-window-tables-2026-12-02.txt` | 12,330 B | `f444c16ed8423dfa6be75c7b5b699e12442499a1e3609bf3f4284c7be2a45bdb` |
| `research/captures/t300-strap-block-2026-12-03.txt` | 1,899 B | `711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6` |
| `research/captures/l1-map-complete.json` | 22,657 B | `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` |

Tool: Python 3 (hash-pinned `scripts/analysis/xhalf.py` loader only; every
asserted instruction is decoded by the task script's own mask decoders — no
disassembler output is trusted as evidence). The `.bin` capture renderings are
gitignored; the committed `.txt` renderings are parsed instead and T-305 already
verified one equals its local `.bin`.

**The question in one line:** which physical address holds the boot ROM, and can
a C'-style read still see it?

---

## 0. The answer in one paragraph

**The held bytes support exactly one physical location for the boot ROM: PA
`0x00000000`, the low window `[0x00000000, 0x00010000)`.** It is the only place
where held code installs an executable mapping for a *low* VA outside its own
image, for a call it then makes (UPD `0x400007C0` writes `L1[0] = 0x0001D406`, a 1 MiB section at **base PA 0**,
immediately before `blx 0xB34`), the only place the low-VA service family
(`0x788/0xB24/0xB34/0x2700/0x2D18/0x31D8/0x4E34`) can resolve, and the only
physical address the live C'/m4i rounds ever read back with boot-family content.
That window **is demonstrably readable at APP runtime** — PA `[0x0000,0x0C60)` was
read live (the C' round plus two continuation captures) with no fault or hang — but the runtime content is only a
44-byte vector table followed by zeros: the boot-time handler/service bodies
(which the held call sites require at `0x0200..0x4E34`) are **not** visible
through it. So the low window is readable and the boot ROM's *code* is not in it
at runtime. **No other candidate survives the held evidence**: the ≥`0x80000000`
constant census finds no page-aligned literal base in the high-vector window
`0xFFF00000..` (0 hits), none in the `0x8003_0000` sentinel window (0 hits), and
exactly one page-aligned literal base anywhere above `0x80000000` — `0xB0002000`,
a byte-write device block at a site that is *not* in the function index. Both held
images set `VBAR = 0x40000000` and `SCTLR.V = 0` and configure `TTBCR = 0x21`
(`N=1, PD1=1`), so their own VAs ≥ `0x80000000` fault by construction. **No held
code writes an identified ROM-lockout or remap register** (scoped census below),
but the ROM itself could have written one before any held code ran, so a ROM-side
lockout cannot be excluded statically — only a held-code lockout can.

---

## 1. Claims and grades

| ID | Claim | Grade |
|---|---|---|
| **T319-1** | Inputs match their pinned sizes/SHA-256; the script fails closed (exit 2) before any content check. | **PASS** |
| **T319-2** | The UPD boot function `0x4000F270` calls the map helper `0x400007C0` at `0x4000F778`; the helper stores `L1[0] = 0x0001D406` — **section, base PA 0, 1 MiB, AP = PL1 RO, XN = 0, TEX=101 C=0 B=1** — at `0x400007CC`, then `TLBIMVA(0)` + `BPIALL`. | **PASS (bits) / PROVISIONAL (runtime)** |
| **T319-3** | Under that section, **VA `0xB34` resolves to PA `0xB34`** (12-bit arithmetic recomputed, mutants below). The UPD stub's `movw r3,#0xB34` / `blx r3` (`0x4001249C/0x400124A0`) and the APP backdoor's `blx 0xB34` (`0x4000063C`) both run before the image is entered, so PA `0xB34` held executable code at boot. | **PASS (bits) / PROVISIONAL (execution)** |
| **T319-4** | The APP reset builder `0x400010A0` writes the **sibling 64 KiB large-page table at `0x3F006000`** (16 × `0x00005615`, base PA 0) and `L1[0] = 0x3F006001`; its other table (`0x3F006400`, 16 × `0x3F005415`) maps `0x3F000000`. | **PASS (bits)** |
| **T319-5** | The dormant PA-0 table is **intact at APP runtime**: the committed live dump has `0x3F006000..0x3F00603C = 16 × 0x00005615`, `0x3F006040..0x3F0063FC = 0`, `0x3F006400..0x3F00643C = 16 × 0x3F005415`, `0x3F006440..0x3F0067FC = 0`. | **PASS (live, committed capture)** |
| **T319-6** | **PA `[0,0xC60)` is readable at APP runtime.** The C' round-1 status block is self-consistent (`len=0x160`, `n=0x58`, magic `READ`, `CPSR=0x6000001F`, `L1 post=0`, checksum `0xFE7C267B`); the data is an 11-word boot-family vector table then zeros; the continuation reads (`[0x160,0x580)`, `[0x580,0xC60)`) are all zero; PA `0xB34` reads 0. | **PASS (live, committed captures)** |
| **T319-7** | The runtime vector table is **not a copy of any held content** (44-byte search absent in both slices) and its targets (`0x200/0x340/0x350/0x370/0x380/0x390/0x394`) lie inside the same low window that reads zero beyond `0x2C`. | **PASS (absence, scoped)** |
| **T319-8** | The low-VA service family forces the low window to hold **at least `0x4E38` bytes of code** (highest entry `0x4E34`, called at `0x400008F0` with `r3 = 0x3F000000`; entries at `0x788/0xB24/0xB34/0x2700/0x2D18/0x31D8`). All seven fit inside the 64 KiB the reset path maps. | **PASS (call sites); PROVISIONAL (extent)** |
| **T319-9** | **No held reference places any code at a high PA.** No page-aligned literal-derived base at or above `0xFFF00000`; none in `0x80000000..0x8003FFFF`; none below `0x10000` in the boot windows. `0x80030000` is a returned sentinel (getter `0x4000F8A0`), `0xFFFF0000` a code-formed data value. | **PASS (scoped census + controls)** |
| **T319-10** | The only page-aligned literal base ≥ `0x80000000` in either slice is **`0xB0002000`** (literal at APP `0x4030CA3C`, loaded by `0x4030C5C0`, byte-written at `0x4030C5C8..`). The containing region is **not** in the function index, so its code-ness is UNPROVEN. | **DETECTED / PROVISIONAL** |
| **T319-11** | **No held high-vector configuration:** both images write `VBAR = 0x40000000` (`movw/movt r3,#0x40000000; mcr p15,0,r3,c12,c0,0`), both load `SCTLR = 0x20C5187D` (V bit clear), and no VBAR/MVBAR write anywhere resolves to `0xFFFF0000`. | **PASS (bits)** |
| **T319-12** | **Boot MMU state:** `TTBR0 = 0x3F00404A`, `TTBCR = r0|0x20` with `r0 = 1` ⇒ `0x21` (`N=1`, `PD1=1`), `DACR = 1`. With `PD1 = 1` the boot configuration faults every VA ≥ `0x80000000`. | **PASS (bits)** |
| **T319-13** | **Runtime map:** 1030 entries, **none below L1[0x10], none at L1[0]**, none at or above `0x800`; the 1024 entries `0x400..0x7FF` are identity sections (`VA == PA`) with `TEX=101 C=0 B=1` (**Normal WB-WA**), `AP = PL1 RW`, `S=1`, `XN=0`; `L1[0x3F0] → 0x3F006400`; `L1[0x100..0x104]` are the five Device MMIO sections. | **PASS (live, committed capture)** |
| **T319-14** | **No held-code ROM lockout/remap.** In the boot windows the resolved system-aperture stores carry no address-shaped *base*; the only page-aligned address-shaped MMIO writes in either slice are the `0x100002F4 ← 0x40000000` "published base" handshake (APP ×5, UPD ×1), `0x10005990/4 ← 0x80000000`, `0x1023C040/44 ← 0x40000000/0x40200000` and `0x10205118 ← 0x3F008000` (window-base-shaped values; register roles UNKNOWN); no write to the chip-revision register `0x10000100`; the `0x10004000`-block writes reached from the boot path are small fields (`0x10004063 <- 1` at APP `0x400008DC`, a halfword at `0x10004020` at APP `0x40003A90`, and the 16-bit `0x10004054` boot-slot RMW whose callee is `0x4006B1A4`, called from `0x4000FA2C`/`0x4000FB3C`) -- none is address-shaped. | **PASS (scoped); a ROM-written lockout is UNKNOWN** |
| **T319-15** | **Strap block:** UPD `0x40000F0C/0x40000F10` load `0x100040B9` / `0x100040C1`; the block is an 8-byte name + 3-byte extension (`0x100040C4` bound). No held writer exists; the live content is blank (`0x100040B4..B8 = 0`, name/ext words `0`; `0x10004054 = 0x0100`; `0x10001300 = 0x12345678`). It behaves like a boot-ROM/fixture-populated config window **inside the STORAGE aperture** — evidence that the boot master has ordinary peripheral-bus access, not that the ROM is there. | **PASS (reads/negatives); PROVISIONAL (block nature)** |

**Verdict: PASS** — a ranked candidate list with evidence and risk classes
(§5), plus a scoped negative for the high-address windows (§7). The stop
condition is met; no general disassembly campaign was started and nothing live
is designed.

---

## 2. The collected hints, with exact words

All ranges end-exclusive. `VA = 0x40000000 + f` is the inherited **link**
mapping (PROVISIONAL, not a physical map); `PA` is only used where a descriptor
or the arithmetic encodes it.

### 2.1 The first stage maps PA 0 as executable memory, then calls into it

```
4000F778  EBFFC410  bl     0x400007C0        ; called from the boot function 0x4000F270
400007C0  F57FF05F  dmb    sy
400007C4  E59F2020  ldr    r2,=0x0001D406    ; pool 0x400007EC
400007C8  E59F3020  ldr    r3,=0x3F004000    ; pool 0x400007F0 (TTBR0 L1 base)
400007CC  E5832000  str    r2,[r3]           ; L1[0] = 0x0001D406
400007D0  F57FF04F  dsb    sy
400007D4  E3A03000  mov    r3,#0
400007D8  EE083F37  mcr    p15,0,r3,c8,c7,1  ; TLBIMVA(0)
400007DC  EE073FD5  mcr    p15,0,r3,c7,c5,6  ; BPIALL
400007E0  F57FF04F  dsb    sy
400007E4  F57FF06F  isb    sy
400007E8  E12FFF1E  bx     lr
400007EC  0001D406                    ; descriptor
400007F0  3F004000                    ; L1 base
```

Descriptor decode (own bit decoder): `bits[1:0] = 10` → **section**;
`base[31:20] = 0` → **PA 0**; size **1 MiB**; `bit4 (XN) = 0` (executable);
`bits[11:10] = 01`, `bit15 = 1` → `AP[2:0] = 101` → **PL1 read-only / PL0 no
access**; `TEX = 101`, `C = 0`, `B = 1` → Normal, write-back write-allocate
(with `TRE = 0` the type is resolved through `PRRR`/`NMRR`). **VA `0xB34` under
this section is PA `0xB34`** (`0xB34 & (0x100000−1)`, recomputed by the script).

The UPD stub then crosses into the low window before it enters the loaded image:

```
40012494  E1A00004  mov    r0,r4              ; r0 = staging/pbase
40012498  E1A01005  mov    r1,r5              ; r1 = size
4001249C  E3003B34  movw   r3,#0xB34          ; <-- low-VA service
400124A0  E12FFF33  blx    r3
400124A4  E10F3000  mrs    r3,apsr
400124A8  E203307F  and    r3,r3,#0x7f
400124AC  E121F003  msr    cpsr_c,r3          ; IRQ re-enabled
400124B0  E3540101  cmp    r4,#0x40000000
400124B4  1A000001  bne    0x400124C0
400124B8  E59F3018  ldr    r3,[pc,#0x18]      ; slot 0x400124D8
400124BC  E12FFF33  blx    r3                 ; 0x40000200 (image stub)
400124C0  E12FFF34  blx    r4                 ; image entry
400124D8  40000200                    ; the +0x200 entry convention
```

The APP's own backdoor repeats the call (`0x4000063C  E12FFF33 blx r3` with the
`0xB34` literal at pool `0x400007D4`), after copying `0x674` bytes to
`0x3F000000`. T-292 and T-315/T-317 establish that the gate output was measured
on four boots (F100) and the call is on the straight-line accept path, so **PA
`0xB34` held executable code at boot and the boot continued**.

### 2.2 The reset path's own PA-0 table at `0x3F006000`

```
400010A0  E3A03000  mov    r3,#0
400010A4  E3051615  movw   r1,#0x5615        ; <-- the PA-0 large page
400010A8  E283243F  add    r2,r3,#0x3f000000
400010B0  E2822A06  add    r2,r2,#0x6000
400010B8  E5821000  str    r1,[r2]           ; L2[0..15] = 0x5615
400010D8  E59F3054  ldr    r3,=0x3F004000    ; slot 0x40001134
400010DC  E59F2054  ldr    r2,=0x3F006001    ; slot 0x40001138
400010E0  E59F1054  ldr    r1,=0x3F005415    ; slot 0x4000113C
400010E4  E5832000  str    r2,[r3]           ; L1[0] = 0x3F006001
400010FC  E5821000  str    r1,[r2]           ; L2(0x3F006400) = 0x3F005415
4000111C  E59F2024  ldr    r2,=0x3F006401    ; slot 0x40001148
40001120  E59F300C  ldr    r3,=0x3F004000    ; slot 0x40001134
40001124  E5832FC0  str    r2,[r3,#0xfc0]    ; L1[0x3F0] = 0x3F006401
```

`0x5615` decode: `bits[1:0] = 01` → **64 KiB large page**, `base[31:16] = 0` →
**PA 0**, `XN = 0`, `AP = 101` (PL1 RO), `TEX = 101`, `C = 0`, `B = 1`. The 16
identical entries are the short-descriptor slot replication of one 64 KiB page.
`0x3F005415` is the same encoding with base `0x3F000000` (PL1 RW).

> **Wording note (mechanical, no claim change).** Failure F69's ledger entry
> renders this fill as `0x3F005615` and consequently the `0xB34` target as
> `PA 0x3F000B34`. The bytes are `0x5615` (`0x400010A4 = E3051615`), and Failure
> F72 (XHF-445) already refuted the alias reading ("VA `0xB34` maps to PA
> `0xB34`"). This report re-derives the same word mechanically; the prompt's
> rendering (`0x00005615` → PA 0) is the correct one.

### 2.3 The live dormant table and the runtime mapping

The committed T-287 rendering (`b2p-window-tables-2026-12-02.txt`) is the live
dump of `0x3F006000..0x3F0067FF`:

```
0x3F006000..0x3F00603C = 16 × 00005615      (the PA-0 L2, intact)
0x3F006040..0x3F0063FC = 0                  (the builder's zero-fill)
0x3F006400..0x3F00643C = 16 × 3F005415      (the 0x3F000000 L2)
0x3F006440..0x3F0067FC = 0
```

The live L1 map (`l1-map-complete.json`) has **no `L1[0]`** and nothing below
`L1[0x10]`; `L1[0x3F0] = 0x3F006401`. So at APP runtime the reset path's PA-0
table is *resident but dormant*, re-armable by one `L1[0]` store — which is
exactly how the C' payload reads it.

The live map's DRAM window is 1024 contiguous identity sections
(`0x40015406`-style) `VA == PA 0x40000000..0x80000000`, i.e. **PA ≥ 0x80000000
is outside the mapped DRAM**; the five MMIO sections are
`0x10010417/0x10110417/0x10210417/0x10310417/0x10410417`.

### 2.4 What the runtime low window actually contains

C' round 1 (committed `cprime-round1-capture-2026-12-02.txt`), data block at
`0x40E4EB40`, PA `[0,0x2C)`:

```
PA 0x00 EA00007E -> 0x200    PA 0x04 EA0000CD -> 0x340   PA 0x08 EA0000D0 -> 0x350
PA 0x0C EA0000D7 -> 0x370    PA 0x10 EA0000DA -> 0x380   PA 0x14 EA0000DD -> 0x390
PA 0x18 EA0000DD -> 0x394    PA 0x1C E24EE004 (sub lr,lr,#4)
PA 0x20 E88D4009 (stm)       PA 0x24 E3A00007 (mov r0,#7)
PA 0x28 EA0000E1 -> 0x3B4
PA [0x2C,0x160) = 0
```

continued by the two continuation captures: `[0x160,0x580)` and `[0x580,0xC60)`,
**all zero**. PA `0xB34` reads `0x00000000`. The 44-byte table is absent from
both held slices (byte search), so it is not a copy of held content.

**Interpretation (PROVISIONAL, not a claim of this task):** the runtime low
window is a *boot-family vector table plus zeros*. A mask ROM at PA 0 would
still show its handler bodies (`0x200..0x4E34`, which the held call sites
require at boot); they are absent at runtime. Either the boot-time code was RAM
that was cleared, or the window's target changed after boot (H-a vs H-b, still
open — T-292/T-296). Either way, **a C'-style read of PA 0 at APP runtime cannot
recover the ROM beyond the vector table**.

### 2.5 The low-VA service family (extent evidence)

| Service | Formed at | Pool | Value |
|---|---|---|---|
| `0x788` | APP `0x40000758` | `0x400007E8` | `0x00000788` |
| `0xB24` | APP `0x400006F0` | `0x400007BC` | `0x00000B24` |
| `0xB34` | APP `0x40000634` | `0x400007D4` | `0x00000B34` |
| `0x2700` | APP `0x4000071C` | `0x400007C4` | `0x00002700` |
| `0x2D18` | APP `0x40000728` | `0x400007E0` | `0x00002D18` |
| `0x31D8` | APP `0x40000788` | `0x400007F0` | `0x000031D8` |
| `0x4E34` | APP `0x400008F0` | `0x4000090C` | `0x00004E34` |

The `0x4E34` call shape (`0x400008E8..0x40000900`): `ldr r3,=0x40000AD0`,
`ldr ip,=0x4E34`, `ldr r3,[r3]`, `add r0,r0,r3`, `mov r3,#0x3F000000`,
`blx ip`. The highest entry is `0x4E34`, so the low window must hold **at least
`0x4E38` bytes of code** on any boot that takes this path, and all seven
entries fit inside the 64 KiB the reset builder maps.

### 2.6 The strap block's population and what it implies

```
UPD 0x40000F0C  E59F3204  ldr r3,=0x100040B9   ; pool 0x40001118
UPD 0x40000F10  E59F0204  ldr r0,=0x100040C1   ; pool 0x4000111C (name bound)
UPD 0x40001128  100040C4                       ; extension bound
```

8-byte name (`0x100040B9..0x100040C0`) + 3-byte extension (`0x100040C1..0x100040C3`).
No held image writes `[0x100040B4,0x100040C4)` (re-derived: zero resolved
*stores* in either slice; the UPD's reads of that range are the loader's name
comparison). Live values on this unit (T-300 capture): the
key-gate words `0x100040B4/0x100040B8 = 0`, the name/extension words all NUL,
`0x10004054 = 0x0100`, `0x10001300 = 0x12345678`.

**Implication:** the block lives inside the STORAGE aperture (`0x10004000`) and
holds a *string*, which argues for a small SRAM/config window rather than a
plain register file (T-299, PROVISIONAL). The boot master therefore has
ordinary peripheral-bus reach — it can write `0x10004000`, the SRAM at
`0x3F000000` and, at boot, the low page — but the block does **not** contain a
base or length that would locate the ROM.

Two further ROM-touched structures found during the census (context, not
load-bearing):

* **`0x100002F0/0x100002F4`, a boot handshake slot.** Both images contain the
  same pair: a spin loop `ldr r1,[r0,#0x2f0] / cmp r1,#0 / wfeeq / beq / bx r1`
  (UPD `0x400003D4..E8`, APP `0x40000F60..74`, on the `MPIDR&3 != 0` branch),
  and a "publish my base" helper storing `0x40000000` to `0x100002F4` followed by
  `dsb; sev` (UPD `0x400003F0..400`, APP `0x40001824..38`, plus four more APP
  sites). The only *resolved* held writer of the hook slot itself is a **byte-wise**
  setter at APP `0x401EFDD8` (`strb r1,[r0,#0x2f0]`, `strb r2,[r0,#0x2f1]`); nothing
  held writes the upper two bytes. A read of the slot returns a **pointer
  value**, not the ROM; whether it is populated on a normal (CPU0-only) boot is
  not established.
* **The only page-aligned literal base ≥ `0x80000000`: `0xB0002000`** (literal at
  APP `0x4030CA3C`, loaded by `0x4030C5C0`; byte writes at `0x4030C5C8..`). The
  containing region is not in the function index, so code-ness is UNPROVEN; the
  writes are byte-wide, i.e. device-like, not ROM-like.

---

## 3. ROM-lockout / remap evidence (and its scoped absence)

**Enumerated held boot-path system-aperture writes.** Within the boot windows
(UPD `[0x40000000,0x40001500)` + `[0x4000F200,0x40012600)`; APP
`[0x40000000,0x40004100)` + `[0x40E37C00,0x40E38200)`) the resolved-base census
finds **206 APP + 21 UPD** MMIO store sites. Their constant values are field
values, fill patterns (`0xE0E0E0E0`, `0x01010101`, `0xEFFFCFFF`,
`0x0000E0E0`), zero/one, and small counts. The only **page-aligned,
address-shaped** values written anywhere into the system aperture are:

| Site | Register | Value | Reading |
|---|---|---|---|
| APP `0x40001830`, `0x40007DC4`, `0x400080C4`, `0x400083F8`, `0x400084A4`; UPD `0x400003F8` | `0x100002F4` | `0x40000000` | "published base" handshake (`dsb; sev`) |
| APP `0x40025ED4/0x40025EE8` | `0x10005990/4` | `0x80000000` | one-line field setters in the `0x10005000` block |
| APP `0x4006B6DC/0x4006B6E4` | `0x1023C040/44` | `0x40000000` / `0x40200000` | another engine's window base/window end |
| APP `0x4006BA94` | `0x10205118` | `0x3F008000` | a base inside the `0x3F000000` SRAM window (register role UNKNOWN) |

No write targets the chip-revision register `0x10000100` (read-only in every
held path). The only `0x10004000`-block write in the boot path is the 16-bit
boot-slot RMW:

```
4006B1A4  E59F3018  ldr  r3,=0x10004000
4006B1AC  E1D325B4  ldrh r2,[r3,#0x54]
4006B1BC  E1C325B4  strh r2,[r3,#0x54]
```

with masks `0x70` at `0x4000FA28` (`E3A01070`) and `0x82` at `0x4000FB38`
(`E3A01082`) — a 3-bit boot-device index plus two flag bits (T-298), not a
low-window remap.

**Verdict.** No held code writes an identified ROM-lockout, remap or bus-alias
control. This is a **scoped negative**: it cannot see (i) computed/indirect MMIO
bases, (ii) DMA bus masters, (iii) other cores, (iv) the Linux Image (covered
separately by T-298: no low-window remap, no VBAR write), and — decisively —
(v) **the unheld ROM itself**, which runs first and could disable or hide its own
window before any held code observes it. A ROM-side lockout therefore remains
UNKNOWN; only a *held-code* lockout is excluded.

---

## 4. Ranked candidate physical addresses

Ranked by strength of held evidence. "C'-read risk class" follows the T-289/T-290
mechanics (map one section at the PA inside one payload invocation, read, restore)
and names the dominant failure mode observed or expected.

### C1 — **PA `0x00000000`**, window `[0x00000000, 0x00010000)` (extent demonstrated ≥ `0x4E38`)

* **Evidence.** (a) The UPD boot path installs `L1[0] = 0x0001D406` — section,
  **base PA 0**, PL1 RO, XN = 0 — at `0x400007CC` immediately before `blx 0xB34`,
  and the boot continues (F100-measured gate). (b) The APP reset builder writes
  the sibling 64 KiB large-page table at `0x3F006000` (16 × `0x5615`, base PA 0)
  and `L1[0] = 0x3F006001`. (c) The low-VA service family forces ≥ `0x4E38` bytes
  of code in this window. (d) The dormant table is intact live, and PA
  `[0,0xC60)` was read live: a boot-family vector table then zeros.
* **Grade.** CONFIRMED that PA 0 held executable code at boot and is readable at
  APP runtime; **PROVISIONAL** that the *boot ROM* is what is there (H-a vs H-b
  open; the runtime content is only the vector window).
* **C'-read risk class: Normal-memory evidence, live-proven readable (lowest).**
  The exact read has already succeeded without fault or hang
  (`[0,0xC60)`), under the `0x5615` Normal WB-WA large page. The unmeasured tail
  `[0xC60,0x10000)` uses the same descriptor and device; `[0x10000,0x100000)`
  would need a *section* descriptor (the L2 stops at 64 KiB) and is unmeasured.
* **What a probe would / would not decide.** A read of the tail would decide
  whether the window is "vectors only" or "vectors + zeroed remainder" — i.e.
  whether *any* boot code survives. It would **not** locate a ROM that has been
  remapped away, and it cannot reach the boot-time state (T-296).

### C2 — **PA `0x00000000` read as an alias/remap of a boot SRAM** (an alternative to C1, not a second address)

* **Evidence.** The runtime PA 0 content is not the boot-time code; a mask ROM
  would not read zeros; no held writer of any remap register exists. The
  `0x3F000000` window is proven SRAM-like (stack, page tables, staging), so a
  reset-strap alias `PA 0 → 0x3F000000` (or another internal SRAM) is conceivable.
* **Grade.** **UNKNOWN.** Its best falsifier would be a read of a PA-0 offset that
  differs between the two windows; the staging block and the page-table page make
  such offsets available in principle.
* **Risk class.** Same as C1 for a PA-0 read (safe); a `0x3F000000` read is also
  Normal-memory (SRAM) but shows the live stack/page-table/staging window, not
  ROM, so it decides nothing about the ROM's location by itself.
* **Would / would not decide.** Comparing the two views would test the alias
  hypothesis. It would not reveal a remapped ROM.

### C3 — **PA `0xFFF00000..0xFFFF0000`** (the top 1 MiB, containing the architectural high-vector page)

* **Evidence.** None in the held set: no page-aligned literal base ≥ `0xFFF00000`
  (0 hits); `0xFFFF0000` appears only as a code-formed **data** value (UPD
  `0x40031F1C` passed as an argument; four APP sites stored/compared); both
  images set `VBAR = 0x40000000` and `SCTLR.V = 0`; no VBAR/MVBAR write resolves
  to `0xFFFF0000`; the live L1 map has nothing ≥ `0x800` and `PD1 = 1`.
* **Grade.** **UNKNOWN** — the candidate exists only because ARMv7 defines the
  high-vector page, not because any held byte points there.
* **C'-read risk class: unpopulated / unknown (highest).** No mapping, no
  descriptor, no evidence of decode. A section read at `0xFFF00000` would, if
  nothing decodes, either raise an external abort that vectors into the APP's
  Data Abort handler (uncontrolled from a payload that masks only IRQ/FIQ) or
  hang the bus if the slave never responds. Both are unacceptable in a C'
  payload without a pre-designed abort path.
* **Would / would not decide.** A successful read would show *some* content and
  immediately locate a candidate ROM; a fault/hang would say only that the
  address is not populated *at that moment* — it would not exclude a lockout.

### C4 — **PA `0x80000000..0x8003FFFF`** (the `0x8003_0000` sentinel family)

* **Evidence.** `0x80030000` is returned by a two-instruction getter
  (`0x4000F8A0: ldr r0,=0x80030000; pop {r3,pc}`) and appears in alternating code-pointer/value pools
  (e.g. `0x400D44D4` = `0x80030000` next to `0x40E6A254`), but **no memory operand uses it
  as a base**; no page-aligned literal base lies in the window (0 hits).
* **Grade.** **UNKNOWN** as a ROM location; the constant is a sentinel/magic.
* **Risk class.** unpopulated / unknown (highest) — no held evidence of decode.
* **Would / would not decide.** A read would test one page; it would not
  establish a ROM.

### C5 — **PA `0xB0000000..0xB000FFFF`** (`0xB0002000`)

* **Evidence.** The only page-aligned literal base ≥ `0x80000000` in either slice
  (`0xB0002000`, pool `0x4030CA3C`, loaded at `0x4030C5C0`; byte writes at
  `0x4030C5C8`). The region is **not** in the function index, so code-ness is
  UNPROVEN; byte-wide accesses look like a device register block.
* **Grade.** DETECTED / PROVISIONAL (an address constant exists; no evidence it
  is a ROM).
* **Risk class: MMIO-plausible** — byte writes suggest registers with read side
  effects; a section read could touch clear-on-read status.
* **Would / would not decide.** A read would tell whether the block is memory or
  registers; it would not make it a ROM candidate without code evidence.

### Explicit exclusions

* **DRAM `0x40000000..0x80000000`** — the live identity map (1024 sections, live
  capture); proven RAM, and the ROM is *not* in the image.
* **`0x3F000000..0x3F010000`** — boot SRAM (stack top `0x3F010000`, TTBR0 table
  `0x3F004000`, staging block `0x3F000000`); held code writes it, so it is RAM.
* **`0x10000000..0x104FFFFF`** — MMIO; the strap block lives here and is
  ROM-*populated*, but it is not a ROM.

---

## 5. F107 read-mutants (each makes its check fail)

Every load-bearing read in the script is re-run against a mutant that changes
**what is read**; the mutant run is silent (it does not append checks) and the
target check must return FAIL. 20 mutants, all biting:

| Mutant | The read that is changed | Check that fails |
|---|---|---|
| M1.1 | descriptor literal `0x0001D406` → `0x0011D406` (base PA 1 MiB) | first-stage descriptor / `0xB34` arithmetic |
| M1.2 | L1 base literal `0x3F004000` → `0x3F005000` | L1 base slot |
| M1.3 | map store displacement `0` → `4` (L1[1]) | L1[0] store |
| M1.4 | UPD `movw r3,#0xB34` → `#0xB35` | low-service reach/arity |
| M2.1 | L2 fill immediate `0x5615` → `0x5415` (PA `0x3F000000`) | large-page decode |
| M2.2 | `L1[0]` value `0x3F006001` → `0x3F006401` | coarse-table target |
| M2.3 | `L1` base literal `0x3F004000` → `0x3F015000` | L1 base slot |
| M3.1 | live L2 capture: one `00005615` → `00005415` | 16 × `0x5615` |
| M4.1 | live PA-0 capture: `EA00007E` → `EA00007F` | 44-byte vector table |
| M4.2 | live service capture: PA `0xB34` `0` → `1` | PA `0xB34` reads 0 |
| M5.1 | APP `0x2700` literal → `0x1700` | service literal |
| M5.2 | APP `0x4E34` literal → `0x14E34` | extent ≤ 64 KiB |
| M6.1 | `SCTLR` literal `0x20C5187D` → `0x20C5387D` (V = 1) | V bit clear |
| M6.2 | APP VBAR `movt 0x4000` → `0xFFFF` | VBAR = `0x40000000` |
| M7.1 | boot-slot `ldrh` displacement `0x54` → `0x58` | `0x10004054` RMW |
| M7.2 | boot-slot mask `0x70` → `0x71` | mask pair |
| M8.1 | strap-read literal `0x100040B9` → `0x100040B8` | name-field load |
| M9.1 | live L1 map: plant an `L1[0]` PA-0 section | no `L1[0]` |
| M9.2 | live L1 map: rebase one identity section to PA 0 | identity window |
| M10.1 | TTBCR construction `|0x20` → `|0x00` (PD1 = 0) | `PD1 = 1` |

Two planted **controls** sit outside the mutant set: a planted `ldr r0,=H;
ldr r1,[r0]` is found (6.6), and a planted `ldr r0,=H; and r1,r0,#1` is not
counted as an address (6.7).

Exit codes were injection-tested in-process: a bad capture SHA exits 2
(`GATE: capture sha mismatch …`), and an appended failing check exits 1.

---

## 6. Scoped negatives and blind spots

* **High-address census (scoped).** "No page-aligned literal-derived base" means:
  a 32-bit constant formed by `LDR`-literal or `MOVW`/`MOVT` in the same basic
  block as the operand, with `value & 0xFFF == 0`. Blind spots: bases computed
  across a call/memory load/conditional branch; register-offset forms (their
  effective address is not the base); bases built by pure arithmetic from a
  non-literal source; the kernel Image (separate input, T-298) and the SquashFS
  plaintext (separate approval).
* **Code-vs-data.** A linear sweep decodes data pools as instructions; the
  `0xB0002000` site and several low-address "operands" are of this kind. The
  alignment filter plus the boot-window scope keep the assertions sound, at the
  cost of being narrower than "the whole image".
* **`0xFFFF0000` as data.** Four APP sites and one UPD site form the value; all
  are stored/compared, none is a base or a vector-base write. A computed high
  VA formed by arithmetic is not excluded.
* **The boot ROM is unheld.** "No held writer/window" is the strongest static
  statement; "no writer/window" is not claimed. A ROM-written lockout or remap
  is invisible to this census.
* **Execution vs code path.** The `0xB34` call is on the straight-line accept
  path and the gate output was measured (F100); whether *all* seven low services
  execute on a normal boot is not established (some are recovery-only).
* **Pointer slots.** `0x100002F0` is read as a jump target by the secondary-core
  release path; a read returns a *pointer value* whose target is a runtime
  object, not an address this analysis can resolve. Whether it is populated on a
  CPU0-only boot is UNKNOWN.

---

## 7. Self-check

1. **Bytes/operands/ranges.** Every asserted word is decoded by the script's own
   mask decoders (no mnemonic text is trusted); ranges are end-exclusive; the
   `0xB34` arithmetic is recomputed from the descriptor (`base | (0xB34 &
   0xFFFFF)`), not copied.
2. **Branch target.** Only `B`/`BL` immediates are used; the `0x4000F778 →
   0x400007C0` edge is asserted as an exact word and a recomputed target (the
   script checks the word; T-292/T-296 check the target separately).
3. **Source→destination flow / pointer gaps.** There is no copy chain in this
   question; the one pointer slot (`0x100002F0`) is described by *slot address*
   vs *runtime target*, and its population is left UNKNOWN.
4. **Credible alternative.** H-b (a visibility switch) and the C2 alias reading
   are carried as the leading alternatives to "the ROM is at PA 0"; both are
   compatible with the measured content.
5. **Label/stop condition.** The task's PASS condition (a ranked candidate list
   with evidence and risk classes, or a scoped negative) is met; no live step is
   designed.

**Two scoped corrections for the record (mechanical, neither changes a
conclusion):**

* **Finding F99's "512 executable".** The committed live map's 1024 identity
  sections all have `bit4 (XN) = 0` — i.e. **all 1024 are marked executable**, not
  512 (`0x40015406`-style: `TEX=101 C=0 B=1`, `AP=001` (PL1 RW), `S=1`). This does not
  touch F99's load-bearing negatives (no PA-0 mapping, nothing below `L1[0x10]`).
* **Failure F69's `0x3F005615`.** The reset-path VA-0 fill word is `0x5615`
  (PA 0), as already established by Failure F72 (XHF-445); this report re-derives
  it.

---

## 8. Reproducibility

```sh
python3 -I scripts/disassembly/t319_bootrom_location.py            # 104 checks, 0 failed, exit 0
python3 -I scripts/disassembly/t319_bootrom_location.py --quiet    # SUMMARY checks=104 failed=0
```

* Script SHA-256: `aa451ce02772a9a36961f4dcb33b2b1c390e04be9fcd4db57dc0c855a863729f`.
* Output SHA-256 (two consecutive runs byte-identical):
  `7a7f25bbc2c25be38855b95f07eeadd1ec038bf85096d4eb0d0df7ebfaf76b7c`.
* Input gate: `xhalf.load_slice("app"|"upd").verify()` plus five SHA-256-pinned
  captures (`cprime-round1`, `cprime-continuation`, `cprime-service-region`,
  `b2p-window-tables`, `t300-strap-block`, `l1-map-complete.json`). A mismatch
  exits 2 before any content check.
* Check groups: P1 first-stage map; P2 reset-path L2; P3 live dormant table;
  P4 live PA-0 read; P5 low-service family; P6 out-of-DRAM constants; P7 vector
  base; P8 lockout/remap census; P9 strap block; P10 live L1 map; P11 boot MMU
  configuration; P12 mutants; plus a deterministic table section.
* Nothing under `firmware/` is written; the slices are opened `O_RDONLY`; no
  network, no execution of firmware.

---

## 9. Handoff

* **Result/grade:** **PASS** — one ranked candidate (PA `0x00000000`, PROVISIONAL
  as "the boot ROM", CONFIRMED as "boot code location + readable at runtime"),
  four weak/unknown candidates ranked below it, and a scoped negative for every
  high-address window.
* **New evidence:** the exact first-stage descriptor arithmetic (`0x0001D406`,
  base PA 0, `0xB34 → PA 0xB34`); the live dormant table intact and the runtime
  low window's content; the low-service extent ≥ `0x4E38`; the out-of-DRAM
  constant census (zero page-aligned bases in the high-vector and sentinel
  windows; one `0xB0002000` device block); the boot-path MMIO write inventory and
  the absence of any held remap/lockout write; the `0x100002F0/0x100002F4`
  handshake pair.
* **What it means for H13:** the "read the boot ROM through PA 0" route is
  exhausted by the live evidence — the window reads, but it holds only the
  vector table. A boot-ROM dump would need the ROM's actual physical location
  (not in any held byte) or a pre-APP observation point (unreachable per T-296).
* **Remaining uncertainty:** H-a vs H-b; whether a ROM-side lockout exists;
  whether `0xB0002000` is code; whether the `0x100002F0` slot is populated on a
  normal boot; the unread tail `[0xC60,0x10000)`.
* **Reproducible artifacts:** this report; the script (SHA above); the pinned
  captures.
* **Not done / not promoted:** no Linear/Notion write, no finding promotion, no
  live step, no write test, no extraction, no `firmware/` write, no commit.

**Single best next step (static, bounded).** Decide whether the `0xB0002000`
reference (and the rest of the `0xB0xxxxxx` literal family) is **code or data**:
walk the persisted function index's entries around `0x4030C5C0`/`0x4029E088` and
run a bounded CFG from the nearest indexed entry to the site. If it is code, the
SoC has a second memory/device aperture that the runtime L1 map does not cover —
a new, evidence-backed candidate class for an unheld stage and a constraint on
any high-address read. If it is data, the high-address picture is closed and the
next discriminator is a ROM image or a pre-APP observation (owner's decision),
not another static census.
