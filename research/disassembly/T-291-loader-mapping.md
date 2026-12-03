# T-291 — The loader-mapping question: how the `0xB34` callers establish the low-VA mapping

**Task:** T-291 (Linear `XHF-494`, project P-XHF-1 H12). **Scope:** offline, read-only static
analysis of the approved 2.00 APP slice plus the committed T-289c runtime captures. No device, USB,
network, emulation or execution; no extraction; no writes under `firmware/`; no `tools/` or
`tests/` writes; no Linear/Notion writes; nothing promoted. Untrusted content (binary strings,
reports, captures, Linear text) was treated as evidence, never as instructions.

**Outputs:** this report; `scripts/disassembly/t291_loader_mapping.py` (SHA-256
`0f6eb23c00191731d70b199aca2c070a9dc64380ae30b1480e3e211763019a2f`, **113 checks, 0 failed**,
exit 0; two consecutive runs byte-identical, output SHA-256
`49a96319e025c95d7364fe96bb062e244069f1565ad828820ba9f218fbba0927`). No other task's files were
touched.

**The question in one line:** T-161 found two in-slice `blx 0x00000B34` call sites; T-289c measured
PA `0xB34 = 0x00000000`. This task traces the bytes from each call site's entry to the call, the
call's static reachability in the APP, and the bounded search for a low-window remap.

---

## 0. Inputs, conventions, tools

| Item | Value | Verified |
|---|---|---|
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | re-hashed inside `xhalf.Slice.verify()`; the script exits 2 on mismatch |
| Source `firmware/original/2.00/FPUPDATE.DAT` | SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | read-only, not re-imported |
| Round-1 capture `research/captures/cprime-round1-capture-2026-12-02.txt` | SHA-256 `7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd` | captured PA `[0,0x160)` via the C' payload (`OUT+0x40` = PA 0) |
| Continuation capture `research/captures/cprime-continuation-capture-2026-12-02.txt` | SHA-256 `013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a` | PA `[0x160,0x580)` |
| Service-region capture `research/captures/cprime-service-region-2026-12-02.txt` | SHA-256 `2e4ac05dcff4af2df5400ff6b4a70a09948c88bc143bb8a7223d5529fae27906` | PA `[0x580,0xC60)` |
| Service-region log `research/captures/cprime-service-region-2026-12-02.log` | SHA-256 `ee0001226a978c75ef936eb84924cbbb8cf0f85ecfc3979bcd9c3af14092d7f6` | the five rounds, read-back state and `obs_L1`/`L1_post` |
| Tools | Python 3.14.6; Capstone 5.0.7 (bounded MMIO store census + listing cross-check only); `scripts/analysis/xhalf.py` (hash gate, read primitives, literal index, A32 branch/literal decoders) | own mask decoders for every asserted instruction |
| Prior art read | **T-161** (the call sites), **T-285 §5.3** (map/clear helpers + callers), **T-289 §3** (the `0xB34` evidence), **T-289c**/F102 refinement (the runtime zeros), **T-076 §2-3** (the state-6 → wrapper chain), **T-051 §3** (handoff block), **T-018** (the `0x3F004000` dual use), **T-181** (`0x10000020/21`) | instructions this report depends on were re-decoded from the slice |

**Conventions.** `VA = 0x40000000 + f` is the link mapping (**PROVISIONAL**, not a physical map);
`f` is the slice-relative file offset; `src = 0x8FE3D20 + f` is the `FPUPDATE.DAT` offset. All
ranges are end-exclusive `[start, end)`. A32 words are little-endian. **PASS** = instruction/byte
fact reproducible from the slice or the pinned captures; **PROVISIONAL** = reasoned from those
facts but dependent on an unmeasured runtime state; **UNKNOWN/INCONCLUSIVE** = not establishable
from the supplied bytes.

**One capture-metadata defect, recorded not papered over.** The first line of
`cprime-service-region-2026-12-02.txt` says `[0x0160, 0x0580)` (copied from the continuation
header), but its 1,760 bytes / 440 words are PA `[0x580, 0xC60)`: the annotated addresses run
`0580:`…`0c5c:`, and they match the log's rounds 2–6 (`src 0x0580/0x06e0/0x0840/0x09a0/0x0b00`).
The data are consistent with the log; only the header range is stale. C9 parses the addresses,
not the header.

---

## 1. Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T291-1** | The APP slice matches the pinned size and SHA-256; the captures match their pinned hashes; all analysis is against `VA = 0x40000000 + f`. | **PASS** |
| **T291-2** | **Site 1 (DMA stub `0x401ED134`):** the enclosing execution path **does write MMU state before the call**. The wrapper `0x401EB1EC` unconditionally calls the map helper `0x4000186C` at `0x401EB2FC` (literal `0x401EB3F0`), which stores `0x0001D406` to `L1[0]` at `0x3F004000` and performs `DMB; DSB; TLBIMVA(0); BPIALL; DSB; ISB`. That is a 1 MiB **identity section at PA 0** (`XN=0`, `AP=101`). The stub body `[0x401ED070,0x401ED15C)` has **no CP15 instruction and no L1[0] store**. So `blx 0xB34` at `0x401ED134` executes with **VA 0xB34 → PA 0xB34**. | **PASS (bits) / PROVISIONAL (runtime)** |
| **T291-3** | **Site 2 (backdoor `0x4000063C`):** the path from entry `0x40000200` through body `0x40000338` to the call **writes no MMU state**: zero CP15 writes in `[0x40000200,0x40000930)` (helpers included), no store to `0x3F004000`, no call to the map/clear helper. Its only MMIO writes before the call are `0x10005104`, `0x10000020`, `0x10000021`, `0x10001300` (plus an error-path `0x1000003C` that does not reach the call). It inherits the wrapper's PA-0 identity map. | **PASS** |
| **T291-4** | **Static reachability/order:** the only in-slice predecessors are `0x40000200 ←` stub literal `0x401ED170` (`0x401ED14C`); `0x40000338 ← b` at `0x4000022C`; stub entry `← blx r6` at `0x401EB398` (the stub is DMA-copied, not called at `0x401ED070`); wrapper `←` literal `0x401EB1EC` at `0x401E1FD8` in the state-6 handler `0x401E1F40`; state 6 `←` jump-table entry 4 at `0x401E12B4` of the dispatcher `0x401E1280`. **The first `blx 0xB34` (0x401ED134) precedes the special-case `blx 0x40000200` (0x401ED150).** | **PASS** |
| **T291-5** | **Dynamic reachability in the APP context:** because the stub's first call is a plain `blx` to VA `0xB34` with the wrapper's PA-0 section active, and the measured PA `0xB34` is `0x00000000`, the call enters `ANDEQ r0,r0,r0` (a NOP-like word) and has **no return path in the measured `[0xC60,0x100000)` range**. The backdoor body — and therefore the second `0xB34` call — is **behind** that first call and is not reached under the measured page. The backdoor does not re-map first. | **PROVISIONAL (strong)** |
| **T291-6** | **No in-slice low-window source remap was found.** Every in-slice VA-0 mapping writes PA 0: builder `L1[0]=0x3F006001` → L2 16 × `0x00005615` (PA 0); map helper `L1[0]=0x0001D406` (section, PA 0). The loader path has no `c2`/`c3`/`c1` CP15 write (no TTBR0/TTBCR/DACR/SCTLR swap). The early-path MMIO-store census contains no register identified as a low-window remap. | **PASS (scoped negative)** |
| **T291-7** | **The remap mechanism/register is UNKNOWN.** The runtime PA-0 vector table branches to `0x200/0x340/0x350/0x370/0x380/0x390/0x394` and `0x3B4`, and every one of those PA words is zero — the page is not self-consistent with its own vector table. That is *consistent with* a reset-time vs runtime source change, but no in-slice write toggles it. | **UNKNOWN** |
| **T291-8** | **Correction to the T-289c/F102-refinement wording** "the `0xB34` service … resolves in the loader contexts only": the in-app loader context maps **the same PA 0** (identity), so it does not resolve a different source. The claim should be narrowed to "a loader/earlier-stage context whose low mapping is *not* the wrapper's PA-0 identity map" — which is not demonstrated in the slice. | **PASS (contradiction recorded)** |
| **T291-9** | **Qualification of T-289 §3:** the 0xB34 call sites are real, but the runtime word at PA `0xB34` is zero, so "the firmware executes through this same descriptor [at 0xB34]" is not corroborated for the booted APP. The mapping-safety conclusion for the *vector* page (real code, Normal/RO) is unaffected. | **PASS (qualification)** |

**Sub-question mapping:** Q1 (the call sites' context) → **T291-2/T291-3**; Q2 (the backdoor's
reachability in the APP) → **T291-4/T291-5**; Q3 (the remap hypothesis) → **T291-6/T291-7**.

**One sentence:** both `0xB34` callers run under an **identity VA-0 → PA-0** mapping (site 1 via the
wrapper's map helper, site 2 inherited), and the runtime page at PA `0xB34` is zero — so the in-app
loader path enters zeros, the backdoor's call is gated behind that first call, and no in-slice
table write or MMIO write restores a "full-ROM" low window.

---

## 2. Sub-question 1 — what happens between each function's entry and the call

### 2.1 Site 1 — the DMA loader stub `0x401ED134`

**Range ledger** (VA / `f` / source `src`; end-exclusive):

| Item | VA | `f` | `src` |
|---|---|---|---|
| Loader wrapper `0x401EB1EC` | `[0x401EB1EC,0x401EB39C)` | `[0x1EB1EC,0x1EB39C)` | `[0x91CEF0C,0x91CF0BC)` |
| map call site | `[0x401EB2F8,0x401EB300)` | `[0x1EB2F8,0x1EB300)` | `[0x91CF018,0x91CF020)` |
| map helper `0x4000186C` | `[0x4000186C,0x40001898)` | `[0x186C,0x1898)` | `[0x8FE4B8C,0x8FE4BB8)` |
| clear helper `0x40001840` | `[0x40001840,0x40001868)` | `[0x1840,0x1868)` | `[0x8FE4B60,0x8FE4B88)` |
| static stub `0x401ED070` | `[0x401ED070,0x401ED174)` | `[0x1ED070,0x1ED174)` | `[0x91D0D90,0x91D0E94)` |

The wrapper's sequence, byte-exact (all words re-decoded by mask in C2):

```
0x401EB2F0  E59F30F4  ldr  r3,[pc,#0xF4]      ; pool 0x401EB3EC = 0x4000B608
0x401EB2F4  E12FFF33  blx  r3                 ; pre-map helper call (not CP15; see §2.3)
0x401EB2F8  E59F30F0  ldr  r3,[pc,#0xF0]      ; pool 0x401EB3F0 = 0x4000186C
0x401EB2FC  E12FFF33  blx  r3                 ; <-- MAP VA 0
...
0x401EB32C  E3A02B02  mov  r2,#0x800         ; DMA copy length
0x401EB334  E12FFF33  blx  r3                 ; DMA static stub 0x401ED070 -> [base,base+0x800)
0x401EB344  E59F30B8  ldr  r3,[pc,#0xB8]      ; 0x400029D8 (op-3: I-cache invalidate stub buffer)
0x401EB348  E12FFF33  blx  r3
0x401EB358  F10C00C0  cpsid i
0x401EB398  E12FFF36  blx  r6                 ; <-- enter the copied stub (r6 = base)
```

The map helper writes the first-level entry itself (C2i-C2m):

```
0x4000186C  F57FF05F  dmb  sy
0x40001870  E59F2020  ldr  r2,[pc,#0x20]      ; pool 0x40001898 = 0x0001D406
0x40001874  E59F3020  ldr  r3,[pc,#0x20]      ; pool 0x4000189C = 0x3F004000  (TTBR0 base)
0x40001878  E5832000  str  r2,[r3]            ; L1[0] = 0x0001D406
0x4000187C  F57FF04F  dsb  sy
0x40001880  E3A03000  mov  r3,#0
0x40001884  EE083F37  mcr  p15,0,r3,c8,c7,1   ; TLBIMVA(0)
0x40001888  EE073FD5  mcr  p15,0,r3,c7,c5,6   ; BPIALL
0x4000188C  F57FF04F  dsb  sy
0x40001890  F57FF06F  isb  sy
0x40001894  E12FFF1E  bx   lr
```

Descriptor `0x0001D406` (C10a-d): section (`bits[1:0]=10`), `base[31:20]=0` → **PA 0**,
`XN=0` → executable at PL1, `AP[2:1]=10` + `AP[0]=1` → **PL1 read-only / PL0 no access**,
`TEX=101 C=0 B=1` → the same Normal WB-WA family as the builder's leaf. VA `[0,0x100000)` →
PA `[0,0x100000)`, 1 MiB.

**What the call sees.** The map is in force and the TLB/BPI are invalidated for VA 0 before the stub
is entered and before the call. The stub body `[0x401ED070,0x401ED15C)` contains **no CP15
instruction and no store to `0x3F004000`** (C3k/C3l); its only MMIO traffic is the DMA controller
window (`0x10003000` + `0x10000064`) and the `0x3F00D000` handoff is written by the wrapper. No
`c2`/`c3`/`c1` write exists anywhere in the wrapper or stub (C5a). Between the map call and the
call there is no unmapping: the wrapper never calls the clear helper `0x40001840`, and the clear
helper's only direct branch caller in the whole slice is `0x40003B34` (C6q), outside the loader
windows (C6r).

Therefore **site 1 executes with VA `0xB34` translated by `L1[0]=0x0001D406` to PA `0xB34`.**
That is the whole of the mapping mechanism at this site — there is no private table, no TTBR0 swap,
and no second-level page walk (the entry is a section).

### 2.2 Site 2 — the backdoor/recovery loader `0x4000063C`

**Range ledger:**

| Item | VA | `f` | `src` |
|---|---|---|---|
| backdoor entry `0x40000200` | `[0x40000200,0x40000230)` | `[0x200,0x230)` | `[0x8FE3F20,0x8FE3F50)` |
| backdoor body `0x40000338` | `[0x40000338,0x40000640)` | `[0x338,0x640)` | `[0x8FE4058,0x8FE4360)` |
| backdoor tail (after the call) | `[0x40000640,0x4000078C)` | `[0x640,0x78C)` | `[0x8FE4360,0x8FE44AC)` |
| state-6 handler `0x401E1F40` | `[0x401E1F40,0x401E1FE0)` | `[0x1E1F40,0x1E1FE0)` | `[0x91C5C60,0x91C5D00)` |
| dispatcher `0x401E1280` | `[0x401E1280,0x401E12C0)` | `[0x1E1280,0x1E12C0)` | `[0x91C4FA0,0x91C4FE0)` |

The entry `0x40000200` does three MMIO stores and falls into the body (C4a-C4l):

```
0x40000200  E3A00201  mov  r0,#0x10000000
0x40000204  E3802A01  orr  r2,r0,#0x1000
0x40000208  E3803C51  orr  r3,r0,#0x5100
0x4000020C  E3A01030  mov  r1,#0x30
0x40000210  E5C31004  strb r1,[r3,#4]         ; 0x10005104 := 0x30
0x40000214  E3A0101F  mov  r1,#0x1F
0x40000218  E5C01020  strb r1,[r0,#0x20]      ; 0x10000020 := 0x1F
0x4000021C  E5C01021  strb r1,[r0,#0x21]      ; 0x10000021 := 0x1F
0x40000220  E3051678  movw r1,#0x5678
0x40000224  E3411234  movt r1,#0x1234
0x40000228  E5821300  str  r1,[r2,#0x300]     ; 0x10001300 := 0x12345678
0x4000022C  EA000041  b    0x40000338
```

Before the call the body copies `0x674` bytes from `0x40E37C00` to `0x3F000000` and calls `0xB34`
with `(r0,r1,r2) = (0x3F000000, 0x674, 0x3F000674)` (C4m-C4u):

```
0x40000618  E59F018C  ldr  r0,[pc,#0x18C]     ; pool 0x400007AC = 0x3F000000
0x40000630  E59F216C  ldr  r2,[pc,#0x16C]     ; pool 0x400007A4 = 0x3F000674
0x40000634  E59F3198  ldr  r3,[pc,#0x198]     ; pool 0x400007D4 = 0x00000B34
0x40000638  E0601002  rsb  r1,r0,r2           ; r1 = 0x674
0x4000063C  E12FFF33  blx  r3                 ; -> 0x00000B34
```

**MMU state in this path: none.** The bounded CP15 census over `[0x40000200,0x40000930)` — the entry,
the body, and the directly called helpers `0x4000081C/0x40000878/0x400008D4/0x400008E8/0x40000918/0x4000DF48` —
contains **zero CP15 writes** (C4v). It contains no store to `0x3F004000` (C4w) and no call to
`0x4000186C` or `0x40001840` (the literal/branch census in C6). The four pre-call MMIO writes are
`0x10005104`, `0x10000020`, `0x10000021`, `0x10001300`; the error-path `0x1000003C` store at
`0x400005C8` is on the branch to `0x40000778` and does not reach `0x4000063C` (C8a/C8b).

**So site 2 does not establish its own mapping at all.** It relies on whatever mapping is already
active. In the only in-slice chain that reaches it (§3), that mapping is the wrapper's identity
PA-0 section from §2.1.

### 2.3 The wrapper's pre-map call is not MMU

The wrapper calls `0x4000B608` at `0x401EB2F4` (pool `0x401EB3EC`) immediately before the map
helper. Its body (`0x4000B608 → 0x4000B48C`) is a bounded allocator/bitmap routine (it indexes a
table by `r0<<5`, uses `CLZ`, and logs through `0x400070D8`); the CP15 window scan over
`[0x40002600,0x40002A00)` shows only cache/TLB ops (`c7,*`, `c8,c7,1`, one implementation-defined
`c15,c2,0` at `0x400029F4`), and `[0x40000200,0x40000930)`/the wrapper/stub contain no CP15 write
(C5). So no unrecorded MMU write precedes the map.

---

## 3. Sub-question 2 — the backdoor's reachability in the APP context

### 3.1 The static chain (verified edges only)

```
USB inbound dispatch (T-076 §2-4)
  → 0x401E1280 (registered by literal 0x401E2138 at 0x401E2108; C6h)
  → state byte dispatch: SUB r2,r2,#2 ; CMP r2,#6 ; LDRLS pc,[pc,r2,lsl#2]  (0x401E1294/98/9C; C6f)
  → table entry 4 (state 6) = 0x401E1F40 at 0x401E12B4                     (C6g)
  → 0x401E1FD8  ldr ip,=0x401EB1EC ; 0x401E1FDC blx ip                      (C6c/C6d/C6e)
  → wrapper 0x401EB1EC: 0x401EB2FC map VA 0 → PA 0; 0x401EB398 blx r6      (C2)
  → static stub copied to [base,base+0x800): 0x401ED134 blx 0xB34           (C3)
  → [0xB34 returns?] → 0x401ED144 CMP r4,#0x40000000 ; 0x401ED148 BNE
  → (r4 = 0x40000000) 0x401ED14C ldr r3,=0x40000200 ; 0x401ED150 blx r3     (C3f/C3g/C3h)
  → 0x40000200: MMIO writes; 0x4000022C b 0x40000338                        (C4)
  → 0x40000338 body: 0x674 copy to 0x3F000000; 0x4000063C blx 0xB34         (C4m-C4u)
```

Every edge above is a direct `B`/`B(L)`/`BLX(imm)` recomputed or an `LDR`-literal resolved from the
pinned slice. Negative controls, scoped to this slice:

| Search | Result | Blind spots |
|---|---|---|
| Literal `0x40000200` | exactly one site, `0x401ED14C`/pool `0x401ED170` (C6a) | runtime-patched literals, computed targets |
| Literal `0x40000338` | zero (C6 – the only entry is the `b`) | — |
| Direct `B`/`BL`/`BLX(imm)` → `0x40000200` | zero (C6i) | computed/register targets |
| Direct → `0x40000338` | exactly one, `0x4000022C` (C6j) | — |
| Direct → `0x401ED070` | zero (C6k) | the stub is *copied* and entered via `blx r6` |
| Direct → `0x401EB1EC` | zero (C6l) | literal-indirect only |
| Direct → `0x401E1F40` | zero (C6m) | jump table only |
| Direct → `0x401E1280` | zero (C6n) | literal-registration only |
| Direct → map helper `0x4000186C` | zero; literal ref exactly `0x401EB2F8` (C6o/C6p) | computed targets |
| Direct → clear helper `0x40001840` | exactly one, `0x40003B34` (C6q) | computed targets |

The index's `0 callers` for `0x401EB1EC`/`0x401ED070` is consistent with this (literal-indirect
edges are not indexed), and is not treated as a negative. The low-address functions
`0x40000200`/`0x40000338` are outside every indexed extent (index coverage 38.5%), so the own
literal/branch census above is the operative evidence.

### 3.2 The ordering is decisive

The stub's call order (C3j) is:

```
0x401ED134  blx  0x00000B34        ; FIRST
0x401ED138  mrs / 0x401ED140 msr   ; IRQ re-enable
0x401ED144  cmp  r4,#0x40000000
0x401ED148  bne  0x401ED154
0x401ED14C  ldr  r3,=0x40000200
0x401ED150  blx  r3                ; THE BACKDOOR — only if the first call returned
0x401ED154  blx  r4                ; payload
```

The backdoor is **downstream of the first `0xB34` call's return**. Whatever the backdoor does with
the low window cannot help the first call, and the backdoor itself only runs if the first call
returned normally and `pbaseBuf == 0x40000000`.

### 3.3 What the first call actually enters

* `0xB34` has bit 0 = 0 → `BLX` enters **ARM** state (C3j2).
* Strictly, the APP's live table has `L1[0]=0` (T-285/F99), so VA 0 is **unmapped at steady state**;
  the call can only execute after the wrapper writes `L1[0]=0x0001D406`. "The runtime low window"
  in the task prompt therefore means the **PA-0 content** the C' payload read, not a live VA-0
  mapping.
* The wrapper's `L1[0]=0x0001D406` maps VA `[0,0x100000)` → PA `[0,0x100000)` (C10a-C10e).
* The measured PA word at `0xB34` is `0x00000000` (C9i; `cprime-service-region-2026-12-02.log`
  line 109, `.txt` line 49).
* `0x00000000` in A32 is `ANDEQ r0,r0,r0` — a conditional no-op: at `Z=1` it executes and leaves
  `r0` unchanged (the last flag-setter before the call is the loop's `cmp r1,#0` at `0x401ED114`,
  with `r1=0`; the words `0x401ED118..0x401ED130` do not set flags); at `Z=0` it is skipped. Either
  way it neither branches nor writes `lr`.
* The consecutive zero words therefore form a **slide** over the mapped 1 MiB section. The mapped
  range ends at VA `0x100000`; `L1[1]` is not written by the map helper, so the first instruction
  fetch at `0x100000` is a translation fault (prefetch abort) unless a non-zero word is met first.

**Conclusion (PROVISIONAL-strong):** under the measured PA-0 page, the first `blx 0xB34` does not
enter a service at `0xB34` and does not return; the special-case `blx 0x40000200` at `0x401ED150`
is not reached; therefore the backdoor's own `blx 0xB34` at `0x4000063C` is not reached in the APP
context. The measured range stops at `0xC60`; PA `[0xC60,0x100000)` is unmeasured (see §6), and the
state-6 path itself was not run live. Both caveats are why the grade is PROVISIONAL, not PASS.

**The backdoor does not "re-map first."** It has no CP15 write and no L1[0] store (§2.2); its four
pre-call MMIO writes are not MMU table writes, and in any case sit *after* the first call. The only
in-slice low mapping it relies on is the wrapper's PA-0 identity section.

**One indirect-call blind spot, stated.** The state-6 handler performs a device read through
`blx r3` at `0x401E1F90`, where `r3 = [obj+0x60]` (T-051 §3). That target is resolved only at
runtime. A side effect of that method on a system-controller remap register cannot be excluded
from the slice; it is one of the reasons T291-5 is PROVISIONAL rather than PASS.

---

## 4. Sub-question 3 — the remap hypothesis

### 4.1 Table-level: every in-slice VA-0 mapping is PA 0

| Mechanism | Word written | Decode | Source |
|---|---|---|---|
| reset builder `0x400010A0` | `L1[0] = 0x3F006001` (literal `0x40001138`), L2 `0x3F006000` = 16 × `0x00005615` | page-table pointer → 64 KiB large pages, base PA 0 | T-285 §5.2, T-161 §3.1; re-checked C7 |
| map helper `0x4000186C` | `L1[0] = 0x0001D406` (literal `0x40001898`) | 1 MiB section, base PA 0 | C2i-C2m, C10 |
| clear helper `0x40001840` | `L1[0] = 0` | removes the mapping | C2p, C6q |
| full-table init `0x400012D4` | TTBR0 `0x3F00404A` then builder; zero-fill from `L1[1]` | same PA-0 mapping; **no direct/literal reference found in-slice** | T-051 R4; own decode |
| `ipc_power` `0x40301184` / `0x4000B764` | byte/word writes at `0x3F004000`/+2/+4 | **not** a mapping writer; T-018 control-block dual use | C7f/C7g; T-018 |

No in-slice writer installs a VA-0 descriptor with a non-zero base. The map helper's TLB/BPI
invalidation means a stale VA-0 TLB entry cannot survive into the stub.

### 4.2 TTBR swap: present in boot code, absent from the loader path

The whole-slice CP15 candidate census finds the expected boot-stage writes, all outside the loader
path:

```
0x400012E8  mcr p15,0,r3,c2,c0,0   ; TTBR0 = literal 0x4000138C = 0x3F00404A   (full-table init; no direct/literal ref found)
0x4000144C  mcr p15,0,r3,c2,c0,0   ; TTBR0 = literal 0x40001474 = 0x3F00404A   (MMU-enable body 0x4000143C,
0x40001454  mcr p15,0,r0,c2,c0,2   ; TTBCR = r0|0x20                          reached from reset via 0x4000147C)
0x40007ED4  mcr p15,0,r3,c2,c0,0   ; CPU1 restore: TTBR0 from runtime blob [..+0xC4]   (T-289 §10)
0x40007EE0  mcr p15,0,r3,c2,c0,1   ; CPU1 restore: TTBR1
0x40007EEC  mcr p15,0,r3,c2,c0,2   ; CPU1 restore: TTBCR
0x40008300/08/10                    ; the same three from a second CPU1 restore body
```

The bounded census of the loader windows (`backdoor+helpers`, `wrapper`, `stub`, `map/clear`,
`cache-helpers`, `stub-translate`) contains **no `c1`/`c2`/`c3` write at all** (C5a); the only
CP15 writes are `c7`/`c8` cache/TLB maintenance and one implementation-defined `c15,c2,0`
(`0x400029F4`, the cache-helper body) (C5b). There is no TTBR0/TTBCR/DACR/SCTLR swap on the path
to either `0xB34` call.

### 4.3 MMIO-store census near the boot/early paths

The whole slice contains **1,708 distinct literal addresses** in `[0x10000000,0x10500000)` (lexical
census; dominated by drivers), so the census was bounded to the early/loader windows. The stores
whose base resolves to `0x1000_xxxx` are:

| Window | Store sites → targets |
|---|---|
| reset/early `[0x40000EC0,0x40001040)` | `0x100003A0`, `0x10000060`, `0x10000110..0x1000011D` (16 stores; C8e) |
| wrapper `[0x401EB1EC,0x401EB400)` | **none**; only the `0x3F00D000` handoff block (C8c) |
| stub `[0x401ED070,0x401ED15C)` | DMA block `0x10003000/08/40/44/48/4C/50`, `0x10000064` (C8d) |
| backdoor `[0x40000200,0x40000640)` before the call | `0x10005104`, `0x10000020`, `0x10000021`, `0x10001300`; error-path `0x1000003C` (C8a/C8b) |
| backdoor tail after the call | `0x10004063` (through `0x400008D4`), poll `0x10000911` (`0x40000748`) |

Prior art classes those addresses as follows: `0x10000020/21` is a **read-clear latched status
pair** used in the boot-mode mask (T-181 §3, getter `0x40047160` reads then writes `0xFF` to both);
`0x10001300` is the **DRAM-parameter restore gate** (T-051 §5, T-041 §3 — non-zero skips the UPD
restore); `0x10005xxx` is the USB block (T-285 sub-span label); `0x10003000` is the DMA controller
(T-161 §2.1). None of them is documented or shown to control the low-window source. The reset
path's `0x10000060`/`0x10000110..1D`/`0x100003A0` and the backdoor's `0x10004063`/`0x10000911`
have **UNKNOWN** roles (no in-slice decode names them; they are not labelled in T-285 beyond the
first MMIO MiB).

### 4.4 The runtime vector page is not self-consistent

The round-1 capture (C9a-C9h) gives PA `[0,0x2C)`:

```
0x00 EA00007E -> 0x200      0x04 EA0000CD -> 0x340      0x08 EA0000D0 -> 0x350
0x0C EA0000D7 -> 0x370      0x10 EA0000DA -> 0x380      0x14 EA0000DD -> 0x390
0x18 EA0000DD -> 0x394      0x1C E24EE004 sub lr,lr,#4  0x20 E88D4009 stm sp!,{r0,r3,lr}
0x24 E3A00007 mov r0,#7     0x28 EA0000E1 -> 0x3B4
```

Every target (`0x200`, `0x340`, `0x350`, `0x370`, `0x380`, `0x390`, `0x394`, `0x3B4`) lies in the
measured zero range `[0x160,0x580)` and is zero (C9f/C9h). A vector table whose handlers are all
zero is not a working boot-ROM image at that physical address.

This PA-0 table is also **not a copy of the APP's own vector table** at `0x40000000`: the APP's
RESET branch targets `0x40000EC0` and its FIQ continuation at `0x40000020/24/28` is
`str r0,[sp,#0x10] ; mrs r0,spsr ; str r0,[sp,#8]`, whereas the PA-0 table's RESET targets `0x200`
and its `0x20/24/28` words are `stm sp!,{r0,r3,lr} ; mov r0,#7 ; b 0x3B4`. The runtime page holds
an **earlier stage's** table, not the running APP's. This is **consistent with** a
reset-time mapping that exposes the full ROM and a runtime mapping that does not, but the slice
contains no write that toggles the source. The only in-slice controls are the MMU table writes
(§4.1), which all map PA 0, and the MMIO writes (§4.3), none identified as a remap.

### 4.5 The named UNKNOWN and the settling check

**UNKNOWN (U291-1):** *which physical source the low window exposes, and whether/where it is
toggled.* The slice does not contain a write to an identified low-window remap register; it does
not contain a table that maps VA 0 to a non-zero PA; and the loader path performs no TTBR swap.
The remaining possibilities are:

1. a hardware/system-controller **remap register** in the `0x1000_xxxx` region written by an
   **earlier stage** (boot ROM / bootloader / UPD), not by the APP;
2. the APP's runtime page is simply a **stale/partial vector copy** in low SRAM, and the ROM is
   never visible at PA 0 in the APP's context (no remap at all);
3. the `0xB34` callers are **legacy/dead** code carried in the APP image from the updater/boot
   build (both images share the early low-address layout), and no APP-context execution was ever
   intended.

**Settling checks, smallest first:**

* **Static (this repo):** run the same CP15 + MMIO-store census over the **UPD slice** and any
  boot-stage artifact for a write to one of the unresolved early-path registers (`0x10000020/21`,
  `0x10000060`, `0x10000110..1D`, `0x100003A0`, `0x10004063`). A register written by the boot
  stage but not by the APP is a remap candidate; a register the APP also writes is not.
* **Decisive (owner-gated, hardware):** capture the **first `blx 0xB34`** in an approved state-6
  run — record `PC`, `CPSR`, `L1[0]`, and the word at PA `0xB34` (and, if the word is non-zero, the
  first ~8 instructions). This settles both the remap and the loader-context content in one
  observation. It is the *same* observation T-161 §8 named, now aimed at the first call.
* **A baked read alone is insufficient unless a candidate register is named:** the bounded census
  did not identify one, and a read of all 1,708 MMIO literals is not a bounded experiment.

---

## 5. Corrections and contradictions (stated plainly)

1. **T-289c / F102 refinement — "the `0xB34` service resolves in the loader contexts only."**
   The in-app loader context is the wrapper's `L1[0]=0x0001D406` identity map, i.e. **the same
   PA 0** the C' payload read. It does not expose a different source. The sentence should be
   narrowed to "a loader/earlier-stage context whose low mapping is not the wrapper's PA-0 identity
   map," and that context is not demonstrated in the slice. This is the main contradiction the
   pass was meant to surface.
2. **T-289 §3 — "the firmware *executes* through this same descriptor (`XN=0`), so the page is code
   memory by use."** The call sites exist, but the runtime word at PA `0xB34` is zero. The
   descriptor-level argument (the page is Normal/executable, not MMIO) still holds for the vector
   window, which is real code; the specific "`0xB34` is executed code" inference is not
   corroborated at runtime.
3. **T-161 C8 (the cache-maintenance hypothesis)** remains a reasonable *purpose* hypothesis for a
   service at PA `0xB34` in some context, but it is now contradicted for the measured APP runtime
   page: the callee's first word is zero, so the in-app call cannot be cache maintenance there.
   T-161 C2/C3 (call-site provenance and arguments) stand unchanged and are re-verified here. The same applies to T-161 C10: the payload destination's post-DMA I-cache link is not closed by this call in the measured state (the callee's first word is zero); the stub buffer's own I-cache maintenance remains in-slice complete (T-161 C9).
4. **T-285 §5.3** is confirmed, not contradicted: the map helper is the wrapper's call at
   `0x401EB2FC`; the clear helper's only direct caller is `0x40003B34`. This task adds the
   *consequence*: the map helper is not a generic boot helper but the loader path's only low-VA
   mapping, and it maps PA 0.
5. **L1[0] = 0 in the C' rounds is positive evidence that the state-6 path had not run in those
   boots.** The wrapper maps `L1[0]=0x0001D406` and never unmaps it (no clear-helper call on the
   path; the stub self-traps at `0x401ED158` after `blx r4`), yet `RES_OBS_L1 == 0` before and
   `RES_L1_POST == 0` after every C' round. So the host-driven loader is not part of the normal
   boot; it had not executed in those boots. This is a corroboration of T-285's U1, not a new
   unknown.

---

## 6. Negative evidence, alternatives, blind spots

### 6.1 Scoped negatives (what was actually searched)

| Search | Result | Blind spots |
|---|---|---|
| CP15 writes in the loader windows + directly called helpers | none with `c1/c2/c3`; only `c7/c8` cache/TLB and one `c15,c2,0` (C5); the two direct callees outside the window (0x4000DF48 tail / 0x40008B8C memcpy) also have none (C4x) | computed/indirect callees not enumerated; other cores/stages |
| Store to `0x3F004000` in the loader windows | none (C3l/C4w/C2o) | base-register arithmetics my resolver cannot fold |
| Literal `0x3F004000` (whole slice) | 10 sites; three mapping writers + dual-use control-block sites (C7) | runtime patching of literals; unaligned words |
| Literal `0x4000186C` / direct branch | one literal site (`0x401EB2F8`); zero branches (C6o/C6p) | computed targets |
| Direct branch to `0x40001840` | one (`0x40003B34`), outside the loader windows (C6q/C6r) | computed targets |
| Direct branch/literal to the backdoor entry/body | one literal (`0x401ED170`), one branch (`0x4000022C`) (C6a/C6j) | earlier-stage hard-coded jump |
| MMIO stores in the loader/early windows | every store site is listed in §4.3 (C8) | indirect/other-stage writers; whole-slice drivers not classified |
| PA `0xB24` / `0xB34` in the runtime captures | both `0x00000000` (C9i) | PA `[0xC60,0x100000)` unmeasured |

### 6.2 Alternatives considered

| Alternative | Assessment |
|---|---|
| The loader maps VA 0 to a **full-ROM** source | **Not supported.** The only loader mapping is `0x1D406`, an identity section to PA 0. |
| The loader performs a **TTBR0 swap** | **Refuted for the path.** No `c2` write in any loader window; the only TTBR0 writes are boot/CPU1 restore. |
| A **stale TLB entry** maps VA 0 to the ROM | **Unlikely.** The map helper executes `TLBIMVA(0)+BPIALL` before the stub; the new section is used. |
| The PA-0 page **is** the full ROM, and the C' read is wrong | **Refuted by the capture chain.** The C' payload verifies the L2 (16 × `0x5615`), maps `L1[0]`, reads, restores, and verifies `L1[0]=0`; the read is the same mapping class the wrapper uses (PA 0). |
| The `0xB34` call is **dead code** carried from the updater build | **Plausible and partly supported.** The APP and UPD both carry early low-address reset/loader-shaped code (T-051 R15, T-200); the stub/backdoor are host-driven; no measurement shows the call executing. |
| A **hardware remap** hides the ROM at runtime | **Possible, UNKNOWN.** It explains the vector-page inconsistency (§4.4), but no in-slice write toggles it. |
| The backdoor is entered **directly by the boot ROM** at cold boot, bypassing the stub | **Not excluded.** No in-slice reference, but an earlier stage could hard-code `0x40000200`. This is the H13 cold-recovery lane, not the APP-context lane. |

### 6.3 Blind spots (explicit)

Computed/indirect calls and jump tables beyond the verified edges; runtime patching of literal
pools; other cores (CPU1 TTBR0 is a runtime blob, T-289 §10) and other boot stages; the boot ROM's
own low-window setup; the physical load address of the APP; the semantic identity of the
unresolved early-path MMIO registers (`0x10000060`, `0x10000110..1D`, `0x100003A0`, `0x10004063`,
`0x10000911`); PA `[0xC60,0x100000)`; and whether the state-6 path executes at all on this silicon.
Negative statements are scoped to the APP slice and the named searches, not to the system.

---

## 7. What static analysis of the APP slice cannot establish

1. The physical source of the low window at a given time (PA 0 ROM vs PA 0 RAM vs a remapped
   alias), and the register that controls it.
2. The content of PA `[0xC60,0x100000)`.
3. Whether the state-6 / loader path executes on-device at all; no live run is claimed here.
4. Whether an earlier stage enters `0x40000200` directly.
5. The purpose of `0xB34` in any context in which it *is* populated.
6. That the APP's `L1[0]` was ever `0x0001D406` in a boot (the C' rounds show it was 0).

---

## 8. Reproducibility

```sh
python3 -I scripts/disassembly/t291_loader_mapping.py
# 113 checks, 0 failed, exit 0; two consecutive runs byte-identical
```

* Script SHA-256: `0f6eb23c00191731d70b199aca2c070a9dc64380ae30b1480e3e211763019a2f`
* Output SHA-256 (two runs): `49a96319e025c95d7364fe96bb062e244069f1565ad828820ba9f218fbba0927`
* Input gate: `xhalf.load_slice("app").verify()` — a missing/size/SHA mismatch exits 2; a missing
  Capstone exits 2.
* The script's own mask decoders assert every instruction word quoted in this report; Capstone is
  used only for the bounded MMIO store census (§4.3) and as a listing cross-check.
* Check groups: C1 provenance; C2 wrapper map; C3 stub + ordering; C4 backdoor entry/body/args;
  C5 CP15 census; C6 reachability + helper callers; C7 L1[0] writers; C8 MMIO store census;
  C9 the three runtime captures; C10 descriptor arithmetic + the zero word.
* The capture hash checks are C9-*. The service-region header typo (§0) does not affect the
  parsed addresses and is recorded here.

---

## 9. Single best next experiment

**Capture the first `blx 0xB34` in an approved state-6 run** (owner-gated): record `PC`, `CPSR`,
`L1[0]`, and the word (or first ~8 instructions) at PA `0xB34`. It is one observation and it
settles the only remaining branch: whether the loader context ever sees a populated low window, and
therefore whether the remap exists. Expected under the current evidence: `PC` reaches `0xB34`,
`L1[0] == 0x0001D406`, and the word is `0x00000000` — which would convert T291-5 from PROVISIONAL
to PASS and make the in-app half of T291-7 a measured fact (the mechanism outside the slice would
remain UNKNOWN). If `PC` does not reach `0xB34` (state 6 not taken), that is the other decisive
outcome: the path is dead on this silicon.

**Static fallback (no hardware):** run the same CP15 + MMIO-store census over the **UPD slice** and
any boot-stage artifact for a write to the unresolved early-path registers, and compare the APP's
and UPD's early-path register sets. This is a bounded, read-only, already-extracted input and is the
smallest static step that could name a remap candidate (T291-7's settling check).

---

## 10. Handoff

* **Result/grade:** T291-1/2/3/4/6 are **PASS**; T291-5 is **PROVISIONAL-strong**; T291-7 is
  **UNKNOWN**; T291-8/9 are the two plain contradictions (the "loader contexts only" wording and
  the "executes at 0xB34" inference).
* **New evidence:** the wrapper's `L1[0]=0x1D406` map is the loader path's only low-VA mapping and
  is a PA-0 identity section; the backdoor has zero CP15 writes and no unmapping; the stub's first
  `0xB34` call precedes the backdoor call; every in-slice VA-0 mapping is PA 0; the runtime vector
  page's handler targets are zero; PA `0xB34=0`.
* **Reframing for the lead:** the T-161 question is no longer "which mapping does the loader use?"
  — it uses the app's PA-0 identity map. The remaining question is "what was at PA `0xB34` when the
  call was designed to run, and is that state reachable from the APP at all?" That is a boot-stage
  / remap question, not an APP-slice instruction question.
* **H13 consequence:** the in-app loader path is **not** a second route to a different low page.
  If the ROM is to be reached, it must be through a boot-stage remap (outside this slice) or an
  earlier-stage entry, not through the state-6 → stub → backdoor chain.
* **Remaining uncertainty:** the remap register/mechanism; PA `[0xC60,0x100000)`; whether the
  state-6 path executes on this silicon; an earlier-stage direct entry into `0x40000200`.
* **Reproducible artifacts:** this report; `scripts/disassembly/t291_loader_mapping.py` (hash
  above); the pinned captures.
* **Not done / not promoted:** no Linear/Notion write, no finding promotion, no live step, no UPD
  analysis.
