# T-161 — The `0x00000B34` low-VA call: provenance, target and the coherency link (2.00 APP)

**Task:** T-161 (disassembly-analyst). **Scope:** offline, read-only static analysis of the approved
2.00 APP slice only. No device, network, emulation or execution; no writes under `firmware/`; the UPD
slice was **not** analysed (out of scope) and is cited only through prior validated work. No Linear or
Notion writes; nothing promoted.

**Outputs:** this report; `scripts/disassembly/t161_lowva_call.py`
(SHA-256 `c67c38a935712c17a2917a414cc727f9cb993a31496f50fa4bade30e6b5fa34f`, 126 checks, exit 0).
No other task's files were touched.

---

## 0. Inputs, conventions, tools

| Item | Value | Verified |
|---|---|---|
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B (0xE38400), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | re-hashed with `shasum -a 256` and inside `xhalf.Slice.verify()`; the script exits 2 on mismatch |
| Source `firmware/original/2.00/FPUPDATE.DAT` | SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | read-only, not re-imported |
| Tools | Python 3.14.6; Capstone 5.0.7 (listing cross-check only); `scripts/analysis/xhalf.py` (hash gate, read primitives); own raw-word decoders in `t161_lowva_call.py` | every asserted word re-decoded by mask, not by mnemonics |
| Prior validations relied on | T-051 / T-052 (F36/F37), T-045 / T-046 (F33), T-094 / T-095 (D-prepare, `0xB34` negatives), T-017 (A32/vector context), T-159 @ `b537be1` (composition) | re-checked the instructions this report depends on; UPD statements are cited, not re-derived |

**Conventions.** `VA = 0x40000000 + file_offset` is the **link** mapping (PROVISIONAL, not a physical
map). All ranges are end-exclusive `[start, end)`. `f` is the slice-relative offset. A32 words are
little-endian. "PASS" = instruction-level fact reproducible from the slice; "PROVISIONAL" = reasoned
but not decoded; "UNKNOWN"/"INCONCLUSIVE" = not establishable from the supplied bytes.

---

## 1. Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T161-C1** | The APP slice matches the pinned size and SHA-256; the low-VA question is analysed against `VA=0x40000000+f` only. | **PASS** |
| **T161-C2** | Call site 1: the static loader stub at `0x401ED070` executes `blx r3` at **`0x401ED134`**, where `r3` was loaded at `0x401ED130` from literal slot **`0x401ED16C = 0x00000B34`**; the call gets `r0 = pbaseBuf`, `r1 = size`, `r2 = 1`, with IRQ still masked and *after* the DMA completion write. | **PASS** |
| **T161-C3** | Call site 2 (previously unrecorded): the in-slice backdoor/recovery loader at `0x40000338` executes `blx r3` at **`0x4000063C`**, with `r3` loaded at `0x40000634` from literal slot **`0x400007D4 = 0x00000B34`**, after a CPU word-copy of **`0x674`** bytes from `0x40E37C00` to **`0x3F000000`**; args `r0=0x3F000000`, `r1=0x674`, `r2=0x3F000674`. | **PASS** |
| **T161-C4** | The target is reached as a plain **absolute literal value → register → `blx`**, not via a vector slot, a low-memory trampoline table, or computed MMU alias. Exactly **two** aligned `0x00000B34` words exist in the slice (`0x400007D4`, `0x401ED16C`), both consumed by LDR-literal loads; no direct `B`/`BL` targets `0x00000B34`. | **PASS** |
| **T161-C5** | The only in-slice mapping of the low window is first-level entry 0 → coarse table `0x3F006000` → 16 × `0x00005615` = **64 KB large page at PA 0**, `XN=0`, `AP[2:0]=0b101` (**PL1 read-only / PL0 no access**), `TEX=5`, `C=0`, `B=1`, `S=1`, `nG=0`. The builder runs only when the chip-revision byte `0x10000100` is 0. | **PASS (bits) / PROVISIONAL (runtime table)** |
| **T161-C6** | The call target `0x00000B34` is **outside the APP slice's link range** `[0x40000000, 0x40E38400)`. The APP's word at *file offset* `0xB34` is a different VA (`0x40000B34`) and is data (`0x00005791`); it equals PA `0xB34` only under an unproven "image physically at PA 0" premise. | **PASS** |
| **T161-C7** | The low window hosts a **family of fixed services** used by the same early-boot code: `0xB24` (two `(addr,len)` call sites), `0x4E34`, and `0x788/0x2700/0x2D18/0x31D8` (recovery-loader status/hardware steps). `0xB34` is one entry in that family, not an image-relative function. | **PASS (call sites) / PROVISIONAL (service role)** |
| **T161-C8** | What `0xB34` *does* cannot be decoded from the APP slice. The call shape — `(start,length)` after a code write, immediately before executing that code, in two independent loaders — makes a **by-MVA code-range cache-maintenance service (I-cache/BPI invalidate, possibly plus a D-clean)** the strong hypothesis, but not a named operation. | **INCONCLUSIVE (PROVISIONAL-strong hypothesis)** |
| **T161-C9** | The stub buffer's own I-cache maintenance **is statically complete and named**, independent of `0xB34`: wrapper `0x401EB33C..0x401EB348` → `0x400029D8` → op 3 → `0x40002874` (`mcr p15,0,r0,c7,c11,1`, D-clean to PoU) → `0x40002924` (`c7,c5,1` ICIMVAU + `c7,c5,7` BPIMVA) + DSB/ISB; `len=0x800` takes the per-line path, not the `>0x10000` invalidate-all branch. | **PASS (DIRECT, in-slice)** |
| **T161-C10** | The **payload destination** `[pbaseBuf, pbaseBuf+size)` has a named pre-DMA D-invalidate (`c7,c6,1`), but its **post-DMA I-cache step is only the out-of-slice `0xB34` call**. That link remains runtime/artifact-dependent; the dependency is now named precisely (the code at PA `0xB34`), not left as "I-cache coherency". | **INCONCLUSIVE** |
| **T161-C11** | Fork result: **PASS-earlier-stage.** The call target is outside the APP slice; the missing artifact is the low-memory service page (boot-ROM/low-memory dump, or a runtime capture at `0xB34`) — the same class of earlier-stage residual named in the H12 evidence state §7 / T-157-C11. | **PASS-earlier-stage** |

**One-sentence result:** the `0x00000B34` call is a plain absolute call into a read-only, executable
low-memory service (PA `0xB34`) that is **not in the APP slice**; the stub buffer's I-cache maintenance
is already complete in-slice, and the only thing the call can close is the *destination's* post-DMA
I-cache link — which remains dependent on that missing low-memory code.

---

## 2. (a) Call sites and provenance

### 2.1 Site 1 — the loader stub (`0x401ED134`)

The stub is static in-image code (`[0x401ED070,0x401ED15C)` code; literal pool
`[0x401ED15C,0x401ED174)`), copied by the wrapper `0x401EB1EC` into the `malloc(0x10000)` buffer
(`F33`). Its sequence at the call is:

```
0x401ED11C  E59F3044  ldr  r3,[pc,#0x44]      ; 0x401ED168 = 0x10003000
0x401ED120  E3A02001  mov  r2,#1
0x401ED124  E5C32000  strb r2,[r3]            ; 0x10003000 := 1   (DMA completion/ack)
0x401ED128  E1A00004  mov  r0,r4              ; r4 = handoff[+8] = pbaseBuf
0x401ED12C  E1A01005  mov  r1,r5              ; r5 = handoff[+4] = size
0x401ED130  E59F3034  ldr  r3,[pc,#0x34]      ; PC+8+0x34 = 0x401ED16C
0x401ED134  E12FFF33  blx  r3                 ; -> 0x00000B34
0x401ED138  E10F3000  mrs  r3,CPSR            ; (Capstone renders "apsr"; bit22 R=0)
0x401ED13C  E203307F  and  r3,r3,#0x7F
0x401ED140  E121F003  msr  cpsr_c,r3          ; clears I (IRQ re-enabled)
...
0x401ED154  E12FFF34  blx  r4                 ; enter pbaseBuf
```

* **Literal slot:** `[0x401ED16C,0x401ED170) = 0x00000B34` (checked byte-exactly).
* **Args at the call:** `r0 = r4 = handoff[+8]` (pbaseBuf), `r1 = r5 = handoff[+4]` (size, rounded up
  to even by the wrapper at `0x401EB374/378`), `r2 = 1` (left from the completion write),
  `r3 = 0x00000B34`, `lr = 0x401ED138`.
* **State at the call:** the wrapper's `cpsid i` (`0x401EB358`) is still in force — the stub only
  clears `I` *after* the call (`0x401ED140`). The DMA loop has completed (poll `ldrb [r2] ; tst #1` at
  `0x401ED0FC..104`), and `0x10003000 := 1` has been written.
* **Ordering:** D-clean of the *source* range (`0x401ED08C` → `0x4002A7BC`, op 2 = `c7,c10,1`, by MVA)
  → D-invalidate of the *destination* (`0x401ED0A0` → `0x4002A890`, op 0 = `c7,c6,1`) → DMA
  (`0x401ED0E8/0EC/0F0`) → completion byte → **`0xB34`** → IRQ re-enable → conditional
  `blx 0x40000200` if `pbaseBuf == 0x40000000` → `blx pbaseBuf`. No CP15 instruction exists in the
  stub body itself (checked, `[0x401ED070,0x401ED15C)`).

### 2.2 Site 2 — the in-slice backdoor/recovery loader (`0x4000063C`)

This site was not in the prior `0xB34` record (T-045/T-051/T-094/T-095). It is a second, independent
APP caller:

```
0x400005F0  E3A03000  mov  r3,#0
0x400005F4  E59F11B0  ldr  r1,[pc,#0x1b0]     ; 0x400007AC = 0x3F000000
0x400005F8  E59F21A4  ldr  r2,[pc,#0x1a4]     ; 0x400007A4 = 0x3F000674
0x400005FC  E59FE1CC  ldr  lr,[pc,#0x1cc]     ; 0x400007D0 = 0x40E37C00
0x40000604  E79E0003  ldr  r0,[lr,r3]         ; copy loop: 32-bit words
0x40000608  E7830001  str  r0,[r3,r1]
0x4000060C  E2833004  add  r3,r3,#4
0x40000610  E083C001  add  ip,r3,r1
0x40000614  E15C0002  cmp  ip,r2
0x40000618  E59F018C  ldr  r0,[pc,#0x18c]     ; 0x400007AC = 0x3F000000
0x4000061C  1AFFFFF8  bne  0x40000604
0x40000620  E0602002  rsb  r2,r0,r2           ; 0x3F000674 - 0x3F000000 = 0x674
0x40000628  E3C22003  bic  r2,r2,#3
0x40000630  E59F216C  ldr  r2,[pc,#0x16c]     ; 0x400007A4 = 0x3F000674
0x40000634  E59F3198  ldr  r3,[pc,#0x198]     ; 0x400007D4 = 0x00000B34
0x40000638  E0601002  rsb  r1,r0,r2           ; r1 = 0x674
0x4000063C  E12FFF33  blx  r3                 ; -> 0x00000B34
```

* **Args at the call:** `r0 = 0x3F000000` (block base), `r1 = 0x674` (block length),
  `r2 = 0x3F000674` (end), `r3 = 0x00000B34`, `lr = 0x40000640`.
* **Context:** the call is made immediately after a CPU **word copy of a 0x674-byte code block** from
  `0x40E37C00` (inside the APP image) to `0x3F000000` (the boot-RAM window). The source block begins
  with a CP15 MMU/TLB teardown and MMU re-setup (`0x40E37C00..0x40E37C74`) and continues into a
  container parser (`0x40E37CA4..`); it is code staged for execution, not data.
* **Reachability (static):** `0x40000338` has exactly one static branch to it — `b 0x40000338` at
  `0x4000022C`, inside the small routine at `0x40000200`. `0x40000200` is referenced only by the
  stub's literal slot `0x401ED170`, i.e. the stub's `pbaseBuf == 0x40000000` special case. An
  earlier-stage entry into `0x40000200` is not excluded (UNKNOWN), but the *call site itself* is
  in-slice code either way.
* **Loader identity (DETECTED strings):** `0x40000A14 "cksum: %04x != %04x\n"`, `0x40000A29 "reboot\n"`,
  `0x40000A31 "can't recovery\n"`, `0x40000A41 "cksum(%04x)\n"`, `0x40000A4E "bk OK(%d)\n"`,
  and `"(%d)ASSERT:backdoor image exceeds"`. On its success path the loader sets `r3 = 0x40000000`
  (`0x40000760`) and executes `blx r3` at `0x4000078C` — i.e. it **writes a recovered image into the
  `0x40000000` window and then branches into it**. That is the subsystem `0xB34` is being used from.

### 2.3 How the target is reached

| Mechanism | Evidence | Verdict |
|---|---|---|
| Vector-table entry | the call is a `blx r3` to a value; no vector slot holds `0xB34`; `VBAR = 0x40000000` and vector word 0 is `b 0x40000EC0` | **no** |
| Low-memory trampoline *table* | no aligned `0x00000B34` word other than the two literal slots; the value is loaded directly into `r3` | **no** |
| Computed MMU alias | no arithmetic produces `0xB34`; both sites load it as a literal and `blx` immediately | **no** |
| **Absolute literal value** | `0x401ED130 → [0x401ED16C] = 0x00000B34 → blx` and `0x40000634 → [0x400007D4] = 0x00000B34 → blx` | **yes (PASS)** |

The target is `0xB34` with bit0 = 0, so `blx` enters in **ARM state**. The call is a *call* (it
returns; the next instruction executes), not a tail jump.

---

## 3. (b) Target mapping and content

### 3.1 The low-window descriptor (bits re-derived, not copied)

The only in-slice writer of a VA-0 mapping is the builder at `0x400010A0` (T-051 §4.2; T-052
validated the bit fields):

```
0x400010A0  mov  r3,#0
0x400010A4  movw r1,#0x5615
loop A (0x400010A8..0x400010BC):  str r1,[r3+0x3F000000+0x6000], r3 += 4, until 0x40
0x400010D8  ldr r3,=0x3F004000          ; first-level table
0x400010DC  ldr r2,=0x3F006001          ; entry 0 = coarse table @0x3F006000
0x400010E0  ldr r1,=0x3F005415
0x400010E4  str r2,[r3]                 ; L1[0]
loop C (0x400010EC..0x40001100):  str r1,[... 0x6400 ...], r3 += 4, until 0x40
0x4000111C  ldr r2,=0x3F006401
0x40001124  str r2,[r3,#0xfc0]          ; L1[0x3F0]
```

Independent decode of `0x00005615` (ARMv7 short-descriptor **64 KB large page** layout:
`bits[1:0]=01`, base `[31:16]`, `XN=15`, `TEX[14:12]`, `nG=11`, `S=10`, `AP[2]=9`, `AP[1:0]=[5:4]`,
`C=3`, `B=2`; `bits[8:6]` implementation-defined):

| Field | Value | Meaning |
|---|---|---|
| type | `0b01` | 64 KB large page |
| base | `0x00000000` | **PA 0** |
| XN | 0 | executable at PL1 |
| TEX / C / B / S / nG | `5 / 0 / 1 / 1 / 0` | `TRE=1` (corrected F36), so TEX=5 is a **PRRR/NMRR index**, not a direct memory type |
| AP[2:0] | `0b101` | **PL1 read-only / PL0 no access** (DACR=1, domain 0 client — enforced) |

Contrast: the `0x3F000000` window's descriptor `0x3F005415` is the same 64 KB large-page form with
`AP[2:0]=0b001` = **PL1 read/write** (the RAM staging window). So the in-slice intent is explicit:
`0x3F000000` is writable RAM; **VA `0..0xFFFF` is read-only executable memory at PA 0**.

**Correction to prior wording (report-local, not an edit of the source):** T-051/T-052 label
`AP[2:0]=0b101` as "PL0 RO". The bits are right; the AP semantics are **PL1 RO / PL0 no access**.
This matters here because the APP runs at PL1: under this mapping it **cannot write** the low page,
which is consistent with a ROM/resident service page and inconsistent with the page being a
firmware-written staging buffer.

**Gate:** the builder is called only from `0x40001198` inside `0x40001180`, and `0x40001180` reads
`0x10000100` and returns early when it is non-zero (`0x40001184..0x40001190`). So the low-page mapping
is **conditional**; outside that path an earlier-stage table must already map VA 0 (T-051 §5.3).

### 3.2 Is the target in the APP slice?

**No — under the in-slice mapping.** The APP slice is a link-VA range `[0x40000000, 0x40E38400)`;
`0x00000B34` is below it. Under the only in-slice descriptor, `VA 0xB34 → PA 0xB34`.

The APP's word at **file offset** `0xB34` is at the *different* VA `0x40000B34` and is
`0x00005791` (data; Capstone `muleq`), not a prologue. It equals PA `0xB34` only if **both**
(a) the image is physically loaded at PA 0 and (b) VA `0x40000000` is an MMU alias of PA 0. Neither is
established:

* the `bic r0,r4,#0x40000000` at the end of the translation helper (`0x4002A954`) is a
  **DMA-bus address convention** (the copy engine sees DRAM at 0x0), not an MMU translation of
  VA `0x40000000`; the first-level entry that maps VA `0x40000000` is **not written in-slice** and,
  per T-051, is established before the image (the full builder `0x400012D4` is unreferenced in-slice);
* if the image *were* at PA 0, the "image at PA 0" reading would imply the `0xB34` call is a jump into
  the image's own data word at offset `0xB34` — in **both** callers, including the recovery loader
  whose args are `0x3F000000/0x674`. The code would not work. The in-slice evidence therefore favours
  the low page being a **non-image, read-only code service** (boot-ROM-like) or a resident
  earlier-stage mapping.

This is a report-local correction to T-094 §3 ("the image itself is at PA 0"): the DMA mask is not
proof of the MMU mapping, and T-051 already grades the image's physical placement UNKNOWN.

### 3.3 Operation: what can and cannot be said

**Cannot be decoded.** The bytes at PA `0xB34` are not in the APP slice; the script asserts that
`0xB34 < 0x40000000`, that the in-slice byte at file offset `0xB34` is a different VA and data, and
that no in-slice VA-0 mapping other than the `0x5615` descriptor exists. The call is therefore a
genuine out-of-slice dependency.

**What the call shape establishes (PROVISIONAL, strong):**

1. **Range contract.** Both sites pass `(r0 = start, r1 = length)` of a range that was *just written*:
   `(pbaseBuf, size)` after a DMA, and `(0x3F000000, 0x674)` after a CPU copy. The sibling `0xB24`
   service is likewise called with `(addr, len)` in the recovery loader (`0x4000050C`, `0x400006F8`).
   This is a **range operation**, not a fixed "flush all" or a "jump to entry".
2. **Position contract.** The call sits exactly where code-range coherency belongs: after the last
   write, after the DMA completion ack, before IRQ re-enable, before `blx` into the written code. In
   the recovery loader the same pattern precedes the loader's final `blx 0x40000000`.
3. **Necessity argument.** The stub's special case exists for `pbaseBuf == 0x40000000` — the running
   image's own base, whose instruction lines are certainly resident in the I-cache. A mechanism that
   overwrites `0x40000000` and then branches into it **cannot work without an I-cache invalidate**
   (or invalidate-all). Since this is the default (`+0x3C == 0 → 0x40000000`, T-051) and the shipped
   path, the post-DMA call must include I-cache maintenance for the destination.
4. **Sibling/role context.** The calling subsystem is a **backdoor/recovery image loader** that
   decompresses/loads an image into `0x40000000`, calls `0xB24` on the loaded blocks, copies a
   0x674-byte code block to `0x3F000000`, calls `0xB34` on it, and finally `blx 0x40000000`.
   `0xB34` is used in the same "make just-written code executable" role as the in-slice named
   `c7,c5,1`/`c7,c5,7` helper.

**Best hypothesis (falsifiable):** `0xB34` is a ROM/low-memory **by-MVA code-range cache-maintenance
service** — most consistent with *invalidate I-cache + branch predictor over `[r0, r0+r1)`*, possibly
including a D-clean depending on the caller's memory attributes. The sibling `0xB24` is its
D-side/DMA-side counterpart (called after a load/decompress into a buffer). This is consistent with
the 16-byte spacing of `0xB24`/`0xB34` (two small ROM entries) but that spacing is not proof.

**Falsifier / decisive check:** dump PA `0xB24`/`0xB34` and decode ~8 instructions. Expect a CP15
`c7,c5,1` (and possibly `c7,c11,1`) loop; a print/status, a jump-table entry, or a non-CP15 body would
refute the hypothesis. A runtime capture of `PC=0xB34` would be equivalent.

---

## 4. (c) The coherency link's grade

The question splits into two ranges; conflating them is what made `0xB34` look like "the I-cache
blocker" for the whole primitive.

### 4.1 Stub buffer `[buf, buf+0x800)` — **PASS, statically complete (independent of `0xB34`)**

The wrapper prepares the stub buffer itself with a named, in-slice sequence:

```
0x401EB300  mov  r1,#0x800 ; mov r0,r6 ; blx 0x4002A890   ; D-invalidate [base,base+0x800)  (op 0, c7,c6,1)
0x401EB310..338  DMA copy static 0x401ED070 -> [base,base+0x800)
0x401EB33C  mov  r0,r6 ; mov r1,#0x800
0x401EB344  ldr  r3,=0x400029D8 ; blx r3                  ; op 3
0x401EB398  blx  r6                                      ; enter the stub
```

`0x400029D8` → `0x400029D0` (`mov r2,#3`) → dispatch `0x400028C4` → op-3 entry `0x40002874`
(`mcr p15,0,r0,c7,c11,1`, D-clean to PoU over the range, DSB) → return → `0x400029E4`
`b 0x40002924` → check `r1 <= 0x10000` (`0x800` passes) → per-line loop
`mcr p15,0,r0,c7,c5,1` (**ICIMVAU**) + `mcr p15,0,r0,c7,c5,7` (**BPIMVA**), stride 0x20 →
`dsb sy ; isb sy` (`0x400029AC/B0`). This is **DIRECT** in-slice code with the operation named by its
CP15 encoding. `0xB34` plays no part in it.

### 4.2 Payload destination `[pbaseBuf, pbaseBuf+size)` — **INCONCLUSIVE; dependency named**

* **Pre-DMA:** named and in-slice. The destination helper `0x4002A890` runs op 0 (`mov r2,#0` at
  `0x400029C0`) → `0x40002784`, per-line `mcr p15,0,r0,c7,c6,1` (**DCIMVAC**, D-invalidate by MVA to
  PoC) over `[align64(dst), align64(dst+size))`, DSB at the end. That is the correct direction for a
  DMA destination (discard stale lines) — but it is *D-cache only*.
* **Post-DMA:** the stub body has no CP15 instruction. The only candidate is `0xB34(pbaseBuf, size)`.
  If the hypothesis in §3.3 holds, this closes the I-cache link; if `0xB34` is anything else, the
  destination's instruction fetch may see stale lines, which is most dangerous exactly at the default
  `pbaseBuf = 0x40000000` (the running image's own lines).
* **Grade:** **INCONCLUSIVE** — not because the call site is unclear, but because the callee body is
  outside the slice. The runtime dependency is precisely: **the code at PA `0xB34` (low-memory service
  page), its operation and its range arithmetic.** That is an earlier-stage artifact, not a gap
  inside the APP slice.
* **Value-coincidence caveat:** if a host chooses `pbaseBuf == buf` (the heap stub buffer), the
  destination happens to inherit §4.1's in-slice invalidation. That is a *value* coincidence, not a
  guarantee for the general route; the default `0x40000000` does not inherit it.

### 4.3 What the composed route's "last static link" actually is

For the T-159 composition (`sys 4` → mode-4 personality → host `0x4F1`/`0x4F7` → state 6 → stub →
`blx`), the stub's *own* coherency is already closed statically. The remaining static link is the
**destination** coherency, and it is not a missing instruction in the APP — it is a missing
**artifact** (the low-memory service at `0xB34`). That is the same class of residual as the earlier
H12 evidence-state §7 items and the T-157-C11 residual: the slice cannot supply it, and no further
reading of the same bytes will.

---

## 5. Negative evidence, alternatives, blind spots

### 5.1 Scoped negatives (what was actually searched)

| Search | Result | Blind spots |
|---|---|---|
| Aligned 32-bit word `0x00000B34` over the whole slice | exactly two sites: `0x400007D4`, `0x401ED16C` | unaligned bytes, MOVW/MOVT-computed values, runtime-patched literals |
| Direct `B`/`BL` with recomputed target `0x00000B34` | none | `BLX(imm)` range, register targets, other stages/cores |
| `blx`/`B` to `0x40000200` | only the stub literal slot `0x401ED170` | indirect/computed calls, earlier-stage entry |
| Direct branch to `0x40000338` | only `b` at `0x4000022C` | same |
| CP15 words in the stub body `[0x401ED070,0x401ED15C)` | none | none material (word-mask census) |
| In-slice writer of a VA-0 mapping | only the `0x400010A0` builder (gated on chip-rev==0) | the pre-existing table (outside the slice) |

### 5.2 Alternatives considered

| Alternative | Assessment |
|---|---|
| `0xB34` is an in-image function (VA `0x40000B34`) | **Refuted for a working call.** That VA is data (`0x00005791`); the low VA `0xB34` is not `0x40000B34` unless the image is physically at PA 0, which is unproven and would make both callers jump into data. |
| `0xB34` is a vector/exception entry | **Refuted.** No vector slot holds it; `VBAR=0x40000000`; the call is a literal → register → `blx`. |
| `0xB34` is a "jump to payload" / entry trampoline | **Unlikely.** It is a *call* that returns (next instruction executes), and it receives `(start,length)`, not an entry/arg vector; the caller then does its own `blx pbaseBuf`. |
| `0xB34` is a fixed "flush all caches" routine | **Unlikely.** Both callers compute and pass a specific range; the recovery loader calls `0xB24` per block and `0xB34` for a specific 0x674-byte block. A range service fits; a fixed flush would make the range computation pointless. |
| `0xB34` is a print/status service | **Unlikely.** It is called immediately before executing freshly written code (and before IRQ re-enable), with no status string near the call; the loader's print service is the separate low `0x2700`/`0x788` family. |
| The low page is RAM written by the APP at runtime | **Inconsistent with AP=0b101 (PL1 RO).** An earlier stage could install content before the mapping, but the APP cannot under this descriptor. |
| The runtime low-page mapping differs from the in-slice one | **Possible.** The builder is gated; the earlier-stage table is not in the slice. This is why the mapping is graded PROVISIONAL, not PASS. Either way the target content is outside the APP slice. |

### 5.3 Blind spots (explicit)

Computed/indirect calls and tables; `BLX(imm)`; other cores and other boot stages; the runtime
first-level table for VA `0x40000000` and VA 0; the physical load address of the APP image; the
contents of PA `0..0xFFFF`; `PRRR`/`NMRR` on CPU0 (cacheability of both windows); the DMA controller's
acceptance of the addresses; whether the recovery loader is entered at cold boot or only through the
stub special case; and the `BKPT` fate in the assert path (F37). Negative statements above are scoped
to the APP slice and the named search, not to the system.

---

## 6. What static analysis of the APP slice cannot establish

1. The bytes/operation at PA `0xB34` (the service body).
2. The runtime content of the low-window translation (in-slice builder vs earlier-stage table).
3. Whether the low page is mask ROM, a resident SRAM service, or something else.
4. Whether the image is physically at PA 0 (the `bic` is a DMA-bus transform, not an MMU map).
5. That `0xB34` covers the destination range exactly (alignment/end arithmetic).
6. That the composed route executes on-device (unchanged; no runtime claim here).

---

## 7. Reproducibility

```
python3 scripts/disassembly/t161_lowva_call.py        # exit 0, 126 checks, 126 passed
```

* Script SHA-256: `c67c38a935712c17a2917a414cc727f9cb993a31496f50fa4bade30e6b5fa34f`
* Output SHA-256 (two consecutive runs byte-identical): `fc7f8bdf3dc2af3d20922e89fcf50d9cda20a26211b41d98fa8d65384d835551`
* Input gate: `xhalf.load_slice("app").verify()` — missing/size/hash mismatch exits 2.
* The script's checks are grouped C1–C9; C8 is the pre-DMA order/direction proof, C9 the stub-buffer
  I-cache proof. Every word cited in this report is asserted there (or is a Capstone cross-check
  recorded below).
* Capstone 5.0.7 cross-check of the decisive words (listing only):
  `0x401ED130 ldr r3,[pc,#0x34]`; `0x401ED134 blx r3`; `0x40000634 ldr r3,[pc,#0x198]`;
  `0x40000638 rsb r1,r0,r2`; `0x4000063C blx r3`; `0x400010A4 movw r1,#0x5615`;
  `0x401EB344 ldr r3,[pc,#0xb8]`; `0x40002958 mcr p15,#0,r0,c7,c5,#1`;
  `0x4000295C mcr p15,#0,r0,c7,c5,#7`.
* Failures during development (all fixed in my own script, none in another agent's file): three
  guessed words (`0x400005F4`, `0x4000118C`, `0x4002A958`) were corrected to the actual encodings
  (`E59F11B0`, `E2534000`, `E8BD80FE`); no claim in this report rests on a guessed word now.

---

## 8. Single best next experiment

**Decode the low-memory service body itself.** The smallest decisive step is to obtain a read of
physical `0x00000000..0x0000FFFF` (boot ROM / low-memory page) from a full-flash or BootROM artifact,
then disassemble `0xB24` and `0xB34` (≈8 instructions each). Expected on the current hypothesis:
`0xB34` begins a CP15 `c7,c5,1` (and possibly `c7,c11,1`) loop over `[r0,r0+r1)`; `0xB24` is its
D-side counterpart. Any non-CP15 body (print, jump table, register restore) refutes §3.3.

If no artifact exists, the smallest **device** alternative is a single runtime capture at the call —
record `PC` entering `0xB34` and the first ~8 instructions during an approved state-6 run. That is a
hardware step and remains behind the existing owner approval gate; this task did not perform it.

Secondary (only if the service body is obtained): check whether the earlier-stage first-level table
maps VA `0x40000000` to PA 0 or elsewhere, which would also settle the "image at PA 0" question in
T-094 §3.

---

## 9. Handoff summary (for the research lead)

* **Result/grade:** **PASS-earlier-stage** for the fork. Call provenance and target mechanism are
  **PASS**; the low-page mapping bits are **PASS/PROVISIONAL**; the target's operation is
  **INCONCLUSIVE** (PROVISIONAL-strong: by-MVA code-range cache maintenance, most likely I-cache/BPI
  invalidate); the stub buffer's I-cache maintenance is **PASS (DIRECT, in-slice)**; the destination's
  post-DMA I-cache link is **INCONCLUSIVE**, dependent on the out-of-slice service at PA `0xB34`.
* **New evidence:** a second APP `0xB34` call site at `0x4000063C` in the in-slice backdoor/recovery
  loader (`0x40000338`), with `(0x3F000000, 0x674)` after a CPU code copy, plus the `0xB24`/`0x4E34`
  sibling family and the loader's "write image → sync → `blx 0x40000000`" sequence. This converts the
  `0xB34` question from "unresolved low-VA call" to "a fixed low-memory code-sync service whose body
  is the missing artifact".
* **Reframing for the lead:** `0xB34` is **not** the I-cache maintenance for the stub buffer
  `[buf,buf+0x800)` — that is already named and complete in-slice. It is the *destination* coherency
  candidate. The primitive's static chain is therefore complete up to the destination-cache step; the
  remaining gap is an artifact, not an instruction.
* **Remaining uncertainty:** the service body/operation; the runtime low-window mapping; whether the
  destination range is covered exactly; the image's physical placement.
* **Reproducible artifacts:** this report and
  `scripts/disassembly/t161_lowva_call.py` (hash above), committed as `T-161: the 0x00000B34 low-VA call`.
* **Not done / not promoted:** no Linear/Notion write, no finding promotion, no UPD analysis, no
  runtime claim, no hardware step.
