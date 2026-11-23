# T-182 — the UPD's `0x100002F0` secondary-entry window: writer census and final disposition

**Task:** `T-182` (`disassembly-analyst`, Linear `XHF-331`) · **Date:** 2026-11-22 ·
**Charter:** owner blanket offline-analysis permission (2026-11-22, recorded on Linear
`XHF-13`). Offline, read-only static analysis only. No device, hardware, network,
emulation or firmware execution. `firmware/` was not modified; nothing was extracted;
the **UPD slice was opened** (this task's scope), the **APP slice was not re-derived**
(cited from T-178/T-183), and the legacy `fujifilm-firmware-playground` repository was
not read. No Linear or Notion writes. This report is **investigative and not promoted** —
the lead decides grades after independent validation.

**Question (the final disposition of the T-177 lead, per T-178's named follow-up).**
T-178 (@ `882a911`, validated by T-183 @ `326902a`) established that the APP's
`[0x100002F0,0x100002F4)` reader is dead code and that no APP-reachable writer exists.
Does the **first-stage/UPD image** write the window? If a writer exists, is the value an
image-range code address (a "first stage supplies the secondary-core entry" mechanism),
a small constant, or a config value? If no writer exists, the register is dead in both
held images and the T-177/T-178 lead closes as context.

---

## 0. Bottom line and fork grade

**`PASS-dead-in-both` (writer sense).** The UPD contains **zero stores** to
`[0x100002F0,0x100002F4)`. Its only access to the window is a **word load** at
`0x400003D4`, inside the reset handler's secondary-core poll. The only real writer in
the neighbourhood is a **different register**: `0x400003F8` stores `0x40000000` to
`[0x100002F4,0x100002F8)`, in a helper at `0x400003EC` that has **no static reference**
in the image.

The UPD's poll is *more* reachable than the APP's: it is the direct secondary-core path
of the reset handler, with **no override slot**. But the only in-image write to the
`0x2F4 = 0x40000000` release word is itself in an unreferenced helper, and the image
shows no other core-start path. So, as far as the UPD's own code goes, no core reaches
the poll, and no held image supplies a value. The slot is a firmware/ROM-provided
secondary entry that neither image fills.

| Fork | Grade |
|---|---|
| **`PASS-dead-in-both`** | **PASS** — zero UPD stores to the window; no APP writer (T-178); the UPD read is structurally reachable only on a non-boot core, with no in-image supplier and a dead release path |
| `PASS-first-stage-writer` | **rejected** — the only UPD neighbourhood writer targets `0x2F4`, not `0x2F0`, and is unreferenced; its value is the image/vector base, not a `0x2F0` entry |
| `INCONCLUSIVE` | only outside the two held images: a pre-UPD Boot ROM or a runtime agent could write the window; that is a declared blind spot, not evidence of a mechanism |

**Composition relevance: none as a route claim.** This is a context disposition. The
UPD's `0x2F0` poll is part of an AMP bring-up skeleton; the APP later replaced it with
the `[0x40000060] = amp_boot_main` override. Neither image fills the slot, so the
T-177/T-178 lead closes.

---

## 1. Provenance, reproduction, address model, instruction mode

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (context only; not opened) |
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` = container `[0x000200,0x0A2C00)` |
| UPD size / SHA-256 | **666,112 B** (`0x0A2A00`) / `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` (**recomputed**, matches the pin) |
| Pinned hash sources | `tests/t162-validate.py` line 31 (`UPD_SHA = "4bdcdb…"`); `scripts/analysis/xhalf.py` line 106 (`UPD_SHA256 = "4bdcdb…"`); also `tests/t014-verify.py`, `tests/t016-verify.py`, `tests/t023-lifecycle-audit.py`, `tests/t035-probe.py`, `tests/t042-bytes.py` |
| Tools | Python **3.14.6**; `scripts/analysis/xhalf.py` (hash gate, branch/literal primitives); Capstone **5.0.7** ARM/LE for the forward walk and listing only. Every asserted word and every raw candidate is re-derived from raw little-endian masks; branch targets are recomputed with `xhalf.branch_target`. |
| Reproduction | `python3 scripts/disassembly/t182_upd_entry_word.py` → **68 PASS, 0 FAIL**, exit 0, ~1.2 s; deterministic (two consecutive runs byte-identical). Fails closed (exit 2) on slice size/hash mismatch before decoding a word. Script SHA-256 `6c260abd0689064d68d71e0f15bc0c960bb89408fa199151e69d0fc8d99b7fca`. |
| APP context | `research/disassembly/T-178-secondary-core-word.md` @ `882a911`; validated by `research/validation/T-183.md` @ `326902a`. The APP slice was **not** reopened for this task. |

**Address model.** `VA = 0x40000000 + slice_offset` for the UPD (**PROVISIONAL** link
mapping established by T-072 §0.1 and T-156; physical load address UNKNOWN). Absolute
container offset = `0x200 + slice_offset`. Every range below is **end-exclusive**.
The window `0x100002F0` is **outside** the slice — it is SoC register space, and the
image establishes no initial value for it. No physical address is invented.

**The UPD is the earliest *held* image, not the mask ROM.** The container's first
component is the updater at `[0x000200,0x0A2C00)`; the APP follows at
`[0x8FE3D20,0x9E1C120)`. A pre-UPD Boot ROM is not in the supplied container. This is
the principal scope boundary for the verdict.

**Validated UPD context (cited, not re-derived).** The updater's VFS letter table, its
media-strap backend selection (`[0x10000058] & 0xE0`), and its `boot <file>` monitor
command are T-156/T-072/T-041 material. They establish that the UPD is a complete
updater/monitor image with a shell, not a bare boot stub. They do not affect the window
census: the window is SoC GLOB register space, not a file or a loaded stage. This task
does not re-derive the letter table, the media strap or the NAND-loaded stages.

### 1.1 Instruction mode — A32/LE from the image's own entry context

The UPD's own vector table and reset handler establish A32/LE without relying on the SoC
family name:

* file offset 0 is a 7-entry ARM exception vector table of `B` words
  (`EA0000CE EA00008F EA000092 EA000099 EA00009C EA0000A0 EA0000B9`), all targets
  4-aligned and in-image; word 0 targets `0x40000340`;
* the reset handler uses ARM-only privileged instructions: `mrc p15,0,r1,c0,c0,5`
  (MPIDR), `movw/movt`, `msr cpsr_c`, `cps`, `mcr p15,0,r3,c12,c0,0` (VBAR),
  `dmb/dsb/isb`, `wfe`, `sev`;
* the literals resolve to printable strings and in-image data under LE-A32.

The multi-hypothesis discrimination for this exact slice was done by T-072 §0.2 and is
cited, not re-derived:

| Hypothesis | direct branches | targets in image | PC-relative literals → printable string | vector words 0x00–0x18 that are branches |
|---|---:|---:|---:|---:|
| **ARM A32 little-endian** | **30,126** | **96 %** | **4,352** | **7 / 7** |
| ARM A32 big-endian | 7,726 | 31 % | 0 | 0 / 7 |
| Thumb T32 little-endian | 12 | 75 % | 0 | 0 / 7 |
| AArch64 little-endian | 0 | — | 0 | n/a |

The literal-pool result is the decisive discriminator: only LE-A32 resolves thousands of
`ldr Rt,[pc,#imm]` sites to printable text. The residual 4 % out-of-image branch targets
are consistent with interworking/data-in-code; no site used here is affected. A32 is
therefore the working mode. A bounded Thumb-2 MOVW/MOVT cross-check (§2) found no pair
that materialises the window or the `0x10000000` base; a computed Thumb path remains a
blind spot (§6).

> **Correction to a historical label.** T-012 §2.4 calls the reset-handler read
> `mrc p15,0,r1,c0,c0,5` “CP15 Main ID Register (MIDR)”. The selector `c0,c0,5` is
> **MPIDR**, not MIDR (`c0,c0,0`). The code's use of bit 0 at `0x4000034C` and bits 1:0
> at `0x400003C4` is consistent with MPIDR `Aff0`, not MIDR. T-183 independently found
> the same MPIDR idiom in the APP (8 `MRC p15,c0,c0,5` reads, 0 MIDR reads). This is a
> label correction, not a change to the UPD bytes or to T-012's other claims.

---

## 2. Method — a two-direction census, not a site list

The question is a 4-byte window, so the only defensible census is instruction-level and
exhaustive over the 666,112-byte slice. The UPD has **no persisted function index**
(`scripts/analysis/locate.py` and `research/tooling/firmware-2.00-app-index.json` cover
the APP only), so the census is bespoke and fail-closed on the UPD hash.

### 2.1 Raw candidate generation (independent of Capstone)

Every aligned 32-bit word is tested with raw masks:

| Rule | Search | Rationale |
|---|---|---|
| A1 | single data transfer, `I=0`, immediate in `0x2F0..0x2F7` | the only offsets that can reach the window from the `0x10000000` base; the forward walk covers all offsets through derived bases |
| A2 | single data transfer, `I=1` (register offset) with a base resolved to `0x10000000`; media-space encodings excluded (`I=1` with bit 4 set) | the second addressing mode; the exclusion matters — `UBFX`-class words otherwise decode as SDTs; the forward walk covers all tracked register-offset accesses |
| A3 | data-processing immediate with rotated immediate `0x10000000` | base materialisation |
| A4 | `MOVW`/`MOVT` with the correct `imm4:imm12` field in `0x2E0..0x2FF` or `0x100002E0..0x100002FF` | another base/offset form |
| A5 | extra load/store (`STRH/STRD/…`) with immediate in `0x2F0..0x2F7` | `STRD` can write two words; `STRH` a halfword; the only offsets that can reach the window |
| A6 | `LDM`/`STM` base ranges through tracked bases, plus the base-materialisation range check | a multi-register store can cover the window from a nearby base |
| A7 | every `LDR`-literal pool word whose *value* is in the window, plus every literal word in `0x10000200..0x10000300` | the literal form of a base or a window address |
| A8 | bounded Thumb-2 `MOVW`/`MOVT` pair scan | cross-check the A32 mode; see §2.4 |

### 2.2 Base resolution and the forward walk

The raw scan identifies candidates; the decisive census is a **bounded forward abstract
walk from every `mov Rd,#0x10000000` site** (271 sites). A 12-bit SDT offset can reach
`0x100002F0` from any base in `0x0FFFF2F1..0x100012EF`; the walk tracks the upper side,
`0x10000000..0x100012FF`, and the lower side is checked for materialisations below. The
walk tracks all registers that hold a value in that range through:

* `mov Rd,#imm`, `movw/movt`, `mov Rd,Rm`;
* `add/sub/orr` with an immediate or a second tracked register;
* `ldr Rd,[pc,#imm]` with an in-slice pool value;
* `ldm/stm` base + register-list ranges (values *loaded by* `ldm` are not propagated;
  that is part of the opaque-base blind spot).

At every ordinary memory operand it records the effective address; at every `ldm/stm`
it records the base range. It follows fall-through, conditional branch targets and
unconditional branch targets; it stops at `bx`/`blx`, `pop {…,pc}` and `ldm {…,pc}`.
A `bl` is followed only on its fall-through (a base passed to a callee is a declared
blind spot). The walk is deterministic, capped at 250,000 walk steps, and its visited set is
keyed by `(address, tracked-register state)`.

**Result:** 271 materialisations, 8,156 walk steps, and exactly **two** accesses in
the window/neighbour range:

```
0x400003D4  ldr r1, [r0, #0x2f0]   -> 0x100002F0   (read)
0x400003F8  str r0, [r1, #0x2f4]   -> 0x100002F4   (write, neighbour)
```

No walk produced a store to `0x100002F0`. No walk produced any other `0x100002E0..0x100002FF`
store.

### 2.3 Independent back-checks

The forward walk alone is not the census. It is cross-checked by:

* the raw SDT store census (A1/A2) — exactly four candidate stores with offset
  `0x2F0..0x2F7` and `Rn != PC`; each base resolved by hand (§3);
* the extra load/store census (A5) — **zero** stores with offset `0x2F0..0x2F7`;
* the register-offset census (A2) — exactly five accesses with a base resolved to
  `0x10000000`; each address computed (§3.3);
* the materialisation census (A3/A4/A7) — 271 `mov #0x10000000`, zero
  `LDR`-literal of `0x10000000`, zero `MOVW/MOVT` pair in `0x10000000..0x100002FF`,
  zero `ADD/SUB/ORR #0x2F0..0x2F7`, zero literal word equal to the window;
* the lower-side reach check — no `mov`/`movw`/`movt`/literal materialises a base in
  `0x0FFFF000..0x10000000` (the range from which a positive 12-bit offset can reach the
  window);
* the helper-reference census (§3.4) — zero branches, literals, `MOVW/MOVT` pairs,
  unaligned occurrences and `ADR` forms for `0x400003EC`;
* the Thumb-2 pair scan (A8) — zero window/base pair, with a synthetic
  `movw #0x02f0`/`movt #0x1000` positive control that decodes to `0x100002F0`.

### 2.4 Negative controls built into the script

* `0x40005780` `ldr r0,[pc,#0x2f0]` is a PC-relative pool load (`Rn=PC`); it must not
  appear as a base+offset window access.
* `0x40058498`, `0x40058810`, `0x4005882C` are object-field stores at `[r4,#0x2f0/0x2f4]`;
  their `r4` is `r0` at the function entry `0x40058294` (`mov r4,r0 @0x400582A0`), so
  they must be classified as object-relative, not `0x1000xxxx`.
* `0x400706BC` `str r0,[r3,r4,lsl #2]` uses `r3 = 0x400A2380` (pool `0x400706C8`) and
  `r4 = r0` (argument), so its address is `0x400A2380 + 4*r4`, not the window.
* `0x4008E758` `0x100002FC` is a data value in the GLOB block-end table, not a base;
  it has zero `LDR`-literal references.
* `0x40090038` `movtpl r5,#0x1000` is an ASCII word (`\0PAS`) inside the string table
  `FAIL\0PASS\0…`, not a code pair.
* `0x40000428` `str r1,[r2,#0x60]` writes `0x10000060`, a nearby GLOB register, not the
  window.

---

## 3. (a) Writer census — every store to the window and the neighbour

### 3.1 The window `[0x100002F0,0x100002F4)` — **zero stores**

The raw SDT census over every aligned word finds exactly **one** access to the window:

| # | site | word | instruction | address | base | classification |
|---:|---|---|---|---|---|---|
| R | `0x400003D4` | `E59012F0` | `LDR r1,[r0,#0x2f0]` | `[0x100002F0,0x100002F4)` | `r0 = 0x10000000` (`@0x400003D0`) | **UPD reset-handler secondary-core poll** (§4) |

There is **no store** of any width to the window:

* no `STR`/`STRB`/`STRH`/`STRD` with a resolved base `0x10000000` and offset
  `0x2F0..0x2F3`;
* no register-offset store with a base resolved to `0x10000000` and an offset that
  reaches `0x2F0..0x2F3`;
* no `STM` whose base range covers the window;
* no `MOVW/MOVT`, literal-pool or `ADR` form materialises `0x100002F0`;
* no `ADD/SUB/ORR` immediate in `0x2F0..0x2F3`;
* no Thumb-2 pair materialises the window.

Rare store classes: the forward walk records single-memory-operand instructions
(`STC`/`VSTR`; `SWP`/`STREX` when Capstone exposes the operand) through tracked bases;
none reaches the window. VFP multi-register stores (`VSTM`/`VLDM`) are not covered by
the ARM `LDM`/`STM` decoder; they would need a base in `0x10000200..0x100002F0`, and no
instruction materialises such a base. A computed base in these classes remains a blind
spot (§6.2).

The four raw SDT **candidates** with offset `0x2F0..0x2F7` are classified in §3.2; only
one is a real SoC store, and it targets the neighbour.

### 3.2 The neighbour `[0x100002F4,0x100002F8)` — exactly one real store

The same raw census finds **four** word-store candidates with offset `0x2F0..0x2F7`:

| # | site | word | instruction | address | base resolution | classification |
|---:|---|---|---|---|---|---|
| 1 | `0x400003F8` | `E58102F4` | `STR r0,[r1,#0x2f4]` | `[0x100002F4,0x100002F8)` | `r1 = 0x10000000` (`mov @0x400003F0`); `r0 = 0x40000000` (`mov @0x400003F4`) | **real `0x2F4` release/park write**, in the helper `0x400003EC` |
| 2 | `0x40058498` | `E58422F4` | `STR r2,[r4,#0x2f4]` | `r4 + 0x2F4` | `r4 = r0` at function entry `0x40058294` (`mov r4,r0 @0x400582A0`) | **object field**, not SoC space |
| 3 | `0x40058810` | `358452F0` | `STRLO r5,[r4,#0x2f0]` | `r4 + 0x2F0` | same `r4 = r0` argument | **object field**, not SoC space |
| 4 | `0x4005882C` | `E58452F0` | `STR r5,[r4,#0x2f0]` | `r4 + 0x2F0` | same `r4 = r0` argument | **object field**, not SoC space |

The object-field classification is not a guess. The same function uses
`[r4,#0x29c]`, `[r4,#0x2d8]`, `[r4,#0x2ec]`, `[r4,#0x2f0]`, `[r4,#0x2f4]`,
`[r4,#0x2f8]` as a structure, and starts with

```
0x40058294  push {r0,r1,r2,r4,r5,r6,r7,lr}
0x400582A0  mov  r4, r0          ; r4 = caller-supplied object pointer
0x400582A8  add  r6, r0, #0x2d8
```

so the addresses are object-relative, not `0x1000xxxx`.

**Extra load/store census:** zero stores (`STRH/STRD/…`) with offset `0x2F0..0x2F7`.
**Register-offset census:** the only five accesses with a base resolved to
`0x10000000` are:

| site | instruction | resolved effective address | classification |
|---|---|---|---|
| `0x400706BC` | `STR r0,[r3,r4,lsl #2]` | `0x400A2380 + 4*r4` (`r3` from pool `0x400706C8`; `r4` = arg) | object/table store |
| `0x40072B48` | `LDRH ip,[r1,r3]` | `0x10000108` (`r1=0x10000000`, `r3=0x108`) | GLOB read |
| `0x40072B5C` | `STRH r2,[r1,r3]` | `0x10000108` | GLOB write |
| `0x40075F04` | `LDRH r2,[r3,r2]` | `0x10000324` (`r3=0x10000000`, `r2=0x324`) | GLOB read |
| `0x40075F48` | `LDRH r2,[r3,r2]` | `0x10000314` | GLOB read |

None is in the window. The register-offset form therefore adds no writer.

**`LDM`/`STM`:** no instruction materialises a base in `0x10000200..0x10000300`
(MOV/MOVW/MOVT/literal), and a base of `0x10000000` covers at most `0x1000003C` with a
16-register list, so no `LDM`/`STM` can reach `0x2F0`. The only literal word in the GLOB
tail (`0x100002FC` at `0x4008E758`) has zero `LDR`-literal references and is a data
constant (§4.3).

### 3.3 The materialisation census in detail

| Form | Count in the UPD | Window/neighbour relevance |
|---|---:|---|
| `mov Rd,#0x10000000` | **271** | the complete base-materialisation set; forward-walked |
| `ldr Rd,=0x10000000` (LDR-literal) | **0** | none |
| `movw/movt` pair in `0x10000000..0x100002FF` | **0** | none |
| `ldr Rd,=0x10000200..0x100002FF` | **0** | none |
| `add/sub/orr #0x2F0..0x2F7` | **0** | none |
| `mov Rd,#0x2F0/0x2F4` small constant | **3** | passed as the third argument to a log/format helper (consistent with a line number); not bases |
| `movw/movt` imm16 `0x2F0..0x2F7` | `0x2F2`, `0x2F5`, `0x2F6` only | small constants, no `0x2F0/0x2F4`; no pair forms a base |
| literal word equal to `0x100002F0..0x100002F7` | **0** | none |
| Thumb-2 `movw/movt` pair yielding `0x10000000..0x100002FF` | **0** | bounded cross-check |

The three `mov #0x2F0/0x2F4` instructions are exactly:

```
0x40024FA8  mov r2,#0x2f4   ; followed by bl 0x4007ac04  (log/format)
0x4002CACC  mov r2,#0x2f0   ; followed by bl 0x4007ac04
0x4004EE20  mov r2,#0x2f4   ; followed by bl 0x4004e6a4
```

They are passed as the third argument (`r2`) to the log/format helper (consistent with a
source line number), not used as bases. The script asserts each is immediately followed
by a `bl` and that no `ADD/SUB/ORR` immediate in `0x2F0..0x2F7` exists anywhere.

### 3.4 The `0x400003EC` helper has no static reference

The helper that writes `0x2F4` is at `0x400003EC..0x40000408`:

```
0x400003EC  dmb sy
0x400003F0  mov r1, #0x10000000
0x400003F4  mov r0, #0x40000000
0x400003F8  str r0, [r1, #0x2f4]
0x400003FC  dsb sy
0x40000400  sev
0x40000404  bx  lr
```

Whole-slice reference census for `0x400003EC`:

| Reference form | Count |
|---|---:|
| `B`/`BL`/`BLX(imm)` target | **0** |
| aligned 32-bit literal word | **0** |
| `MOVW`/`MOVT` pair | **0** |
| unaligned 4-byte occurrence | **0** |
| `ADR` (`add/sub Rd,pc,#imm`) | **0** |

The helper sits immediately after the secondary poll's `bx r1` (`0x400003E8`). It is
*not* fall-through: `bx` is unconditional. The only theoretical entry from the poll is
if the polled word at `0x2F0` itself equals `0x400003EC`; then the helper would run,
write `0x2F4 = 0x40000000`, `sev`, and return to `0x400003D0` (the poll) via `bx lr`
(`lr` was set to `0x400003D0` at `0x400003E4`). But no held image writes `0x2F0`, so
this circular path is not entered. The helper is dead code in the UPD.

---

## 4. (b) Value semantics and the read path

### 4.1 The `0x2F0` read is a callable code address

```
0x400003C0  mrc  p15,0,r0,c0,c0,5    ; MPIDR
0x400003C4  tst  r0, #3              ; Aff0[1:0]
0x400003C8  bne  0x400003D0          ; non-boot core
0x400003CC  b    0x40000408          ; boot core continues
0x400003D0  mov  r0, #0x10000000
0x400003D4  ldr  r1, [r0, #0x2f0]    ; the WORD
0x400003D8  cmp  r1, #0
0x400003DC  wfeeq
0x400003E0  beq  0x400003D4          ; poll while zero
0x400003E4  sub  lr, pc, #0x1c       ; lr = 0x400003D0
0x400003E8  bx   r1                  ; call it; re-poll on return
```

The word is **used as code**: `bx r1`, with `lr` pointing back at the poll. The contract
is "call this entry repeatedly, forever". This is the same semantics T-178 established
for the APP (`T178-C5`), but here the path has **no override slot**; the UPD's gate has
the same instruction shape as T-177's abbreviated APP snippet, without the APP's
override. The APP later inserted `[0x40000060] = 0x4000148C` (`amp_boot_main`)
and `bxne`, making its poll the untaken fall-through (T-178 §4.5). The UPD is the
earlier, un-overridden form.

### 4.2 The `0x2F4` write is a release/park word

The helper writes **`0x40000000`**, the UPD's image base and the exact value programmed
into `VBAR` at `0x400003B8`:

```
0x400003B0  movw r3, #0
0x400003B4  movt r3, #0x4000        ; r3 = 0x40000000
0x400003B8  mcr  p15,0,r3,c12,c0,0  ; VBAR = 0x40000000
0x400003BC  isb
...
0x400003F4  mov  r0, #0x40000000
0x400003F8  str  r0, [r1, #0x2f4]   ; release/park word
0x400003FC  dsb  sy
0x40000400  sev
```

`0x40000000` is the vector-table base: a core released onto it fetches
`b 0x40000340` and enters the reset handler. On a non-boot core that means the `0x2F0`
poll. The value is therefore an **image-base release target**, not a `0x2F0` entry and
not a small constant. It is the standard AMP release idiom, and it matches T-178's APP
side: five of the APP's six `0x2F4` writers store `0x40000000`, one stores `0`
(park); the APP's first helper also does `dsb; sev` (T-178 §5). The UPD's single writer
is the same mechanism in a smaller, unreferenced form.

### 4.3 The GLOB block context

The UPD contains its own block-boundary table at `0x4008E74C`; each row is
`{char *name; u32 last_address}`:

| row | name | last address |
|---|---|---|
| 0 | `0x4009A768` "Chip revision ID" | `0x10000100` |
| 1 | `0x4009A779` **"GLOB"** | **`0x100002FC`** |
| 2 | `0x4009A77E` "CPU" | `0x10001FFC` |
| 3 | `0x4009A782` "CDSP" | `0x100020FC` |
| 4 | `0x4009A787` "CQ" | `0x100110FC` |
| 5 | `0x40095AAE` "DMA" | `0x100037FC` |
| … | … | … |

The table is consumed by a block-summary function at `0x400660E0` (base literal at
`0x400660EC` → pool `0x4006612C` = `0x4008E74C`; 12 rows, `cmp r4,#0x60`), which reads
`[last_address]` and formats `{name, value}`. The GLOB block
therefore ends at `0x100002FC`, and the window `0x100002F0..0x2F4` lies **inside GLOB**,
8–12 bytes before the block end. The table does **not** name `0x2F0` or `0x2F4`
individually; the specific register name remains **UNKNOWN**. What it establishes is
that the window is SoC GLOB register space, not image data, and that the UPD itself
treats `0x100002FC` as a readable register.

The `0x100002FC` value at `0x4008E758` is a **data constant** in this table. It has zero
`LDR`-literal references (`xhalf.literal_refs(0x100002FC) == []`); the table function
loads it from the row and dereferences it to read the register. It is not a base
materialisation and not a writer.

### 4.4 Reachability of the `0x2F0` poll

| Link | Grade | Evidence |
|---|---|---|
| L0 vector word 0 = `b 0x40000340`; `VBAR = 0x40000000` | **DIRECT** | `0x40000000 = EA0000CE`; `@0x400003B8` |
| L1 reset handler reads MPIDR and sets per-mode stacks | **DIRECT** | `0x40000340 = EE101FB0`; `@0x40000344..0x40000390` |
| L2 gate reads MPIDR again, `tst #3`, `bne 0x400003D0` | **DIRECT** | `0x400003C0..0x400003C8` |
| L3 boot core (`Aff0==0`) takes `b 0x40000408`, never the poll | **DIRECT** | `0x400003CC = EA00000D` |
| L4 non-boot core polls `[0x100002F0]`, `wfe` while zero, `bx` it | **DIRECT** | `0x400003D0..0x400003E8` |
| L5 who writes `0x2F0` | **UNKNOWN / no writer in the UPD** | §3 |
| L6 who writes `0x2F4` to start a core here | **one dead helper** `0x400003EC` | §3.4 |
| L7 external stage or runtime agent | **UNKNOWN** | outside the held images |

Static branch targets confirm the gate is the only entry: the only `B`/`BL` to
`0x400003D0` is the MPIDR gate at `0x400003C8`; the only branch to the load
`0x400003D4` is the poll's own `beq` at `0x400003E0`; no static branch targets
`0x400003E8` or `0x400003EC`. The `bx r1` target is dynamic, but it is the value the
poll reads, not a code path into the poll.

The poll is **structurally reachable** from the vector table, but only on a non-boot
core. The only in-image write to the `0x2F4` release word is the `0x400003EC` helper, and
it is unreferenced; the image contains no other write to `0x2F4` and no other
core-start sequence was identified. Therefore, as far as the UPD's code shows, no core
reaches the poll. If a pre-UPD
stage or an external agent starts a secondary core at `0x40000000`, the core reaches the
poll and waits forever unless that stage also writes `0x2F0`. That is the only remaining
mechanism, and it is outside the held images.

---

## 5. (c) Verdict and alternatives

### 5.1 Fork

**`PASS-dead-in-both` (writer sense).**

* *No writer in the UPD:* zero stores to `[0x100002F0,0x100002F4)`; the only access is a
  read. The neighbour `0x2F4` has one real writer, in an unreferenced helper.
* *No writer in the APP:* T-178's six byte stores are in the watchdog HAL; only the
  reachable invocation writes `[0x2F2] = 0`; the read path is dead via
  `[0x40000060] = amp_boot_main`; the `hop ∈ {1,2,3}` arms are unreachable. T-183
  sustained this.
* *Not influenceable:* neither image can supply a callable entry word. The UPD's read is
  more reachable than the APP's, but its only in-image write to the release word is dead
  and its slot has no supplier.
* *The lead closes as context:* the register is a firmware/ROM-provided secondary entry
  that neither held image fills. It is not an APP influence and not a route.

`PASS-first-stage-writer` is **rejected**: the only UPD neighbourhood writer targets
`0x2F4`, not `0x2F0`, and writes `0x40000000` (the vector base). It is a release/park
value, not a `0x2F0` entry, and it is dead code.

### 5.2 Alternatives considered

1. **"The UPD writes `0x2F0` with an image-range code address."** Rejected: no store of
   any width to the window; the only `0x2F0` access is a load. The `0x2F4` helper writes
   `0x40000000` to a different register.
2. **"The `0x2F4` helper is the first-stage supplier of the `0x2F0` entry via a computed
   path."** No direct branch, literal, `MOVW/MOVT`, unaligned word or `ADR` references
   the helper. The only static entry is through the `0x2F0` slot itself (if it held
   `0x400003EC`), which no image writes. Unsupported.
3. **"The object-field stores at `0x40058498`/`0x40058810`/`0x4005882C` are the window."**
   Rejected: `r4` is the caller-supplied object pointer; the same function uses a
   structure at `r4+0x29c..0x2f8`, and the addresses are not `0x1000xxxx`.
4. **"The GLOB table's `0x100002FC` is a base materialisation."** Rejected: it is a data
   value in an 8-byte `{name, last_address}` row; it has zero `LDR`-literal references;
   the table function dereferences it only to read the last GLOB register.
5. **"The UPD's `0x2F4` write is a small constant/config value."** Partly: it is a fixed
   `0x40000000`, but that value is the image/vector base, and the register is a
   release/park word, not a config or a `0x2F0` entry. The purpose is **PROVISIONAL**
   (the consumer is the SoC/ROM, not the image).
6. **"The `0x2F0` slot is meant to point at the `0x2F4` release helper."** Coherent with
   the layout (helper immediately after the poll; `bx lr` returns to the poll), but no
   held image writes `0x2F0` and the helper has no other reference. Recorded as a
   **PROVISIONAL design inference**, not evidence.

### 5.3 Why this is a context disposition, not a route claim

The UPD's poll and release helper are an AMP bring-up skeleton: a secondary core that
would wait for a code address, and a helper that would release a core onto the vector
table. Neither is wired in this build. Even if a pre-UPD stage filled the slot, the
result would be a secondary-core entry mechanism, not an APP-reachable path, not a
host-influenced path, and not a route to volatile execution or recovery. The T-177 lead
originated from the watchdog HAL's byte block; that block is APP-side and cannot compose
an image address (T-178). The UPD adds no supplier and no influenceable path.

---

## 6. Scoped negatives and blind spots

### 6.1 Scoped negatives

1. *No store of any width to `[0x100002F0,0x100002F4)` exists in the UPD slice.*
   Scope: every aligned word of the 666,112-byte slice; raw SDT (both addressing modes),
   extra load/store, `LDM/STM`, DPI/MOVW/MOVT, literal-pool and Thumb-2 pair scans;
   forward walk from all 271 `mov #0x10000000` sites (8,156 walk steps).
   **Blind spots:** §6.2.
2. *The only real store in `[0x100002F4,0x100002F8)` is `0x400003F8` (`0x40000000`).*
   Scope: same census; the object-field store at `0x40058498` is base-resolved to a
   caller argument and excluded.
3. *`0x400003EC` has no direct static reference.* Scope: whole-slice `B/BL/BLX(imm)`
   scan, aligned literal words, `MOVW/MOVT` pairs, unaligned 4-byte occurrences and
   `ADR` forms. **Blind spot:** a computed/indirect branch or function pointer.
4. *The UPD's `0x2F0` read is not reached on the boot core.* Scope: the `tst #3`/`bne`
   gate at `0x400003C4..0x400003C8` and the `b 0x40000408` at `0x400003CC`.
   **Blind spot:** a non-boot core started by an external stage.
5. *No `MOVW/MOVT` pair or literal materialises the window; no literal or
   `MOVW/MOVT` materialises the `0x10000000` base (only the 271 `mov #0x10000000`
   instructions do).* Scope: all aligned words, both A32 and a bounded Thumb-2 pair
   scan. **Blind spot:** a computed sequence of two or more instructions that builds
   `0x2F0` without a single immediate (e.g. small constants combined arithmetically) is
   not fully excluded; the only `mov #0x2F0/0x2F4` sites are log arguments followed by
   `bl`, and no `ADD/SUB/ORR #0x2F0` exists.
6. *No `LDM/STM` can reach the window.* Scope: no instruction materialises a base in
   `0x10000200..0x10000300`; a `0x10000000` base covers at most `0x1000003C`.
   **Blind spot:** a base loaded from memory at runtime.
7. *No lower-side base materialisation.* Scope: no `mov`/`movw`/`movt`/literal
   materialises a base in `0x0FFFF000..0x10000000`, the range from which a positive
   12-bit offset can reach the window. The forward walk tracks the upper side,
   `0x10000000..0x100012FF`. **Blind spot:** a computed base outside that range combined
   with a large register offset.

### 6.2 Blind spots (explicit)

1. **Pre-UPD Boot ROM / mask ROM.** Not in the supplied container. It could write
   `0x2F0` before the UPD runs. This is the principal residual for the "first stage
   supplies the entry" mechanism; it is outside both held images.
2. **Opaque bases.** A store whose base is loaded from memory (including by `ldm`), or
   passed as a function argument, is not statically resolved. The census resolves every
   `0x10000000` materialisation and the five register-offset candidates; unresolved
   stores are object/stack accesses. A runtime pointer could still reach the window.
3. **Computed/indirect branches and function pointers.** The `0x2F4` helper has no
   direct reference; a computed address could reach it. The `0x2F0` read is direct from
   the vector.
4. **Other bus masters / DMA.** The window is a SoC register; a DMA engine or peripheral
   could write it. The census covers CPU instruction stores only.
5. **Thumb interworking.** The image is A32 at entry; the bounded Thumb-2 `MOVW/MOVT`
   scan found no window pair. A computed Thumb path or a Thumb region not reached by
   the pair scan is not fully excluded.
6. **Other images/stages.** APP (T-178), Linux/zImage, squashfs and the Boot ROM are
   not in this task's scope. Only the UPD slice was opened.
7. **Runtime facts.** Whether an external agent starts a secondary core, the power-on
   value of `0x2F0`, and whether the UPD's reset handler ever runs on a non-boot core
   are not static facts.
8. **Data-region false positives.** The forward walk may enter data regions; it
   over-approximates. No walk produced a window store.
9. **Rare store classes.** Single-memory-operand classes (`STC`/`VSTR`, `SWP`/`STREX`)
   are covered by the forward walk when their base is tracked; none reaches the window.
   VFP multi-register stores (`VSTM`/`VLDM`) are not covered by the ARM `LDM`/`STM`
   decoder and would need a nearby base materialisation, which the census does not find.
   A computed base in these classes is not excluded.

---

## 7. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T182-C1** | Provenance: the UPD slice is 666,112 B, SHA-256 `4bdcdb…`; matches `tests/t162-validate.py` line 31 and `scripts/analysis/xhalf.py` line 106; the script is fail-closed and deterministic | **PASS** |
| **T182-C2** | Instruction mode/entry: A32/LE at `0x40000000`; 7-word vector table, word 0 → `0x40000340`; reset handler uses CP15 **MPIDR** (`c0,c0,5`), `VBAR = 0x40000000`; T-072's four-hypothesis score is the multi-hypothesis evidence; T-012's MIDR label is corrected | **PASS** |
| **T182-C3** | Reset gate: `MPIDR & 3`; boot core → `0x40000408`; non-boot → `0x400003D0`; **no override slot**, unlike the APP's `[0x40000060]`/`amp_boot_main` (T-178) | **PASS** |
| **T182-C4** | `0x2F0` read: word `LDR`, zero-wait, `lr = 0x400003D0`, `bx r1`; the word is a callable code address, re-polled on return | **PASS** (DIRECT) |
| **T182-C5** | Writer census of `[0x100002F0,0x100002F4)`: **zero stores**; raw SDT/extra/LDM/STM/register-offset/literal/MOVW/MOVT/Thumb scans and the 271-site forward walk agree; only access is the load at `0x400003D4` | **PASS** (scoped) |
| **T182-C6** | Neighbour `[0x100002F4,0x100002F8)`: exactly one real store at `0x400003F8`, value `0x40000000`, in helper `0x400003EC`; the helper has zero direct/literal/MOVW/unaligned/ADR references | **PASS** (scoped) |
| **T182-C7** | Value semantics: `0x2F4` is a release/park word written with the image/vector base; `0x2F0` expects a callable code address; they are different registers | **PASS** (mechanics); purpose **PROVISIONAL** |
| **T182-C8** | Reachability: the `0x2F0` read is structurally reachable only on a non-boot core; the only in-image `0x2F4` release writer is dead code; no in-image `0x2F0` writer; as far as the image's code shows, the UPD's own boot flow does not reach the poll | **PASS** (scoped) |
| **T182-C9** | GLOB context: the UPD's own block table names the block ending at `0x100002FC` **"GLOB"**; the window lies in GLOB; no individual register name | **PASS** (observation) |
| **T182-C10** | Verdict fork: **`PASS-dead-in-both`**; `PASS-first-stage-writer` rejected; `INCONCLUSIVE` only outside the held set (pre-UPD Boot ROM/runtime) | **PASS** |
| **T182-C11** | Negative controls: object-field stores, PC-relative `imm 0x2F0` load, GLOB data constant, `0x10000060` write, ASCII `movt #0x1000`, log line-number constants | **PASS** |
| **T182-C12** | Non-goals/route: no runtime claim, no APP re-derivation, no hardware; this is a context disposition, not a route claim | **PASS** |

---

## 8. Reproduction

```sh
python3 scripts/disassembly/t182_upd_entry_word.py
# 68 PASS, 0 FAIL, exit 0, ~1.2 s
```

The script:

* imports `scripts/analysis/xhalf.py` and verifies the UPD size + SHA-256 before reading
  a byte (exit 2 on mismatch);
* re-hashes the slice independently with `hashlib` and compares to the pinned value;
* asserts every cited instruction word at its exact VA from raw little-endian reads;
* recomputes every cited branch target with `xhalf.branch_target`;
* runs the raw candidate census over every aligned word;
* runs the 271-site forward walk with a deterministic visited set and a 250,000-step cap;
* asserts the four store candidates, the five register-offset candidates, the GLOB table
  rows, the helper-reference negatives and the negative controls;
* writes nothing and reads only the UPD slice.

Two consecutive runs produce byte-identical output (verified). Script SHA-256
`6c260abd0689064d68d71e0f15bc0c960bb89408fa199151e69d0fc8d99b7fca`.

---

## 9. Single best next experiment

**Static, cheapest:** if a pre-UPD Boot ROM image or boot trace can be lawfully obtained,
run the same window/neighbour census on it. It is the only remaining held-stage
candidate for a `0x100002F0` writer. If no such artifact is available, no further static
work on the two held images can change the verdict on this question; the lead should
close the T-177/T-178 lead as context.

**Runtime, decisive but owner-gated:** a read-only dump of `0x100002F0` and `0x100002F4`
at the UPD's secondary-core entry (or a boot trace) would show whether an external stage
writes either word. This is a hardware step and is **not** authorized under the current
offline-only permission; it is named as the decisive runtime check, not recommended as
the next action.

**Do not** re-run the APP census; T-178 and T-183 cover it.

---

## 10. Handoff

* **Result and grade:** **`PASS-dead-in-both`** (writer sense). The UPD contains **zero
  stores** to `[0x100002F0,0x100002F4)`; its only access is a word load at
  `0x400003D4`. The only real neighbourhood writer is `0x400003F8`
  (`0x2F4 = 0x40000000`) in the unreferenced helper `0x400003EC`. The UPD's `0x2F0`
  poll is the raw secondary-core path (no override slot), structurally reachable only on
  a non-boot core; the only in-image write to the release word is dead, so, as far as
  the image's code shows, the UPD's own boot flow does not reach it. No held image
  supplies a value. The T-177/T-178 lead closes as context.
* **New evidence:** the UPD reset-handler gate and poll (`0x400003C0..0x400003E8`); the
  `0x2F4` release helper (`0x400003EC..0x40000408`) and its zero-reference census; the
  four raw store candidates with base resolution; the five register-offset candidates;
  the 271 materialisations and 8,156-step forward walk; the GLOB block-end table
  (`0x4008E74C`, "GLOB" → `0x100002FC`); the log line-number constants; the Thumb-2
  cross-check.
* **Remaining uncertainty:** a pre-UPD Boot ROM or runtime agent could write `0x2F0`;
  the individual register name is UNKNOWN; the `0x2F4` purpose is PROVISIONAL (the
  consumer is the SoC/ROM, not the image); opaque runtime bases and DMA/other bus
  masters are not excluded.
* **Reproducible artifacts:** `scripts/disassembly/t182_upd_entry_word.py` (68 checks),
  this report. Commit URL in the handoff message.
* **Failures/corrections (mine, fixed before handoff):** (i) my first raw scan did not
  exclude `MOVW/MOVT` words from the DPI-immediate class and produced three false
  `mov #0x2F0/0x2F4` "ADD/ORR" hits — they are log line-number constants, now classified
  explicitly; (ii) a string-data slice used the wrong end offset and initially failed a
  negative control — corrected; (iii) the `0x40090038` `movt #0x1000` is an ASCII word
  (`\0PAS`) in a string table, not code — now asserted as data; (iv) my first Thumb-2
  pairing scan compared the MOVW second halfword with the MOVT first halfword and could
  not detect a real pair — corrected to pair a MOVW with a same-Rd MOVT within eight
  halfwords, with a synthetic `movw #0x02f0`/`movt #0x1000` positive control. Recorded
  so a validator does not re-derive them as discrepancies.
* **Nothing is promoted**; promotion remains with the lead after independent validation.
