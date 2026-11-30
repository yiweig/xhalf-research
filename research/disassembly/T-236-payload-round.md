# T-236 — Payload round Phase A: host-supplied A32 execution through the +0x890 FreeNode hook

**Task:** T-236 (`disassembly-analyst`, Linear XHF-409). Static, read-only, offline; no USB, no camera, no hardware operation, no Linear write. **Phase B (the live round) is NOT authorised by this task**; the A8 tool is dry-run only.
**Status:** investigative, **pending independent validation**; the lead owns canonical grades. Nothing here is a promotion.
**Script:** `python3 -I scripts/disassembly/t236_payload_round.py` → **125 PASS, 0 FAIL**, exit 0 (exit 1 = a self-check failed; exit 2 = slice/index/dependency problem). `--check` prints failures plus the summary. Two runs are byte-identical.
**Tool (A8):** `tools/h12/sidc-payload.py --plan` (dry-run; no USB) and `--check-image`. `--run`/`--restore` are refused without `--i-understand-this-is-owner-gated` and were **not** executed.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified on every run). `VA = 0x40000000 + file offset` (**PROVISIONAL**). The slice ends at `0x40E38400`; the window, its VFS object and its node pool are above it (BSS/runtime state, never read as image bytes).
**Index:** `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5`, verified against `scripts/analysis/INDEX.md` (the task brief names `research/tooling/INDEX.md`; that path does not exist — the format/provenance page is `scripts/analysis/INDEX.md`). 38.5 % coverage, **direct `BL`/`BLX(imm)` edges only**.
**Inputs:** F82 (XHF-406); T-233 @ `4ca838b`; T-234 (the hook contract); T-235 (validation/composition); T-221 §3–§7; T-224 V5; T-226/T-227 (memory type); T-216/T-217 (window map); T-214/T-215 (0x1027 arms); T-017 (gadget words); T-018/T-178/T-185/T-171 (AMP topology). All at repo HEAD `ec7d701`.

**Answer in one paragraph.** A safe static round exists. The F79 window has a 2,148-byte constant-reference-free span, `[0x40E4E8B4, 0x40E4F118)` (offsets `[0x9B2,0x1216)`), with **no constant-address reference anywhere in the slice** outside the COLDDATA record and the VFS node pool. A 32-byte A32 shim placed at offset `0x9FE` (VA `0x40E4E900`, 64-byte-line aligned) counts its invocations and tail-branches to the installed hook `0x4005B90C`, so the camera's own bookkeeping and return value (`1`) are preserved. The cache hazard is closed by two firmware-resident routines invoked through the same hook: `0x40002618` (DCCISW, clean+invalidate the L1 D by set/way; returns `+0x2000`) and `0x40002720` (ICIALLU + DSB + ISB; leaves `r0 = rec`). Both return signed `>= 0`, preserve `r4–r11`/`sp`, use no stack and take no lock. The write path and both hooks run in the ThreadX application on the boot core (the AMP reset gate routes every non-boot core to `amp_boot_main`/Linux), so the set/way clean is local to the core that made the payload dirty — the decisive requirement from DDI0406C. ICIALLU itself performs BPIALL when branch predictors are visible, and the Cortex-A7's `ID_MMFR1[31:28]=0x4` says no branch flushing is required at all. The only non-direct dependency is the Cortex-A7 L1 D-cache geometry: the gadget's 128-set/4-way loop is exactly the A7 **32 KB / 4-way / 64 B** default and is the vendor's own live flush path; a 64 KB L1 D configuration would place the gap in the loop's uncovered half (declared residual, §7.5). A6's byte image is `0c209fe5003092e5013083e2003082e500f09fe51ce9e4400cb9054000005a5a` (SHA-256 `8cb2…97dd7`), identical from a hand encoder and from `clang -target armv7-none-eabi`. A8's dry-run prints every 0x1027 read/write and the restore, and the two payload write blocks are byte-identical to A6.

---

## 1. Grades

| Check | Grade | One-line result |
|---|---|---|
| **A1 Placement** | **PASS** (scoped) | Offset `0x9FE` (VA `0x40E4E900`, A32-aligned) inside the T-216 gap `[0x40E4E8B4,0x40E4F118)`; no constant-address access intersects; outside record and pool; one 64-byte D line. Computed/pointer writes remain a blind spot; the live double-read is specified. |
| **A2 Gadget contract** | **PASS** | `0x40002618` returns `0x2000` (signed +8192), clobbers only `r0`/flags, no stack; `0x40002720` leaves `r0 = rec` (positive), clobbers nothing, no stack; both satisfy FreeNode's signed `>= 0` test. The only `== 1` caller is not on the unmount path (A3). Merged `0x40002740` also verified (returns `0x2000`, clobbers `r0`,`r3`, lr restored). |
| **A3 The `== 1` caller** | **PASS** (scoped) | `0x40064F38` is a BL FreeNode inside `FUN_40064804`; `cmp r0,#1` at `0x40064F3C`. Not reachable from the unmount roots (`vfsUnmount`, FAT/exFAT unmount, pre-teardown, FreeResource) under the indexed direct-call graph. The card handler reaches it only through the UI/posix branch, not FreeResource. Concurrent-delete residual stated. |
| **A4 Residency** | **PASS** | Gadget bytes are in the same hash-verified, loaded image as FreeNode. `0x40002618` is reached by the live dispatcher path `0x40002750(0x200) → 0x400026F0 → 0x40002618` (7 direct callers, all `mov r0,#0x200`). `0x40002720` is table/boot referenced but has no observed live caller (image-presence only; alternative `0x40002924` ranked). |
| **A5 Coherency sufficiency** | **PASS** (conditional on the 32 KB L1 D, §7.5) | DCCISW cleans L1 to at least the next level (L2/memory) and invalidates the L1 line; ICIALLU + DSB + ISB then force refetch. Same-core writer/hook (AMP topology). Set/way operations are local (DDI0406C); cross-core would NOT be covered. BPIALL not additionally needed. |
| **A6 Payload correctness** | **PASS** | Hand encoder and clang are byte-identical; literals recomputed from the placed address; tail target `0x4005B90C` bit 0 = 0 (A32); counter `0x5A5A0000`; SHA-256 `8cb2372700b74ff8806fa133e9605d4bce38b5b04ade1273e73362db12697dd7`. |
| **A7 Re-entrancy / concurrency** | **PASS** | FreeNode takes `[VFS+0x14994]` on `[VFS+0xC]` at `0x4005C4E4` and releases `[VFS+0x14998]` at `0x4005C5CC`; the hook runs under it. Single-core ThreadX: the n frees per pop are sequential; the non-atomic increment cannot interleave with another payload instance. |
| **A8 Tool** | **PASS** | `tools/h12/sidc-payload.py --plan` prints every 0x1027 command, the two payload blocks (byte-identical to A6), both hook installs and every restore; it never constructs 0x1025/0x1021–0x1026. Merging steps 2–3: `0x40002740` exists and is contract-safe but is unreferenced; MVA-based clean routines do not reach the payload lines with the hook's `(rec,node)` args. |

**No FAIL.** A5 is PASS conditional on the 32 KB L1 D; the only other residue is the pointer-argument write blind spot at the placement (§3.3). Both are resolved or exposed by the live round itself; neither invalidates the static design. If the lead requires the cache geometry to be read at runtime before grading A5, the honest label is INCONCLUSIVE-until-Phase-B, not FAIL.

---

## 2. The design

### 2.1 Placement and payload

```
A = 0x40E4E900        window offset 0x9FE        (A mod 4 = 0 -> A32 entry)
  A+0x00  E59F200C   ldr  r2, [pc, #12]          ; r2 = &COUNTER (A+0x14 literal)
  A+0x04  E5923000   ldr  r3, [r2]
  A+0x08  E2833001   add  r3, r3, #1
  A+0x0C  E5823000   str  r3, [r2]
  A+0x10  E59FF000   ldr  pc, [pc, #0]           ; tail-branch to 0x4005B90C
  A+0x14  40E4E91C   .word COUNTER address
  A+0x18  4005B90C   .word the installed hook
  A+0x1C  5A5A0000   .word COUNTER seed
```

- Only `r2`/`r3` are touched (AAPCS scratch). `r0 = rec`, `r1 = node`, `lr = 0x4005C52C` and `sp` reach the tail-branch intact.
- The tail-branch enters `0x4005B90C` exactly as FreeNode's `blx` would; the installed hook returns `1`, so the `== 1` caller (A3) is satisfied in the payload stage. Instrumentation is added without diverging from the installed bookkeeping.
- The counter is re-entrant per freed node: each invocation reloads `r2` from the literal, so no register state is carried between invocations.

Byte image (32 B):
`0c209fe5003092e5013083e2003082e500f09fe51ce9e4400cb9054000005a5a`
SHA-256: `8cb2372700b74ff8806fa133e9605d4bce38b5b04ade1273e73362db12697dd7`.

### 2.2 Cache stages (the same hook, three pops)

| Pop | Hook target | Effect | Return to FreeNode |
|---|---|---|---|
| 1 | `0x40002618` | DCCISW by set/way: clean+invalidate the L1 D (all 4 ways × 128 sets); DSB | `0x2000` (>= 0) |
| 2 | `0x40002720` | ICIALLU (all I-cache to PoU); DSB; ISB | `r0 = rec` (>= 0) |
| 3 | `0x40E4E900` | the shim: `COUNTER++`; tail-branch to `0x4005B90C` | installed hook's `1` |

Each pop is a card-OUT unmount; the hook must be restored **before every reseat** (T-234). The payload cannot be executed in the same pop that maintains the cache (the hook has a single fixed target), so the order is write → D-clean → I-invalidate → execute, with a reseat between pops. The payload write is verified before pop 1, and the payload bytes are re-read after every pop and after every mount (§3.3/§8.3); if they change, the round aborts before the next pop.

**Bookkeeping divergence (stated, not hidden):** the two cache-gadget pops do not call `0x4005B90C`, so the installed hook's `[node+0x24]=0`, its conditional `[node+0x20]` flush and the non-root tree unlink are skipped for the nodes freed in those two pops — exactly the stub round's known divergence (T-234 §3.2, F64 item 2). The measured card-out event frees the FS root, whose installed delta is nil on a fresh root (the C4 allocation memset makes `[node+0x20]=[node+0x24]=0`), and the record/tree are torn down immediately after; the FreeResource caller ignores the hook's return (T-234 §2.6), so the unmount continues. The payload pop restores the installed body, so the round's instrumented pop has no divergence. If a non-root node is freed in a cache pop, the skipped tree unlink is the residual; the node is pushed to the free list and its body is memset on reuse (pool-ownership argument, T-234 §3.2).

### 2.3 Pre-declared outcomes (from XHF-409; unchanged)

* **PASS:** COUNTER = `0x5A5A0000 + n`, n ≥ 1, consistent with the walk-pair; hook restored; camera healthy → host-supplied bytes executed.
* **INCONCLUSIVE:** COUNTER unchanged, the free happened, camera healthy → the cache recipe is not proven.
* **FAIL (cache recipe):** hang/crash at the payload pop. Power-cycle (volatile); check the SD filesystem; internal storage untouched (COLDDATA tail / byte-14 at the next session).
* **ANOMALY:** COUNTER moves inconsistently with the walk-pair → stop and investigate.

---

## 3. A1 — Placement

### 3.1 Window, record and pool boundaries (recomputed)

| Item | Value | Evidence |
|---|---|---|
| REC | `0x40E4DF02` | T-214/T-215; `REC mod 4 = 2` |
| Window union | `[0x40E4DF02, 0x40E5DF11)` = `0x1000F` B | last write offset `0xFFFF` covers `0x40E5DF01..0x40E5DF10`; T-221 §4 corrects T-216's one-byte-long `0x40E5DF12` |
| COLDDATA record | `[0x40E4DF02, 0x40E4E302)` = offsets `[0x000,0x400)` | T-211/T-213; writes below `0x400` are forbidden by this task |
| VFS object | `0x40E4E8A0` (offset `0x99E`) | literal at `0x4005C5E0` = `0x40E4E8A0` (FreeNode `ldr r7,=VFS`, `0x4005C4D0`) |
| Node pool 0 base | `0x40E4F158` (offset `0x1256`) | literal at `0x4005BE18` → `0x40E4F158`; stored `[VFS+0x878]` at `0x4005BE1C` |
| Pool geometry | stride `0x2A0`, count `0x78` (120) | `mov r3,#0x2a0` @`0x4005BE24` → `str [VFS+0x884]`; `mov r3,#0x78` @`0x4005BE2C` → `str [VFS+0x888]`; builder `0x4005B6D0` |
| Pool 0 extent | `[0x40E4F158, 0x40E62C58)` = 80,640 B | `0x40E4F158 + 0x2A0·0x78`; the pool **extends past the window end** (`0x40E62C58 > 0x40E5DF11`), so the whole window tail from offset `0x1256` is node bodies |
| Pool 1 | `[0x40E62C58, 0x40E631F8)` | base/stride `0x18`/count `0x3C` at `[VFS+0x898/0x8A4/0x8A8]`; outside F79 reach |

The T-216 constant-address census has two ≥0x40-byte pre-pool gaps outside the record: the largest is **`[0x40E4E8B4, 0x40E4F118)` = offsets `[0x9B2,0x1216)` = 2,148 B**; the only other is `[0x40E4E76C,0x40E4E810)` = 164 B. The gaps `[0x40E4E148,0x40E4E18A)` and `[0x40E4E18C,0x40E4E25C)` are inside the COLDDATA record and were not eligible. The `t236` script re-runs the T-216 `WindowMap` and asserts the placement is inside this gap and that **no recorded access intersects** `[0x40E4E900,0x40E4E920)`.

### 3.2 Why `0x40E4E900`

* A32 needs the absolute address ≡ 0 mod 4; `0x40E4E900 mod 4 = 0`. Window offset `0x9FE ≡ 2 mod 4` (REC ≡ 2 mod 4).
* 32-byte payload + margin: the whole image and counter are 32 B; the containing 64-byte D line is `[0x40E4E900,0x40E4E940)` = offsets `[0x9FE,0xA3D)`, inside the gap with 0x4C B of gap before it and ~0x7D9 B after it.
* It is **outside** the COLDDATA record (`0x9FE > 0x400`) and **before** the node pool (`0xA1E < 0x1256`).
* It is `VFS + 0x60` (the VFS object span `+0x14..+0x878` is the unreferenced part of the object). The initializer `FUN_4005BC7C` memsets only `VFS+0..+0x27` (`0x4005BC80..0x4005BC8C`, len `0x28`) and writes `VFS+0x878..+0x8B4`; it does not touch `+0x60..+0x9F`.

### 3.3 What could still write there

The T-216 census is a **constant-address** census. Its blind spots (T-216 §2, repeated here) are the residual:

1. **Pointer-argument writes.** Functions that receive the VFS pointer (`0x40E4E8A0`) as an argument could write `+0x60` via a register the census does not resolve. The recorded callers that pass VFS as an argument are mostly log/error calls (`0x4002CE9C`), the debug dump `0x40004064`, and the FreeResource/VFS routines. The `computed` accesses recorded with base VFS resolve to (a) the record array at `+0x87C`/`+0x880`/`+0x884`/`+0x888`/`+0x88C`/`+0x890`/`+0x894` with a small record index (`index·0x20`), and (b) the VFS function-pointer slots at `+0x14980..+0x149A4` (`str r4,[r2,r3]` @`0x40033068`, `r3` one of the literals `0x14980..0x149A4`, outside the F79 window). No observed computed access reaches `+0x60`. This is evidence, not proof.
2. **Runtime-indexed bases.** The pool and record array are indexed; the placement is not in either. The `+0x60` line is not reachable by the observed `+0x87C + 0x20·k` computations for any realistic `k`.
3. **Other instruction modes / unindexed code.** Only A32 is decoded; a Thumb-only writer would be skipped. The image is overwhelmingly A32 (T-017), but the negative is scoped.

The live guard is a **stability double-read**: `0x1027` Send at offsets `0x9FE` and `0xA0E`, twice, separated by other reads (hook/heads), before any write; and the same two reads after every pop and after every mount. The `t236` script's `A1` checks prove the census side; the tool's `--plan` prints the read sequence; the `--run` path aborts if the two baseline reads differ or if the payload changes. The A1 grade is **PASS (scoped)**.

---

## 4. A2 — The gadget contract

### 4.1 `0x40002618` — DCCISW by set/way

```
40002618 E3A00000  mov r0,#0
4000261C EE070F5E  mcr p15,0,r0,c7,c14,2     ; DCCISW (clean+invalidate by set/way)
40002620 E2900101  adds r0,r0,#0x40000000    ; next way (4 ways: bits 31:30)
40002624 3AFFFFFC  blo 0x4000261c
40002628 E2800040  add r0,r0,#0x40           ; next set (bit 6)
4000262C E3100A02  tst r0,#0x2000            ; 128 sets (bit 13)
40002630 0AFFFFF9  beq 0x4000261c
40002634 F57FF04F  dsb sy
40002638 E12FFF1E  bx lr
```

* **Return as signed:** the loop starts at 0, four `adds 0x40000000` per set (ways 0–3), then `add 0x40`; it exits when the set counter reaches `0x2000`, so **final `r0 = 0x2000` = +8192**. Positive → FreeNode's `subs r5,r0,#0; bge` accepts it. It does **not** return 1 (A3).
* **Clobbers:** `r0`, flags only. `r1–r12`, `lr`, `sp` untouched. No stack use.
* **Lock/interrupt:** takes no lock and re-enters nothing; it runs inside FreeNode's VFS critical section, so the lock is held longer (512 DCCISW + DSB, a few thousand cycles). A preemption/context switch can suspend the loop; set/way operations are idempotent and resume correctly. No deadlock path.
* **Geometry:** 4 ways (bits 31:30) × 128 sets (bit 13 stop) × 64-byte lines = **32 KB**, exactly the Cortex-A7 L1 D default (`4-way`, `64-byte`, 8/16/32/64 KB configurable; DDI0464F §6.1.1 / `About the L1 memory system`). §7.5 states the 64 KB alternative.

### 4.2 `0x40002720` — ICIALLU

```
40002720 EE070F15  mcr p15,0,r0,c7,c5,0      ; ICIALLU (invalidate all I-cache to PoU)
40002724 F57FF04F  dsb sy
40002728 F57FF06F  isb sy
4000272C E12FFF1E  bx lr
```

* **Return as signed:** `r0` is not written; it stays `rec` (the VFS record pointer, `0x40E4E8A0` in the card-out call), which is positive. `subs r5,r0,#0; bge` accepts it. It does not return 1.
* **Clobbers:** none (the MCR reads `r0` as an ignored operand; DSB/ISB do not write GPRs). No stack.
* **Lock/interrupt:** same as above; ICIALLU is local to the executing core and takes no lock. `ISB` guarantees the invalidation is visible to the next fetch.

### 4.3 The merged variant `0x40002740` (A8 evaluation)

```
40002740 E1A0300E  mov r3,lr
40002744 EBFFFFC5  bl  0x40002660            ; DCCSW (clean L1 by set/way), 4-way × 128-set loop
40002748 E1A0E003  mov lr,r3
4000274C EAFFFFF3  b   0x40002720            ; ICIALLU + DSB + ISB
```

* `0x40002660` is the same 4-way/128-set loop with `DCCSW` (`c7,c10,2`), final `r0 = 0x2000`; `0x40002720` leaves it. **Final return `0x2000`**, positive.
* Clobbers `r0` (`0x2000`), `r3` (the saved `lr`), flags; `lr` is restored before the tail branch; `r1`,`r2`,`r4–r11`,`sp` preserved. No stack.
* It merges the D-clean and I-invalidate into **one pop**, removing the reseat between steps 2 and 3. It is **not directly referenced anywhere in the slice** (no B/BL/literal word reaches `0x40002740`; script check). It is therefore contract-safe but has no live-caller evidence; the primary design keeps the two referenced routines, and the merged variant is the optional single-pop refinement (§10.3).

### 4.4 `0x400026F0` and `0x40002684` (not the primary)

`0x400026F0` = `bl 0x40002618` (L1 DCCISW) + tail `0x40002684` (level-1 `DCCISW`, 8-way/512-set loop, final `r0 = 0x8002`). It is the **live** flush routine (dispatcher op `0x200` → `0x400026F0`; seven direct callers), but its second loop targets the CP15 level-1 (L2) set/way space, which the A7's optional L2C-310 exposes through **memory-mapped** registers, not CP15 (L2C-310 TRM: "configured using memory-mapped registers, rather than using CP15 instructions"). The first loop alone is the safe part; the pair design uses `0x40002618` directly to avoid relying on an unimplemented level-1 CP15 operation. `0x40002618` is reached by `0x400026F0`, so its code path is live (§6.2).

### 4.5 What FreeNode holds across the `blx`

At `0x4005C528` (`blx r3`): `r4 = node`, `r5 = validator return`, `r6 = k`, `r7 = VFS+32k`, `sl = VFS`, `r8 = rec`, `lr = 0x4005C52C`, `sp =` FreeNode's frame. The gadgets preserve `r4–r11`/`sp` and `lr`; only caller-saved `r0`/`r3`/`r12`/flags move. AAPCS satisfied.

---

## 5. A3 — The single `== 1` caller

`FUN_40064804` (1992 B, string `FindChildInDentryDir`) contains the only `FreeNode` caller that demands exactly 1:

```
40064F38 EBFFDD54  bl   0x4005C490        ; FreeNode(rec, 1?, node)
40064F3C E3500001  cmp  r0,#1
40064F40 0A000005  beq  0x40064F5C        ; success
40064F44..F58      log + r5 = -1          ; failure
```

The `0x40002618`/`0x40002720`/`0x40002740` returns (`0x2000`, `rec`, `0x2000`) do **not** equal 1, so if this caller ran during a cache-gadget pop it would log an error and return −1. It must therefore be shown off the card-out unmount path.

**Graph result (indexed direct `BL`/`BLX(imm)` edges, 38.5 % coverage):** forward reachability from the unmount roots `{vfsUnmount 0x4000FFA4, FAT unmount 0x40032E68, exFAT unmount 0x4007CBDC, pre-teardown 0x40062A4C, FreeResource 0x4005D1C0}` covers 118 functions and **does not contain `0x40064804`** (script check). The card-event handler `0x404D665C` does reach `0x40064804`, but only through the **UI/posix branch** `0x404D665C → 0x404D5B9C → 0x401279F4 → 0x4015B92C → 0x4015B3F8 → 0x40184578 → 0x40012720 → 0x4002FF9C → 0x4002FE88 (posix_initializtion) → 0x4005B5F0 (FatInterfaceRegister) → 0x4005B49C → 0x40033664 (FsOpenFile_S) → 0x400320B4 (PathWalk) → 0x40031FF4 → 0x40064804`, not through `DisMountStoreMemory`/`vfsUnmount`/`FreeResource`. The measured card-out event runs the unmount branch (T-233/T-234).

**Residual:** the graph is function-level and does not evaluate branch conditions. A concurrent delete/unlink from another task during the short gadget pop would call `FreeNode(k=0)` and could hit the `== 1` site; the VFS lock serialises the frees but does not prevent a queued delete from running after the unmount releases the lock and before the host restores the hook. The payload stage is immune (it returns the installed hook's `1`). Mitigation: perform no host file/delete operation during the round; restore the hook immediately after the pop; if a delete error is observed, stop and report. This is an operational residual, not a static contradiction. A3 = **PASS (scoped)**.

---

## 6. A4 — Residency

### 6.1 Same image, same load

The gadget bytes are at `0x40002618..0x4000263B`, `0x40002720..0x4000272F` inside the hash-verified 14,910,464-byte APP slice. FreeNode `0x4005C490` and the installed hook `0x4005B90C` — code that the live F82 event demonstrably executed — are in the same slice under the same `VA = 0x40000000 + offset` mapping. There is no evidence of overlay, demand paging or per-function relocation for this image; the runtime reset vector at `0x40000000` and the relocation template at `0x40E380D0` are also in it. Residency is therefore established by image presence plus the demonstrated execution of the same image. The `t236` script re-hashes the slice on every run.

### 6.2 A live caller of the D-clean routine

The dispatcher `FUN_40002750` (`0x40002750`) is called with `r0 = 0x200` by seven app sites:

| Site | Function context | `r0` |
|---|---|---|
| `0x4016F18C` | media/stream path after `blx r5` | `mov r0,#0x200` @`0x4016F188` |
| `0x4016F384` | same block | `0x4016F380` |
| `0x4016F5C4` | same block | `0x4016F5C0` |
| `0x4016F66C` | same block | `0x4016F668` |
| `0x4017E904` | buffer/code path | `0x4017E900` |
| `0x401B1EFC` | USB/media path | `0x401B1EF8` |
| `0x4031A440` | teardown wrapper | `0x4031A43C` |

`cmp r0,#3` (not above) → `lsrhi` not taken; `cmp r0,#5` → `ldr pc,[pc,r0,lsl#2]` at `0x40002764` (PC `0x4000276C`), table: `[0] 0xE320F000` (not a valid code address), `[1] 0x40002700`, `[2] 0x40002720`, `[3] 0`, `[4] 0x40002710`, `[5] 0x400026F0`. `0x200` → `(0x200>>8)+3 = 5` → **`0x400026F0`**, which `bl 0x40002618` at `0x400026F4`. So the `0x40002618` code path is reached by non-boot application callers (static reachability; actual execution per boot not observed). This is the A4 preferred-evidence class.

### 6.3 `0x40002720` and the I-cache census

`0x40002720` (ICIALLU) is:
* the `[2]` entry of the same dispatcher table (`word @0x40002774 = 0x40002720`), but none of the seven observed calls passes `r0 = 2`;
* called directly by the boot/teardown `FUN_4000114C` (`bl @0x40001168`) and by the unreferenced `0x40002740` (`b @0x4000274C`);
* **not** reached by any indexed non-boot caller.

The whole-image CP15 c7 census (T-221 §6, independently re-derived by T-224 V5) finds 59 `mcr p15,0,…,c7,…` sites in two blocks (boot `0x400011B0..0x40002AE8`, relocation-template tail `0x40E380D0..`). The functional wrappers are `0x400029C0` (DCIMVAC, `c7,c6,1`), `0x400029B8` (DCCIMVAC, `c7,c14,1`), `0x400029C8` (DCCMVAC, `c7,c10,1`), `0x400029D8` (clean-to-PoU + ICIALLU/ICIMVAU + BPIMVA), `0x40002924` (I-cache by MVA + BPIMVA range engine). Their runtime-caller evidence:

| Routine | Operation | Indexed direct callers | Runtime evidence rank |
|---|---|---|---|
| `0x40002618` | DCCISW L1 by set/way | `0x4000114C` (boot), `0x400026F0` (live dispatcher), `0x40001224` (unindexed cache-disable path) | **1 — live app path** |
| `0x40002720` | ICIALLU | `0x4000114C` (boot), `0x4000274C` (dead) | **2 — table/boot, no observed live call** |
| `0x40002924` | ICIMVAU + BPIMVA by MVA | `0x40049008` (code-copy/relocation positive control, T-221 §6) | **3 — one direct caller; argument-dependent** |
| `0x400029D8` | clean-to-PoU + `0x40002924` | 0 (`cache_maintenance_helper`, validated startup role) | **4 — no caller** |
| `0x400029C0/B8/C8` | DCIMVAC (`c7,c6,1`) / DCCIMVAC (`c7,c14,1`) / DCCMVAC (`c7,c10,1`) by MVA | 271/76/153 (T-224) | many, but MVA argument-dependent |

The negative-space rule applies: the index records direct `BL`/`BLX(imm)` edges over 38.5 % of slice bytes; "no indexed caller" is never "never called", and computed/table/literal-loaded targets are not resolved. The `0x40002720` bytes are nevertheless resident in the loaded image; its *behavior* is proven by instruction content, not by an observed live call. A4 = **PASS**; the ICIALLU liveness is the weakest link, and the live round is the first test of it.

---

## 7. A5 — Coherency sufficiency (the crux)

### 7.1 The memory type

The window is **Normal, Inner/Outer Write-Back Write-Allocate, Shareable (Inner Shareable)**, `XN = 0` (T-226, DDI0406C B3.8.1/B3.8.2 Table B3-10/B3-11, descriptor `0x40E15406`, `SCTLR.TRE = 0`; T-227 addendum excludes an `ACTLR`/CP15-c15 TEX-remap opt-in on the documented Cortex-A7). It is **cacheable** and executable; the "non-cacheable means visible" argument is unavailable, and the architecture gives no memory-type exemption from I-cache maintenance (DDI0406C A3.9; T-226 §3b). The task brief's "Outer Shareable" is a mislabel: `S = 1` with no `NOS` field is **Inner Shareable** (A3.5.5), which does not change the single-core argument.

### 7.2 Does the DCCISW clean reach the point of unification?

DDI0406C, *Cache hierarchy abstraction for set/way-based operations*: "a clean operation cleans from the level of cache specified through to at least the next level of cache, moving further from the processor." `DCCISW` on the L1 D therefore writes the dirty line to **the next level** — the L2 where one is present, memory otherwise — and invalidates the L1 copy. The A7's L1 D is 4-way, 64-byte-line, 8–64 KB configurable (DDI0464F §6.1.1; `About the L1 memory system`); the L2 (optional, 8-way, 64-byte, 128 KB–1 MB, default 256 KB) is **unified**, and the SCU "does not support hardware management of coherency of the instruction caches" (DDI0464F, L2 memory system). The point of unification for the core is that unified L2, or memory when no L2 is present. The DCCISW clean reaches it; the ICIALLU then invalidates the I-cache and the ISB makes the invalidation visible to fetch (DDI0406C B2.2.9; `Ordering of cache and branch predictor maintenance operations`: an I-cache maintenance operation completes only after a DSB, and is visible to fetch only after an ISB). Both gadgets contain the required DSB/ISB.

The A7 TRM's footnote that the PoU "can be in the L1 data cache" when `BROADCASTINNER` is LOW does not weaken the argument: `DCCISW` **invalidates** the L1 line after cleaning, so the subsequent fetch is served from the next level, which the clean has just written. If the PoU is the L1 D, the line is invalid; if it is the L2/memory, the clean has placed the data there. Either way the fetch sees the payload.

### 7.3 Set/way is local — the same-core requirement

DDI0406C, *Effect of the Multiprocessing Extensions on All and set/way maintenance operations*: the only architectural guarantee for **ICIALLU, BPIALL, DCCISW, DCCSW and DCISW** is that they "apply to the caches or branch predictors of the processor that performs the operation … these operations have an effect only on the processor that performs the operation." The base ARMv7 rule is the same ("all cache maintenance operations apply only to the caches directly attached to the processor"; *Multiprocessor effects on cache maintenance operations*). The Inner Shareable attribute of the window does **not** make a set/way clean cross-core; only the `…IS` inner-shareable variants (ICIALLUIS/BPIALLIS) and the MVA operations (DCCVMVAU/ICIMVAU/BPIMVA) broadcast.

So the decisive question is: **did the core that executed the 0x1027 memcpy also execute the FreeNode hook?**

### 7.4 Same-core: the firmware is a single-core ThreadX application

| Fact | Evidence |
|---|---|
| The APP contains a ThreadX kernel, scheduler and tasks | T-018: `FUN_4001F908` writes `TX_THREAD_ID = 0x54485244`; scheduler start `0x40049D88`; TCB/created-list fields |
| CPU1 runs AMP Linux, not ThreadX | T-018/T-178: reset gate reads MPIDR (`mrc p15,0,r0,c0,c0,5` @`0x40000F3C`; `ands #3` @`0x40000F40`; `bne 0x40000F4C` @`0x40000F44`); the non-boot arm loads `[0x40000060] = 0x4000148C` (`amp_boot_main`) and `bxne`; `amp_boot_main` rejects core 0, builds Linux ATAGs and `blx`es the kernel; the boot arm `b 0x40000F7C` runs the app init and `b 0x400037E8` (ThreadX handoff) |
| The USB SIDC handler and the VFS/FreeNode path are app code | T-171: USB EP handlers/queues/tasks are created by `usb_platform_init` in the app; T-233/T-234: the unmount is `FsUnMountFileSystem_S`/`FreeResource` in the app |
| The 0x1027 write is a CPU `memcpy` into the cacheable window | T-216/T-221: staging `0x413E3310` → `memcpy 0x40008B8C` → `0x40E4DF02+off` |

Therefore exactly one core (the boot core) executes the app's USB handler and the VFS unmount; the payload store is in that core's L1 D, and the DCCISW runs on that core. The requirement is met. **If** the app were run on both cores (no such path in this image) or the handler migrated (ThreadX is not SMP here; CPU1 is given to Linux), the set/way clean would miss the other core's dirty line and the recipe would fail — that is exactly the FAIL/INCONCLUSIVE outcome the live round would reveal. The same-core premise is a firmware-architecture inference (PASS), not a live trace; it is the strongest available static evidence and is consistent with the F82 live event.

### 7.5 The L1 D geometry premise (declared residual)

The `0x40002618` loop sweeps 4 ways × 128 sets × 64 B = **32 KB**, which is the Cortex-A7 default L1 D (DDI0464F Table 1-1: "Data cache size … default 32KB"). The loop stops at set bit 13 (`0x2000`) and steps sets by `0x40`, which is correct only for 128 sets. For a 64 KB L1 D (256 sets), the loop covers sets 0–127 only; the chosen gap lies at VAs with bit 13 = 1 (64 KB set 164), so a 64 KB configuration would **not** clean the payload line. The vendor's own live flush path runs this loop (`0x400026F0` via dispatcher op `0x200`), and the companion loop's 8-way/512-set/64-byte geometry matches the A7's default 256 KB L2 — strong evidence the SoC uses the 32 KB default. The public iCatch V50M brief does not state cache sizes, and no absolute SoC register is held. A 64 KB L1 D is therefore a declared alternative, not a contradiction; the live round's INCONCLUSIVE/FAIL outcome would expose it. The only window addresses with bit 13 = 0 outside the COLDDATA record lie in the node pool (`[0x40E50000,0x40E5DF11)`); placing the shim there would trade the cache-geometry risk for pool-ownership risk and violate A1, so it is not chosen. A5 = **PASS, conditional on the 32 KB L1 D** (§1).

### 7.6 Branch predictor (BPIALL/BPIMVA)

DDI0406C: "If the branch predictors are architecturally-visible, ICIALLU also performs a BPIALL operation." The Cortex-A7 `ID_MMFR1[31:28] = 0x4` — "Branch predictor requires no flushing at any time" (DDI0464F §4.3.12, Table 4-38). So `0x40002720`'s ICIALLU is sufficient; no separate BPIALL/BPIMVA is needed. The `0x4000114C` routine (which does `mcr c7,c5,6` BPIALL) is **not used by this design** because it also clears SCTLR cache-enable bits (`bic #0x1800`, `bic #4`) — forbidden.

---

## 8. A6 — Payload correctness

### 8.1 Encoders

*Hand encoder* (`t236` script): `enc_ldr_lit`, `enc_ldr_reg`, `enc_add_imm`, `enc_str_reg`; produces the eight words above and compares to the recorded list.
*External assembler:* `clang -target armv7-none-eabi -c` on a `.s` with the same five instructions and three `.word`s; `xcrun llvm-objdump -d` shows:

```
0: e59f200c  ldr r2,[pc,#0xc]   @ 0x14
4: e5923000  ldr r3,[r2]
8: e2833001  add r3,r3,#1
c: e5823000  str r3,[r2]
10: e59ff000 ldr pc,[pc]        @ 0x18
14: .word 0x40e4e91c
18: .word 0x4005b90c
1c: .word 0x5a5a0000
```

The `.text` bytes extracted from the ELF object are `0c209fe5003092e5013083e2003082e500f09fe51ce9e4400cb9054000005a5a`, byte-identical to the hand encoder. The script records the clang bytes as the independent constant and checks equality; it also Capstone-decodes the five instruction words as `ldr/ldr/add/str/ldr`.

### 8.2 Literal and branch arithmetic (A32 PC = instruction + 8)

| Instruction | Address | PC | Literal | Offset | Check |
|---|---|---|---|---|---|
| `ldr r2,[pc,#12]` | `A` | `A+8` | `A+0x14` | `0xC` | `A+8+0xC = A+0x14` |
| `ldr pc,[pc,#0]` | `A+0x10` | `A+0x18` | `A+0x18` | `0` | `A+0x10+8+0 = A+0x18` |

`A = 0x40E4E900`, `A mod 4 = 0` → A32 entry. `TAIL_TARGET = 0x4005B90C`, bit 0 = 0 → `LDR pc` interworks to A32 at `0x4005B90C`. The counter address `0x40E4E91C` is exact; the seed `0x5A5A0000` is non-zero so a stale-zero fetch is distinguishable.

### 8.3 COUNTER placement and the D-write/I-line interaction

The counter is at `A+0x1C = 0x40E4E91C`, i.e. the last word of the 32-byte payload and of the Cortex-A7 **32-byte L1 I-cache line** `[0x900,0x920)`. The D-cache line is 64-byte `[0x900,0x940)`, so the counter, the two literals and the five instructions share one D line.

Why this is safe: the payload's `str r3,[r2]` writes **data** at `0x91C`; it does not modify any **instruction** byte (`0x900..0x913`). The I-cache and D-cache are not coherent, but the architectural self-modifying-code rule applies only to modification of instruction bytes; the counter word is never executed (the last instruction is `ldr pc` at `0x10`, and `0x91C` is past the literals). Re-entry fetches the same unchanged instructions; the stale counter copy in the I-line (if any) is not executed, while the `ldr r3,[r2]` data load is served by the D-cache with the incremented value. The DCCISW stage invalidates the L1 D line after cleaning, so the first payload execution refills the line from L2/memory (which the clean has written); the I-cache is invalidated by ICIALLU. The counter write leaves the line dirty; no later I-fetch of the instruction bytes can see the counter word as code. If a stricter separation is desired, the counter can be moved to `A+0x20` (next 32-byte I-line) at the cost of a third write block; it is not necessary for correctness and would depart from the owner's 32 B/2-command design. The `t236` script asserts the line mathematics and the seed.

### 8.4 Payload SHA-256

`8cb2372700b74ff8806fa133e9605d4bce38b5b04ade1273e73362db12697dd7` (32 bytes). The tool carries the same constant and `--check-image` re-derives it.

---

## 9. A7 — Re-entrancy and concurrency

FreeNode's lock/release, re-pinned from bytes:

```
4005C4D0 E59F7108  ldr r7,=0x40E4E8A0           ; VFS
4005C4D4 E59F3108  ldr r3,=0x14994
4005C4DC E7973003  ldr r3,[r7,r3]                ; lock function pointer
4005C4E0 E597000C  ldr r0,[r7,#0xC]              ; lock object
4005C4E4 E12FFF33  blx r3                        ; LOCK
...
4005C528 E12FFF33  blx r3                        ; <<< the +0x890 hook
4005C52C E2505000  subs r5,r0,#0
4005C530 AA000004  bge 0x4005C548
...
4005C5BC E59F301C  ldr r3,=VFS
4005C5C0 E59F2028  ldr r2,=0x14998
4005C5C4 E593000C  ldr r0,[r3,#0xC]              ; same lock object
4005C5C8 E7932002  ldr r2,[r3,r2]                ; unlock function pointer
4005C5CC E12FFF32  blx r2                        ; UNLOCK
```

* The lock is a function-pointer call on `[VFS+0xC]`; the hook runs between the lock and the unlock.
* FreeNode(k=0) can be called n times in one unmount (T-235 V7); the calls are sequential under the lock. The shim's read-modify-write is not atomic, but only one FreeNode executes at a time: another thread would block on the same VFS lock; an ISR would deadlock if it called FreeNode and therefore does not; CPU1 does not run ThreadX (A5).
* Therefore the counter increments are not lost; `COUNTER = 0x5A5A0000 + n` with n = the number of hook invocations. A preemptive context switch mid-shim saves/restores `r2`/`r3`; no second shim instance can interleave. PASS.

---

## 10. A8 — The tool and the merge evaluation

### 10.1 `tools/h12/sidc-payload.py`

* `--plan` (default dry-run) prints every command; `--check-image` re-derives the A6 bytes, SHA, alignment and literal offsets; no USB import in either mode.
* `--run` requires `--i-understand-this-is-owner-gated`; it was **not** executed. It opens the PTP session, verifies the baseline family, performs the A1 stability double-read, writes the two payload blocks, verifies them, runs the two cache pops with a restore + payload re-read after each, runs the payload pop, reads the counter/heads/COLDDATA tail, restores the hook **before** the reseat, and re-reads. Every failure path restores and warns if the restore is not verified.
* `--restore` writes and verifies the installed family only.
* The tool never constructs 0x1025 or 0x1021–0x1026; it only emits 0x1027 Send/Write and 0x1002/0x1014.

### 10.2 The exact write list (and the restore)

| Step | Op | P1 | P2 | P3 | P4 | P5 |
|---|---|---|---|---|---|---|
| payload A | 0x1027 W | `0x000109FE` | `E59F200C` | `E5923000` | `E2833001` | `E5823000` |
| payload B | 0x1027 W | `0x00010A0E` | `E59FF000` | `40E4E91C` | `4005B90C` | `5A5A0000` |
| D gadget | 0x1027 W | `0x0001122A` | `4005B8E4` | `40002618` | `4005B72C` | `40E62C58` |
| restore | 0x1027 W | `0x0001122A` | `4005B8E4` | `4005B90C` | `4005B72C` | `40E62C58` |
| I gadget | 0x1027 W | `0x0001122A` | `4005B8E4` | `40002720` | `4005B72C` | `40E62C58` |
| restore | 0x1027 W | `0x0001122A` | `4005B8E4` | `4005B90C` | `4005B72C` | `40E62C58` |
| payload | 0x1027 W | `0x0001122A` | `4005B8E4` | `40E4E900` | `4005B72C` | `40E62C58` |
| restore | 0x1027 W | `0x0001122A` | `4005B8E4` | `4005B90C` | `4005B72C` | `40E62C58` |

Reads (Send arm, `P1 = offset`): `0x122A` (baseline/post hook), `0x121A` (heads), `0x9FE` and `0xA0E` (placement stability/verify), `0x3F0` (COLDDATA tail), `0xA1A` (counter), before/after each pop and mount. The full ordered list is `python3 -I tools/h12/sidc-payload.py --plan`; the `t236` script parses it and asserts the payload blocks, the gadget blocks, the payload block and every restore are present, and that no forbidden op appears.

### 10.3 Merging steps 2–3

`0x40002740` is a resident routine that does **DCCSW (L1 clean by set/way) + ICIALLU** in one call, with a positive return (`0x2000`) and no destructive clobber (A2 §4.3). Using it would turn the three-pop sequence into two pops (cache, payload) and remove the reseat between the D-clean and the I-invalidate. It is **not directly referenced** in the slice (no B/BL/literal word reaches it; it appears to be dead code), so its use relies on image presence — already established for the whole slice — but not on a live-caller precedent. The conservative choice is the referenced pair (`0x40002618`, `0x40002720`); the merged variant is a valid single-pop refinement if the lead accepts an unreferenced routine. The other "merged" routines (`0x400026F0`, `0x40002710`) do D-clean+invalidate but no I-invalidate, so they do not close the fetch hazard alone; `0x4000114C` does both but is forbidden (SCTLR).

### 10.4 MVA-based options do not reach the payload

The MVA wrappers (`0x400029C0`, `0x400029B8`, `0x400029C8`, `0x400029D8`, `0x40002924`) take `(r0 = start, r1 = size)`. Invoked as the hook, `r0 = rec` (`0x40E4E8A0`) and `r1 = node` (`0x40E4F158`), so the MVA range is `[rec, rec+node)` — it starts at the VFS object, not the payload, and the huge `r1` takes `0x40002924`'s `cmp r1,#0x10000; bhi 0x40002730` path (ICIALLUIS, an all-I invalidate). The D-clean-by-MVA wrapper would clean from `rec`, not from `0x40E4E900`. No MVA routine invoked with the hook's argument convention addresses the payload line; the address-independent set/way clean is the only option that covers the placed shim without a host-controlled argument. This is why the design uses `0x40002618`/`0x40002720`, not the MVA API.

---

## 11. The exact Phase B sequence (owner-gated; recorded, not executed)

**P0. Baseline (gate armed; card in):** OpenSession; read `0x122A` hook block (must equal the family `[0x4005B8E4,0x4005B90C,0x4005B72C,0x40E62C58]`); read `0x121A` heads; read `0x9FE`/`0xA0E` twice, separated; read `0x3F0` COLDDATA tail. Abort on any family mismatch or instability.

**P1. Write the shim:** the two payload writes above; read back both blocks; require byte-identical words and counter seed.

**P2. D-clean pop:** write hook block dword1 = `0x40002618` (neighbours from the pre-read/expected family); verify. Owner removes the card; wait for the event. Read heads (`0x121A`), hook, placement. Restore the family; verify. Owner reseats; read the placement again; abort if changed.

**P3. I-invalidate pop:** write hook dword1 = `0x40002720`; verify. Owner removes the card. Read heads/hook/placement. Restore; verify. Owner reseats; read placement; abort if changed.

**P4. Payload pop:** write hook dword1 = `0x40E4E900`; verify; re-read the placement. Owner removes the card. The shim should run n times. Read the counter at `0xA1A`, heads, hook, COLDDATA tail. Restore the family **before the reseat**; verify. Owner reseats.

**P5. Final:** read the counter again, the hook block, and the camera health. Compare `COUNTER` to `0x5A5A0000 + n` from the walk-pair (T-235 V7). Apply the pre-declared outcomes (§2.3).

**Restore-first rule:** after every hook write, the family restore + verify happens before any reseat; the tool's `finally` warns if the hook is not verified restored. If the USB session is lost on the card-out, the slot remains the last written target until a power cycle re-runs the initializer — report it, do not silently retry.

---

## 12. Claims (proposed grades)

| ID | Claim | Grade |
|---|---|---|
| T236-1 | The window is `[0x40E4DF02, 0x40E5DF11)`; REC ≡ 2 mod 4; A32 entry needs offset ≡ 2 mod 4 | **PASS**, DIRECT |
| T236-2 | The T-216 gap `[0x40E4E8B4,0x40E4F118)` has no constant-address reference; the placement `0x40E4E900` lies in it, outside the record and the pool | **PASS**, scoped census |
| T236-3 | The VFS node pool is `[0x40E4F158, 0x40E62C58)`, stride `0x2A0`, count `0x78`, and extends past the window end | **PASS**, DIRECT |
| T236-4 | `0x40002618` is DCCISW 4-way × 128-set, returns `0x2000` (positive), clobbers only `r0`/flags, no stack | **PASS**, DIRECT + simulation |
| T236-5 | `0x40002720` is ICIALLU + DSB + ISB, leaves `r0 = rec` (positive), clobbers nothing, no stack | **PASS**, DIRECT |
| T236-6 | FreeNode tests the hook return as signed `>= 0`; the only `== 1` caller is `0x40064F38/3C` in `FUN_40064804` | **PASS**, DIRECT |
| T236-7 | `FUN_40064804` is not reachable from the unmount roots; the card handler reaches it only via the UI/posix branch | **PASS**, scoped indexed graph |
| T236-8 | `0x40002618` is on a live app path (`0x200` dispatcher → `0x400026F0` → `0x40002618`, 7 callers); `0x40002720` is resident but has no observed live caller | **PASS** (residency); the ICIALLU liveness is image/table/boot evidence only |
| T236-9 | The DCCISW clean reaches the next level (PoU) and invalidates the L1 line; ICIALLU + DSB + ISB complete the visibility; BPIALL is not additionally required on the A7 | **PASS**, DDI0406C + DDI0464F |
| T236-10 | The write path and both hooks run on the same (boot) core; set/way is local, so a cross-core write would not be covered | **PASS** (firmware AMP topology); runtime same-core is inferred, not traced |
| T236-11 | The A32 shim is byte-identical from two encoders; literals/tail target are correct; SHA-256 is `8cb2…97dd7`; the counter shares the D/I line without modifying instruction bytes | **PASS** |
| T236-12 | The VFS lock is held across the hook; the shim's n increments are sequential and cannot lose an update on this single-core app | **PASS**, DIRECT + topology |
| T236-13 | The merged `0x40002740` is contract-safe but unreferenced; the MVA routines do not reach the payload with `(rec,node)` | **PASS** (evaluation) |
| T236-14 | A safe round exists; the remaining deciders are the runtime cache geometry (32 KB L1 D premise) and pointer-argument placement writes | **PASS** (static design) → Phase B is the decisive experiment |

---

## 13. Scoped negatives and blind spots

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | "No code writes the placement" | T-216 constant-address census + this script's gap/access assertion. **Blind spots:** pointer-argument writes, runtime-indexed bases, Thumb-only writers, computed addresses, pool/record accesses outside the resolved set. The live double-read is the operational guard. |
| N2 | "`0x40064804` is not on the unmount path" | Indexed direct `BL`/`BLX(imm)` graph from the unmount roots; 38.5% slice coverage. Computed/table call targets and unindexed code are not covered; a concurrent delete task during the short gadget pop is the operational residual. |
| N3 | "`0x40002720` is resident" | The bytes are in the loaded image; no live caller observed. "No indexed caller" is not "never called" (index 38.5%, direct edges only). |
| N4 | "The L1 D is 32 KB" | Inferred from the gadget's 128-set/4-way loop and the A7 default (DDI0464F Table 1-1), not read from a runtime CCSIDR/CLIDR. A 64 KB configuration would under-cover the gap (set 164). |
| N5 | "The handler and the hook are same-core" | Firmware AMP topology (CPU0 ThreadX / CPU1 Linux), not a live core-ID trace. If ThreadX were SMP or the handler migrated, the set/way clean would not cover the writer's L1 (DDI0406C local-op rule). |
| N6 | "The payload returns 1" | The tail branch enters the installed `0x4005B90C`, which returns 1 on its success paths; the shim itself does not set `r0`. If the installed body takes its `-1` assertion path (rec/node null), the payload would propagate −1 — the same as the installed hook. |
| N7 | "The 0x1027 store is in L1 at the pop" | The write and the pop are separated by the host read-back and by human time; the read-back is a CPU load of the same line. A store still in the store buffer at the D-clean would be a residual; the read-back/elapsed time makes it negligible, not architectural. |
| N8 | "The cache pops are bookkeeping-neutral" | They are not: they skip the installed `0x4005B90C` body for the nodes freed in those pops (the stub-round divergence). For the measured root free the installed delta is nil; a non-root free in a cache pop leaves the tree link unskipped until the record/tree teardown and the node-body memset. This is the same accepted risk as T-234's stub round, not a new one. |

---

## 14. Reproduction and provenance

```
python3 -I scripts/disassembly/t236_payload_round.py            # full report, 125 checks
python3 -I scripts/disassembly/t236_payload_round.py --check    # failures + summary, exit 0
python3 -I tools/h12/sidc-payload.py --check-image              # payload SHA / literals
python3 -I tools/h12/sidc-payload.py --plan                     # every command, no USB
```

* Slice: `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`; VA `0x40000000 + offset` (PROVISIONAL).
* Index: `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (matches `scripts/analysis/INDEX.md`).
* Key absolute ranges (end-exclusive): window `[0x40E4DF02,0x40E5DF11)`; record `[0x40E4DF02,0x40E4E302)`; VFS object base `0x40E4E8A0`; gap `[0x40E4E8B4,0x40E4F118)`; pool `[0x40E4F158,0x40E62C58)`; shim `[0x40E4E900,0x40E4E920)`; counter `[0x40E4E91C,0x40E4E920)`; hook block `[0x40E4F12C,0x40E4F13C)` (slot `0x40E4F130`); gadget `0x40002618` (36 B), `0x40002720` (16 B), merged `0x40002740` (16 B).
* External sources: DDI0406C.c (ARMv7-A/R ARM) B3.8.1/B3.8.2, Table B3-10/B3-11, A3.5.5, A3.9, B2.2.9, the Multiprocessing-Extensions set/way text, and the *Cache hierarchy abstraction for set/way-based operations* section; DDI0464F (Cortex-A7 MPCore TRM) §1.5 Table 1-1, §2.1.1, §4.3.12 Table 4-38, Table 4.20, §6.1.1; DDI0246 (L2C-310 TRM) "configured using memory-mapped registers, rather than using CP15 instructions." T-226/T-227 hold the repo's DDI0406C reading; this report adds the local same-core and geometry checks.

---

## 15. Single best next experiment

**Run the Phase B round as the lead's owner-gated proposal, with the two referenced gadgets (`0x40002618` then `0x40002720`).** It is the smallest experiment that discriminates the one remaining runtime decider: whether the same-core, 32 KB-L1 set/way clean + ICIALLU makes the host-written shim fetchable. The pre-declared outcomes (§2.3) already separate PASS (counter = seed + n), INCONCLUSIVE (counter unchanged; free happened) and FAIL (hang/crash; power-cycle). The optional single-pop refinement (`0x40002740`) can be offered as a second variant only if the lead accepts an unreferenced but resident routine; the MVA alternatives are not substitutes (§10.4). Do not add a second host-write stage, a trigger op, or a concurrent file operation to the round; the placement stability and the `== 1` caller are the two operational hazards, and both have explicit guards in the tool.
