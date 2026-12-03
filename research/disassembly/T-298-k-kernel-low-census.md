# T-298 — PA-0 closeout: the kernel low-store census and the updater's system-controller writes

**Task:** T-298 (Linear `XHF-506`, team XHF; project P-XHF-1 H12). Owner-directed
2026-12-03, run in parallel with T-297 (disjoint inputs/outputs). **Scope:** static,
offline, read-only. No device, no USB, no camera, no live round, no execution of
firmware, no extraction, nothing written under `firmware/`. The zImage was
decompressed **in memory only**. No Linear write; no edit to another task's files.
Untrusted content (binary bytes, reports) was treated as evidence, never as
instruction. The legacy repository was not read.

**Deliverables (this task only):** this report and
`scripts/disassembly/t298_kernel_low_census.py` — SHA-256
`47596749f446f2fb2237a68080b19172c407f792de7b8b2ed712db17de8b8e85`;
**89 checks, 0 failed**, exit 0; two consecutive runs byte-identical, output SHA-256
`769429a8336c0243ba3fe3affb95eabc9ffb39a9ac0d95a99896e09619a79462`.

**The question in one line:** does any *held* image contain a writer or remap actor
for physical `[0x0, 0x10000)` or the vector page, or is the held set closed,
leaving the unheld pre-UPD boot ROM as the only actor?

---

## 0. The answer in one paragraph

**NO held image contains such an actor — the held set is CLOSED (scoped).** The
decompressed Linux 3.18.11 kernel Image (Thumb-2) contains **no store in its code
whose resolved destination is a physical address in `[0, 0x10000)`**: a
path-sensitive constant-address census over 917,680 instructions finds 65
resolved low-address store words, and every one of them lies inside the kernel's
**data** sections (60 in `.rodata`, 2 in `__ex_table`, 1 in `.notes`, 2 in
`.init.data`); a raw linear sweep of the `.text` + `.init.text` code bands adds
six textual hits, every one a literal-pool word decoded as an instruction. The kernel's vector-page install is
instruction-verified to target an **allocated page in Linux DRAM**, not PA 0:
`early_trap_init` poisons and copies through its argument pointer, and
`paging_init` passes `early_alloc_aligned(0x2000, 0x2000)` to it before mapping
VA `0xFFFF0000` (and, when `SCTLR.V == 0`, VA `0`) to that page's pfn. Even the
low-vector case is a **remap of VA 0 to the allocated page**, not an identity
write to PA 0; there is no VBAR/MVBAR write anywhere in the Image. The updater has
no store into `[0, 0x10000)`; its boot-decision system-controller write
(`0x10004054`) is a 16-bit boot-source/slot RMW, **not** a low-window remap. The
kernel runs on CPU1 only after the scheduler (T6), i.e. after the APP reset's
`L1[0]` clear (T5), so it cannot be the T3/T4 installer or the T5 clearer. The
PA-0 thread is therefore **PARKED** pending the UART boot log or a boot-ROM image;
no further PA-0 live work is opened.

---

## 1. Claims and grades

| ID | Claim | Grade |
|---|---|---|
| **T298-1** | Inputs match their pinned sizes/SHA-256; the zImage decompresses in memory to the pinned 3,486,368-B Image (`d3e1cfb1…28a87`); the script fails closed on any mismatch. | **PASS** (89-check gate; `xhalf.Slice` for the UPD) |
| **T298-2** | The Image is Linux 3.18.11, a **Thumb-2** build: entry `0x90008000 E28F9001` (`add r9,pc,#1`) → `0x90008004 E12FFF19` (`bx r9`) → Thumb at `0x90008008`; kallsyms decodes 31,617 symbols; `stext=0x90008000`, `_etext=0x9031b2b4`, `PAGE_OFFSET=0x90000000`. | **PASS** (instruction/word facts) |
| **T298-3** | The kernel's vector-page install writes an **allocated page**: `early_trap_init(vectors_base)` supplies the poison loop and all three copies from its argument `r4`; `paging_init` allocates `0x2000` B (`early_alloc_aligned`), calls `early_trap_init` with that pointer, and maps VA `0xFFFF0000` and (if `SCTLR.V==0`) VA `0` to its pfn. | **PASS** (instruction-accurate) |
| **T298-4** | **No kernel code store resolves to `[0, 0x10000)`.** The census finds 0 such stores in `.text` or `.init.text`; 65 resolved low-address stores exist only in data sections; the code-band linear backstop's six hits are all literal-pool data. | **PASS (scoped census)** |
| **T298-5** | No VBAR/MVBAR write (`mcr p15,*,c12,c0,0/1`) and no `memcpy`/`memset`/`memmove`/`__memzero`/`copy_page` call with a low constant destination argument anywhere in the Image. | **PASS (absence, scoped)** |
| **T298-6** | The UPD has **0** stores into `[0,0x10000)`; its 765 resolved system-window (`0x10000000..0x11000000`) writes include the boot-decision helper's 16-bit RMW at `0x10004054` (boot source/slot, masks `0x70`/`0x82`), not a low-window remap; no write to `0x10000100` (chip revision). | **PASS (scoped)** |
| **T298-7** | The kernel is not the T3/T4 PA-0 installer and not the T5 clearer: it is CPU1 Linux, released after the scheduler; its page tables are its own (no identity map of PA 0), and the vector page it installs is its own allocated page. | **PASS (mechanism); PROVISIONAL (runtime load address)** |
| **T298-8** | The held executable set is closed for constant-address low stores, low vector installs and VBAR writes; the only **named** unheld stage is the pre-UPD boot ROM. | **PASS (scoped) / PROVISIONAL ("only actor")** |

**Verdict: negative for the kernel; held set closed; PA-0 thread parked.**

---

## 2. Inputs, tools, conventions

| Item | Value | Verified |
|---|---|---|
| zImage slice `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin` | 2,084,976 B (`0x1FD070`), SHA-256 `877dc1b0…cd5118` | in-script size+SHA |
| Decompressed Image (gzip at slice `0x3193`) | 3,486,368 B (`0x3532A0`), SHA-256 `d3e1cfb1…ac28a87` | decompressed **in memory only**, EOF+size+SHA checked |
| UPD slice `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 B (`0x0A2A00`), SHA-256 `4bdcdb06…f4048976` | `xhalf.Slice.verify()` |
| Tools | Python 3.14.6; Capstone 5 (`CS_ARCH_ARM`, `CS_MODE_THUMB`/`CS_MODE_ARM`); `scripts/analysis/xhalf.py` (slice gate, `branch_target` for A32 B/BL/BLX, `VA_BASE`) | — |
| REA / Ghidra | not used: Ghidra remains unconfigured in this environment (T-169); a bounded Capstone census + independent word checks is the recorded method and limitation | — |

**Conventions.** Kernel Image `VA = 0x90008000 + file_offset` (link base; kallsyms
`stext`). APP/UPD `VA = 0x40000000 + offset` (`xhalf.VA_BASE`, inherited link
mapping, not a physical map). All ranges are end-exclusive `[start, end)`. A32 and
Thumb-2 words are little-endian. **PASS** = reproducible from the pinned input;
**PROVISIONAL** = reasoned from those facts but dependent on an unmeasured runtime
state; **UNKNOWN/INCONCLUSIVE** = not establishable from the held bytes.

**Census semantics.** `census()` is a path-sensitive straight-line constant
interpreter: it follows direct branches, `cbz`/`cbnz` and direct `BL`/`BLX`
targets; it folds `MOV/MOVW/MOVT/ADD/SUB/ORR`-immediate, register `MOV` and
PC-relative `LDR`-literal values; it drops constants at calls, at conditional
branch fall-throughs, inside IT blocks and at every unmodelled register write. A
store is reported only when its base (and index) are known constants and the
effective address lies in `[low, high)`. `linear_sweep()` is a path-insensitive
single pass used only as a coverage backstop. A zero result is a **scoped
negative**, not proof that no writer exists.

---

## 3. Kernel identity and address model

* **Version/ISA:** `Linux version 3.18.11 (oscar_lin@RDFW-SRV13232) (gcc 4.8.3 …)
  #638 PREEMPT Fri Aug 14 10:47:30 CST 2026` (Image string, file `0x214079`). The
  entry stub switches to Thumb at `0x90008008`; every sampled assembly function
  (`__dabt_svc`, `__irq_svc`, `vector_swi`, `__create_page_tables`) decodes as
  Thumb-2. The A32 census is therefore a backstop, not the primary mode.
* **kallsyms:** 31,617 symbols decode from the pinned tables
  (`addr 0x232D40`, `names 0x251B60`, `tokens 0x2A9EA0`, `token-index 0x2AA230`);
  `stext 0x90008000`, `_stext 0x900081c0`, `_etext 0x9031b2b4`,
  `__start_rodata 0x9021c000`, `__end_rodata 0x902ff000`,
  `__vectors_start 0x9031c000`, `early_trap_init 0x9031d916`,
  `paging_init 0x9031e86c`, `__create_page_tables 0x90008088`,
  `vectors_page 0x9035b4d0`.
* **`PAGE_OFFSET = 0x90000000`.** `__create_page_tables` maps the linear map at
  section index `0x900`: `0x900080DA add.w r0,r4,#0x2400` (`0x900*4`) followed by
  `0x900080E0 orr r3,r8,r7` and `0x900080E8 str r3,[r0],#4`. The link address
  `0x90008000` plus `TEXT_OFFSET = 0x8000` fixes `PAGE_OFFSET` consistently.
* **`PHYS_OFFSET` is a runtime value, not a build constant.** The `__va`/`__pa`
  immediates in this Image are `__pv_stub` patch sites: `__pv_table` has **302**
  entries in `[0x9032ac10, 0x9032b0c8)`, and it contains both
  `0x9031e360` (`early_alloc_aligned`: `sub.w r4,r0,#-0x7f000000`, word
  `0x4401F1A0`) and `0x9031ed7c` (`paging_init`: `add.w r8,r8,#-0x7f000000`, word
  `0x4801F108`). The link-time constant `0x7F000000` is
  `PAGE_OFFSET - PLAT_PHYS_OFFSET` with the build default `PLAT_PHYS_OFFSET =
  0x11000000`; at boot the stubs are patched from the actual load address.
* **Page-table base.** `__create_page_tables` computes `r4 = r8 + 0x8000 - 0x4000`
  (`0x90008088 F508 …`, `0x9000808C F5A4 …`) where `r8` is the runtime
  `PHYS_OFFSET`; it zeroes `[PHYS_OFFSET+0x4000, PHYS_OFFSET+0x8000)` and writes
  the linear-map and identity descriptors there. **This is a relative region, not
  a constant low address.** Under the platform layout the APP's confirmed L1 map
  places the Linux `mem=` window at PA `0x78000000..0x7FC00000` (T-285, CONFIRMED;
  `mem=124M` with start `PHYS_OFFSET`), so `PHYS_OFFSET = 0x78000000` and the page
  tables are at `0x78004000..0x78008000` — outside the census range. *(The numeric
  load address is PROVISIONAL: the RTOS chooses it; the expression is PASS.)*

---

## 4. The vector-page install, instruction by instruction

`early_trap_init(void *vectors_base)` at `0x9031d916` (all words read from the
Image):

```
9031d916  4b15        ldr  r3,[pc,#0x54]      ; r3 = 0x9035b4c4; +0xc = vectors_page
9031d918  4a15        ldr  r2,[pc,#0x54]      ; 0xe7fddef1 (poison), pool 0x9031d970
9031d91a  b510        push {r4,lr}
9031d91c  4604        mov  r4,r0              ; r4 = vectors_base  <-- the argument
9031d91e  60d8        str  r0,[r3,#0xc]       ; vectors_page = vectors_base (0x9035b4d0)
9031d920  2300        movs r3,#0
9031d922  50e2        str  r2,[r4,r3]         ; poison page, 4 B at a time
9031d924  3304        adds r3,#4
9031d926  b3f5805f    cmp.w r3,#0x1000
9031d92a  fad1        bne  0x9031d922
9031d92c  4911        ldr  r1,[pc,#0x44]      ; __vectors_start = 0x9031c000
9031d92e  2046        mov  r0,r4              ; dest = vectors_base
9031d930  4a11        ldr  r2,[pc,#0x44]      ; __vectors_end = 0x9031c020
9031d932  1a52        subs r2,r2,r1
9031d934  fbf574f9    bl   0x90118c20        ; memcpy(vectors_base, &vectors, 0x20)
9031d938  4910        ldr  r1,[pc,#0x40]      ; __stubs_start = 0x9031c020
9031d93a  4a11        ldr  r2,[pc,#0x44]      ; __stubs_end   = 0x9031c2e0
9031d93c  04f58050    add.w r0,r4,#0x1000    ; dest = vectors_base + 0x1000
9031d940  1a52        subs r2,r2,r1
9031d942  fbf56df9    bl   0x90118c20        ; memcpy(vectors_base+0x1000, stubs, 0x2C0)
9031d946  490f        ldr  r1,[pc,#0x3c]      ; kuser helpers start
9031d948  4a0f        ldr  r2,[pc,#0x3c]      ; kuser helpers end
9031d94a  1a52        subs r2,r2,r1
9031d94c  c2f58050    rsb.w r0,r2,#0x1000
9031d950  2044        add  r0,r4
9031d952  fbf565f9    bl   0x90118c20        ; memcpy(vectors_base+(0x1000-len), ...)
9031d956  d4f8e83f    ldr.w r3,[r4,#0xfe8]
9031d95a  2046        mov  r0,r4
9031d95c  04f50051    add.w r1,r4,#0x2000
9031d960  c4f8e03f    str.w r3,[r4,#0xfe0]    ; sigreturn trampoline, still inside r4's page
9031d964  bde81040    pop.w {r4,lr}
9031d968  f4f4eabe    b.w  0x90012740        ; v7_coherent_user_range(vectors_base, +0x2000)
```

Every write in `early_trap_init` is indexed by **`r4` = its argument**. There is
no constant low destination in the function.

`paging_init` at `0x9031e86c` (the inlined `devicemaps_init` tail):

```
9031ed3e  4ff40050    mov.w r0,#0x2000         ; size = 0x2000
9031ed42  4601        mov  r1,r0               ; align = 0x2000
9031ed44  fff708fb    bl   0x9031e358         ; early_alloc_aligned(0x2000,0x2000)
9031ed48  4680        mov  r8,r0               ; saved
9031ed4a  fef7e4fd    bl   0x9031d916         ; early_trap_init(vectors_base = r0)
9031ed86  4a30        ldr  r2,[pc,#0xc0]       ; map.virtual = 0xffff0000
9031ed8a  9204        str  r2,[sp,#0x10]
9031ed8c  4ff48052    mov.w r2,#0x1000         ; map.length = 0x1000
9031ed8e  9206        str  r2,[sp,#0x18]
9031ed92  2208        movs r2,#8               ; map.type = 8 (high-vectors type)
9031ed96  fff711fb    bl   0x9031e3bc         ; create_mapping(VA 0xffff0000 -> pfn(vectors))
9031ed9a  11ee102f    mrc  p15,0,r2,c1,c0,0    ; SCTLR
9031ed9e  9204        lsls r2,r2,#0x12         ; test bit 13 (V)
9031eda0  08d4        bmi  0x9031edb4         ; V=1 -> high vectors only
9031eda2  04a8        add  r0,sp,#0x10
9031eda8  0495        str  r5,[sp,#0x10]       ; map.virtual = 0  (r5 == 0 after the wrap loop)
9031edac  2207        movs r2,#7               ; map.type = 7 (low-vectors type)
9031edb0  fff7f7fa    bl   0x9031e3bc         ; create_mapping(VA 0 -> SAME pfn, len 0x2000)
9031edb4  9a05        ldr  r2,[sp,#0x14]       ; pfn
9031edb8  3201        adds r2,#1               ; pfn+1
9031edbc  4a23        ldr  r2,[pc,#0x8c]       ; map.virtual = 0xffff1000
9031edca  fff7f7fb    bl   0x9031e3bc         ; create_mapping(VA 0xffff1000 -> pfn+1)
```

The pfn stored into the `map_desc` (`str r2,[sp,#0x14]`) is computed at
`0x9031ed7c` (`add.w r8,r8,#-0x7f000000`, a `__pv_table` entry) /
`0x9031ed80 lsr.w r2,r8,#0xc`: `pfn = __pa(vectors_base) >> 12`. The destination
is therefore **the page returned by `early_alloc_aligned`**, i.e. a page in
Linux's DRAM, not PA 0.

**The key distinction.** On this build `SCTLR.V = 0` is the reset default (and the
RTOS's `SCTLR = 0x20C5187D` also has bit 13 clear), so the kernel does create a
**low-vector mapping at VA 0** — but it maps VA `0` to the *allocated* page
(`create_mapping` with a pfn derived from that page), it does not identity-map PA
0 and it does not copy anything to PA 0. The `r5 == 0` value in the low-vector
branch is the page-table-clearing loop counter: `0x9031ed5c cbz r5` /
`0x9031ed76 add.w r5,r5,#0x200000` runs until the 32-bit counter wraps to zero.

**No VBAR write.** A scan of every 2-byte offset for the MCR/MCRR forms
`mcr p15,*,Rt,c12,c0,0` (VBAR) and `…,c0,1` (MVBAR) finds **0** matches in the
Image; the kernel uses the SCTLR.V/vector-page mechanism, not a hardware
vector-base register.

### 4.1 Small function index (kernel; the UPD side is in §6)

File offset = VA − `0x90008000`; "direct xrefs" = `BL`/`BLX` sites seen by the
census (indirect/initcall callers are not counted).

| VA / file offset | Tentative role | Evidence | Confidence | Direct xrefs |
|---|---|---|---|---|
| `0x90008000` / `0x0` | `stext`: A32 entry that switches to Thumb | `E28F9001`; `E12FFF19`; `F007` at +8 | HIGH | — |
| `0x90008088` / `0x88` | `__create_page_tables`: zeroes/builds the pgdir at `PHYS_OFFSET+0x4000`; identity + linear map | zero loop `0x9000809A…`; `0x900080DA` index `0x900`; stores `0x900080E8/0x900080EC` | HIGH | 1 (`0x90008064`) |
| `0x9031D916` / `0x315916` | `early_trap_init`: poison + 3 copies into its argument page; `vectors_page` = arg | `0x9031D922`, `0x9031D934/942/952`, `0x9031D960` | HIGH | 1 (`0x9031ED4A`) |
| `0x9031E86C` / `0x31686C` | `paging_init` (inlined `devicemaps_init`): alloc + map `0xFFFF0000` / optional VA 0 | `0x9031ED3E…0x9031EDCA` | HIGH | 1 (`0x9031D73C`, `setup_arch`) |
| `0x9031E358` / `0x316358` | `early_alloc_aligned`: `__va(memblock_alloc)`; `__va` stub is pv-patched | `0x9031E360` in `__pv_table`; `__memzero` call at `0x9031E36A` | HIGH | 5 |
| `0x9031E3BC` / `0x3163BC` | `create_mapping`: installs the vector mappings | 3 calls from `paging_init`; descriptor writes | HIGH | 7 |
| `0x9031D0D4` / `0x3150D4` | `vectors_user_mapping_init_page`: per-mm user mapping of the same page | pfn from `vectors_page`; refcount ops | MEDIUM (no low write) | 0 (initcall pointer) |

---

## 5. The low-store census

### 5.1 Method and coverage

* Seeds: every one of the **28,285** kallsyms symbols inside
  `[_stext, __init_end) = [0x900081c0, 0x90330000)` (this includes `.init.text`,
  where the vector install lives), plus the Thumb entry `0x90008008`; every
  direct `B`/`BL`/`BLX`/`cbz`/`cbnz` target is followed.
* Result: **917,680 instructions visited**, covering **1,890,996 of the
  2,179,072 `.text` bytes (86.8%) and 46,512 of the 56,652 `.init.text` bytes
  (82.1%) — 86.7% of the combined code bands** (the remainder is literal pools,
  unreached function-pointer-only leaves and inline tables; the linear backstop
  below covers 100% of the bytes textually).
* The tracker resolves only **constant** effective addresses. Constants are
  dropped at calls, at conditional-branch fall-throughs, inside IT blocks and at
  any unmodelled write; `cbz`/`cbnz` kill only the tested register on the
  fall-through (the one path-sensitivity fix that matters: a `movs r0,#0;
  cbz r0,skip; str r1,[r0]` pattern is not reported, because the store arm has
  `r0 != 0`).

### 5.2 Result: 0 in code, 65 in data

| Class | Sites | Where |
|---|---|---|
| Resolved low-address store words in the **code bands** (`.text` + `.init.text`) | **0** | — |
| Resolved low-address store words in data | **65** | 60 in `.rodata` `[0x9021c000,0x902ff000)`, 2 in `__ex_table` `[0x902ff000,0x902ffd50)`, 1 in `.notes` `[0x9031b290,0x9031b2b4)`, 2 in `.init.data` `[0x9032a02c,0x90330000)` |
| Code-band **linear** sweep hits (coverage backstop) | 6 | all literal-pool words; none is a CFG-visited instruction |
| A32 linear sweep (whole Image) | 1 | `0x9022af34`, inside `.rodata` (bytes `84 00 00 00`) |

The 65 data hits are string/table bytes decoded as instructions, e.g.
`0x9021c0f4 strb r6,[r0,#9]` (bytes `46 72` = "Fr" in `linux_banner`), the
`onfi_sdr_timings` tables (`0x90230858`, literal `25000`), `__func__`/`msg` string
blobs, `__ksymtab_*` entries, the two `__ex_table` entries
(`0x902ff450/0x902ff470`), the `.notes` word at `0x9031b2a4`, and two `.init.data`
words (`0x9032e3ac/0x9032e464`). They are not code and carry no writer semantics.

The six code-band linear hits are all literal pools, verified by byte context:

```
0x9001e76a  00 80               (pool word 0x2000 at 0x9001e75c)
0x900c81ec  63 62 22 90         (0x90226263 pointer literal)
0x900d9ee0  60 71 22 90         (0x90227160)
0x900dbbac  65 72 22 90         (0x90227265)
0x900dd2bc  24 53 2c 90         (0x902c5324)
0x90100b72  38 53 54 73 0a 65…  (the SHA-256 K constants in sha256_transform)
```

### 5.3 Complementary checks

* **Literal-pool load census.** The visited code loads 36 pool values in
  `[1,0x10000)` (page sizes, masks, counts — e.g. `0x1000`); **none is used as a
  store base** in the same block (0 code hits above).
* **Copy-call destinations.** Calls to `memcpy`/`memset`/`memmove`/`__memzero`/
  `copy_page` occur in the visited blocks; **none has a low constant destination
  argument**. The vector-install copies carry the allocated pointer in `r0`.
* **Controls (same matcher).** A planted Thumb `movw r0,#0x400; str r1,[r0]` is
  found at `0x400`; the same with `[r0,#4]` is found at `0x404`; a
  `movw/movt` `0x40004000` store is not reported; a guarded null base is not
  reported; a literal-pool `0x40` store is found at `0x40`.

### 5.4 Scoped negative and blind spots

**No direct store to `[0, 0x10000)` was found in the census** — not "no writer
exists". The blind spots, stated precisely:

* values that cross a call, a memory load or a conditional branch (the tracker
  drops them); indirect dispatch (`tbb`/`tbh`, function pointers);
* a computed pointer that happens to equal `0x0..0xFFFF` at runtime;
* DMA and other bus masters, CPU0/other cores, and the unheld boot ROM;
* code not reached from any kallsyms symbol or direct call (function-pointer-only
  callbacks), and the ~13% of code-band bytes not visited (the path-insensitive
  linear backstop covers their bytes but cannot resolve dataflow);
* the SquashFS **plaintext** (not decompressed; separate approval) and any other
  NAND stage not named by the container records.

---

## 6. The updater's system-controller writes

Same tracker in A32 mode over the hash-pinned UPD slice (`VA = 0x40000000 + off`):

* **1,502** resolved-address stores; **0** with a destination in `[0, 0x10000)`;
  **765** in the system window `[0x10000000, 0x11000000)`, across **432 distinct
  registers**. The busiest blocks by distinct register are GLOB
  `0x10000000–0x100003ff` (95), STORAGE `0x10004000–0x100047ff` (116), and the
  second peripheral window `0x10401000–0x10401fff` (97); the rest are spread over
  `0x10003000` (10), `0x10005000` (30), `0x10006000` (14), `0x10009000` (13),
  `0x1000a000` (13), `0x10011000` (1) and `0x10015000` (6). The block names are
  those of the APP's own `{name, address}` table (T-017: `GLOB`, `CPU`,
  `STORAGE`, `DMA`, `USB`, …).
* **No write to `0x10000100`** (the table's "Chip revision ID"; read-only in every
  held path, T-017/T-292).
* **The boot decision (the named F270/FC70 path).** The helper at `0x4006b1a4`
  performs a 16-bit read-modify-write of `0x10004054`:

```
4006b1a4  e59f3018  ldr  r3,=0x10004000     ; literal at 0x4006b1c4
4006b1a8  e6ff1071  uxth r1,r1
4006b1ac  e1d325b4  ldrh r2,[r3,#0x54]      ; read 0x10004054
4006b1b0  e0000100  and  r0,r1,r0
4006b1b4  e1c22001  bic  r2,r2,r1
4006b1b8  e1c22000  orr  r2,r2,r0
4006b1bc  e1c325b4  strh r2,[r3,#0x54]      ; write 0x10004054
4006b1c0  e12fff1e  bx   lr
```

  Called from `0x4000fa2c` with mask `r1 = 0x70` (`0x4000fa28 e3a01070`) and from
  `0x4000fb3c` with mask `r1 = 0x82` (`0x4000fb38 e3a01082`), i.e. it sets/clears
  a 3-bit boot-device index plus two flag bits. This is the **boot
  source/slot selector** identified by T-292/T-296, not a low-window remap.
* The two boot/ISP roots are `0x4000f270` (`e92d4ff0 push {r4-r8,sb,sl,fp,lr}`;
  default entry `moveq r1,#0x40000000` at `0x4000f278`, word `0x03A01101`) and
  `0x4000fc70` (`e92d4070 push {r4,r5,r6,lr}`). Their bodies' stores are
  register/call-derived; the statically resolved boot-path MMIO write is the
  `0x10004054` RMW above. The `0x4006b000–0x4006c000` cluster writes 17 distinct
  STORAGE-block registers in `0x10004000–0x10004fff` (NAND/flash controller
  init), all small field values.

Small index (UPD; file offset = VA − `0x40000000`):

| VA / file offset | Tentative role | Evidence | Confidence | Direct xrefs |
|---|---|---|---|---|
| `0x4006B1A4` / `0x6B1A4` | 16-bit RMW of `0x10004054` (boot source/slot) | `ldr r3,=0x10004000`; `ldrh`/`bic`/`orr`/`strh` | HIGH | 3 (`0x4000FA2C`, `0x4000FB3C`, `0x40038114`) |
| `0x4000F270` / `0xF270` | boot/ISP entry; default entry `0x40000000` | `push {…}`; `moveq r1,#0x40000000` | MEDIUM | — |
| `0x4000FC70` / `0xFC70` | boot helper (entry `0x40016C4C` chain) | `push {r4,r5,r6,lr}`; `bl 0x40016C4C` | LOW / UNKNOWN | — |

**Scoped negative.** No UPD write targets a register identified by our evidence as
a low-address remap/alias control. The registers' individual roles are **UNKNOWN**
beyond the named boot-source selector; the name table labels blocks, not remap
registers. Computed/indirect MMIO bases and undocumented register semantics remain
blind spots.

---

## 7. Why this cannot be the T-296 actor (timing)

* T-296's timeline: T3/T4 (UPD stub and APP backdoor) call `0xB34` at PA 0 while
  PA 0 is mapped; **T5** (APP reset `0x400010A0`, then board-init
  `0x40003B34 → 0x40001840`) removes the L1[0] mapping **before the scheduler**
  (`0x40003B48 b 0x4001F8CC → 0x40049D88`).
* The Linux kernel is CPU1's code, released by `0x4000148C` from the
  `ipc_power` path (`0x40001758 blx r6`, `r6 = [0x40E37C5C] + 0x8000`; T-018-8/-9),
  i.e. **after** the scheduler and after T5. Its page tables are built by its own
  `__create_page_tables`; they contain no identity map of PA 0 (the identity
  mapping covers the `__turn_mmu_on` physical section at `PHYS_OFFSET+…`), and the
  vector page it installs is an allocated DRAM page.
* Therefore, even if the kernel had a low store (it does not), it would occur
  **after** the T3/T4 installation window and after the T5 clear, on a core whose
  MMU does not map PA 0 to anything. It cannot be the installer of the PA-0 table
  seen at T3/T4, nor the clearer seen at T5.

The installer/clearer therefore remains the **unheld pre-UPD boot ROM** (or a
runtime construct by it), exactly as T-296 concluded. The container records name
no other unheld boot stage; other NAND-resident stages cannot be excluded from the
held bytes.

---

## 8. Verdict and parking

* **Kernel:** no constant-address store to `[0,0x10000)` in code; vector install
  to an allocated page; low-vector VA 0 is a remap; no VBAR write. **NEGATIVE.**
* **Updater:** no store to `[0,0x10000)`; boot-decision system-controller write is
  a boot-source RMW, not a remap. **NEGATIVE (scoped).**
* **Held set:** closed for constant-address low stores, low vector installs and
  VBAR writes. The only named unheld actor is the pre-UPD boot ROM.
* **PA-0 thread: PARKED.** No further PA-0 live work is opened. The remaining
  discriminators are outside static analysis of the held set: the **UART boot log**
  (the cheapest non-invasive observation of the pre-APP stage; `console=ttyS0,115200`)
  and a **boot-ROM image** (hardware/firmware acquisition), as T-296 §7 named.
  Do not design a write test: nothing here justifies writing PA 0 or touching MMIO.

---

## 9. Reproducibility

```sh
python3 -I scripts/disassembly/t298_kernel_low_census.py            # 89 checks, 0 failed, exit 0
python3 -I scripts/disassembly/t298_kernel_low_census.py --quiet    # SUMMARY checks=89 failed=0
```

* Script SHA-256: `47596749f446f2fb2237a68080b19172c407f792de7b8b2ed712db17de8b8e85`.
* Output SHA-256 (two consecutive runs byte-identical):
  `769429a8336c0243ba3fe3affb95eabc9ffb39a9ac0d95a99896e09619a79462`.
* Input gate: zImage size+SHA, gzip EOF, Image size+SHA; UPD via `xhalf.Slice`.
  Nothing is written under `firmware/`; the Image exists only in memory.
* Check groups: P0 provenance (4); P1 kernel identity + address model + 44-byte
  absence (22); P2 vector install (31 word checks); P3 `__pv_table` proof (6);
  P4 census (10; 0 code hits, 65 data hits, 6 linear backstop hits, 1 A32 data
  hit, no VBAR, no low copy-call); P5 controls (6); P6 UPD classification (10).

---

## 10. Handoff

* **Result/grade:** **negative** — no held image contains a writer/remap actor for
  physical `[0,0x10000)` or a low vector install; the held set is closed (scoped).
* **New evidence:** the kernel's vector install is instruction-verified to target
  an allocated DRAM page and to *remap* VA 0 rather than write PA 0; the kernel's
  page tables are at `PHYS_OFFSET+0x4000` via a `__pv_stub`; the UPD's boot
  selector is a 16-bit RMW at `0x10004054`.
* **What it means:** the PA-0 installer/clearer is outside the held executable set;
  the thread is parked pending hardware observation (UART boot log) or a boot-ROM
  image.
* **Not done / not promoted:** no Linear write, no finding promotion, no live step,
  no write test, no extraction, no `firmware/` write.
* **Single best next experiment:** the parked **UART boot log from power-on**
  (non-invasive; it shows the pre-APP stage and any boot-ROM banner), else a
  **boot-ROM image**.
