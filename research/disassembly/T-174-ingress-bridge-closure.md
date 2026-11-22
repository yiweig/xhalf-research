# T-174 — closing the mount arm's USB-ingress chain: the `[0x40E48D5C+4]` writer census and the `0x40003EBC` IPI destination

**Task:** T-174 (`disassembly-analyst`, Linear `XHF-316`), investigative slot 2 of 2, 2.00 APP slice.
**Charter:** owner blanket offline-analysis permission (2026-11-22, recorded on Linear `XHF-13`).
Static, read-only, offline. **The UPD slice was not opened. No device, hardware, emulator or network step was taken.**
**Date:** 2026-11-22.
**Status:** investigative, **pending independent validation**; nothing is promoted. The research lead owns
canonical grades and Linear records.

**Question.** T-171 (@ `664bd04`, pending set-B4 validation) established the mount arm's USB ingress chain —
GIC ID `0x83` → ISR `0x40008DB0` → per-EP dispatcher `0x40008DE4` (installed at `[0x40E48D5C]`) → EP
handlers → queue 0/1 posts — and left one caveat: the **second IRQ callback `[table+4] = 0x4000B764`**
(a USB-status → inter-core doorbell bridge, installed only by `0x40002C98`) is downstream of EP0 traffic.
This task asks (a) for a **complete writer census** of `[0x40E48D5C]` and `[0x40E48D5C+4]` — does any
boot-reachable or mode-set-reachable path install a second bridge? — and (b) for a **mapping of the
`0x40003EBC` IPI destination** (`[0x10401F00]`), classified as USB producer or unrelated inter-core mechanism.

**Answer (one paragraph). PASS-self-sufficient.** The USB endpoint table `0x40E48D5C` has exactly
**ten** store sites in the whole 14.9 MB APP slice: two writers of `[table+0]` (`0x40008F64` installs the
EP dispatcher `0x40008DE4`; `0x40009218` clears it), **two** writers of `[table+4]`
(`0x40009300` installs `0x4000B764`; `0x40009344` clears it), two per-EP handler slots `+8+4·ep`, two
EP counters `+0xBC`, and two vendor-path refcounts `+0xC0`. No other installer exists — the census
closes four independent constant-materialisation routes, a per-function CFG dataflow over every function
that materialises the pointer, a whole-image store scan, an escape check, and a variable-base dataflow
over `usb_platform_init`, `usbModeSet` and `sysAppInit`. The only nonzero `[table+4]` installer is the
vendor-command path whose entry `0x402F38FC` (a 0x19-way selector jump table) has **no in-slice referrer,
no data-word referrer and no outside branch into its extent** — its caller is external, so the bridge is
downstream and arm-independent, never a boot/mode-set precondition. The `0x40003EBC` primitive is a
**generic inter-core doorbell**: `DSB; r3 = 0x10401000; STR (target<<16 | event), [r3,#0xF00]`, i.e. a
write-only two-field command at `0x10401F00`; it has four call sites `(2,0xA)`, `(2,0xB)`, `(2,0xC)`,
`(2,0xD)`, the same primitive carries the image's `IPC` message traffic (events `0xC/0xD` into the
`0x3F001000`/`0x3F001010` structs), and events `0xA–0xD` are **not** registered by this image (it registers
`0xE/0xF` — the reverse direction). The destination is the peer core's handler path, out of slice. The
bridge is therefore a USB-status **consumer/producer for the peer**, not a producer for the ingress chain.
The ingress chain is **closed static**: no required link is missing.

---

## 1. Inputs, tooling, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (read only; never opened for this task) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)`, 14,910,464 B (`0xE38400`) |
| APP SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed on every run, matches**) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed, matches `scripts/analysis/INDEX.md`**); 38.5 % coverage, direct `BL`/`BLX(imm)` edges only — "0 callers" is never proof |
| Tools | Python 3.14.6; Capstone **5.0.7** (`detail=True`); `scripts/analysis/xhalf.py` (slice pin, address mapping, A32 helpers); `scripts/analysis/locate.py` as a reading aid. REA/Ghidra not used (Ghidra provider unconfigured). |
| Cited, validated contracts | **T-171 @ `664bd04`** (the ingress chain, the corrections, pending B4 validation). **T-168 @ `525b662`/`e2da98d`** (`usb_platform_init` arm classification). **T-166 @ `fcd596e`** (arm-classification technique). **T-017 @ `74e65d5`** (ARM vector table / IRQ entry). **T-163 @ `b279f00`** (`clbt usb 1 1` → target 3 + `usbModeSet(1)`). |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL**; physical load address UNKNOWN).
Container offset `= 0x8FE3D20 + slice_offset`. Every range is **end-exclusive** `[start, end)`.

```sh
python3 scripts/disassembly/t174_ingress_bridge.py    # 55 PASS, 0 FAIL, exit 0 (~30 s)
python3 scripts/disassembly/t171_dump.py 0x4000B764 0x4000B7DC   # reading aid (T-171's dump script)
```

`t174_ingress_bridge.py` re-hashes the slice and the index on every run, writes nothing, exits **2** on any
artifact/hash/tool failure, **1** on any failed assertion or if a bounded CFG walk exceeds its step cap
(fail closed), and **0** only when every assertion passes. It is deterministic: two consecutive runs
produce byte-identical output. It never opens the UPD slice and never touches `firmware/`.

### 1.1 Analysis extents

These are **evidence-based analysis extents**, not claims of function identity. Where the committed index
has a Ghidra boundary, it is used and labelled; the ingest functions are split at their `BX`/`POP {..pc}`
terminators.

| Region | VA range (end-exclusive) | Slice offset | Container offset | Basis |
|---|---|---|---|---|
| ISR | `[0x40008DB0,0x40008DE4)` | `[0x008DB0,0x008DE4)` | `[0x08FECAD0,0x08FECB04)` | T-171 |
| EP dispatcher | `[0x40008DE4,0x40008F28)` | `[0x008DE4,0x008F28)` | `[0x08FECB04,0x08FECC48)` | T-171 |
| EP register | `[0x40008F28,0x400090CC)` | `[0x008F28,0x0090CC)` | `[0x08FECC48,0x08FECDEC)` | index boundary |
| EP unregister | `[0x400090CC,0x40009240)` | `[0x0090CC,0x009240)` | `[0x08FECDEC,0x08FECF60)` | index boundary |
| 2nd-callback register | `[0x400092E8,0x40009324)` | `[0x0092E8,0x009324)` | `[0x08FED008,0x08FED044)` | index boundary |
| 2nd-callback unregister | `[0x40009324,0x4000935C)` | `[0x009324,0x00935C)` | `[0x08FED044,0x08FED07C)` | index boundary |
| Bridge | `[0x4000B764,0x4000B7DC)` | `[0x00B764,0x00B7DC)` | `[0x08FEF484,0x08FEF4FC)` | index boundary |
| IPI primitive | `[0x40003EBC,0x40003ED0)` | `[0x003EBC,0x003ED0)` | `[0x08FE7BDC,0x08FE7BF0)` | index boundary |
| Vendor cfg | `[0x40002C98,0x40002E4C)` | `[0x002C98,0x002E4C)` | `[0x08FE69B8,0x08FE6B6C)` | index boundary |
| Vendor cfg undo | `[0x40002E58,0x40002FE4)` | `[0x002E58,0x002FE4)` | `[0x08FE6B78,0x08FE6D04)` | index boundary |
| Selector dispatch | `[0x402F38FC,0x402F3A64)` | `[0x2F38FC,0x2F3A64)` | `[0x092D761C,0x092D7784)` | exact words (§5.4) |
| Lock helper | `[0x4000C30C,0x4000C328)` | `[0x00C30C,0x00C328)` | `[0x08FF002C,0x08FF0048)` | exact words (§5.6) |
| `usb_platform_init` | `[0x401E024C,0x401E0718)` | `[0x1E024C,0x1E0718)` | `[0x091C3F6C,0x091C4438)` | T-171 (code ends 0x401E0664; pool to 0x401E0718) |
| `usbModeSet` | `[0x4038D764,0x4038D98C)` | `[0x38D764,0x38D98C)` | `[0x09371484,0x093716AC)` | index boundary |
| `sysAppInit` | `[0x40003498,0x4000374C)` | `[0x003498,0x00374C)` | `[0x08FE71B8,0x08FE746C)` | index boundary (validated name) |

### 1.2 Decoder and control checks (T174-C0, C1)

* Slice and index hashes verified on every run; tool versions printed (C0).
* Raw branch decoder reproduces three known targets: `0x40008F7C` `0xEBFFEB7E` → `0x40003D7C`;
  `0x4000B79C` `0xEBFFE1C6` → `0x40003EBC`; `0x4000B7D8` `0xEAFFE1B7` → `0x40003EBC` (C1a).
* The `BLX(imm)` `H<<1` term is exercised independently: `0xFA000002` → `+8`, `0xFB000002` → `+10`,
  and both agree with `xhalf.branch_target` (C1b). *(T-171 phrased the same probe as "+2"; that is the
  H-term contribution, not the full offset — the full offset is `imm24<<2 | H<<1`.)*
* A raw LDR-literal decoder recomputed from the instruction fields finds the **10** table loader sites,
  and Capstone 5.0.7 agrees with it on the destination register, the PC base and the recomputed pool
  address for every one (C1c, C1d).
* **Dataflow controls:** the same CFG dataflow that censuses the table is also run over two unrelated
  constants and must resolve them exactly — the IPI store to `0x10401000+0xF00` (C10e) and the bridge's
  two stores to `0x3F004000`/`+4` (C10f). A store-census engine that cannot find *those* stores cannot be
  trusted to find table stores.

---

## 2. Writer census — methodology

A store to `[0x40E48D5C]` or `[+4]` requires the 32-bit constant `0x40E48D5C` in a base register. The
census therefore starts from **every route by which that constant can enter a register** and then follows
the register to every store. Five independent layers:

1. **Constant-materialisation census (exhaustive over aligned words).**
   * raw 32-bit data words equal to `0x40E48D5C` — **6**, exactly the six literal-pool slots;
   * `LDR`-literal (word form: `P=1,W=0,L=1,Rn=PC,I=0,B=0`, both `U` directions) whose pool word equals
     the constant — **10** sites;
   * `MOVW`/`MOVT` adjacent pairs, both orders with the same `Rd`, concatenated as `imm16 = imm4:imm12` — **0**;
   * PC-relative `ADR` (`ADD`/`SUB` with `Rn=PC`, immediate, with the rotate decoded) — **0**;
   * **pre-biased aliases** `TABLE+4`, `+8`, `+0xBC`, `+0xC0` as raw data words — **0**;
   * arithmetic halves `MOVW 0x8D5C` anywhere (adjacent or not) — **0**; `MOVT 0x40E4` — **2**, both paired
     with `MOVW 0x8EB0` (`0x4000CC48`, `0x4000CD0C`), i.e. the unrelated global `0x40E48EB0`.
2. **Per-function CFG dataflow** over all six functions that materialise the constant. Forward
   *definitely-constant* propagation: `MOV imm`, `MOVW/MOVT`, `LDR`-literal, `ADD/SUB imm`, `MOV reg`;
   conditional writes invalidate the destination; `BL`/`BLX` clobber `r0–r3,r12,lr`; `BLX Rn` is resolved
   when `Rn` holds an image constant (this is how `usb_platform_init`'s 15 `BLX r4` are traversed);
   unresolvable indirect calls terminate the path; paths are bounded by the extent and a step cap.
   Stores are recorded for **every** known constant base, then filtered to `TABLE` or
   `TABLE + register-derived offset` (`DYN`, produced by `ADD Rd,Rn,Rm,LSL#k`).
3. **Whole-image store scan (independent method).** Loose **superset** prefilter masks — single data
   transfer with `L=0`, extra load/store space with `L=0`, block transfer `STM` with `L=0`, `STREX`
   family, `SWP`, `VSTR` — then **Capstone confirmation of each candidate**, because the ARM
   data-processing register-shift encoding overlaps the extra-load-store field space (a raw-mask-only
   classifier is unsound there). For each confirmed store the base register is resolved by a bounded
   backward walk (≤16 instructions) to the nearest constant definition, stopping at any intervening
   write. 526,338 prefilter candidates → 418,728 confirmed stores → the same writer set.
4. **Escape analysis.** If a `TABLE`/`DYN` value were live in `r0` (the AAPCS argument register) at any
   `BL`/`BLX`, a callee outside the extent could store through it. **No `r0` escape occurs.** Three
   `r1–r3` carriers occur and all reach `0x4000C30C`, whose seven-word body is asserted to contain no
   load or store (§5.6). Caller-saved `r1–r3` in a memory-free leaf cannot leak the pointer.
5. **Variable-base dataflow over the boot/mode-set stack.** The same engine runs over
   `usb_platform_init`, `usbModeSet` and `sysAppInit`: `0` table stores, `0` pointer escapes, and
   `usb_platform_init` demonstrably calls the EP registrar `0x40008F28` (C10a–d). This is the direct
   answer to "is any installer mode-set-reachable": the mode-set path never writes either slot.

**Store classes covered** (both immediate-offset and register-offset forms; pre- and post-indexed):
`STR`/`STRB`/`STRH`/`STRD`/`STRT`, `STM*`, `STREX*`, `SWP`, `VSTR`. The 10 analysed extents contain no
`VSTM`/`STC`/`LDC`/`VLD*` instruction at all (C9g), so no store class is silently skipped inside them.
Only aligned 32-bit A32 words are scanned (the slice's validated mode); Thumb/other modes, relocations
and runtime-patched code are out of scope (§8).

---

## 3. Writer census — the table

**T174-C2 (PASS, DIRECT).** `0x40E48D5C` appears as a data word six times, all literal pools:
`0x40008DE0`, `0x40008F24`, `0x400090BC`, `0x40009240`, `0x4000931C`, `0x4000935C`; ten `LDR`-literal
loaders in five functions; no `MOVW/MOVT`, no `ADR`, no pre-biased alias, no arithmetic-derivation half.

**T174-C3 (PASS, DIRECT).** The CFG dataflow finds exactly ten stores through the table, and nothing else:

| # | Store site | Slice offset | Container offset | Slot | Value | Function | Reached from | Arm / path class |
|---:|---|---|---|---|---|---|---|---|
| 1 | `0x40008F64` | `0x008F64` | `0x08FECC84` | `+0` | `0x40008DE4` (EP dispatcher) | EP register `0x40008F28` | first-EP branch; 15 `BLX r4` in `usb_platform_init` (T-171 C6) + direct callers `0x401BF9E0/0x401BFA0C` | **byte==1 init** (T-168/T-171; C10a re-confirms the call) |
| 2 | `0x40008F90` | `0x008F90` | `0x08FECCB0` | `+0xBC` | count++ | EP register | same | byte==1 init |
| 3 | `0x40008F98` | `0x008F98` | `0x08FECCB8` | `+8+4·ep` | handler | EP register | same | byte==1 init |
| 4 | `0x40009200` | `0x009200` | `0x08FECF20` | `+8+4·ep` | 0 | EP unregister `0x400090CC` | sole branch caller `0x401C003C` | USB class-module teardown; not arm-classified here |
| 5 | `0x40009210` | `0x009210` | `0x08FECF30` | `+0xBC` | count−− | EP unregister | same | same |
| 6 | `0x40009218` | `0x009218` | `0x08FECF38` | `+0` | 0 (guarded `r2==0`) | EP unregister | same | same |
| 7 | `0x400092F8` | `0x0092F8` | `0x08FED018` | `+0xC0` | refcount++ | 2nd-cb register `0x400092E8` | sole caller `0x40002CD8` ← `0x40002C98` | **external command path** (downstream) |
| 8 | `0x40009300` | `0x009300` | `0x08FED020` | **`+4`** | `r0 = 0x4000B764` | 2nd-cb register | same | **external command path** (downstream) |
| 9 | `0x4000933C` | `0x00933C` | `0x08FED05C` | `+0xC0` | refcount−− | 2nd-cb unregister `0x40009324` | sole caller `0x40002FD0` ← `0x40002E58` | external command path |
| 10 | `0x40009344` | `0x009344` | `0x08FED064` | **`+4`** | 0 (guarded `r2==0`) | 2nd-cb unregister | same | external command path |

**T174-C4 (PASS, DIRECT, independent method).** The whole-image store scan resolves exactly the eight
*exact-base* writers (`1,2,5,6,7,8,9,10`; sites 3 and 4 use `TABLE + 4·ep` and are by construction out of
that method's reach, and are covered by the CFG walk). No extra writer.

**T174-C5 (PASS, DIRECT).** Value provenance of `[table+4]`: the only nonzero writer is `0x40009300`
(`E5830004`, `STR r0,[r3,#4]`); its caller `0x40002CD8` loads `r0` from pool `0x40002E50` = `0x4000B764`
(`0x40002CD4` `E59F0174`). The clear at `0x40009344` (`E5832004`) is guarded by `cmp r2,#0` / `bxne lr`
(`E3520000` / `112FFF1E`) so it writes 0. The `[table+0]` clear at `0x40009218` is likewise guarded
(`E3520000` / `1A000005`). `0x400092E8` has exactly one branch caller and **no data word anywhere in the
slice**, so it is not exported through a pointer table.

### 3.1 Fork inputs for (a)

* **T174-C6 (PASS, DIRECT).** Installer-path classification: `0x400092E8` ← `0x40002CD8` (only) ←
  `0x40002C98` (exactly four sites: `0x4000808C`, `0x40008408`, `0x40008424`, `0x400084AC`, all inside the
  vendor request handler at `[0x40008070,0x40008A00)`) ← selector case 1 `0x402F398C` ← the jump table at
  `0x402F38FC`. `0x402F38FC` has **no branch caller, no data-word referrer, and no branch from outside its
  extent into it**; `0x400083B4` is called only from `0x402F398C`. `0x4000B764` itself has no branch
  caller and exactly one data word (`0x40002E50`).
* **Arm classification of the only bridge installer: EXTERNAL.** It is reachable neither from the common
  pre-block nor from `usbModeSet(1)`; its entry has no in-slice referrer, so it is neither byte==0 nor
  byte==1 — it is whatever calls the selector dispatcher at runtime (peer-core message, dynamically
  loaded module, or a table outside this image). T-171's "downstream of EP0 traffic" holds; the stronger
  and safer statement is **"downstream of an external command; not an in-slice init/mode-set path."**

---

## 4. The IPI destination — methodology and mapping

**T174-C7 (PASS, DIRECT).** The primitive is four instructions and a literal:

```
0x40003EBC  F57FF04F  dsb  sy
0x40003EC0  E59F3008  ldr  r3,[pc,#8]        ; pool 0x40003ED0 = 0x10401000
0x40003EC4  E1810800  orr  r0,r1,r0,lsl#16   ; value = (arg0 << 16) | arg1
0x40003EC8  E5830F00  str  r0,[r3,#0xF00]    ; [0x10401F00] = value
0x40003ECC  E12FFF1E  bx   lr
```

Four call sites, arguments resolved from the instructions that immediately precede them:

| Call site | Word | `(arg0, arg1)` | Caller |
|---|---|---|---|
| `0x4000B79C` | `EBFFE1C6` | `(2, 0xA)` | bridge, USB-status group A |
| `0x4000B7D8` | `EAFFE1B7` (tail `B`) | `(2, 0xB)` | bridge, USB-status group B |
| `0x40052AD8` | `EBFEC4F7` | `(2, 0xC)` | IPC sender A (`0x40052A48`, `0x3F001000` struct) |
| `0x40052B7C` | `EBFEC4CE` | `(2, 0xD)` | IPC sender B (`0x40052AEC`, `0x3F001010` struct) |

`0x10401F00` is **write-only in this image**: it never appears as a data word, has no `LDR`-literal, and
the only store to `0x10401000+0xF00` in the whole slice is `0x40003EC8`; no `LDR` from that slot exists.

**T174-C8 (PASS; DIRECT for the write/value, STRUCTURAL for the register identity).**
`0x10401F00 = 0x10401000 + 0xF00`. Under T-171's **PROVISIONAL** GIC distributor reading, offset `0xF00`
is `ICDSGIR`, and the written layout `(target_list << 16) | SGI_number` matches `ICDSGIR`'s field
definition; the `DSB` before the write is the standard ordering barrier, and the `INTC` register primitive
`0x40003D7C` skips the ISER write for ids ≤ `0xF` (SGIs are not enabled through `ISER`). Corroborating,
but not load-bearing:

* registered in-slice ids (immediate `r0`) are `0xE, 0xF, 0x1D, 0x20, 0x23, 0x25, 0x26, 0x7C, 0x80,
  0x82, 0x83, 0x84, 0x86, 0x87, 0xBA, 0xBC–0xC7, 0xD8` — **`0xA–0xD` are absent** while `0xE/0xF` (the
  reverse-direction IPC handlers) are present;
* of the 67 registration call sites, 58 resolve to 27 distinct immediate ids; the nine computed ones
  are bounded: `0x4000E020` → `0x30..0x3F`, `0x4008A2B0/3E8` → `0x40..0x4F`, `0x4008A2F0/43C` →
  `0x60..0x6F`; `0x4000D0C8/0F0` read `byte[0x40ADC2F4 + slot + 0xF]` for slot ≤ `0x4F`, and every such
  byte is `0xB8`, `0xFF`, or `0x88..0xAD`/`0xB0..0xB8` — never `0xA–0xD` (C8f); `0x4002A640` is `r0+0x23`. The residual is `0x4000D440`'s `r7`
  (stack-restored in the driver-slot registrar) — unrelated to USB and not on any ingress path;
* the same doorbell carries the image's `IPC` traffic: `0x40052AD8/0x40052B7C` write message structs at
  `0x3F001000`/`0x3F001010` (pool words at `0x40052B90/0x40052B98`), the slice has 82 `IPC` strings, and
  `0x40052B9C` zeroes `0x80`-byte blocks at `0x3F002000`/`0x3F003000` (and the words at
  `0x3F000000`/`0x3F001000`) and then registers SGI handlers `0xE/0xF`. This is a generic two-way inter-core mechanism, not a USB-specific primitive.

**Link grades**

| Link | Grade | Evidence |
|---|---|---|
| ISR → `[table+4]` (if non-null) | **DIRECT** | `E5943004` @ `0x40008DCC`, `E3530000`/`08BD8010` guard |
| `[table+4]` = `0x4000B764` | **DIRECT** | `E5830004` @ `0x40009300`; pool `0x40002E50` |
| Bridge → status reads `0x10005A24/0x10005A28/0x1000598C/0x10005990` | **DIRECT** (word-level) / **STRUCTURAL** (meaning) | accessors `0x400255A8/C8/B8`, `0x40025E7C/8C/EBC`; `E5930A24`, `E593098C` |
| Bridge → `[0x3F004000]` and `[0x3F004004]` OR | **DATA FLOW** | `E5834000` @ `0x4000B798`, `E5834004` @ `0x4000B7D0` |
| Bridge → `0x40003EBC(2, 0xA/0xB)` | **DIRECT** | `E3A00002`/`E3A0100A`, `E3A00002`/`E3A0100B` |
| `0x40003EBC` → value `(target<<16)|event` | **DIRECT** | `E1810800` |
| → `[0x10401F00]` | **DIRECT** | `E5830F00`; pool `0x40003ED0 = 0x10401000` |
| → `ICDSGIR` semantics | **STRUCTURAL (PROVISIONAL)** | field layout + `DSB` + id≤0xF ISER skip; external ARM knowledge |
| → peer-core handler for events `0xA–0xD` | **UNKNOWN** | handler not registered in-slice; the peer's image is out of slice |
| → consumer of the `0x3F004000` flag words | **UNKNOWN** | no in-slice reader of `0x3F004004`; `0x3F004000` is also used by boot-config writes (`0x40001868` stores `0x1D406`) and byte reads (`0x40300AE8`) — not a consumer of OR-ed USB bits |
| Bridge → ingress chain (queue 0/1) | **does not exist** | no branch into `0x40008DB0/0x40008DE4/0x40008F28/0x401E0090`; callee set is exactly the seven accessors + IPI |

**Classification for (b):** the `0x40003EBC`/`[0x10401F00]` path is an **unrelated inter-core notification
mechanism** that the bridge *uses* to hand USB status to a peer. It is a **producer for the peer core**,
not a producer for the local ingress chain, and not required by it.

---

## 5. Instruction-level evidence

### 5.1 The ISR is additive, in order, and null-guarded

```
0x40008DB0  E59F2028  ldr  r2,=0x40E48D5C     ; pool 0x40008DE0
0x40008DB8  E5923000  ldr  r3,[r2]            ; [table+0]
0x40008DC0  E3530000  cmp  r3,#0
0x40008DC4  0A000000  beq  0x40008DCC
0x40008DC8  E12FFF33  blx  r3                 ; per-EP dispatcher
0x40008DCC  E5943004  ldr  r3,[r4,#4]         ; [table+4]
0x40008DD0  E3530000  cmp  r3,#0
0x40008DD4  08BD8010  popeq {r4,pc}
0x40008DD8  E12FFF33  blx  r3                 ; optional bridge
```

`[table+0]` is dispatched **first** and is the only path to the EP handlers; `[table+4]` is called after,
never before, and its absence skips nothing else.

### 5.2 The dispatcher acknowledges its own status

```
0x40008E24  E5834000  str  r4,[r3]     ; write the consumed status word back to 0x10005000
0x40008EC0  E1C380B4  strh r8,[r3,#4]  ; acknowledge the second status half
```
The registers the dispatcher consumes (`0x10005000` words 0 and 1, masks at `+8` and `+0xC`) are disjoint
from the registers the bridge reads (`0x10005A24/A28`, `0x1000598C/990`). The bridge cannot be a
precondition for the dispatcher's ack.

### 5.3 The bridge body

```
0x4000B764  E92D4010  push {r4,lr}
0x4000B768  EB00678E  bl   0x400255A8   ; r0 = [0x10005A24]
0x4000B76C  E1A04000  mov  r4,r0
0x4000B770  EB006794  bl   0x400255C8   ; r0 = [0x10005A28] (mask)
0x4000B774  E1100004  tst  r0,r4
0x4000B778  0A000008  beq  0x4000B7A0   ; no new bits -> next group
0x4000B77C  E204003F  and  r0,r4,#0x3F
0x4000B780  EB00678C  bl   0x400255B8   ; W1C the low 6 bits of [0x10005A24]
0x4000B784  E59F3050  ldr  r3,=0x3F004000 ; pool 0x4000B7DC
0x4000B788  E3A00002  mov  r0,#2
0x4000B78C  E5932000  ldr  r2,[r3]
0x4000B790  E3A0100A  mov  r1,#0xA
0x4000B794  E1844002  orr  r4,r4,r2
0x4000B798  E5834000  str  r4,[r3]        ; flag OR at 0x3F004000
0x4000B79C  EBFFE1C6  bl   0x40003EBC    ; doorbell(2, 0xA)
0x4000B7A0  EB0069B5  bl   0x40025E7C   ; r0 = [0x1000598C]
...
0x4000B7D0  E5834004  str  r4,[r3,#4]     ; flag OR at 0x3F004004
0x4000B7D4  E8BD4010  pop  {r4,lr}
0x4000B7D8  EAFFE1B7  b    0x40003EBC    ; doorbell(2, 0xB)
```
Its complete callee set is `{0x400255A8, 0x400255C8, 0x400255B8, 0x40025E7C, 0x40025E8C, 0x40025EBC,
0x40003EBC}` (C9c). It contains no branch into the ISR, the dispatcher, the EP registrar or the queue-post
helper (C9d).

### 5.4 The installer's entry is an external command dispatch

```
0x402F391C  E3530018  cmp  r3,#0x18
0x402F3920  979FF103  ldrls pc,[pc,r3,lsl#2]   ; 0x19-way selector
0x402F3928  402F398C  ... table[0] (selector 1) -> 0x402F398C
0x402F398C  EBF45288  bl   0x400083B4           ; the vendor-request handler
```
No branch anywhere in the slice targets `0x402F38FC` or any interior address of its extent; no 32-bit word
in the slice equals `0x402F38FC`; no branch from outside the extent enters it (C6d). The vendor cfg calls
`0x40002C98` (four sites) and `0x40002E58` (three sites) all live inside `0x400083B4`'s body (C6c), and
that body is entered only from case 1 (C6e).

### 5.5 Registration guards make the ordering safe

`0x40008F28` installs the dispatcher, then checks the vendor refcount `[table+0xC0]` before registering
IRQ `0x83` (`E59330C0`, `E3530000`, `1A000002`). `0x400092E8` increments the same refcount, installs
`[table+4]` only when it becomes 1, and registers IRQ `0x83` only when `[table+0xBC]` (the EP count) is
zero (`E59330BC`, `CMP`, `BXNE`). The unregister paths decrement and disable only at zero. Whichever path
runs first installs the **same** handler `0x40008DB0`; the two subsystems cannot disable each other while
the other is active (C9f).

### 5.6 The escape carrier is memory-free

`0x4000C30C..0x4000C328` = `mrs r3,apsr; orr r2,r3,#0x80; bic r2,r2,r0; msr cpsr_c,r2; and r0,r3,#0x80;
eor r0,r0,#0x80; bx lr` — no load, no store. A `TABLE`/`DYN` value left in `r1–r3` at the three call sites
`0x400090B0` and `0x40009234` cannot escape.

---

## 6. Claim table

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T174-C0** | Provenance: slice size/SHA-256 and index SHA-256 verified on every run; tools recorded; scripts fail closed and write nothing | **PASS** | DIRECT |
| **T174-C1** | Decoder controls: raw branch targets, `BLX(imm)` `H<<1`, raw LDR-literal vs Capstone on all 10 sites, dataflow positive controls | **PASS** | controlled |
| **T174-C2** | `0x40E48D5C` materialisation is exactly six pool words + ten LDR-literal sites; no MOVW/MOVT pair, no ADR, no pre-biased alias, no `MOVW 0x8D5C`, and the only `MOVT 0x40E4` sites build `0x40E48EB0` | **PASS** | DIRECT |
| **T174-C3** | Exactly **10** stores through the table; writers of `[table+0]` are `{0x40008F64 (set), 0x40009218 (clear)}`; writers of `[table+4]` are `{0x40009300 (set), 0x40009344 (clear)}`; the other six are `+8+4·ep`, `+0xBC`, `+0xC0`; no pointer escape | **PASS** | DIRECT |
| **T174-C4** | Independent whole-image store scan resolves the same writer set and finds no extra writer | **PASS** | DIRECT (independent method) |
| **T174-C5** | The only nonzero `[table+4]` value is `0x4000B764`, passed from pool `0x40002E50` at `0x40002CD8`; both clear stores are guarded to 0; `0x400092E8` is not exported | **PASS** | DIRECT |
| **T174-C6** | Installer path: `0x40002C98` ← 4 sites in the vendor handler ← selector case 1 ← `0x402F38FC`; the entry has no in-slice referrer / data word / outside branch; `0x4000B764` has no branch caller and one data word | **PASS** | DIRECT + scoped negative |
| **T174-C7** | `0x40003EBC` = `DSB; (target<<16)|event → [0x10401F00]`; 4 call sites `(2,0xA/B/C/D)`; the slot is write-only and written only there | **PASS** | DIRECT |
| **T174-C8** | `0x10401F00 = 0x10401000+0xF00`; events `0xA–0xD` are not registered in-slice (bounded computed-id census), `0xE/0xF` are; the same doorbell carries IPC traffic | **PASS** | DIRECT write/value + STRUCTURAL identity |
| **T174-C9** | The `[table+4]` callback is additive: dispatched after `[table+0]`, null-guarded, touches disjoint registers, never branches into the ingress machinery; dispatcher acks its own status | **PASS** | DIRECT |
| **T174-C10** | `usb_platform_init` (which does call the EP registrar), `usbModeSet` and `sysAppInit` write no table slot and leak no pointer — no boot/mode-set installer | **PASS** | DIRECT |
| **T174-C11** | Runtime facts: is GIC ID `0x83` asserted; does the host enumerate; does `clbt usb 1 1` run on a device; does `0x10005A2x` share the `0x83` source | **not claimed** | INCONCLUSIVE by design |
| **T174-C12** | **Verdict: PASS-self-sufficient** — the primary chain (ID `0x83` → `0x40008DB0` → `0x40008DE4` → EP handlers → queues 0/1) suffices; the bridge is an optional downstream consumer | **PASS** | DIRECT + cited |

**Fork outcome**

| Fork | Result |
|---|---|
| **PASS-self-sufficient** | **YES.** No required link is missing. (a) No other `[table+4]` installer exists, and the only one is external/downstream. (b) The IPI is a generic peer-core doorbell; it is not on the ingress path. |
| PASS-bridge-required | **Not supported.** No link of the ingress chain depends on `[table+4]`, `0x40002C98`, `0x40003EBC` or `0x3F004000`. |
| INCONCLUSIVE | Only for the runtime facts in C11 (hardware delivery, peer handler body) — explicitly outside this task's static question. |

---

## 7. Alternatives considered (and why they fail)

1. **"A boot initialiser or `usbModeSet(1)` installs a default `[table+4]` bridge."** Refuted by the
   census: only `0x40009300` writes a nonzero value, and neither `usb_platform_init` nor `usbModeSet`
   contains any store through the table (C10a–b), even under variable-base dataflow.
2. **"Another function installs the bridge through a table alias or a pre-biased pointer."** Refuted:
   `TABLE+4/+8/+0xBC/+0xC0` never appear as data words; `0x40E48D60/64/68` never appear at all; the
   whole-image store scan finds no extra writer.
3. **"The bridge's `W1C` of `0x10005A24` is what de-asserts the `0x83` line, so the bridge is required to
   avoid a stuck interrupt."** Cannot be settled from bytes (that is a hardware fact) and is implausible
   as designed: the callback is null-checked, installed only by an external command, and the bridge enables
   no interrupt source. Even if it were a de-assert path, the EP dispatch **and** the queue posts complete
   *before* the bridge runs, so the ingress chain would still be delivered; the consequence would be CPU
   spin, not lost ingress. Recorded as a residual (C11), not as a required link.
4. **"`[table+4]` is the real packet handler and the vendor path gates it."** Refuted: `[table+0]` is the
   per-EP dispatcher, called first; `[table+4]` only forwards status to a peer.
5. **"`0x10401F00` might target this same core."** The written target selector is `2` (bit 1), distinct
   from the event id in the low half, and this image registers `0xE/0xF` (the reverse direction) but not
   `0xA–0xD`. Under any reading of the slot as a two-field command register, the addressee is a *different*
   execution context. The `ICDSGIR` name is PROVISIONAL; the classification is not.
6. **"`0x3F004000/+4` is a local structure, so the bridge is a local event path."** Even under that
   reading, `0x3F004004` has no in-slice reader and the bridge only *OR*s bits into it — a producer, not a
   consumer of anything the ingress chain needs. The IPC corroboration (§4) favours the shared-region
   reading.
7. **"The adjacent callback table `0x40E48EA0` is a second USB bridge."** Checked and dismissed: it is a
   different global (its only data-word sites are `0x4000B808`, `0x4000B834`, `0x4000C270`, `0x4000C304`);
   its slots are populated in the `0x4000C27C` region and its thunks manipulate `0x10017000`; it never
   aliases or writes `0x40E48D5C`.

---

## 8. Scoped negatives and blind spots

| # | Negative | Scope (what was searched) | Blind spots |
|---|---|---|---|
| N1 | No installer of `[table+4]` other than `0x40009300`/`0x40009344` | every aligned 32-bit word: raw equality, LDR-literal both `U`, adjacent MOVW/MOVT pairs, PC-relative ADR, pre-biased aliases; CFG dataflow over five functions; whole-image Capstone-confirmed store scan; variable-base dataflow over the init/mode-set/app-init extents | a two-instruction arithmetic derivation of `0x40E48D5C` from an *unrelated* global (`MOVW/MOVT` halves absent, the two `MOVT 0x40E4` sites build `0x40E48EB0` and do not subtract, but the census does not enumerate every possible computation); runtime self-modification (the table is in RAM at `0x40E48D5C`, above the image end `0x40E38400`, so the peer core or a patched image could write it); external modules calling `0x400092E8` by absolute address (no data-word reference exists) |
| N2 | No boot/mode-set installer | `usb_platform_init`, `usbModeSet`, `sysAppInit` extents under the constant dataflow; plus the global constant census | the three extents are bounded by index/Ghidra boundaries; code reached only through unresolved indirect calls inside them is not walked |
| N3 | The installer entry `0x402F38FC` has no in-slice referrer | all direct `B`/`BL`/`BLX(imm)` targets, all aligned data words equal to the entry, all branches from outside into its extent | a relative/offset dispatch table, a runtime-computed entry, another instruction mode, or code loaded from outside the slice |
| N4 | Events `0xA–0xD` are not registered in-slice | all `MOV r0,#imm`-style registration arguments (31 resolved), plus the driver-slot byte table; bounds for the loop-derived sites | `0x4000D440`'s `r7` (stack-restored) is UNKNOWN; a registration through a fully computed register outside the enumerated patterns |
| N5 | `0x10401F00` is write-only and written only by `0x40003EBC` | raw data words, LDR-literal, `MOVW/MOVT` pairs, all store/load instructions with disp `0xF00` from a resolved `0x10401000` base | a computed `0x10401F00` built by a different arithmetic sequence; the slot's hardware effect |
| N6 | The bridge never branches into the ingress machinery | its 120-byte extent, exact words | a callee of the bridge re-entering the ISR (callee set is fixed and none does) |

**What the verdict covers.** Static *availability and sufficiency* of the ingress chain in the byte==1
mount arm: ISR registration, EP dispatch, EP handlers, queue 0/1 posts, and the absence of any required
second-callback dependency. It does **not** claim that a packet arrives, that GIC ID `0x83` is asserted,
that the host enumerates, that the peer core exists or is running, or that `clbt usb 1 1` is issued.

---

## 9. Explicit non-claims

This report does not establish: that GIC ID `0x83` is asserted or delivered on a device; that the host
enumerates or any transfer completes; that the GIC register layout (`distributor 0x10401000`, CPU
interface `0x10402000`, `ICDSGIR` at `+0xF00`) is correct beyond the observed field arithmetic; that
`0x3F004000` is physically shared with a second core (it is the coherent reading, not proven here); that
the peer core runs a particular image; that the vendor command path is ever executed; that the bridge's
`W1C` is not also a de-assert path for some interrupt source; or anything about hardware, clocks, MMU/
cache state, the UPD slice, or the second core's image.

---

## 10. Single best next experiment

**The static question is closed; no further static experiment is needed for the ingress chain.** The next
decision-enabling step is the runtime complement, and it is the same experiment T-171 named: in the
byte==1 mount arm, observe whether GIC ID `0x83` is delivered and whether `usb_platform_init` completes —
i.e. whether the EP registrations and per-EP enables actually take effect on hardware. That requires
device access and remains behind the owner approval gate; it does not need this task's question reopened.

**Cheaper static follow-up, if the lead wants more breadth rather than depth:** confirm whether the peer
core's firmware is another component of the same container (out of this task's scope; would need the UPD
slice and a new task). It does not gate H12.

---

## 11. Validator focus

1. Re-derive the ten store sites from raw words: `E5832000` @ `0x40008F64`, `E58320BC` @ `0x40008F90`,
   `E5837008` @ `0x40008F98`, `E5842008` @ `0x40009200`, `E58320BC` @ `0x40009210`, `E5832000` @
   `0x40009218`, `E58320C0` @ `0x400092F8`, `E5830004` @ `0x40009300`, `E58320C0` @ `0x4000933C`,
   `E5832004` @ `0x40009344` — and confirm the base register is `0x40E48D5C` at each (loaders/pools in §3).
2. Re-run the four materialisation censuses independently (raw word, LDR-literal, MOVW/MOVT, ADR) and the
   pre-biased-alias check; confirm `MOVW 0x8D5C` has zero hits and the two `MOVT 0x40E4` sites build
   `0x40E48EB0`.
3. Re-check the store masks against a different decoder (e.g. `objdump -D -b binary -m arm`) for the six
   functions, including the `STRB` MMIO stores that are *not* table stores (a decoder that misses those
   is not testing the right class).
4. Re-derive the IPI call sites and argument pairs from the immediately preceding instructions; confirm
   the value layout `(arg0<<16)|arg1` and that `0x10401F00` has no reader.
5. Re-check the call-chain census (`0x400092E8` ← `0x40002CD8`; `0x40002C98` ← four sites; `0x400083B4` ←
   `0x402F398C`; `0x402F38FC` unreferenced) and the honesty boundary: the GIC layout is PROVISIONAL; the
   peer handler is out of slice; `0x10005A2x`-shares-the-source is a hardware residual.
6. Confirm no T-171/T-173/T-172 file was modified, that only `research/disassembly/T-174-*.md` and
   `scripts/disassembly/t174_*` were added, and that the UPD slice was not opened.
