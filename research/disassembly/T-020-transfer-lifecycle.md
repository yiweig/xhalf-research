# T-020 — `AUTXFER.MRK` tail block: file content → runtime ThreadX data lifecycle

**Task:** T-020 (`research/task-board.md`), resumed after cancellation at owner request (2026-11-11).
**Author:** disassembly-analyst. **Scope:** read-only static analysis of the two already-extracted
2.00 executables only. No extraction, execution/emulation, device interaction, firmware writes, or
new tool databases. REA was **not** opened for this session (no import of `FPUPDATE.DAT`); Ghidra
12.1.4 results already banked under T-015/T-018/T-019 are cited, not re-run.

**Inputs (hash-gated in-script):**

| ID | Path | Bytes | SHA-256 |
|---|---|---:|---|
| **B** | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| **A** | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 (`0xA2A00`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |

`VA = 0x40000000 + file_offset` is the PROVISIONAL (strong) virtual/link mapping for B; **the
physical load address is UNKNOWN**. `orig = 0x8FE3D20 + file_offset` is the original
`FPUPDATE.DAT` offset. Tools: Python 3.14.6 stdlib, Capstone 5.0.7 (`CS_ARCH_ARM`,
`CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN`), `shasum -a 256`. Scripts and hashes in §10.

**Register-label note:** T-021's pending correction (CP15 `c0,c0,5` is MPIDR, not MIDR) is **not
re-investigated or relied on here**. This report decodes only well-known selectors: `c1,c0,0`
(SCTLR), `c1,c0,1` (ACTLR), `c2,c0,0/2`, `c8,c7,0`, `c14` timer; no `c0,c0,5` claim is made.

---

## 1. Claims

`PASS` = reproduced from primary bytes within the stated bound. `FAIL` = contradicted.
`INCONCLUSIVE` = bytes do not decide. Grades: CONFIRMED / PROVISIONAL / UNKNOWN.

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T020-1** | Both inputs match the recorded sizes/hashes; nothing under `firmware/` was written | **PASS** | CONFIRMED |
| **T020-2** | The tail is a two-label block: `"AUTXFER.MRK\0"` + callback word + 16 zero bytes + A32 helpers, then `"PAR3DRAM"` + A32 helpers, then `bx lr` and zero fill to image end | **PASS** (exact offsets in §2) | CONFIRMED |
| **T020-3** | 173 literal words in B point into `[0x40E37BE0,0x40E38400)`; A contains **0** such words and no marker string | **PASS** | CONFIRMED |
| **T020-4** | No **code** branch/call in B enters the block: all 7 apparent whole-word `B/BL` hits are data words (four even target the all-zero fill) | **PASS (bounded)** | CONFIRMED (bounded) |
| **T020-5** | `0x40E37BE0` is passed as argument 0 to a descriptor-opening routine `0x4001019C`, twice (`0x409371A4`, `0x40937668`), i.e. the tail string is used as a **name/pathname**, not only as block text | **PASS (instruction)**; "filesystem path" | CONFIRMED (instruction) / PROVISIONAL (path vs registered name) |
| **T020-6** | `[0x40E37BEC]` is read and **`bx`-called** by two wrappers (`0x4093D9F8`, `0x4093DAD4`); the file value is `0x4093DAA8`, a leaf routine **outside** the block | **PASS** | CONFIRMED |
| **T020-7** | At runtime the same VA range is explicitly repurposed as data by in-image stores: structure setters at `0x40E37C00`, byte flags at `0x40E37C34`, the AMP base cell `0x40E37C5C`, the ThreadX scheduler block from `0x40E3807C`, and the timer stack from `0x40E381CC` | **PASS** (store instructions quoted in §5) | CONFIRMED |
| **T020-8** | No in-image routine copies or relocates the block as a source buffer; there is no `ldm/ldr`-based block copy and no `memcpy`-shaped call with a region address | **PASS (bounded negative)**; computed addresses not exhaustive | CONFIRMED (bounded) |
| **T020-9** | The block is pre-boot/template content whose consumer (if any) is outside A and B, or it is dead in these images | **INCONCLUSIVE** | UNKNOWN |
| **T020-10** | Block head is a byte-identical copy of live reset-path code: 52 B at `0x40E37C00` ↔ `0x400011C8`, 20 B at `0x40E37C34` ↔ `0x4000143C`, 24 B at `0x40E37C5C` ↔ `0x40001464` | **PASS** | CONFIRMED (runs) / PROVISIONAL ("is a copy") |
| **T020-11** | D9's word "marker-delimited transfer payload" needs refinement: the leading string is consumed as a **name argument**, and the range is reused as RTOS globals; "payload" as an in-memory descriptor is not demonstrated | **PASS** (refinement) | CONFIRMED |

---

## 2. Block inventory (B; exact offsets)

| VA | file `f=` | original | bytes | content |
|---:|---:|---:|---|---|
| `0x40E37BE0` | `0xE37BE0` | `0x9E1B900` | `41 55 54 58 46 45 52 2E 4D 52 4B 00` | `"AUTXFER.MRK\0"` (12 B) |
| `0x40E37BEC` | `0xE37BEC` | `0x9E1B90C` | `A8 DA 93 40` | callback slot = `0x4093DAA8` |
| `0x40E37BF0`–`0x40E37BFF` | `0xE37BF0` | `0x9E1B910` | 16 × `00` | reserved / zero |
| `0x40E37C00`–`0x40E38083` | `0xE37C00` | `0x9E1B920` | first word `10 3F 11 EE` = `0xEE113F10` | A32 helpers: `mrc p15,0,r3,c1,c0,0` (SCTLR read), `clrex`, `bic #0x20000001`, `mcr` SCTLR, `isb`, `mcr ... c8,c7,0`, `mov r3,#0x6000`, `mcr ... c1,c0,1` … |
| `0x40E38084` | `0xE38084` | `0x9E1BDA4` | `50 41 52 33 44 52 41 4D` | `"PAR3DRAM"` (8 B, no NUL) |
| `0x40E3808C`–`0x40E38273` | `0xE3808C` | `0x9E1BDAC` | first word `64 31 9F E5` = `0xE59F3164` | A32 helpers: `ldr r3,[pc,#0x164]` → `0x40E381F8 = 0x3F00E2C0` (MMIO), `mcr/mrc` CP15 (`c1,c0,1`; `c2,c0,0`; `c5,c0,0`; `c1,c0,2`; `c2,c0,3`; `c6,...`), arithmetic leaf at `0xE38230` |
| `0x40E38274` | `0xE38274` | `0x9E1BF94` | `1E FF 2F E1` | `bx lr` (last non-zero word) |
| `0x40E38278`–`0x40E383FF` | `0xE38278` | `0x9E1BF98` | `00` | zero fill to image end |

The task's stated range end `0x40E38280` is inside that zero fill; page/task boundary is not a
code boundary. Content ends at `0xE38274`; the image ends at `0xE38400` (`orig 0x9E1C120`).

Internal `B/BL` targets are self-consistent (`0xE3824C`, `0xE38234`, `0xE38070/74/7C`, loops), so
the bytes decode as coherent A32 code — the block is *code-shaped*, but see §3.

---

## 3. Reference census and the only consumers found

One pass over B (3,727,616 aligned words) collected every literal whose value is in the region:
**173 references**. A: **0**. Grouped (target VA: count, sample pool offsets):

```
0x40E37BE0:2   0x40E37BEC:2   0x40E37C00:9   0x40E37C0C:1  0x40E37C10:1
0x40E37C30:12  0x40E37C34:4   0x40E37C38:2   0x40E37C58:1  0x40E37C5C:7
0x40E37C60:1   0x40E38074:2   0x40E3807C:27  0x40E38080:10 0x40E38084:4
0x40E38088:4   0x40E3808C:6   0x40E38090:7   0x40E38110:6  0x40E38114:4
0x40E38118:39  0x40E3811C:3   0x40E38120:1   0x40E38128:2  0x40E3812C:3
0x40E38130:1   0x40E38134:1   0x40E38138:2   0x40E381BC:3  0x40E381C0:3
0x40E381C4:3
```

### 3.1 `0x40E37BE0` is used as a name argument (string consumer)

```
0x40937198 e3a01010  mov  r1,#0x10
0x409371A0 e3a02000  mov  r2,#0
0x409371A4 e59f00d0  ldr  r0,[pc,#0xd0]   ; PC+8=0x409371AC, +0xD0 -> 0x4093727C = 0x40E37BE0
0x409371A8 ebdb63fb  bl   0x4001019C       ; (name, 0x10, 0) -> descriptor
...
0x40937668 e59f0074  ldr  r0,[pc,#0x74]   ; 0x40937670+0x74 = 0x409376E4 = 0x40E37BE0
0x4093766C e3a01084  mov  r1,#0x84
0x40937674 ebdb62c8  bl   0x4001019C
```

`0x4001019C` maps its flag argument to an internal flag word (`tst r1,#1` → `orr #0x80`,
`tst r1,#0x10` → `orr #1`, …) and calls `0x4002ED9C(name, flags)`; on failure it logs
`movw r2,#0x28E` through `0x40004064`. The downstream sequence at `0x409371B8`–`0x40937234`
(`0x40011380` → size field at `[sp+0x18]`; `+2`; `0x40020E04` alloc; `0x400102D4` read; free)
is descriptor-stat/read-shaped. **Interpretation:** argument 0 of a descriptor-open call is the
tail string. Whether `0x4002ED9C` opens a filesystem path or a registered object/stream is
**UNKNOWN** (the callee's role was not resolved under this budget); "pathname-like name" is
CONFIRMED at instruction level, "file on a filesystem" is PROVISIONAL.

### 3.2 `[0x40E37BEC]` is a called function-pointer slot

```
0x4093D9F8 (wrapper A)
0x4093DA00 e59f3070  ldr  r3,[pc,#0x70]  ; 0x4093DA08+0x70 = 0x4093DA78 = 0x40E37BEC
0x4093DA14 e5937000  ldr  r7,[r3]        ; r7 = [0x40E37BEC] = 0x4093DAA8 (file value)
0x4093DA50 e1a0e00f  mov  lr,pc
0x4093DA54 e12fff17  bx   r7

0x4093DAD4 (wrapper B)
0x4093DADC e59f3034  ldr  r3,[pc,#0x34]  ; 0x4093DAE4+0x34 = 0x4093DB18 = 0x40E37BEC
0x4093DAEC e5934000  ldr  r4,[r3]        ; r4 = 0x4093DAA8
0x4093DB08 e1a0e00f  mov  lr,pc
0x4093DB0C e12fff14  bx   r4
```

The file target `0x4093DAA8` is **outside** the block and is a small leaf:
`cmp r1,#0` / `cmp r2,#0xFF` / `movhi r3,#0x8A; strhi r3,[r0]` / `strbls r2,[r1]` /
`return -1|1` (words `E3510000 E35200FF 83A0308A 85803000 95C12000 83E00000 93A00001 E12FFF1E`).
No writer of `0x40E37BEC` was found; the shipped value is used as the callback. This is a
**runtime registration slot inside otherwise pre-boot bytes** — but it points out of the block.

---

## 4. No copy, no relocation, no in-image entry

* **No block copy.** The reference classifier (script `t020_refs.py`) finds no literal-ref use of
  a region address as an `ldm*/ldr*` source for a copy loop. The only reads of `0x40E37BE0` are the
  two name-argument loads; the only read of `0x40E37BEC` is the callback slot; the remaining reads
  are field reads of runtime data structures (§5). A **`memcpy`-shaped call with a region address
  is absent** from the 173-site set.
* **No code entry.** A whole-word `B/BL` scan produces 7 apparent edges from outside the block.
  All 7 sites are data:
  * `0x40AE09B8`, `0x40AE0B40`, `0x40AE0D78` sit inside printable ASCII (`"]  mt[%"`, `"]d..[no"`);
  * `0x40BA49E0` inside `"_SETUP_"`-style text;
  * `0x40E35BA8`/`0x40E35BB4` inside a byte table at the end of the image;
  * four of the seven targets (`0x40E38310`, `0x40E3830C`, `0x40E382A0`, `0x40E383E8`) fall in the
    **all-zero fill** `[0x40E38278,0x40E38400)` and cannot be valid entry points.
  The remaining edges are the block's own internal control flow.
* **A is empty for this feature.** 0 `literal` refs, no `"AUTXFER"`/`"PAR3DRAM"` string.
* **Limit:** addresses built with `movw/movt` + arithmetic or held in callee-saved registers across
  call boundaries are not exhaustively excluded; the `movw` immediates `0x7BE0/0x7BEC/0x7C00/
  0x7C30/0x7C34/0x7C38/0x7C5C/0x8084/0x808C/0x8274` occur only in unrelated sites (no paired
  `movt #0x40E3` in the same functions), so a direct two-instruction construction was not found.

---

## 5. Proven runtime writes over the file bytes (zero/init/store, not speculation)

All addresses below are inside the block's VA range. Instructions are quoted from B; the
ThreadX/AMP ones marked **[T-019]** are the independently validated instructions of
`research/validation/T-019.md` (not re-derived here; the writer `0x40003064` is settled).

| Runtime VA | Block offset | Writer / initializer | Instruction bytes | Effect |
|---|---:|---|---|---|
| `0x40E37C00`–`0x40E37C24` | +0x20 | setters `0x40001D9C`–`0x40001DFC` | `e59f3004 ldr r3,[pc,#4]`→`0x40E37C00`; `e8830007 stm r3,{r0,r1,r2}`; `e583000c/e5831010/e5830014/e5830018/e583001c/e5830020/e5831024` | a **settings/registration structure** is built over the first code words |
| `0x40E37C28`, `0x40E37C2C+` | +0x28 | `0x40001E04`–`0x40001E30` | `e5d32028 ldrb r2,[r3,#0x28]`; `e581002c str r0,[r1,#0x2C]`; `e5c32028 strb r2,[r3,#0x28]` | byte count + pointer array (up to 4 entries) |
| `0x40E37C34` (+`+0x20`) | +0x54 | `0x4000240C`, `0x4000246C`, `0x400024E8` | `e59f404c ldr r4,[pc,#0x4c]`; `e5d42000 ldrb r2,[r4]`; `e5c43020 strb r3,[r4,#0x20]` | byte flags / state, read and cleared |
| `0x40E37C5C` | +0x7C | `0x40003064` **[T-019 settled]** | `e59f4108 ldr r4,[pc,#0x108]`→`0x40E37C5C`; `e5843000 str r3,[r4]` (r3 = `0x50000000`) | AMP Linux **load base** cell; file word there is `0xEE013F10` (`mcr p15,0,r3,c1,c0,0`) |
| `0x40E38064` | +0x484 | read by `0x40002FF4` **[T-019]** | `e5943408 ldr r3,[r4,#0x408]` | ampPMCore guard word read out of block code |
| `0x40E38084`/`0x40E38088` | +0x4A4/+0x4A8 | `0x40003B84` scheduler init **[T-019]** | `e5832008 str r2,[r3,#8]`; `e583200c str r2,[r3,#0xC]` (r3=`0x40E3807C`, r2=0) | **erases the `"PAR3DRAM"` string** (first 8 bytes) |
| `0x40E3808C` | +0x4AC | `0x40003B84` **[T-019]** | `e5831010 str r1,[r3,#0x10]` (r1=`0x20`) | overwrites the first DRAM-helper instruction word |
| `0x40E38090`–`0x40E3810F` | +0x4B0 | `0x40003B84` **[T-019]** | `e782c000 str ip,[r2,r0]`, loop `cmp r2,#0x80` | zeroes 0x80 B of helper code (ready array) |
| `0x40E38110`/`0x40E38114` | +0x530/+0x534 | `0x4001F908` **[T-019]** | pool words `0x4001FAC4`/`0x4001FABC`; created-list insert | ThreadX created-thread list head/count over helper code |
| `0x40E38120` | +0x540 | `0x40003B84` **[T-019]** | `e59320a4 ldr r2,[r3,#0xA4]`; `e3822401/e3822802`; `e58320a4 str r2,[r3,#0xA4]` | RMW of a scheduler word over helper code |
| `0x40E381CC`–`0x40E3824B` | +0x5EC | `0x4001F908` stack fill **[T-019]** | fill loop writes `0xEFEFEFEF` over `min(size,0x80)=0x80` B at stack start | **System Timer Thread stack** start `0x40E381CC` (pool `0x40003C88`=base `0x40E38128`, `add r2,r4,#0xA4`) over helper code |

Consequences that follow directly:

1. The `"PAR3DRAM"` label and the first ~0x80 bytes of its code are **destroyed** by the ThreadX
   scheduler data-structure init in the ordinary (non-AMP) path.
2. The AMP base word `0x40E37C5C` is a **code word in the file** and a **scalar at runtime**; the
   same address cannot be both in one Ghidra representation.
3. The System Timer Thread's stack overlays the second half of the block, so the helper code there
   cannot be live after `tx_thread_create` runs.
4. The first helper code words (`0x40E37C00`+) host a settings/registration structure; again
   file-code and runtime-data at identical addresses.

---

## 6. Memory lifecycle (supported)

```
SHIPPED FILE (B, VA 0x40000000+off)                      RUNTIME (same VA range)
0x40E37BE0  "AUTXFER.MRK\0"  ──────────────┐
0x40E37BEC  0x4093DAA8 (fn ptr)             │   (1) 0x409371A4 / 0x40937668
0x40E37BF0  16 zero bytes                   │       load 0x40E37BE0 as arg0 of
0x40E37C00  A32 CP15 helpers (52 B = copy   │       0x4001019C (open/descriptor)
            of 0x400011C8)                  │   (2) 0x4093DA14/0x4093DAEC load
0x40E38084  "PAR3DRAM"                      │       [0x40E37BEC] and bx 0x4093DAA8
0x40E3808C  A32 DRAM/CP15 helpers           │
0x40E38274  bx lr                           │   (3) setters 0x40001D9C.. fill a
0x40E38278  zero fill -> 0x40E38400         │       struct at 0x40E37C00 (+0x28 count,
                                            │       +0x2C array); flags at +0x34
                                            │   (4) ampPMCore 0x40003064 stores
                                            │       0x50000000 at 0x40E37C5C
                                            │   (5) kernel init 0x40021784 ->
                                            │       0x40003B84 zeroes 0x40E3807C..,
                                            │       erases "PAR3DRAM", zeroes 0x40E38090..
                                            │   (6) tx_thread_create 0x4001F908:
                                            │       created list 0x40E38110/14,
                                            │       timer stack 0x40E381CC filled 0xEF..
                                            ▼
                                     ThreadX globals / timer stack / AMP base

NOT DEMONSTRATED: any in-image routine that copies, relocates, decompresses or
branches into the shipped block. A contains no reference. External loader? UNKNOWN.
```

So the transition is **not** a copy: it is a **progressive overlay**. The shipped bytes and the
runtime values are two different views of one VA range. The file bytes can only be pre-boot
content (or dead); the runtime content is written by the initializers in §5.

---

## 7. Recommended representation for Ghidra (file vs runtime)

Given the evidence, a single "correct" disassembly of this range does not exist. Recommended, in
order of preference:

1. **Primary database = shipped image.** Keep `VA = 0x40000000 + f`. Represent
   `0x40E37BE0` as a 12-byte string; `0x40E37BEC` as an `undefined4`/pointer with an xref to
   `0x4093D9F8`/`0x4093DAD4` and a comment "callback slot, file value 0x4093DAA8";
   `0x40E37BF0`–`0x40E38273` as **byte/undefined data, not code** (the two code-shaped runs may be
   commented "A32 template, 52 B identical to 0x400011C8"; `"PAR3DRAM"` as a label string).
   Do **not** create functions at `0x40E37C00`/`0x40E3808C` in this database: no in-image code
   reaches them and the runtime overwrites them.
2. **Runtime view = labels/comments only**, or a separate task-owned database built from the
   *same bytes* with the §5 addresses labeled `tx_*`/AMP struct fields. Do not "fix" the image by
   patching bytes, and do not move the block to a different address (no evidence for one).
3. If the helper code must be browsed, analyze the **live copies** at `0x400011C8`/`0x4000143C`
   (reachable reset-path code, T-016/T-017) rather than the dead tail copy.

---

## 8. Unresolved questions and limitations

* **Consumer outside A/B, or dead:** UNKNOWN. The marker name and the callback slot are consumed
  in-image, but the *code* is not. A boot ROM / flash programmer / updater behavior is not
  observable in these two files; A has zero references.
* **Ordering/timing:** static bytes prove stores, not when they execute. If some stage runs the
  block before `0x40001D9C`/`0x40003B84`, it is outside B.
* **`0x4001019C` semantics:** descriptor-open shape is clear; filesystem path vs registered
  object, and the exact identity of `0x4002ED9C`, are not resolved.
* **Writers of `0x40E37BEC`:** none found; the shipped pointer is used as-is (could be patched by
  an external stage).
* **Computed addresses:** `movw/movt` pairs that build region addresses, or pointer arithmetic on
  a base loaded elsewhere, are not exhaustively excluded; no such pair was found.
* **D9 duplication sites:** I verified 52 B / 20 B / 24 B runs at `0x400011C8` / `0x4000143C` /
  `0x40001464`; I did **not** re-check `0x402ECA58`/`0x40021170` under this budget.
* Physical load address remains UNKNOWN; all VAs inherit the PROVISIONAL `0x40000000` base.

---

## 9. Proposed summary wording for the lead (not applied)

> **19. `AUTXFER.MRK`/`PAR3DRAM` tail block is pre-boot/template content, not live code (T-020).**
> In the 2.00 main app (SHA-256 `80350bd2…`), `[0x40E37BE0,0x40E38280)` holds
> `"AUTXFER.MRK\0"` + a callback word (`0x4093DAA8`) + 16 zero bytes + A32 CP15 helpers, then
> `"PAR3DRAM"` + A32 DRAM/CP15 helpers, ending `0x40E38274` with zero fill to the image end.
> 173 literal words in the image point into this range; **none is a code call into it** (the seven
> apparent `B/BL` sites are ASCII/byte-table data, four targeting the zero fill). The string is
> used as argument 0 of a descriptor-open routine (`0x4001019C`) twice, and `[0x40E37BEC]` is a
> function-pointer slot read and `bx`-called by `0x4093D9F8`/`0x4093DAD4` (file value
> `0x4093DAA8`, outside the block). At runtime the same addresses are **overwritten/reused as
> data**: structure setters at `0x40E37C00` (`0x40001D9C`..), flags at `0x40E37C34`, the AMP base
> `0x40E37C5C` (writer `0x40003064`, T-019), the ThreadX scheduler block from `0x40E3807C`
> (`0x40003B84` erases `"PAR3DRAM"` and the following code), created-list words at
> `0x40E38110/14`, and the System Timer stack from `0x40E381CC` (filled `0xEFEFEFEF`). No
> in-image copy/relocation of the block and no reference in the updater A were found; whether an
> external stage consumes it is **UNKNOWN**. Ghidra should keep the shipped-range bytes as data
> and separate the runtime globals as labels/comments or a second task-owned view.

**Correction to T-019 D9 wording:** retain "the file bytes at RTOS data addresses are pre-boot
content", but replace "marker-delimited transfer payload" with "labelled pre-boot/helper block
whose leading string is consumed as a name argument and whose range is reused as ThreadX/AMP
data"; "transfer" is not demonstrated.

---

## 10. Reproduction

```
python3 scripts/disassembly/t020_scan.py     # bounded: 1 pass + 6 fixed anchors, exits 0
python3 scripts/disassembly/t020_refs.py     # bounded: 1 pass + 173 local windows, exits 0
```

Script SHA-256:
`t020_scan.py` `feb88d99ba6693c386f3c2bb58da18235c3545859ee4ea8fc99f662d39ca056f`;
`t020_refs.py` `7e235e0531a8e73ac1e29a6140f127b1a285328924c84e494e5bed53e3e33c85`.
(Legacy exploratory `t020_scan.py` §6/§4 — O(payload×image) rescan and per-BLX dump — was
replaced by this bounded version; do not restore it.)
Environment: Python 3.14.6, Capstone 5.0.7. No REA session was opened; no Ghidra database was
created or modified. Inputs re-hashed at the start and end of analysis; `firmware/` untouched.

---

## 11. Next smallest experiment

Resolve whether `0x4001019C` opens a **filesystem path** or a **registered object**: one bounded
pass over its call sites (literal/string arguments and the callee `0x4002ED9C`) in B, ~10 sites.
That decides whether `"AUTXFER.MRK"` is an on-media filename (and whether the tail bytes could be
that file's content) without touching the container or extracting anything. Alternative if the
`AUTXFER` code is the priority: a read-only in-place FAT directory lookup for the 8.3 name
`AUTXFER MRK` in volumes A/B — separate approval not needed for read-only parsing, but it leaves
the two-executable scope of T-020.
