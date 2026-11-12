# T-048 — Storage-controller identity: USB vendor-0x76 write path vs device-image boot-read path

Status: **investigation complete for the controller question**; block overlap and persistence remain
UNKNOWN by construction (static artifacts only). Fresh investigator; no partial T-048 output existed.
Scope: X half / X-HF1 firmware **2.00**, APP slice only.

## 0. Inputs, provenance, tools

| Item | Value |
|---|---|
| Primary | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Size | 14,910,464 B = `0xE38400` (re-verified in-script) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (matches the task input) |
| Provenance | original 2.00 `FPUPDATE.DAT` `[0x8FE3D20,0x9E1C120)`, per confirmed item 13 |
| Address convention | VA = `0x40000000 + f`; `orig = 0x8FE3D20 + f` (PROVISIONAL; physical placement UNKNOWN) |
| Updater slice | **not needed** — the entire chain is inside the APP slice; updater not opened |
| Tools | local Python 3 + Capstone 5.0.7 (ARM/A32/LE) with `detail=True`; hand word decoders in `t048_verify.py`; no Ghidra/REA import (project's Ghidra is unconfigured for headerless raw binaries and no decompiler pass was needed for word-level claims) |

All ranges are end-exclusive `[start,end)`. Every quoted instruction word was read from the slice at the
stated VA and is asserted by `scripts/disassembly/t048_verify.py` (87 checks, exit 0).

## 1. Bottom line

**Yes at the controller/driver level, and the previously missing edge is now closed by direct static value
flow — not by inference.** The 0x76 write does not merely "look like" it uses device 1: the function pointer
it executes is an exact byte copy of the field that the boot read executes.

The decisive facts:

1. `[instance(id)+0x4C]` is **not** initialized per id. It is written exactly once, for `instance(1)` only,
   by a 4-instruction initializer `0x400CE594` (`str r3,[r0,#0x4C]` with pool value `0x400CDE5C`), called
   from the id-1 device mount `0x400C84BC`.
2. `instance(0)` and `instance(7)` (the `A:` and `B:` volumes of the 0x76 class) get their `+0x28 … +0x53`
   fields — including `+0x2C` **and** `+0x4C` — by `memcpy(dst+0x28, inst1+0x28, 0x2C)` at `0x400C8B0C`,
   invoked from the volume mount `0x400C8D80(id)`.
3. The volume mount then registers `table28[id]+0x0C ← [volume+0x4C]`, which therefore *is*
   `[inst1+0x4C] = 0x400CDE5C` for `id = 0` and `id = 7`.
4. `0x400CDE5C` (the libnand write API, see §2.4) executes `[handle+0x2C]` and `[handle+0x30]`; with
   `handle = volume`, those are the same values as `[inst1+0x2C]` and `[inst1+0x30]`.
5. The boot read (disk-record op `0xA`) executes `[inst1+0x2C]` — **the same field, same value**.

Per-level verdicts (the levels are independent; a PASS above does not imply a PASS below):

| Level | Verdict | One-line basis |
|---|---|---|
| L1 same numeric ID namespace | **PASS** | `A:`→0, `B:`→7, boot→1 in one 0..15 namespace; now also *derived* (0/7 volumes copied from 1) |
| L2 same 0x64 disk record | **PASS (as mount authority)** | the key-1 record's own method table dispatches op `0x08`→`0x400C84BC`, op `0x09`→`0x400C8D80` |
| L3 same runtime object | **FAIL for identity / PASS for ops** | three distinct BSS objects (`0x40E696C0`, `0x40E69768`, `0x40E697E8`), but the op fields are a 0x2C-byte byte-copy of instance(1) |
| L4 same controller / driver | **PASS** | both paths `blx` the *same field* `inst1+0x2C`; both bind to the single libnand instance 1 |
| L5 same physical medium | **PASS (logical device)** / **PROVISIONAL (package/die)** | one NAND device instance and one geometry/buffer set; multi-die-behind-one-CS not excluded |
| L6 same storage blocks | **UNKNOWN** | different mapping functions; both inputs are runtime partition data |
| L7 persistent-write success | **UNKNOWN** | no static evidence of FTL/flush/completion; explicitly out of scope |

## 2. Evidence graph

```
                 key-1 disk record (0x64 B, method slot +0x60)
                 registration: 0x40021BD0 (ids 0/7 alias to record of key 1)
                        │  method table 0x400BD454  (only ids 1's record has these stubs)
        ┌───────────────┼───────────────────────────────┐
   op 0x08          op 0x09                        op 0x0A
        ▼               ▼                              ▼
 0x400BD540      0x400BD550                    0x400BD560
   BL 0x400C84BC   BL 0x400C8D80                  BL 0x400C72A4
   mountDevice(id) mountVolume(id)                raw read(dst, unit)
        │               │                              │
        │ id=1          │ id=0 / id=7                  │ dispatcher(1)
        ▼               ▼                              ▼
   instance(1)      volume(0|7)                   instance(1)
   0x40E696C0       0x40E69768 / 0x40E697E8       0x40E696C0
        │               │                              │
        │ 0x400CE594    │ memcpy(+0x28, inst1+0x28,0x2C) │
        │ +0x4C=...     │ 0x400C8B0C @0x400C8EB8        │
        ▼               ▼                              ▼
   inst1+0x4C = 0x400CDE5C ──copy──► vol+0x4C = 0x400CDE5C
        │                               │
        │                               │ 0x400C8EE8: table28[id]+0x0C ← vol+0x4C
        │                               ▼
        │                        table28[0]+0x0C = table28[7]+0x0C = 0x400CDE5C
        │                               │  0x76 mode-1 write: blx table28[id]+0x0C
        │                               │  with (handle=volume, off=[0x40FD0FFC], cnt, buf)
        │                               ▼
        │                        0x400CDE5C "nandWrite"
        │                          ├─ r6 = dispatcher(1)      → geometry only
        │                          ├─ blx [handle+0x30]      ← == inst1+0x30 (byte copy)
        │                          └─ blx [handle+0x2C]      ← == inst1+0x2C (byte copy)
        │                                       │
        └─────────── boot read ─────────────────┘
             0x400C72CC ldr r7,[r0,#0x2C] ; 0x400C733C blx r7   (same field)
                        │
                        ▼
              libnand attach, selected at runtime:
              0x400D0A08 (512B) / 0x400D1F8C / 0x400D329C
              +0x2C = 0x400D04BC / 0x400D180C / 0x400D284C
              +0x30 = 0x400D0764 / 0x400D1198 / 0x400D2184
```

### 2.1 Nodes and exact evidence

`inst(id)` means the pointer returned by the dispatcher `0x400CBF18(id)`; `table28` is `0x40E4C864`,
stride `0x28`.

| # | Node | Exact evidence (VA, f, orig, word) |
|---|---|---|
| N1 | dispatcher returns distinct objects | `0x400CBF18` `E3500001`; id1 `0x400CBF8C = 0x40E696C0`; id0 `0x400CBF98 = 0x40E69768`; id7 `0x400CBF90 = 0x40E697E8` (f=`0xCBF8C/98/90`) |
| N2 | **`+0x4C` initializer** | `0x400CE594` f=`0xCE594` orig=`0x90B22B4` `E59F3018`; `0x400CE598` `E5803048`; `0x400CE59C` `E59F3014`; **`0x400CE5A0` `E580304C` `str r3,[r0,#0x4C]`**; `0x400CE5A4` `E59F3010`; `0x400CE5A8` `E5803050`; pool `0x400CE5B4=0x400CE300`, **`0x400CE5B8=0x400CDE5C`**, `0x400CE5BC=0x400CD750` |
| N3 | call site of N2 | `0x400C85D0` f=`0xC85D0` orig=`0x90AC2F0` `EB0017EF` `BL 0x400CE594`; sole call site in the image (census) |
| N4 | device mount | `0x400C84BC` f=`0xC84BC` orig=`0x90AC1DC`; `0x400C84D8` `EB000E8E` `BL 0x400CBF18`; `0x400C84DC` `E1A04000` `mov r4,r0`; caller passes id 1 |
| N5 | id-1 table28 registration | `0x400C85FC` `E594104C` `ldr r1,[r4,#0x4C]`; `0x400C8600` `EBFD9605` `BL 0x4002DE1C` |
| N6 | `+0x0C` setter | `0x4002DE1C` `E59F300C`; `0x4002DE20` `E3A02028`; `0x4002DE24` `E0203092` `mla`; `0x4002DE28` `E580100C` `str r1,[r0,#0xC]`; base pool `0x4002DE30 = 0x40E4C864` |
| N7 | **volume mount** | `0x400C8D80` f=`0xC8D80` orig=`0x90ACAA0`; `0x400C8D88` `E3E00000` + `0x400C8D8C` `BL 0x400CBF18` (−1 ⇒ partition-table object); `0x400C8D94` `E3A00001` + `0x400C8D98` `BL 0x400CBF18` (1); `0x400C8D9C` `E1A07000` `mov r7,r0`; `0x400C8DB8` `E5805060` `str r5,[r0,#0x60]` |
| N8 | **0x2C-byte copy helper** | `0x400C8B0C` f=`0xC8B0C` orig=`0x90AC82C` `E2800028`; `0x400C8B10` `E2811028`; `0x400C8B14` `E3A0202C`; `0x400C8B18` `EAFD001B` `B 0x40008B8C` (memcpy) |
| N9 | call of N8 | `0x400C8EAC` `E1A00004` `mov r0,r4`; `0x400C8EB0` `E1A01007` `mov r1,r7`; `0x400C8EB8` `EBFFFF13` `BL 0x400C8B0C` |
| N10 | volume table28 registration | `0x400C8EE4` `E594104C` `ldr r1,[r4,#0x4C]`; `0x400C8EE8` `EBFD93CB` `BL 0x4002DE1C` |
| N11 | mount order (two independent sites) | `0x400BD5CC/0x400BD5D0` `mov r0,#1`+`BL 0x400C84BC`; `0x400BD5F0/4` `mov r0,#0`+`BL 0x400C8D80`; `0x400BD5F8/FC` `mov r0,#7`+`BL 0x400C8D80`. Same triple at `0x400C991C/20`, `0x400C9924/28`, `0x400C992C/30` (f=`0xC991C…0xC9930`) |
| N12 | **write wrapper** | `0x400CDE5C` f=`0xCDE5C` orig=`0x90B1B7C`, prologue `E92D4FF0`; `0x400CDE68` `E3A00001`+`0x400CDE78` `BL 0x400CBF18`, `0x400CDE80` `E1A06000` `mov r6,r0` (=inst1, geometry); `0x400CDE7C` `E594C030` `ldr ip,[r4,#0x30]` → `[sp,#0x20]`; `0x400CDE88` `E594C02C` `ldr ip,[r4,#0x2C]` → `[sp,#0x2C]` |
| N13 | indirect calls in N12 | write-side: `0x400CE010` `E59DC020` + `0x400CE014` `E12FFF3C`; read-side: `0x400CE0D8` `E59DC02C`+`0x400CE0DC` `E12FFF3C`, and `0x400CE158`+`0x400CE15C` (f=`0xCE0D8…0xCE15C`) |
| N14 | **boot read** | `0x400C72A4` f=`0xC72A4` orig=`0x90AAFC4`; `0x400C72B8` `E3A00001`+`0x400C72C0` `BL 0x400CBF18`; `0x400C72CC` `E590702C` `ldr r7,[r0,#0x2C]`; `0x400C7330` `E3A02020` (0x20 sectors); `0x400C733C` `E12FFF37` `blx r7` |
| N15 | op table | entries `0x400BD454+4i`: `08→0x400BD540`, `09→0x400BD550`, `0A→0x400BD560`; `0x400BD548` `EB002BDB` `BL 0x400C84BC`; `0x400BD558` `EB002E08` `BL 0x400C8D80`; `0x400BD568` `EB00274D` `BL 0x400C72A4` |
| N16 | libnand attach | `0x400D0A48` `E584302C`, `0x400D0A50` `E5843030` (pool `0x400D0A88=0x400D04BC`, `0x400D0A8C=0x400D0764`); `0x400D1F98` `E580302C`, `0x400D1FA0` `E5803030` (pool `0x400D1FD8=0x400D180C`, `0x400D1FDC=0x400D1198`); `0x400D32C8` `E584302C`, `0x400D32D0` `E5843030` (pool `0x400D3380=0x400D284C`, `0x400D3384=0x400D2184`) |
| N17 | layer names | `0x400CE2EC = 0x40AF1AFD "nandWrite"`, `0x400CE2F0 = 0x40AF09C5 "err %s %u"`, `0x400CE2F4 = 0x40AF1B10 "Wr Exceed %s capacity..."`; `0x400D33A0 = 0x40AF1FEB "libnand/base/bch_page_2K.c"`; `0x400CDDB4 = 0x40AF1ACB "libnand/nand_cfg.c"` |

Note on N15: the dispatcher body is `0x400BD434`; `0x400BD44C` `979FF103` `ldrls pc,[pc,r3,lsl#2]`
with table base `0x400BD454`. Entry `i` is `w(0x400BD454+4i)`. The three stubs of interest are therefore
ops **8, 9, 0xA** of the key-1 disk record — mount-device, mount-volume, raw-read.

### 2.2 Edges and labels

| Edge | Label | Basis |
|---|---|---|
| key-1 record op 0x08 → `0x400C84BC(1)` | **INDIRECT TARGET RESOLVED** (static jump table) | N15 + `mov r0,#1` at `0x400BD5CC`/`0x400C991C` |
| key-1 record op 0x09 → `0x400C8D80(id)` | **INDIRECT TARGET RESOLVED** | N15 + `mov r0,#0/#7` |
| key-1 record op 0x0A → `0x400C72A4` | **INDIRECT TARGET RESOLVED** | N15, N14 |
| `0x400C84BC(1)` → `inst1+0x4C = 0x400CDE5C` | **DIRECT** (`BL 0x400CE594`) + **DATA FLOW** (pool) | N3, N2 |
| `inst1+0x4C` → `vol(0/7)+0x4C` | **DATA FLOW** (memcpy of 0x2C B, `+0x4C` inside `[+0x28,+0x54)`) | N8, N9 |
| `vol(id)+0x4C` → `table28[id]+0x0C` | **DATA FLOW** (setter) | N10, N6 |
| `table28[id]+0x0C` → execution | **INDIRECT TARGET RESOLVED** (pointer value statically known) | N10 ⇒ value `0x400CDE5C` |
| `0x400CDE5C` → `[vol+0x30]`, `[vol+0x2C]` | **DATA FLOW** ⇒ same values as `inst1+0x30` / `inst1+0x2C` | N12, N13, N8 |
| `[inst1+0x2C]` → boot read | **INDIRECT TARGET RESOLVED** at the field level | N14 |
| `inst1+0x2C` ← attach function | **DATA FLOW** (one of three, runtime-selected) | N16 |
| write offset → physical block | **UNKNOWN** (runtime table) | §4.6 |

### 2.3 What the byte copy does *not* prove

`0x400C8B0C` copies `[]+0x28 … +0x53`. That range covers `+0x28, +0x2C, +0x30, +0x34, +0x38, +0x3C,
+0x40, +0x44, +0x48, +0x4C, +0x50` — eleven words — which is exactly the op block the three libnand
attach functions install plus the three volume-wrapper pointers `+0x48/+0x4C/+0x50`. The copy is
performed **after** `mountDevice(1)` and **before** the table28 registration, at both mount sites, so the
source fields are already populated (algebraic check: `0x28 + 0x2C = 0x54`, end-exclusive; `+0x4C` is the
last-but-one copied word).

### 2.4 Layer identification

`0x400CE2EC`/`0x400CE2F0` are used as the (`%s`,`...) argument pair of the log call at `0x400CE0E8/EC`;
the enclosing function therefore reports itself as **`nandWrite`**, and the error at `0x400CE0DC` is
reported as *"err nandWrite <line>"* — i.e. the API name, not the callee's. Its sibling at
`0x400CE300` (installed at `+0x48`) is the read-side counterpart (`0x400CE300` prologue `E92D4FF0`), and
`0x400CD750` (`+0x50`) the third member of the trio. The attach layer carries `libnand/nand_cfg.c`,
`libnand/base/bch_page_2K.c`, `blkRead_512B` and `NAND pageSize:%d bch:%d` strings. This is the NAND
flash driver, not the SD/MMC path and not the USB path.

## 3. Claim table

| ID | Claim | Grade | Evidence |
|---|---|---|---|
| T048-1 | `[instance+0x4C]` is initialized exactly once, for `instance(1)`, to `0x400CDE5C` by `0x400CE594`. | **CONFIRMED** | N2, N3; sole `BL 0x400CE594` in the image; 87-check script |
| T048-2 | No code stores to `+0x2C`, `+0x30` or `+0x4C` of any object returned by `0x400CBF18` (90 call sites, 80-insn window). | **CONFIRMED (scoped)** | `J1` in `t048_verify.py`; blind spots §5.2 |
| T048-3 | The volume mount `0x400C8D80(id)` copies `inst1+0x28…+0x53` into `volume+0x28…+0x53` via `0x400C8B0C` (0x2C bytes) before registering the block ops. | **CONFIRMED** | N7–N10; `D1–D13` |
| T048-4 | `table28[0]+0x0C` and `table28[7]+0x0C` therefore hold the value `0x400CDE5C`, the same value as `table28[1]+0x0C`. | **CONFIRMED (static)** | N5, N6, N10; `E8/E9` |
| T048-5 | Both mount sites execute `mountDevice(1)` → `mountVolume(0)` → `mountVolume(7)` in that order. | **CONFIRMED** | N11; `F1–F8` |
| T048-6 | The 0x76 write executes `0x400CDE5C`, which calls `[handle+0x30]` and `[handle+0x2C]`; for the 0x76 handle (a volume) these are the same values as `inst1+0x30` / `inst1+0x2C`. | **CONFIRMED** | N12, N13, N8; `G1–G9` |
| T048-7 | The boot read executes `[inst1+0x2C]` with `(inst1, byte_offset, 0x20, buf)`, then memcpy's that buffer to the caller — i.e. `+0x2C` is a **read** primitive. | **CONFIRMED** | N14; `H1–H4`; `0x400C7340–0x400C7350` |
| T048-8 | The 0x76 write and the boot read therefore invoke the **same function pointer value** (`[inst1+0x2C]`). | **CONFIRMED** | T048-3 + T048-6 + T048-7 (transitive, all byte-level) |
| T048-9 | `inst1+0x2C` / `+0x30` are installed by one of three libnand attach functions selected from `[inst+0x84]` (page size) and `[inst+0xa4]&3`. | **CONFIRMED (mechanism)**; **UNKNOWN (which one runs)** | N16; `0x400CDCE0–0x400CDD34` dispatch on `[inst+0x84]` ∈ {0x200,0x400,0x800,0x1000} |
| T048-10 | The write offset is mapped `phys = [vol+0x54] + u16[[vol+0x70] + 2·lba]` (`0xFFFF` = invalid); the boot read's block comes from `0x400CC154(unit+1, &0)` seeded at 0. No static relation between the two. | **CONFIRMED (mechanism)**; relation **UNKNOWN** | `0x400CC00C–0x400CC02C`; `0x400CC154`; `0x400C72EC–0x400C72F4` |
| T048-11 | `table28[1]+0x18 = 0x400C8778` remains a data-pointer-in-a-code-slot anomaly. | **UNKNOWN (unchanged)** | `0x400C861C`/`0x400C8624`; this is the block layer's *read* slot `+0x18`, disjoint from the write slot `+0x0C` — it does not affect T048-4…8 |
| T048-12 | The write can be shown to persist (survive power cycle) or to overlap the boot-read block. | **UNKNOWN** | static artifacts only; no flush/FTL evidence inspected |

## 4. Sub-question answers

### 4.1 Where is `[instance(id)+0x4C]` initialized?

Only at `0x400CE5A0`, inside `0x400CE594` (8 instructions, `[0x400CE594,0x400CE5B4)`), with
`r0 = instance(1)`. Its sole caller is `0x400C85D0` inside the id-1 device mount `0x400C84BC`
(`[0x400C84BC,0x400C87A0)`, literal pool at `0x400C876C–0x400C879C`). Nothing initializes `+0x4C` for
ids 0 or 7; those receive the *value* by copy.

### 4.2 What function does it reference?

`0x400CDE5C` — a libnand write wrapper (`nandWrite` per its own format strings), `[0x400CDE5C,0x400CE2E8)`
plus pool `[0x400CE2E8,0x400CE300)`. It does not talk to hardware directly: it resolves geometry from
`instance(1)` (`0x400CDE78` dispatcher(1); `+0x80/+0x84/+0x8C/+0x98`) and dispatches to the per-handle
primitives `+0x2C` (read) and `+0x30` (write), plus `+0x34`, `+0x44`, `+0x54`, `+0x5C`.

### 4.3 Does the write path reach the ID-1 controller, a wrapper over it, or a different controller?

It reaches **a wrapper whose primitive slots are byte-copies of the id-1 device's slots**, i.e. the id-1
controller and no other. There is no second controller object anywhere in the chain: every function
pointer the write executes (`+0x28/+0x2C/+0x30/...`) was copied from `0x40E696C0` in one `memcpy`.

### 4.4 Can the runtime registration be reconstructed from the approved static artifacts?

**Yes for the values and the copy** (T048-1…8). **No for the attach variant**, which is chosen from
`[inst+0x84]` and `[inst+0xa4]&3`; those bytes are derived (via `0x400CCF4C`) from `[inst+0x97]` — fields
filled from the flash device's own configuration/OOB bytes at probe time. That is the single remaining
runtime input, and it is *shared* by both paths (one instance), so it cannot make them diverge.

### 4.5 What remains runtime-dependent?

1. Which of the three libnand attach variants is installed (`+0x2C`/`+0x30` values).
2. Partition geometry: `[volume+0x54]`, `[volume+0x70]` and the `u16` mapping table — derived from the
   0x200-byte table read at block 0 (`0x400C7930`, copied into the `dispatcher(-1)` object).
3. Sector size / log2 / device size: `inst1+0x84`, `+0x88`, `+0x8C`, `+0x80`.
4. Whether the mounts actually run on a given boot (reachability of key-1 ops 0x08/0x09, or of the
   mount-all function `0x400BD5C8`, whose address also appears in the key-1 descriptor pool at
   `0x400BD6B4`).
5. All BSS contents.

### 4.6 Is there evidence relating the write offset to the boot-read block?

No. The two use different mapping functions and different inputs:

* Write: `0x400CC00C(handle, lba)` → `[handle+0x54] + u16[[handle+0x70] + 2·lba]`, `0xFFFF` aborts
  (`0x400CC00C` `E5903070` `ldr r3,[r0,#0x70]`; `E1A01081` `lsl r1,r1,#1`; `E19330B1` `ldrh r3,[r3,r1]`;
  `15902054` `ldrne r2,[r0,#0x54]`; `10833002` `addne r3,r3,r2`).
* Boot read: `0x400CC154(unit+1, &block)` with `block` seeded to 0 (`0x400C72B4` `str r3,[sp,#4]` with
  `r3=0`), which *searches* for a valid block using `[inst1+0x28]` and a validator `0x400CC11C`, then
  reads `0x20` sectors at `block << [inst1+0x8C]`.

Both are expressed in the same sector/byte units on the same instance, so an overlap is *possible*; whether
it happens depends on the on-media partition table, which is not in the approved artifacts. Graded
**UNKNOWN**, with the mechanism (not the value) established.

## 5. Alternative interpretations

1. **"Same function pointer, different controller object."** Rejected for the controller level: the
   pointer is invoked with `r0 = handle` (the volume), and the primitive's own body re-fetches
   `dispatcher(1)` (`0x400D04BC` at `0x400D04D8`) and reads `[inst1+…]`; there is no per-call controller
   argument that could redirect it.
2. **"The copy is stale / the volume keeps old pointers."** Rejected in ordering: at both mount sites the
   copy (`0x400C8EB8`) precedes the table28 registration (`0x400C8EE8`), and `mountDevice(1)` (which
   installs `inst1+0x4C` and the attach ops) precedes both.
3. **"A:/B: are a second NAND chip."** Consistent with distinct `instance` objects, but contradicted for
   the *driver*: their entire op block is a byte copy of instance(1)'s, and their geometry is instance(1)'s.
   A second chip would need its own attach call with its own page size; no such path was found for ids 0/7
   (the attach functions are reached only from `0x400CDA8C(instance)`, which the volume mount never calls
   for the volume).
4. **"One volume per id, one controller per volume."** Rejected: `0x400C8D80` deliberately overwrites
   `volume+0x28…+0x53` from instance(1) — the opposite of per-volume controller binding.
5. **"The mount is not reached at boot."** Possible but irrelevant to the controller question: the
   binding is static, so *if* either path executes, it executes the same primitives. Reachability of the
   0x76 session and of the boot read is established elsewhere (T-044/T-045).

## 6. Scoped negatives and blind spots

* **N6.1** In `[0x400C5000,0x400CA000)` there is exactly one non-SP store with immediate offset `0x4C`
  (`0x400C7CF0`), and it writes a **heap buffer** (`malloc(0x4000)` at `0x400C7970`), not an instance.
  A naive "find the +0x4C store" search mis-attributes it — this was my first false lead and is now an
  explicit control (`C7–C10`). Scope: this window and this addressing form.
* **N6.2** No store to `+0x2C/+0x30/+0x4C` of a dispatcher-returned object exists within 80 instructions
  after any of the 90 call sites. Blind spots: register-offset stores (`str rX,[rN,rM]`), pointer passed
  through the stack or a table, stores more than 80 instructions after the call, and indirect callees.
  This negative is *not* load-bearing — T048-1/2/3 rest on positive stores, not on the absence of others.
* **N6.3** The `memcpy` operands are registers; I verified `r1 = r7 = dispatcher(1)` immediately before the
  call and that `r7` is not written in `[0x400C8DA0,0x400C8EB8)` (`D13`). The only calls in that window are
  `0x400CBF18` (dispatcher, `0x400C8DA4`), `0x4006F4BC`/`0x4006F548` (lock/unlock) and `0x40004064`
  (log, `0x400C8E38/40/88`), all callee-saved-register preserving under AAPCS. Blind spot: a callee that
  violates AAPCS on `r7` would silently change the copy source; none of these is a plausible candidate.
* **N6.4** The three attach functions were identified by their store pattern + literal pools; which one
  executes is UNKNOWN (chip-dependent). The controller conclusion does not depend on it.
* **N6.5** Only the APP slice was inspected. The updater's mirrored boot path, boot ROM, and other cores
  are out of scope; no claim is made about them.
* **N6.6** No decompiler/AI pseudocode was used for any claim; Capstone was used only as a second decoder
  for control transfers (agreement over four ranges, 0 disagreements).

## 7. Self-check / corrections made before handoff

* **Corrected (own error):** `t048_verify.py` first asserted `mov r0,#1` at `0x400CDE78` (the BL address).
  The `mov` is at `0x400CDE68`. Caught by the harness (85 checks, 1 FAIL), fixed to assert the pair
  `0x400CDE68`+`0x400CDE78`, plus two added checks (`G1b`, `G1c`) that the wrapper takes geometry from
  `r6 = instance(1)` rather than from the handle. Final: **87 checks, 0 failures, exit 0.**
* **Corrected (own false lead):** the `+0x4C` store at `0x400C7CF0` is a partition-table parse into the
  0x4000-byte read buffer, not an instance initializer (see N6.1). Reported here so the next investigator
  does not repeat it.
* **Labels:** `+0x2C` is *demonstrably* a read primitive (boot path fills a buffer then copies it out).
  `+0x30` is labelled "write-side" from its use in the write wrapper and its complementary position; the
  controller verdict does not depend on that label.
* **No over-claim:** nothing here implies a successful write, a flush, a persistence guarantee, or that
  the written blocks overlap the boot image.

## 8. Artifacts (all deterministic, read-only, actually run)

| Path | Purpose | Result |
|---|---|---|
| `scripts/disassembly/t048_verify.py` | 87 assertions: provenance, exact words, pool arithmetic, mount order, copy range, setter offsets, decoder cross-check, positive/negative controls | **exit 0**, 87/87 |
| `scripts/disassembly/t048_scan.py` | read-only word/Capstone scanner (`dis`, `bl`, `storerange`, `refs`, `xref`, `funcs`, `strs`); independent B/BL/BLX(imm) decoder with Capstone cross-check | exit 0 on every invocation used |
| `scripts/disassembly/t048_instance_writers.py` | census: for each of the 90 `0x400CBF18` call sites, list stores into the returned object | exit 0; 0 hits for `+0x2C/+0x30/+0x4C` |

Reproduce the load-bearing result with:

```
python3 scripts/disassembly/t048_verify.py        # expect "RESULT: PASS", exit 0
python3 scripts/disassembly/t048_scan.py dis 0x400CE594 0x400CE5C0
python3 scripts/disassembly/t048_scan.py dis 0x400C8D80 0x400C8F20
python3 scripts/disassembly/t048_scan.py dis 0x400CDE5C 0x400CE020
```

## 9. Proposed shared-findings text (lead applies; not an edit to shared files)

> **Confirmed item (new):** the USB vendor-0x76 write destination and the device-image boot read execute the
> same storage primitive. `[instance+0x4C]` is initialized once, for device instance 1, to `0x400CDE5C` by
> `0x400CE594`, called from the id-1 mount `0x400C84BC`. The `A:`/`B:` volume mounts `0x400C8D80(0|7)`
> copy `inst1+0x28…+0x53` (0x2C bytes) into the volume with `0x400C8B0C` and register
> `table28[id]+0x0C = volume+0x4C = 0x400CDE5C`. That wrapper dispatches through `volume+0x2C` /
> `volume+0x30`, which are byte copies of `inst1+0x2C` / `inst1+0x30`. The boot read (disk-record op `0xA`
> → `0x400C72A4`) also dispatches through `inst1+0x2C`. Therefore **T-044/T-046 L3 (same controller) is
> resolved as PASS at the driver/instance level**; the T-046 §7 missing edge is closed.
> **Still open:** (a) which of three libnand attach variants is installed (runtime, from the chip's
> config bytes); (b) whether the volume-mapped write blocks overlap the boot-read block (`0x400CC00C`
> volume mapping vs `0x400CC154(unit+1, seed 0)`; both inputs are runtime partition data); (c) persistence.
> `table28[1]+0x18 = 0x400C8778` remains UNKNOWN and is the block layer's *read* slot only.

## 10. Single best follow-up

**Resolve the attach selection, because it is the last non-shared input on both paths.** Statically dump
`0x400CDA8C`'s dispatch chain and `0x400CCF4C`'s readers of `[inst+0x97]` back to the bytes that populate
`inst+0x94…+0xA7` (expected: the NAND device-ID/OOB read in `libnand/nand_cfg.c`), and then determine
which of `0x400D0A08` / `0x400D1F8C` / `0x400D329C` a 512-byte-page, `basic type`-0 part selects. Success
criterion: a named attach function for `inst1` plus the page geometry it implies. This changes no verdict
(it can only confirm L4/L5), but it converts "the same driver op" into "the same driver op with a named
NAND geometry", which is the prerequisite for any later block-address reasoning. Do **not** proceed to
block overlap from static data — that needs the on-media partition table, i.e. a future approved read.
