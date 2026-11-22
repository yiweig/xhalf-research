# T-156 — The UPD VFS drive-letter → device-id binding and mount backend

**Task:** T-156 (disassembly-analyst), investigative slot 1 of 2 on the 2.00 **UPD** slice.
**Question:** In the updater image, what does the boot-file command's VFS resolve for the card
letters — (a) the `vfsDevIdGetByName` letter→device-id table, (b) the mount configuration at the
updater's boot, (c) the boot-file command's open path — and (d) does `A:` bind to the **same
numeric device/partition** as the APP's id 0 (the single libnand instance(1) per T-154)?

**Charter.** Owner blanket offline-analysis permission (2026-11-22, Linear XHF-13). Static,
read-only, offline. This task opens **only** the UPD slice plus the hash-pinned APP slice for a
read-only cross-check; no hardware, execution, extraction, or Linear/Notion writes. Nothing is
promoted; the lead owns canonical grades. `firmware/` was read only and is unmodified.

**Status:** investigative, **pending independent validation** (planned as one combined validation
covering T-154/T-155/T-156).

---

## 0. Result in one paragraph

The updater's VFS is the same library as the APP's, rebuilt at the same provisional link base
`0x40000000`. Its `vfsDevIdGetByName` (entry `0x400415e8`) walks the letter→id table at
**`0x4009e238`**, which maps **`A:`→0, `B:`→7, `C:`→1, `D:`→2, `E:`→3, `F:`→4, `G:`→5, `H:`→6,
`I:`→11, `J:`→8, `K:`→12, `L:`→13** — identical to the APP's `A:`–`L:` rows at `0x40D6418C` (the
UPD build omits the APP's 13th `M:` row). The block-ops vector at `0x4009e298` has `+0x14` = a
full-name resolver `0x40055908` over the same table, and the name→ops table at `0x4009df54` binds
`A:/B:/C:/D:/G:` to that vector — the same design T-154 found in the APP. The **open path** is
`vfsOpen 0x4004061c` → `MtabLookupFromPath 0x4004dd60`, which rewrites `X:` to `"/hda" + hex(X)`
(`A`→`0`) and matches the mount table; the letter→id table is what the **mount** uses. The
decisive new fact is that the UPD's boot picks its **storage backend from an external hardware
strap**: bits `[0x10000058] & 0xE0` select libnand (`0x00/0x20/0x40`), eSD (`0x80`), eMMC
(`0xA0`), or SPI (`0xC0`). For the **libnand** branch the volume builder `0x4002fbfc` is
structurally identical to the APP's `0x400C8D80` (same three instance lookups, same geometry
fields, same `FLOOPY-A`/`FLOOPY-B` labels for ids 0/7), so `A:` is the same libnand volume 0. For
the other branches `A:` is that backend's own "Disk A". **Question (d) is therefore INCONCLUSIVE
as a physical-medium claim:** the numeric binding is identical (`A:`→0) and the libnand branch is
code-identical, but the backend is selected by an external strap that neither supplied image
writes (T-041), so the image alone cannot decide same-vs-different. The precise missing fact is
the value of `[0x10000058] & 0xE0` on the X-HF1. The NAND branch is the one supported by the
hardware baseline (FCC NAND candidate) and by the APP's libnand usage (T-154), but that is a
cross-image/hardware premise, not image-only DIRECT evidence.

---

## 1. Provenance, tools, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT` (read only, unmodified) |
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, original `[0x000200,0x0A2C00)`, 666,112 B (`0x0A2A00`) |
| UPD SHA-256 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` (**recomputed**, matches the task pin) |
| APP slice (cross-check only) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed**) |
| Tools | Python 3.14.6; Capstone 5.0.7 (ARM/A32/LE) for exploration and the `dis` subcommand only — **no assertion depends on Capstone**; all asserted words are raw `u32` reads, branch targets and literal addresses recomputed by hand in the script |
| REA | not used (Ghidra provider unconfigured); no REA evidence is relied on |
| Cited prior work | T-072 @ `33d7b47`/current (Finding #42, boot-file command), T-041 (media strap `0x10000058`), T-154 @ `da7dc63` (APP-side `A:`→0 / libnand), T-048/T-049 (libnand instance 1), Finding #45 (UART console) |

**Address model.** `VA = 0x40000000 + slice_file_offset` for **both** slices (PROVISIONAL link
mapping; physical load address UNKNOWN). UPD slice offset = `VA − 0x40000000`; absolute container
offset = `0x200 + slice_offset`. APP absolute container offset = `0x8FE3D20 + slice_offset`.
Every cited range is **end-exclusive** `[start, end)`.

**Reproduction.**

```sh
python3 scripts/disassembly/t156_upd_letter_binding.py            # 189 PASS, 0 FAIL; exit 0
python3 scripts/disassembly/t156_upd_letter_binding.py verify -v  # per-assertion listing
python3 scripts/disassembly/t156_upd_letter_binding.py dis 0x400415e8 0x400416a0   # exploration
python3 scripts/disassembly/t156_upd_letter_binding.py dump 0x4009e238 16          # exploration
```

The script re-hashes **both** slices on every run and exits 2 on a hash/size mismatch, 1 on any
FAIL. It writes nothing.

---

## 2. Verdict and how to read the grades

| Grade | Meaning in this report |
|---|---|
| **DIRECT** | the instruction/word or the call edge is in the inspected artifact and asserted |
| **DATA FLOW** | a value flow (pool word, copy, stored field) is demonstrated across ≥1 hop |
| **INDIRECT-RESOLVED** | a computed/table target is resolved to a concrete address by static value flow |
| **UNKNOWN** | not established by the inspected artifact |

**Verdict for question (d): INCONCLUSIVE** — the letter→numeric-id binding is identical and the
libnand mount path is structurally identical, but the UPD selects its storage backend at boot from
an **external** media strap (`[0x10000058] & 0xE0`) that the image reads but never writes. The
missing fact is the strap value on the X-HF1. **Conditional:** if the strap selects libnand
(`0x00/0x20/0x40`), the answer is **PASS-same** (same libnand volume 0); if it selects
eSD/eMMC/SPI (`0x80/0xA0/0xC0`), the answer is **PASS-different** (that backend's Disk A).

---

## 3. Claim table

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T156-C1** | Inputs/architecture: the hash-pinned UPD slice is A32/LE at link base `0x40000000` (vector word0 `EA0000CE` → `0x40000340`); all cited sites are in-slice and every branch/literal is recomputed from raw words | **PASS** | DIRECT |
| **T156-C2** | The UPD letter→id table at `0x4009e238` has **12** entries `A:`→0, `B:`→7, `C:`→1, `D:`→2, `E:`→3, `F:`→4, `G:`→5, `H:`→6, `I:`→11, `J:`→8, `K:`→12, `L:`→13; the APP table `0x40D6418C` has the same `A:`–`L:` rows plus a 13th `M:`→14 | **PASS** | DIRECT |
| **T156-C3** | The UPD public `vfsDevIdGetByName` at `0x400415e8` walks `0x4009e238` with a 12-iteration first-letter compare (`mov r3,#0xb`, `ldrb [name]`, `cmp` to the caller's first char) and returns `table[i].id`; its adjacent name literal is `"vfsDevIdGetByName"` | **PASS** | DIRECT |
| **T156-C4** | The UPD block-ops `+0x14` resolver `0x40055908` walks the **same** table with a full-name `strcmp` (`0x40088178`), 12 iterations, and returns `table[i].id` | **PASS** | DIRECT |
| **T156-C5** | The UPD name→block-ops table at `0x4009df54` binds `A:/B:/C:/D:/G:` to the same vector `0x4009e298` (12-byte rows `{name, ops, flags}`; same layout/letters as the APP's `0x40D64130`) | **PASS** | DIRECT |
| **T156-C6** | The open path is `vfsOpen 0x4004061c` → `MtabLookupFromPath 0x4004dd60`, which detects `path[1]==':'`, maps the letter via `0x4004d6c0` (`A`→`'0'` … `Z`→`'p'`) and builds `"/hda"+hex(letter)` against the `"/hda"` template `0x4009a2cc`; it does **not** call `vfsDevIdGetByName` | **PASS** | DIRECT |
| **T156-C7** | The UPD boot selects its storage backend from the external media strap `[0x10000058] & 0xE0`: `0x00/0x20/0x40` → libnand init `0x4001be6c`, `0x80` → eSD init `0x4001baa8`, `0xA0` → eMMC init `0x4001d7f0`, `0xC0` → SPI init `0x4001dbe8`, other → `"IOtrap %x unknown media"` | **PASS** | DIRECT (external input) |
| **T156-C8** | The libnand init mounts device 1 (`0x4002b7fc`), aliases ids 0/7, then calls the volume builder `0x4002fbfc(id)` for 0 and 7; the builder does three `0x400301d8` instance lookups and reads the same geometry fields (`+0x28/+0x2c/+0x30/+0x160/+0x164/+0x174`) with the same `FLOOPY-A`/`FLOOPY-B` labels as the APP's `0x400C8D80` | **PASS** | DIRECT + DATA FLOW |
| **T156-C9** | The eSD (`0x40025fa4`), eMMC (`0x400339b0`) and SPI (`0x40037de0`) builders also fill slots 0/7 with `FLOOPY-A`/`FLOOPY-B`, so on those branches `A:` is that backend's Disk A, not libnand | **PASS** | DIRECT |
| **T156-C10** | Numeric binding: `A:`→0 in both images; the mount-time table and the open-time `/hda0` arithmetic agree on `A`→0 | **PASS** | DIRECT |
| **T156-C11** | Physical-backend/partition binding | **INCONCLUSIVE** | runtime strap |
| **T156-C12** | Scoped negatives: within the inspected windows there is no writer of `0x10000058`/`0x100040B4`, and no other letter→id table in the UPD slice | **PASS (scoped)** | DIRECT (bounded) |

**Explicit non-claims.** This report does **not** establish: the runtime value of the media strap;
that a FAT filesystem is mounted on `A:` on any given boot; that a file exists; that the boot-file
command is reachable on a cold device (T-072 preconditions 1–6); or that any byte becomes
executable. It also does not re-derive the APP side (out of scope); it cites T-154.

---

## 4. (a) The UPD letter → device-id table

**Table location:** `0x4009e238` (file offset `0x9e238`, container `[0x9E438,0x9E498)`).

The 12 entries are 8-byte `{char *name; u32 id;}` rows, each name pointing at a 2-char `"X:"`
string at `0x9e2b8 + 3·i`:

| idx | name ptr | name | id | APP equivalent |
|---:|---|---|---:|---|
| 0 | `0x4009e2b8` | `A:` | **0** | `A:`→0 |
| 1 | `0x4009e2bb` | `B:` | **7** | `B:`→7 |
| 2 | `0x4009e2be` | `C:` | 1 | `C:`→1 |
| 3 | `0x4009e2c1` | `D:` | 2 | `D:`→2 |
| 4 | `0x4009e2c4` | `E:` | 3 | `E:`→3 |
| 5 | `0x4009e2c7` | `F:` | 4 | `F:`→4 |
| 6 | `0x4009e2ca` | `G:` | 5 | `G:`→5 |
| 7 | `0x4009e2cd` | `H:` | 6 | `H:`→6 |
| 8 | `0x4009e2d0` | `I:` | 11 | `I:`→11 |
| 9 | `0x4009e2d3` | `J:` | 8 | `J:`→8 |
| 10 | `0x4009e2d6` | `K:` | 12 | `K:`→12 |
| 11 | `0x4009e2d9` | `L:` | 13 | `L:`→13 |

The next word at `0x4009e298` is `0x40055984`, the first block-ops slot, not a 13th name pointer.
The APP table at `0x40D6418C` continues with a 13th row `M:`→14; the UPD build's resolver loop
bound is `0xb` (12 iterations) vs the APP's `0xc` (13), consistent with the missing `M:` row.
**The `A:`–`L:` rows are identical in mapping.**

### 4.1 The two table walkers

1. **Public `vfsDevIdGetByName` — `0x400415e8`** (`[0x400415e8,0x40041690)`):
   `push {r4,r5,r6,lr}`; `r4 = r0[0]`; if `r0[1] == ':'` use `r4` directly, else parse a path;
   `r3 = 0xb`; loop: `r0 = table[r3].name; ldrb r0,[r0]; cmp r0,r4`; on match
   `r1 = table + r3·8; r3' = [r1+4]` (the id) and `*out = r3'`. The table-base literal
   `0x40041690 = 0x4009e238`; the adjacent literal `0x40041694 = 0x4008bac2`, the
   `"vfsDevIdGetByName"` name string. This is the direct structural sibling of the APP's
   `0x40011478` (same prologue, same first-letter compare, same return shape).
2. **Block-ops `+0x14` resolver — `0x40055908`** (`[0x40055908,0x40055980)`):
   `r4 = 0xb`; loop: `r1 = table[r4].name; bl 0x40088178` (full-name compare); on match
   `r5 = r4+1`, `r5 = table + r5·8`, return `[r5-4] = table[r4].id`. Table-base literal
   `0x40055980 = 0x4009e238`. This is the UPD's analogue of the APP's `0x40031BE0`.

The block-ops vector at `0x4009e298` holds `+0x00=0x40055984`, `+0x04=0x400558e0`,
`+0x08=0x400558e8`, `+0x0C=0x400559c8`, `+0x10=0x400559ac`, **`+0x14=0x40055908`**,
`+0x18=0x400558f8`, `+0x1C=0x400558f0` — the same `+0x0C`/`+0x10`/`+0x14` slot positions as T-154's
APP vector (`0x40D641F4`, where they are write/read/name→id). Here the `+0x14` slot is the resolver
traced above; the `+0x0C`/`+0x10` roles are inferred from the APP layout, not re-derived.

The name→block-ops table at `0x4009df54` (12-byte rows `{name, ops, flags}`; `NULL` terminator at
`0x4009df90`) binds `A:` (`0x4008f030`), `B:` (`0x4008f033`), `C:` (`0x4008f036`), `D:`
(`0x40090ad7`), `G:` (`0x4009a2d4`) to the single vector `0x4009e298` — the same five letters and
the same 12-byte row shape as the APP's `0x40D64130` (`A:`–`D:`,`G:` → `0x40D641f4`).

**Grade for (a): DIRECT.** `A:`→0 is asserted from raw words and matches the APP.

---

## 5. (b) The UPD mount configuration

### 5.1 The backend is chosen by an external media strap

Inside the boot/update decision function `0x400009c4` (T-072's "attempt boot" body, called from the
boot selector `0x40001388`), the code reads a hardware register:

```
0x40000c80  mov  r3, #0x10000000
0x40000c84  ldrh r1, [r3, #0x58]        ; media strap
0x40000c88  and  r3, r1, #0xE0
0x40000c8c  cmp  r3, #0x40
...
```

| `strap & 0xE0` | target | backend | evidence |
|---:|---|---|---|
| `0x00` | `0x40000cc8` → `mov r0,#1`; `bl 0x4002bde8`; `bl 0x4001be6c` | libnand | asserted |
| `0x20` | `0x40000cd8` → `bl 0x4001be6c` | libnand | asserted |
| `0x40` | `0x40000cd0` → `mov r0,#2`; `bl 0x4002bde8`; `bl 0x4001be6c` | libnand | asserted |
| `0x80` | `0x40000ce8` → `bl 0x4001baa8` | eSD | asserted |
| `0xA0` | `0x40000cf0` → `bl 0x4001d7f0` | eMMC | asserted |
| `0xC0` | `0x40000ce0` → `bl 0x4001dbe8` | SPI | asserted |
| other | `0x40000cf8` → `"IOtrap %x unknown media"` (`0x4008f07a`) | — | asserted |

The register base is confirmed: the literal at `0x400010f0` is `0x10004000`, so `[r3+0xB4]` is the
board strap `0x100040B4`; the media value is `0x1000_0058[7:5]`. **T-041 §4.2 already identified
this strap and established that `0x10000058` is read-only in both supplied images (no writer).**
The storage-init block is itself conditionally reached: the card-path bit `0x10004054[7]`
(`0x400009e0 tst r0,#0x80`; `0x400009e4 bne 0x40000d0c`) jumps past it to the card-file path, and
`[0x100040B4]` selects the parse/init branch. So both the *presence* and the *backend* of the VFS
mount are runtime-dependent; this task does not claim the mount always precedes the monitor.

> Scope note: this is the same strap T-041 documents as "Media strap … `0x1BAA8` (`0x80`),
> `0x1D7F0` (`0xA0`), `0x1DBE8` (`0xC0`)". This task adds the backend identities (libnand/eSD/
> eMMC/SPI) by tracing each target, and ties them to the volume builders.

### 5.2 The libnand branch: device 1 then volumes 0/7

`0x4001be6c` is the libnand init wrapper (`push {r4,lr}`; `bl 0x4001aba0` detect; `bl 0x4001bd44`
mount init). `0x4001bd44` (`push {r0,r1,r4,r5,r6,lr}`):

```
0x4001bd48  mov  r0, #1 ; bl 0x4002b7fc      ; bring up device 1 (opens instance 1)
0x4001bd58  bl 0x4006b194                    ; read 0x10004054 (boot index bits 4..6)
...
0x4001bdb0  mov r0,#0 ; bl 0x4001d304(...)   ; set disk-record extent for id 0
0x4001bdc0  mov r0,#7 ; bl 0x4001d304(...)   ; set disk-record extent for id 7
...
0x4001be48  mov r0,#0 ; 0x4001be4c bl 0x4002fbfc  ; mountVolume(0)
0x4001be50  mov r0,#7 ; 0x4001be54 bl 0x4002fbfc  ; mountVolume(7)
```

(`0x4001d304(id, start, len)` maps id 0→record slot 0, id 7→slot 1, id 0x64→slot 2 and stores the
two extent words at `record+0x18/+0x1c`.)

The volume builder `0x4002fbfc` (`push {r0,r1,r2,r4,r5,r6,r7,r8,sl,lr}`) does three
`bl 0x400301d8` instance lookups (`-1`, `1`, `id`), then for `id==0` sets
`vol+0x54 = inst[-1]+0x28`, `vol+0x58 = inst[-1]+0x2c`, `vol+0x5c = inst[-1]+0x160`, label
`FLOOPY-A` (`0x4009deab`); for `id==7` it sums `inst[-1]+0x28 + inst[-1]+0x2c`, uses
`inst[-1]+0x30`, `inst[-1]+0x164`, label `FLOOPY-B` (`0x4009dea2`). It then registers the
op-block copied from `inst[1]` and the slot setters.

**This is the same function as the APP's `0x400C8D80`** in every field that matters: the same
three `instance()` calls, the same `+0x24`/`+0x28`/`+0x2c`/`+0x30`/`+0x160`/`+0x164`/`+0x174`
loads, the same `cmp id,#0` / `cmp id,#7` gates, and the same `FLOOPY-A`/`FLOOPY-B` labels. (The
UPD build adds a `ands r8,r0,#0x80` / `bic r5,r0,#0x7f` flag guard at entry that the APP's
`0x400C8D80` does not have; the id 0/7 logic is unchanged.)

**So on the libnand branch: `A:`→0→`FLOOPY-A` volume 0, built from the libnand instance, exactly
as in the APP.** Grade: DIRECT (call edges/words) + DATA FLOW (id→slot→volume→instance).

### 5.3 The other branches also fill slot 0

The eSD builder `0x40025fa4` reads the device descriptor global `*(0x400A3C94)` and, for ids 0/7,
labels `FLOOPY-A`/`FLOOPY-B` too. The eMMC builder `0x400339b0` and the SPI builder `0x40037de0`
do the same at `0x40033ad0`/`0x4003809c`. Their respective init wrappers call them from cmd-9 of
their own dispatchers (`0x4001ba6c`/`0x4001ba84` → `0x40025fa4`; `0x4001d6d4` → `0x400339b0`;
`0x4001da3c` → `0x40037de0`). **Consequence:** on any of those branches, `A:` (slot 0) is that
backend's "Disk A", not the libnand volume 0.

**Grade for (b): DIRECT for the selection and the libnand builder; the physical identity of slot 0
is a function of the external strap.**

---

## 6. (c) The boot-file command's open path

T-072/Finding #42: the registered `boot` command's handler `0x40009d84` passes the operator's path
to `0x4000f270`, which calls `vfsOpen(filename,0,0)` (`0x4004061c`), `vfsFileSizeGet`, `vfsRead`
and requires `read == size`. **The handler does not parse a drive letter**; the path is verbatim
from the operator. The updater's *own* card-update default is `D:\firmware.brn` (literal
`0x4008f105`, assembled with a strap-supplied fragment at `0x40000d0c..0x40000f44`), and the
command's help example is `boot D:\5000TEST.BIN` (`0x40091d40`); but the `boot` command itself
accepts any letter.

The UPD's open path is the same VFS design as the APP's:

```
vfsOpen 0x4004061c
  -> posix_open 0x4004a9c0
  -> MtabLookupFromPath 0x4004dd60
       path[1] == ':'  (0x4004ddb8: ldrb r3,[r1,#1]; 0x4004ddbc: cmp r3,#0x3a)
       letter -> hex:  bl 0x4004d6c0  (A->'0', J->'9', K->'a', Z->'p')
       build:          "/hda" + hex  (template 0x4009a2cc)
```

`MtabLookupFromPath` does **not** call `vfsDevIdGetByName`; it derives the mount-point name
arithmetically. The letter→id table is what the **mount** used to bind the device, and the mount
table lookup matches `/hda0` for `A:`. `A`→0 is the shared convention on both sides, so the
open-time `/hda0` and the mount-time id 0 agree.

**Grade for (c): DIRECT** for `vfsOpen`/`MtabLookupFromPath`/the `A`→0 mapper. The operator's
letter is arbitrary; the built-in default is `D:` (slot 2), which is **not** `A:`.

*Open question this task did not pursue:* whether a FAT filesystem is actually mounted on `A:` at
the updater's boot (the mount-table entry naming/creation), and what device slot 2 (`D:`) is. Both
are runtime/mount-state questions, not letter-table questions.

---

## 7. (d) Binding verdict and the link grades

| Link | Evidence | Grade |
|---|---|---|
| operator path → `vfsOpen` | T-072, `0x40009d84`→`0x4000f270`→`0x4004061c` | DIRECT (cited) |
| `vfsOpen` → `MtabLookupFromPath` → `/hdaN` | `0x4004dd60`, mapper `0x4004d6c0`, template `0x4009a2cc` | DIRECT |
| `X:` → id | table `0x4009e238`; `vfsDevIdGetByName 0x400415e8`; ops+0x14 `0x40055908` | DIRECT |
| `A:` → id 0 (numeric) | table row 0 | DIRECT |
| id 0 → device slot (mount) | `mountVolume(0)` builder | DIRECT (call edge) |
| slot 0 → libnand volume 0 | `0x4002fbfc`, three `0x400301d8` lookups, `FLOOPY-A`, geometry fields | DATA FLOW / INDIRECT-RESOLVED |
| slot 0 → **which backend** | media strap `[0x10000058]&0xE0`, four builders | **UNKNOWN** (external strap) |

**Verdict: INCONCLUSIVE for the physical-device/partition identity**, with the precise missing
fact: **the value of `[0x10000058] & 0xE0` on the X-HF1.** The image reads this strap but never
writes it (T-041), so the image alone cannot decide.

- **PASS-same** iff `strap & 0xE0 ∈ {0x00,0x20,0x40}` (libnand): `A:` = the same libnand
  `FLOOPY-A` volume 0 (id 0) that T-154 established for the APP.
- **PASS-different** iff `∈ {0x80,0xA0,0xC0}` (eSD/eMMC/SPI): `A:` = that backend's Disk A.
- The **numeric** id binding (`A:`→0) is **PASS-same in all cases**.

**Balance of evidence (not a grade upgrade):** the hardware baseline is a NAND flash part
(`hardware/fcc-notes.md`, PROVISIONAL Toshiba TC58NVG2S0H), and T-154's APP side is libnand. On a
single physical camera both images read the same strap, so the NAND branch is the favoured one.
That is a cross-image/hardware inference, not image-only code evidence, and it is why the strict
label is INCONCLUSIVE rather than PASS-same.

**Composability statement (for the lead).** *Code-level* the chain
`host → AMPFS A:/<file> write (APP) → boot <file> read (UPD)` is **composable in the FAT file
namespace on the libnand branch**; it **refutes at the file-namespace level on the eSD/eMMC/SPI
branches**. Because the branch is external-strap-dependent, the end-to-end claim remains
INCONCLUSIVE. The named runtime gates are: (1) the media strap; (2) the mount actually succeeding
and the FAT being mounted on `A:`; (3) the boot command being reachable via the console transport
(Finding #45, UART0).

---

## 8. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | The UPD letter→id table has no 13th (`M:`) row | 12 asserted entries + `0x4009e298` ops-vector boundary | a second table elsewhere reached by computed addressing |
| N2 | `MtabLookupFromPath` does not call `vfsDevIdGetByName` | the inspected function `[0x4004dd60,0x4004e074)` | computed/indirect calls |
| N3 | No writer of `0x10000058` or `0x100040B4` in either image | T-041's base+offset scan and a literal scan; re-read here for the strap block | computed addressing, other boot stages, external writers |
| N4 | The four backend builders all use ids 0/7 and the same `FLOOPY-A/B` labels | code windows of `0x40025fa4`, `0x4002fbfc`, `0x400339b0`, `0x40037de0` | a fifth builder not found; runtime remap |
| N5 | The UPD's `M:` absence does not affect `A:` | table rows | — |
| N6 | The mount-table entry naming for `A:`→`/hda0` is not re-derived end to end | `MtabLookupFromPath` + the `hda0..hdac` string table | the mount-side strcpy/allocator (runtime BSS) |

**Blind spots overall:** the media strap value; whether a FAT is mounted on `A:`; the `D:`/slot-2
device; runtime mount-table contents; computed/indirect dispatch; other boot stages.

---

## 9. Alternatives considered

1. **"The UPD has a private letter mapping."** Excluded: the table is byte-for-byte the same
   `A:`–`L:` mapping as the APP, and the same two walkers (`0x400415e8`, `0x40055908`) and
   name→ops table shape are present.
2. **"The UPD always mounts libnand, as the APP does."** Not established: the boot code selects one
   of four backends from `[0x10000058]&0xE0`, and each has its own volume builder that also fills
   slots 0/7. The libnand branch is the APP-identical one, but the selection is external.
3. **"`vfsDevIdGetByName` is on the open path."** Excluded: `MtabLookupFromPath` maps the letter
   arithmetically to `/hdaN`; the table is used at mount time. Both agree on `A`→0.
4. **"The eSD/eMMC/SPI builders mount different slots, so `A:` is unaffected."** Excluded: all four
   builders use `cmp id,#0`/`#7` and label `FLOOPY-A`/`FLOOPY-B`; they all target slot 0 for id 0.
5. **"`D:` is the card, so `A:` is irrelevant."** `D:`→2 is the updater's built-in default path,
   but `boot` takes the operator's path verbatim; `A:` is a valid letter if slot 0 is mounted. The
   `D:`/slot-2 device is not resolved here.

---

## 10. Function index (task-scoped; roles tentative unless stated)

Slice-file ranges are end-exclusive, body only (trailing literal pools excluded).

| VA | slice file range | size | role | evidence | confidence |
|---|---|---:|---|---|---|
| `0x400415e8` | `[0x415E8,0x41690)` | 0xA8 | `vfsDevIdGetByName` (first-letter) | table `0x4009e238`, `"vfsDevIdGetByName"` literal | DIRECT (behaviour) |
| `0x40055908` | `[0x55908,0x55980)` | 0x78 | block-ops `+0x14` name→id (full compare) | table, `strcmp 0x40088178`, ops `+0x14` | DIRECT |
| `0x4004dd60` | `[0x4DD60,0x4E074)` | 0x314 | `MtabLookupFromPath` | `path[1]==':'`, mapper, `/hda` template | DIRECT |
| `0x4004d6c0` | `[0x4D6C0,0x4D6D8)` | 0x18 | drive letter → hex digit | `A`→`'0'` … `Z`→`'p'` | DIRECT |
| `0x4004061c` | `[0x4061C,0x40710)` | 0xF4 | `vfsOpen` | T-072 | DIRECT (cited) |
| `0x40025fa4` | `[0x25FA4,0x260C0)` | 0x11C | eSD volume builder (ids 0/7) | `*(0x400A3C94)`, `FLOOPY-A/B` | DIRECT |
| `0x4002fbfc` | `[0x2FBFC,0x2FEC8)` | 0x2CC | libnand volume builder (ids 0/7) | 3× `0x400301d8`, `FLOOPY-A/B` | DIRECT |
| `0x400339b0` | `[0x339B0,0x33AC4)` | 0x114 | eMMC volume builder (ids 0/7) | `FLOOPY-A/B`, cmd-9 | DIRECT |
| `0x40037de0` | `[0x37DE0,0x38098)` | 0x2B8 | SPI volume builder (ids 0/7) | `FLOOPY-A/B`, cmd-9 | DIRECT |
| `0x400301d8` | `[0x301D8,0x3024C)` | 0x74 | libnand instance getter | id 1/7/0x63/heap switch | DIRECT |
| `0x4001bd44` | `[0x1BD44,0x1BE60)` | 0x11C | libnand mount init | mount device 1, aliases 0/7, builders | DIRECT |
| `0x4001be6c` | `[0x1BE6C,0x1BF18)` | 0xAC | libnand init wrapper | detect + mount init | DIRECT |
| `0x4001baa8` | `[0x1BAA8,0x1BB54)` | 0xAC | eSD init wrapper | detect + eSD builder | DIRECT |
| `0x4001d7f0` | `[0x1D7F0,0x1D89C)` | 0xAC | eMMC init wrapper | strap `0xA0` target | DIRECT |
| `0x4001dbe8` | `[0x1DBE8,0x1DC94)` | 0xAC | SPI init wrapper | strap `0xC0` target | DIRECT |
| `0x400009c4` | `[0x9C4,0x10C8)` | — | boot/update decision (media strap block) | `0x10000058`, card path | DIRECT (block) |

---

## 11. Remaining uncertainty, ranked

1. **The media strap value** `[0x10000058] & 0xE0` on the X-HF1 — the single fact that decides
   same-vs-different. External; read-only in both images (T-041).
2. **Whether a FAT is mounted on `A:`** at the updater's boot (mount-table entry creation), and
   what device slot 2 (`D:`) is.
3. **The `D:` default vs `A:`**: the updater's built-in card path is `D:\firmware.brn`; the `boot`
   command accepts `A:` only if slot 0 is mounted.
4. **Console reachability** of the `boot` command (Finding #45, UART0; T-072 preconditions).
5. **The on-media geometry** shared by both images (same NAND header at runtime) — assumed, not
   re-derived.

---

## 12. Single best next experiment

**Resolve the media strap from a primary artifact, not from the image alone.** Two bounded options:

1. **Best (static, no hardware):** the X-HF1's **zImage/device tree or a board-config blob**
   (already extracted, out of this task's scope) may encode the storage type / `0x10000058`
   strap. A read-only scan of the zImage DT `model`/`storage`/`bootargs` or of a board config for
   the NAND/eSD/eMMC/SPI selection would convert the missing fact into a DIRECT input.
2. **Fallback (hardware gate):** an owner-approved read of `0x10000058` on a running device (or of
   the on-media partition header) — a hardware step, explicitly not authorized here.

If the strap is NAND, the T-154/T-156 chain closes at code level as **PASS-same**; if not, it
refutes at the file-namespace level. Either outcome is decisive for the composability question.

---

## 13. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-156-upd-letter-binding.md` |
| Assertions (189 checks) | `scripts/disassembly/t156_upd_letter_binding.py` |

```sh
python3 scripts/disassembly/t156_upd_letter_binding.py     # exit 0: 189 PASS, 0 FAIL
```

Nothing was written under `firmware/`; no file was executed; no Linear/Notion record was modified;
the legacy `fujifilm-firmware-playground` repository was not read; T-155's files were not touched.
