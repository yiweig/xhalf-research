# T-165 — Does the APP dispatch on the media strap `[0x10000058] & 0xE0`?

**Task:** T-165 (Linear `XHF-300`; disassembly-analyst).
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear `XHF-13`); static, read-only, offline. The APP slice only; the **UPD slice was not opened** (its dispatch is cited from T-156/T-158). `firmware/` was read O_RDONLY and is unmodified. No Linear/Notion writes; nothing promoted. No device, emulation, execution, extraction or hardware step. The legacy `fujifilm-firmware-playground` repository was not read; T-164's files were not touched.
**Status:** investigative, **pending independent validation**.

**Question (one falsifiable question).** Does the APP image dispatch on the media strap `[0x10000058] & 0xE0` with the **same four targets** as the validated UPD dispatch (libnand `{0x00,0x20,0x40}` / eSD `0x80` / eMMC `0xA0` / SPI `0xC0`)? If yes, the APP's `A:` and the UPD's `A:` bind to the same backend for every strap value, and Finding F61's PASS-same becomes strap-independent.

---

## 0. Result in one paragraph

**PASS-different-dispatch.** The APP does read the same halfword `[0x10000058]`, but **never extracts bits `[7:5]` and has no four-way media dispatch**. A complete census finds **exactly seven** `ldrh [0x10000058]` readers; they consume **bits `[1:0]`** (twice), **bit 3** (twice), **bit 2**, **bits `[6:5]`**, and one **whole-halfword `== 2`** compare. None is followed by `and #0xE0`, `ubfx #5,#3` or any bit-7 test, and the UPD's exact `mov 0x10000000 / ldrh / and #0xE0` triple occurs **nowhere** in the 14.9 MB APP slice. The APP's storage bring-up is **hard-wired to the single libnand instance(1)**: `mountDevice(1)` `0x400C84BC` and `mountVolume(0/7)` `0x400C8D80` are called from the libnand-only mount bodies, and **no strap reader lies on or branches into those bodies**. The only other volume builder — the eSD builder at `0x4008B478` (it logs `"eSD %s %d MB, %d nrSects"`) — has **zero** branches, pointer words or literal references: it is unreachable in this image. There is no eMMC/SPI volume builder carrying the `FLOOPY-A/B` labels that all four UPD builders use, and the UPD's `"IOtrap %x unknown media"` dispatch string does not exist in the APP. **Consequence for F61:** the APP's `A:` is libnand for *every* strap value; the UPD's `A:` is libnand only for `{0x00,0x20,0x40}`. The two `A:`s therefore co-move only on the libnand branch, and **F61's NAND-conditioned PASS-same and its residual falsifier class are unchanged** — this task does **not** make the composition strap-independent.

---

## 1. Provenance, tools, reproduction

| Item | Value |
|---|---|
| Container (read only, unmodified) | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (**recomputed**) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, original `[0x8FE3D20,0x9E1C120)`, 14,910,464 B (`0xE38400`) |
| APP SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed on every run; the script exits 2 on mismatch**) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed; 38.5 % coverage — "0 callers" is never "never called"**) |
| Tools | Python 3.14.6; Capstone 5.0.7 (ARM/A32/LE, `skipdata`) for the census; `scripts/analysis/xhalf.py` (slice pin, address translation, LDR-literal xrefs). Every *claimed* instruction below is re-asserted from its raw little-endian word; the census result is checked against hand-written positive/negative controls. |
| REA | not used (Ghidra provider unconfigured); no REA evidence is relied on |
| Cited prior work | T-156 @ `697807e` (UPD strap dispatch and four inits), T-158 @ `6f589a0` (UPD words re-checked; NAND evidence), T-154 @ `da7dc63` (APP `A:` = libnand instance(1); `mountVolume 0x400C8D80`), T-157 @ `f3ef020` (APP boot function `0x400037E8`), T-041 (strap read-only in both images), T-162 @ `ca2eb36` (validation of T-154/T-156/T-158) |

**Address model (PROVISIONAL, inherited).** `VA = 0x40000000 + slice_file_offset` for the APP (physical load address UNKNOWN). Slice file offset = `VA − 0x40000000`; absolute container offset = `0x8FE3D20 + slice_offset`. Every range is **end-exclusive** `[start, end)`.

**Architecture.** The APP vector word0 is `0xEA0003AE` — a valid A32 `B` — and the whole image is treated as A32/LE, as in every validated prior report. The census decodes A32/LE only; a Thumb-mode or big-endian reader is a stated blind spot (§8). No architecture re-litigation is claimed here.

**Reproduction (writes nothing; fail-closed on the slice and index hashes):**

```sh
python3 scripts/disassembly/t165_app_strap_dispatch.py        # 44 PASS, 0 FAIL; exit 0
python3 scripts/disassembly/t165_app_strap_dispatch.py -v     # per-assertion listing
python3 scripts/disassembly/t165_app_strap_dispatch.py dis 0x40003ac0 0x40003b20
```

Exit codes: `2` = an input hash/size mismatch or environment failure; `1` = any FAIL; `0` = all pass.

---

## 2. How to read the grades

| Grade | Meaning in this report |
|---|---|
| **DIRECT** | the instruction/word or the call/branch edge is in the inspected APP slice and asserted from raw words |
| **DIRECT (cited)** | a fact in the UPD slice asserted by T-156/T-158 and re-checked there; **not** re-derived here (UPD out of scope) |
| **DATA FLOW** | a value flow demonstrated across ≥1 hop by the instructions |
| **INDIRECT-RESOLVED** | a computed/table target resolved to a concrete address by static value flow |
| **UNKNOWN** | not established by the inspected artifact |

---

## 3. Claim table

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T165-C1** | Provenance and architecture: the APP slice and index hash-verify; the image is A32/LE (`word0 = EA0003AE`); all seven cited readers are 4-aligned in-slice and every range below is end-exclusive | **PASS** | DIRECT |
| **T165-C2** | **Reader census:** the APP has **exactly seven** memory accesses whose statically-computed effective address is `0x10000058`, all `ldrh`: `0x40003AF0`, `0x40042A3C`, `0x400466F0`, `0x4006C0CC`, `0x4006FDC0`, `0x40070AA0`, `0x40073FA4`; no store, no word/byte access, no literal/`MOVW+MOVT`/LDM-STM/callee-carried form | **PASS** | DIRECT (bounded method; §4) |
| **T165-C3** | **Field decode:** the seven readers consume `bits[1:0]` (two), `bit 3` (two), `bit 2` (one), `bits[6:5]` (one), and one whole-halfword `==2` compare. Exact post-instructions are asserted from raw words | **PASS** | DIRECT |
| **T165-C4** | **No `[7:5]` extraction:** no reader is followed within 8 instructions by `and Rd,Rn,#0xE0` or `ubfx Rd,Rn,#5,#3`; no reader tests bit 7 (`0x80`). The UPD-shaped `mov 0x10000000 / ldrh / and #0xE0` triple occurs **nowhere** in the APP | **PASS** | DIRECT |
| **T165-C5** | **No storage branch:** no reader branches within its next 16 instructions to any known storage builder/init (`0x400C84BC`, `0x400C8D80`, `0x400C7930`, `0x400C808C`, `0x400C8918`, `0x400BD5C8`, `0x400BD608`, `0x4008B478`) | **PASS** | DIRECT |
| **T165-C6** | **Backend inventory:** `FLOOPY-A/B` are referenced only by the libnand `mountVolume` (`0x400C8D80`) and the eSD builder (`0x4008B478`); the eSD builder has **0** `B/BL/BLX` callers, **0** raw pointer words and **0** literal refs; the APP has no `"IOtrap %x unknown media"` string | **PASS** | DIRECT (scoped) |
| **T165-C7** | **The APP mount path is fixed libnand:** `0x400BD5D0 bl 0x400C84BC` (mountDevice(1)); `0x400BD5F4`/`0x400BD5FC bl 0x400C8D80` (mountVolume(0)/(7)); none of the seven strap readers lies in, or is called from, those bodies, and the bodies contain no `mov #0x10000000` | **PASS** | DIRECT + DATA FLOW (the instance(1) flow is cited from T-154) |
| **T165-C8** | **Dispatch verdict:** the APP does **not** dispatch on `[0x10000058] & 0xE0`; it has no four-way media-backend selection at all. The APP's storage backend is **fixed libnand** | **PASS-different-dispatch** | DIRECT |
| **T165-C9** | **Consequence for F61:** the APP's `A:` is libnand for all strap values while the UPD's `A:` is strap-selected; the composition agrees **iff** the strap is `{0x00,0x20,0x40}`. F61's NAND-conditioned PASS-same and its residual falsifier class are **unchanged** | **PASS (consequence)** | DIRECT + cited |
| **T165-C10** | The one strap-derived value that leaves its reader (`bits[6:5]`) goes to `nandBchEnSet 0x400C631C` and configures the NAND BCH/ECC mode (`"nandBchEnSet"`, `"%s bchEn:%d"`); it is not a backend selector | **PASS** | DIRECT / DATA FLOW |
| **T165-C11** | **Scoped negatives and blind spots:** no computed/table base, no other instruction mode, no stack-passed argument and no other boot stage is excluded; see §8 | **PASS (scoped)** | DIRECT (bounded) |

**Explicit non-claims.** This report does **not** establish: the numeric runtime value of `[0x10000058] & 0xE0`; that the APP's libnand mount actually succeeds on a given boot; that a FAT filesystem is mounted on `A:`; that the APP has no media selection anywhere (only that the **mount/write-domain** path has none); that the eSD/eMMC/SPI HAL code is absent (it is present in part but not on the live mount path); or that any byte becomes executable. It does not re-derive the UPD dispatch or re-open the UPD slice.

---

## 4. The reader census

### 4.1 Method (five addressing forms, complete masks)

The census asks: *for every instruction word in the slice, can the effective address of a memory operand be proven equal to `0x10000058`?*

1. **Immediate construction of the address.** Scan aligned words for a literal `0x10000058`; scan `LDR-literal` sites (`xhalf.Slice.literal_refs`) for pool words equal to `0x10000058` and to `0x10000000`. Result: **0** and **0**.
2. **Base + immediate offset.** Block-local forward constant propagation (abstract state `reg → known u32 / UNKNOWN`) over a linear A32 decode: `mov/movw/movt/mvn` immediates, `ldr`-literal pool words, `add/sub/and/orr/eor/lsl/lsr/asr` on known values, invalidated at every write and at every basic-block boundary (block starts = branch targets and the instruction after any `B/BL/BLX/BX/pop pc`). Every `ARM_OP_MEM` operand is evaluated with `base + disp + index` and compared to `0x10000058`. This catches `[0x10000000,#0x58]`, `[0x10000040,#0x18]`, the `add r3,r3,#0x58; ldr [r3]` form, and register-index forms.
3. **Register index.** `ldr/ldrh [rBase, rIdx]` with both registers known (synthetic control C8c).
4. **LDM/STM block coverage.** For every `ldm*/stm*`, resolve the base and test whether any register slot lands on `+0x58` from `0x10000000`. Result: **0**.
5. **Callee-carried.** Find every `BL/BLX(imm)` site where an `r0–r3` argument resolves (same-block backward slice) to `0x10000000` or `0x10000058`; inspect the callee's first up-to-64 instructions for a `+0x58` read on that still-unmodified argument register. 54 such call sites were found; **0** carries a strap-base pointer into a `+0x58` read.

Controls (in the script, on hand-written words, no firmware): (i) the UPD-shaped `mov 0x10000000 / ldrh / and #0xE0` is found at the expected address; (ii) the `add #0x40` base form is found; (iii) the register-index form is found; (iv) `+0x50`/`+0x5c` are **not** reported.

### 4.2 Result: seven readers, all `ldrh`

| # | VA | slice off | container | raw word | decode |
|---:|---|---|---|---|---|
| 1 | `0x40003AF0` | `0x3AF0` | `0x8FE7810` | `E1D335B8` | `ldrh r3,[r3,#0x58]` |
| 2 | `0x40042A3C` | `0x42A3C` | `0x902675C` | `E1D335B8` | `ldrh r3,[r3,#0x58]` |
| 3 | `0x400466F0` | `0x466F0` | `0x902A410` | `E1D335B8` | `ldrh r3,[r3,#0x58]` |
| 4 | `0x4006C0CC` | `0x6C0CC` | `0x904FDEC` | `E1D335B8` | `ldrh r3,[r3,#0x58]` |
| 5 | `0x4006FDC0` | `0x6FDC0` | `0x9053AE0` | `E1D305B8` | `ldrh r0,[r3,#0x58]` |
| 6 | `0x40070AA0` | `0x70AA0` | `0x90547C0` | `E1D325B8` | `ldrh r2,[r3,#0x58]` |
| 7 | `0x40073FA4` | `0x73FA4` | `0x9057CC4` | `E1D335B8` | `ldrh r3,[r3,#0x58]` |

Each is immediately preceded by `mov r3,#0x10000000` (`E3A03201`) and is a real code site inside a coherent function. Six of the seven have direct callers; site 7 (`0x40073F74`) has none and site 4 has one. Sites 1, 2 and 4 are outside the 38.5 %-coverage index; their containing bodies were decoded end-to-end.

### 4.3 What each reader does with the value (exact next instructions)

| # | mask / compare (raw word) | consumer |
|---|---|---|
| 1 `0x40003AF0` | `0x40003AF8 and r3,r3,#3` (`E2033003`); `0x40003AFC cmp r3,#2` (`E3530002`) | folds `bits[1:0]==2 ? 0 : 2` into `r0` and calls `0x4000B608` (an init/print dispatcher). No branch. |
| 2 `0x40042A3C` | `0x40042A40 and r3,r3,#3` (`E2033003`); `0x40042A44 cmp r3,#2` (`E3530002`) | `beq 0x40042A58` skips three hardware-init calls `0x4006BDFC` (IRQ-mask setup) / `0x4006BC5C` / `0x4006BD54`. |
| 3 `0x400466F0` | `0x400466F4 and r3,r3,#8` (`E2033008`); `0x400466FC cmp r3,#0` (`E3530000`) | `bne 0x40046750`; else indexes a 7-entry PC table with the caller's `r0&7` at `0x4004670C`. A timing/count helper (49 direct callers). |
| 4 `0x4006C0CC` | no mask; `0x4006C0D4 cmp r3,#2` (`E3530002`) | `bne 0x4006C0EC`; equal → log `"EJTAG mode, watchpoint no initial!"` (`0x40AE74B4`) and return 1. Otherwise tests IRQ-mask bit 2 (`0x40082E50(2)`) and touches the debug block at base `0x10230000` (CoreSight `DBGDSCRext` unlock, string `"Unlock access DBGDSCRext time out!"`). |
| 5 `0x4006FDC0` | `0x4006FDC4 and r0,r0,#0x60` (`E2000060`); `0x4006FDC8 cmp r0,#0x20` (`E3500020`) | returns **0/1/2** from `bits[6:5]` (`0x20→0`, `0x40→2`, else `1`); sole caller `0x400CDA8C` passes it to `nandBchEnSet` (C10). |
| 6 `0x40070AA0` | `0x40070AA4 and r2,r2,#8` (`E2022008`); `0x40070AAC cmp r2,#0` (`E3520000`) | `bne 0x40070B00` (returns `0x6978`); else `[0x1000009C]&7` selects a 7-entry PC table (clock/mode helper). |
| 7 `0x40073FA4` | `0x40073FA8 and r3,r3,#4` (`E2033004`); `0x40073FB0 cmp r3,#0` (`E3530000`) | `bne 0x40073FC0` → `bl 0x40073ED8`; else `bl 0x40073F20` (eMMC drive/timing helpers; no direct callers). |

**No reader consumes `[7:5]`.** Mask words cover `0x3`, `0x8`, `0x4`, `0x60` and one full-halfword compare; **bit 7 (`0x80`) is never tested**. Because the six UPD strap values split into three pairs that differ only in bit 7 (`0x00/0x80`, `0x20/0xA0`, `0x40/0xC0`), the APP **cannot** distinguish a libnand value from its eSD/eMMC/SPI counterpart anywhere in this image. Sites 2 and 4 are early hardware/debug init (site 4's `==2` arm enables EJTAG); site 1 is boot configuration (T-157); sites 3 and 6 are timing/mode helpers; site 5 is NAND BCH config.

---

## 5. The dispatch comparison

### 5.1 The UPD dispatch (cited, not re-derived)

T-156 C7/T-158 C8 assert the five words at UPD `[0x40000C80,0x40000C94)`:

```
0x40000C80  E3A03201  mov  r3,#0x10000000
0x40000C84  E1D315B8  ldrh r1,[r3,#0x58]
0x40000C88  E20130E0  and  r3,r1,#0xE0
0x40000C8C  E3530040  cmp  r3,#0x40
0x40000C90  0A00000E  beq  ...
```

with targets `0x4001BE6C` (libnand), `0x4001BAA8` (eSD), `0x4001D7F0` (eMMC), `0x4001DBE8` (SPI) and `"IOtrap %x unknown media"` otherwise; the numeric switch window is `0x40000C80–0x40000CF8`.

### 5.2 The APP has no analogous dispatch

* The UPD's exact triple `mov 0x10000000` (`E3A03201`) → `ldrh [r3,#0x58]` (`E1D315B8`/`E1D335B8`) → `and Rd,Rn,#0xE0` (`E20? ?0E0`) occurs **0 times** in the APP (scan over every adjacent word triple; C5a).
* The APP's seven readers consume the *other* fields of the same halfword (§4.3), not the 3-bit media field.
* None of the seven readers branches to an APP storage builder/init within 16 instructions (C5b). The only strap-dependent branch targets are the hardware-init/timing branches listed in §4.3; the UPD's four targets are UPD addresses with no APP analogue reached from a strap branch.

**Fork label: PASS-different-dispatch** — fewer branches (none on `[7:5]`), different consumers (board/timing/ECC fields), and a fixed storage backend.

---

## 6. What the APP actually uses

### 6.1 The mount path is fixed libnand instance(1)

The APP's volume bring-up is the same one T-154 validated: `mountDevice(1)` `0x400C84BC` resolves the single libnand instance(1) (`0x400CBF18`), and `mountVolume(0)`/`mountVolume(7)` `0x400C8D80` build `FLOOPY-A`/`FLOOPY-B` from it. The two call sites are asserted from raw words:

```
0x400BD5D0  EB002BB9  bl 0x400C84BC   ; mountDevice(1)
0x400BD5F4  EB002DE1  bl 0x400C8D80   ; mountVolume(0)
0x400BD5FC  EB002DDF  bl 0x400C8D80   ; mountVolume(7)
```

The containing bodies (`0x400BD5C8`, `0x400C84BC–0x400C900C`, `0x400C808C–0x400C8218`) contain **no** `mov #0x10000000` and **no** strap reader. There is therefore no strap-conditioned branch anywhere on the APP's mount path. The mount path's *invocation* (whether `mountDevice(1)` runs on a given boot) is a separate runtime gate; F61 already carries it and it is unchanged.

### 6.2 The eSD builder is present but unreachable; no eMMC/SPI volume builder

* `FLOOPY-A` (`0x40D6545F`) is referenced only at `0x400C8DE0` (inside `mountVolume`) and `0x4008B4A8`; `FLOOPY-B` (`0x40D65456`) only at `0x400C8E00` and `0x4008B4E0`.
* The second builder is `0x4008B478` (`push {r4,r5,r6,lr}`), which logs `"eSD %s %d MB, %d nrSects"` (`0x40AEB6EE`, loaded at `0x4008B518`) and sets `FLOOPY-A/B`. It has **no** `B/BL/BLX` caller, **no** raw 32-bit pointer word equal to `0x4008B478` anywhere in the slice, and **no** `LDR-literal` reference. It is dead code in this image.
* No other function references `FLOOPY-A/B`; the UPD's eMMC and SPI builders (T-156 C9) have **no APP counterpart carrying those labels**. Scoped negative: a builder using different labels is not excluded.
* The UPD's dispatch error string `"IOtrap %x unknown media"` and the phrase `"unknown media"` are **absent** from the APP.

### 6.3 A separate media-type command dispatcher is not the mount

The APP does contain a command handler at `0x401E989C` that maps a runtime media-type global (`[0x40FD0FBC+4]`) to labels `"FM mode set:NAND/NAND Adv/eMMC/SPI/eSD"` (`0x40B17E42`…). It is **not** the VFS mount path: it issues SD/MMC command sequences (e.g. `r0=4`/`9`) and NAND detect/format operations, and its media type comes from a BSS global, not from a `[0x10000058]` read (the region contains no strap read; the only writer of that global's `+4` field found by the census is a copy at `0x401E9948`). It does not change the verdict; it is recorded as the closest thing to a "media dispatch" in the APP and is explicitly **not** a `[0x10000058]&0xE0` dispatch.

---

## 7. Consequence for Finding F61 (precise)

F61 (`XHF-297`) is: *the AMPFS `A:/<file>` write and the UPD boot-file read compose at code level, NAND-conditioned; the residual falsifier is a runtime strap read of `0x10000058` returning `0x80/0xA0/0xC0`.*

The APP side does **not** co-move with the UPD:

| `[0x10000058] & 0xE0` | APP `A:` (write domain) | UPD `A:` (boot-read domain) | Agreement |
|---|---|---|---|
| `0x00` / `0x20` / `0x40` | libnand `FLOOPY-A` volume 0 | libnand `FLOOPY-A` volume 0 | **same** |
| `0x80` (eSD) | libnand `FLOOPY-A` volume 0 | eSD "Disk A" | **different** |
| `0xA0` (eMMC) | libnand `FLOOPY-A` volume 0 | eMMC "Disk A" | **different** |
| `0xC0` (SPI) | libnand `FLOOPY-A` volume 0 | SPI "Disk A" | **different** |

Therefore:

1. **The composition does not become strap-independent.** F61's NAND-conditioned PASS-same stands exactly as graded; the residual falsifier class (`strap ∈ {0x80,0xA0,0xC0}`) is **not** narrowed by this result.
2. The NAND inference (board population + board OS build) remains **load-bearing** for the UPD side.
3. The *positive* value of this result is negative knowledge: the APP cannot supply the missing strap fact, and no APP-side argument can remove F61's residual. The remaining routes to removing it are a runtime strap observation or a primary board artifact that pins the media field.

No canonical grade is proposed here; promotion is the lead's after validation.

---

## 8. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | Exactly seven `[0x10000058]` readers, all `ldrh` | 3,727,616 decoded A32 words; block-local constant propagation covering the forms in §4.1; literal/`MOVW+MOVT`/LDM-STM/callee-carried scans | a base held in a data table/global and loaded with a computed address; a base formed in a non-dominating block; stack-passed arguments; self-modifying/computed PC |
| N2 | No `[7:5]` extraction after any reader | the 8 instructions after each of the seven readers | a value copied to memory and masked much later — excluded here because no reader stores or passes the raw value (each consumes it locally; C4c tracks the one escaping `[6:5]` value) |
| N3 | The UPD-shaped dispatch triple is absent | every adjacent word triple in the APP slice | a semantically equivalent dispatch with a different encoding/register assignment (covered by N1's address census, not by the triple scan alone) |
| N4 | The eSD builder is unreachable | direct `B/BL/BLX`, raw 32-bit pointer words, `LDR-literal` refs | a computed pointer (`base + index` table) that resolves to `0x4008B478`; a call from another image |
| N5 | No eMMC/SPI volume builder with `FLOOPY-A/B` | the two `FLOOPY` strings and their literal refs | a builder using different labels |
| N6 | The mount path contains no strap read | the three mount windows `[0x400BD5C8,0x400BD608)`, `[0x400C84BC,0x400C900C)`, `[0x400C808C,0x400C8218)` | indirect calls out of those windows to a strap-reading helper (none of the seven readers has a caller in those windows, but a computed call is not excluded) |
| N7 | No `"IOtrap"`/`"unknown media"` string | the APP string census (≥4 printable bytes) | obfuscated/encoded strings |

**Overall blind spots:** other instruction modes (Thumb/BE), computed/table bases, runtime mount-table contents, other boot stages (UPD, boot ROM, Linux), and the strap value itself. The UPD slice was not opened.

---

## 9. Alternatives considered

1. **"The APP dispatches on `[7:5]` but with a different encoding."** Excluded by the address census: the only seven accesses to `[0x10000058]` consume other fields, and bit 7 is never read. A `[7:5]` dispatch is impossible without reading bit 7.
2. **"The APP's `bits[6:5]` getter is the media selector."** Excluded: its sole caller passes the 0/1/2 result to `nandBchEnSet`, which writes the NAND instance's BCH/ECC mode (`"nandBchEnSet"`, `"%s bchEn:%d"`); it is NAND configuration, not backend choice.
3. **"The APP's dead eSD builder proves the APP could mount eSD at runtime."** Not supported: the builder has no branch/pointer/literal reference in the image. It is linked-but-unused code (a computed pointer remains a blind spot, but no table word holds it).
4. **"The APP's flash-command media-type handler is the storage dispatch."** Excluded as the *mount* path: it is a command/ISP handler over a runtime BSS media-type global, not the VFS mount, and it does not read `[0x10000058]`.
5. **"The APP's mount is strap-selected by an earlier stage."** The mount path itself is hard-wired to instance(1); an earlier stage could in principle pre-initialize a backend, but the APP's own volume builders are libnand-only, so the APP's write domain remains libnand at code level. This is the main residual alternative and is named in §8.
6. **"The seven readers are data misdecoded as code."** Excluded: each is an A32 `ldrh` at a 4-aligned site inside a coherent function, preceded by `mov r3,#0x10000000`; six are reached by direct callers, and the three outside the index (sites 1, 2, 4) were decoded end-to-end through their containing bodies. Site 7 has no direct caller but is inside an indexed function with a coherent head and uses the same `mov/#0x58` shape.

---

## 10. Function index (task-scoped; roles tentative unless stated)

Ranges are end-exclusive; bodies only (literal pools excluded). "Callers" are direct `B/BL/BLX(imm)` sites found by a whole-slice scan; the committed index is only 38.5 % coverage, so its counts are lower.

| VA | extent | role (tentative) | site | evidence | callers |
|---|---|---|---|---|---|
| `0x400037E8` | `[0x400037E8,0x40003B4C)` | boot reconfiguration (T-157) | `0x40003AF0` | `bits[1:0]` folded into `0x4000B608` | 1 (`0x40001034`) |
| `0x40042A24` | `[0x40042A24,0x40042A6C)` | early hardware init keyed on `bits[1:0]==2` | `0x40042A3C` | `beq` skips `0x4006BDFC`/`0x4006BC5C`/`0x4006BD54` | 2 (`0x4001CD04`, `0x402F7888`) |
| `0x400466EC` | `[0x400466EC,0x40046714)` | timing/count helper (`bit 3` + caller field) | `0x400466F0` | 7-entry PC table at `0x40046714` | 49 direct |
| `0x4006C0C8` | `[0x4006C0C8,0x4006C194)` | EJTAG/debug-watchpoint init keyed on whole halfword `==2` | `0x4006C0CC` | `"EJTAG mode…"`; CoreSight `0x10230000` writes | 1 (`0x40042B88`) |
| `0x4006FDBC` | `[0x4006FDBC,0x4006FDE8)` | BCH/ECC mode getter from `bits[6:5]` | `0x4006FDC0` | returns 0/1/2; `nandBchEnSet` | 1 (`0x400CDCC0`) |
| `0x40070A9C` | `[0x40070A9C,0x40070AC8)` | clock/mode helper (`bit 3` + `[0x1000009C]&7`) | `0x40070AA0` | 7-entry PC table at `0x40070AC8` | 2 (`0x40048364`, `0x40070B0C`) |
| `0x40073F74` | `[0x40073F74,0x40073FE8)` | eMMC drive/timing helper (`bit 2`) | `0x40073FA4` | chooses `0x40073F20`/`0x40073ED8` | 0 direct |
| `0x400C84BC` | index `[0x400C84BC,0x400C8770)` | `mountDevice` (libnand) | — | cited T-154; BL asserted | 3 indexed |
| `0x400C8D80` | index `[0x400C8D80,0x400C900C)` | `mountVolume` (`FLOOPY-A/B`) | — | cited T-154; BL asserted | 2 indexed |
| `0x400BD5C8` | `[0x400BD5C8,0x400BD608)` | mount device 1 + volumes 0/7 | — | BL words asserted | 1 (`0x400BD6A4`) |
| `0x4008B478` | `[0x4008B478,0x4008B5CC)` | eSD volume builder (dead) | — | `"eSD %s %d MB…"`, `FLOOPY-A/B` | **0** |

---

## 11. Remaining uncertainty and single best next experiment

1. **The numeric strap value** remains the only fact that decides F61's residual. This task shows the APP cannot supply it.
2. **The mount's runtime execution** (does `mountDevice(1)` run and succeed on a given boot) is unchanged and separate.
3. **Computed pointers into the dead eSD builder** and other instruction modes are the only APP-side gaps in this verdict; neither is suggested by any artifact.

**Single best next experiment.** *Target the one remaining fact, not the APP.* Two bounded options, in order:

1. **Offline (zero hardware):** run the same `[0x10000058]&0xE0` reader census over the **hash-pinned zImage/kernel Image** (and any board-config blob already extracted) and look for a board-side consumer or a hard-coded media-type selection. T-158 established the kernel's storage stack is NAND-only but did not run an address census for `0x10000058`; if the board code reads the media field and selects NAND (or carries a compile-time `mediaType`), it converts the board-OS-build inference into an in-image fact. This is a T-158 follow-up with the same method and no new permission beyond reading an already-extracted component.
2. **Hardware (owner-gated, explicitly not authorized here):** a read of `[0x10000058] & 0xE0` on a running X-HF1 (or of the on-media `A:` volume header). This is the definitive closure and the only route that observes the value rather than inferring it.

Neither option is an APP-side experiment; this report's result is that the APP route is exhausted.

---

## 12. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-165-app-strap-dispatch.md` |
| Assertions (44 checks, fail-closed) | `scripts/disassembly/t165_app_strap_dispatch.py` |

```sh
python3 scripts/disassembly/t165_app_strap_dispatch.py      # 44 PASS, 0 FAIL; exit 0
```

Nothing was written under `firmware/`; no file was executed, emulated or extracted; the UPD slice was not opened; no Linear/Notion record was modified; the legacy `fujifilm-firmware-playground` repository was not read; T-164's files were not touched.
