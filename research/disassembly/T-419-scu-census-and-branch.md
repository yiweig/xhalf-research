# T-419 — SCU-window census and CPU0-readable fastboot branch evidence

**Task:** T-419 (Linear `XHF-660`). **Role:** `disassembly-analyst`. **Date:** 2026-12-14.
**Mode:** offline, read-only, Tier 0, facts only. No device/USB/flash/execution; no Linear or
Notion writes; no firmware bytes committed or modified.

**Scope after the T-418 validation redirect (`44da578`, `research/validation/T-418.md` V5/V6):**
- **G1** is a consistency census (the A9-lineage SCU-register model is refuted for this Cortex-A7;
  expected result is zero SCU-shaped MMIO stores).
- **G2** is the load-bearing item: full semantics of the gate word `[0x40E48C2C]`, the blob-A
  ACTLR field `0x40E48D20`, the blob-B ACTLR field `0x5FC041B0`, their CPU0 readability, and the
  exact CPU0-only read set that establishes which restore branch ran.
- **G3** (PERIPHBASE/SCU reachability) is **DROPPED** per the redirect; no SCU register exists to
  reach. No P1/SCU probe recommendation is made here.
- **Added:** what a live `ACTLR.SMP=1` means for Cortex-A7 hardware coherence per DDI0464F.

## 0. Bottom line

| Item | Result | Grade |
|---|---|---|
| **G1** SCU-window (`0x10400000..`, alias `0xF0400000..`) MMIO census across APP, UPD, PA-0, kernel, rootfs | No SCU-window address materialization feeding a store; no chained memory access into the window; only code-backed materializations are two GIC-base reads at `0x10401D18`. All other raw hits are tables or Thumb-2 instruction-byte windows. | **PASS (scoped negative / consistency)** |
| **G2 gate `[0x40E48C2C] = [0x40E48C0C+0x20]`** | Readers at `0x400073B0`, `0x400073E0`, `0x40007710`; `0` skips `bl 0x40007D80`, nonzero calls it. **No held writer found** (literal / MOVW-MOVT / store `+0x20` negative). CPU0-readable. | **CONFIRMED (address, branch semantics, readability); writer UNKNOWN; live value UNKNOWN** |
| **G2 result `[0x40E48C30] = base+0x24`** | Written `1` at `0x400073D0` iff gate nonzero **and** release returned 0; otherwise `0` at `0x400073DC`. Read by G (`0x4000777C`) and bootm-prepare (`0x400032CC`/`D0`). | **CONFIRMED static; live value UNKNOWN** |
| **G2 blob A ACTLR `0x40E48D20`** | `= 0x40E48C60+0xC0`; loaded at `0x40007F60`, written to ACTLR by `0x40007F64 mcr p15,0,r3,c1,c0,1`. Blob A is copied from device staging (`0x400079A0 memcpy` len `0xF4`). CPU0-readable. | **CONFIRMED (address/path/readability); runtime value + producer UNKNOWN** |
| **G2 blob B ACTLR `0x5FC041B0`** | `= 0x5FC04100+0xB0`; loaded at `0x4000835C`, written by `0x40008360 mcr ACTLR`. Restore B is a `mailbox 0x208` path (state-dispatch state 4 or `amp_boot_main` `0x400014FC`), independent of gate `+0x20`. CPU0-readable in live L1 (`0x5FC15406`). | **CONFIRMED (address/path/region/readability); runtime value UNKNOWN** |
| **Exact CPU0-only read set / decision** | 6 addresses: gate, result, state byte, mailbox, blob A ACTLR, blob B ACTLR; logic in §3.6. | **PASS (derived static); live branch UNKNOWN** |
| **Added: `ACTLR.SMP=1` coherence meaning** | DDI0464F §2.5 / §2.5.1 / §4.3.31 Table 4-60 / §7.2: sets SMP/coherent-requests mode; shared cacheable data coherently maintained among participating cores; no SCU enable register. | **PASS (architectural citation); live CPU1 value UNKNOWN** |

---

## 1. Provenance, tools, reproduction

All inputs re-hashed by the script; any mismatch exits non-zero before checks. The APP/UPD slices
are verified through the shared `scripts/analysis/xhalf.py`; PA-0, the zImage/Image, the L1 map
and the rootfs are hash-checked in the script.

| Input | Size (B) | SHA-256 |
|---|---:|---|
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD slice `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| PA-0 composed page `[0,0x10000)` | 65,536 | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| zImage slice `zimage_0x82C3D20-0x84C0D90.bin` | 2,084,976 | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` |
| Decompressed Image (gzip at slice `+0x3193`, VA base `0x90008000`) | 3,486,368 | `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` |
| Unpacked rootfs (594 regular files, 22,584,848 B) | 22,584,848 | manifest `5ab10356a5a844aa4faebb4670ebcb3d061007b6c08e0767659cb34ac4818f46` |
| Live CPU0 L1 map `research/captures/l1-map-complete.json` | 22,657 | `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` (1,030 entries, sum `0x75339074`) |

**Rootfs manifest convention:** SHA-256 over sorted lines
`relpath<TAB>size<TAB>hex_sha256<LF>`. **Script:** `scripts/disassembly/t419_scu_census_and_branch.py`,
SHA-256 `95e1b50947bd328307bc1e30fe6ffdafcf167969be75b53b25d3f81400740766`.
Tools: `.venv/bin/python3` 3.12.12, Capstone 5.0.7 (Thumb-2 context checks), own A32 decoders
for MOV/MOVW/MOVT/LDR-literal/branch/memory-immediate, the shared `xhalf.branch_target`.

```sh
.venv/bin/python3 scripts/disassembly/t419_scu_census_and_branch.py             # 19 unique check IDs, 19 PASS
.venv/bin/python3 scripts/disassembly/t419_scu_census_and_branch.py --self-test # 24/24 mutants bite
```

The baseline run is deterministic (byte-identical output on repeat); the script writes nothing.
REA/Ghidra was not used: every load-bearing decision is a raw word, branch-target arithmetic or
descriptor-bit decode re-checked in the script. Linear was not written (single-writer rule).

---

## 2. G1 — SCU-window MMIO consistency census

### 2.1 Why zero is the expected consistency result

The Cortex-A7 MPCore has **no software-configurable external SCU register block**:
- DDI0464F r0p5 §4.3.56 / Table 4-76 defines `CBAR` as the **GIC** base (`PERIPHBASE[39:15]`), not an
  SCU control pointer.
- DDI0464F §8.2.1 / Table 8-1 marks `PERIPHBASE+0x0000–0x0FFF` **Reserved** in the A7 GIC map.
- DDI0464F §7.2 describes the SCU only as ACE/L2 coherency logic; **no SCU register map is
  published** for the A7.
- DDI0464F §2.5/§2.5.1 SMP bring-up is `ACTLR.SMP=1` + data-cache enable per core; no SCU-enable
  step exists. (The A5/A9 `SCU_CTRL+0x00 bit0` model is DEN0013B §19.10's `Cortex-A5`/`Cortex-A9`
  private-memory map, not the A7's.)

This report does **not** identify a vendor/SoC coherency-control block; it only censuses the
A9-style SCU-window addresses.

### 2.2 Search definition and results

Target windows (end-exclusive): physical `[0x10400000, 0x10400100)` and Linux GIC alias
`[0xF0400000, 0xF0400100)` (the alias δ = `0xE0000000` per T-134). This full first `0x100` bytes is
wider than the A9-style SCU offsets (`+0x00` control etc.), so any hit below `+0x100` is reported.

| Image | Raw aligned words in windows | Code-backed materialization / access | Result |
|---|---|---|---|
| APP (`[0x40000000,0x40E38400)`) | 0 | `0x40000F84 mov r3,#0x10400000` (`E3A03541`), `0x40000F88 orr r3,#0x1000` (`E3833A01`), `0x40000F8C ldrb r1,[r3,#0xd18]` (`E5D31D18`) → **read** of `0x10401D18` (GIC offset, outside window) | No window store; no chained access inside window |
| UPD (`[0x40000000,0x400A2A00)`) | 0 | `0x40000208 mov r3,#0x10400000`, `0x4000020C orr r3,#0x1000`, `0x40000210 ldrb r1,[r3,#0xd18]` → **read** of `0x10401D18` | No window store; no chained access inside window |
| PA-0 `[0,0x10000)` | 0 | 0 materialization candidates | No window store |
| Kernel Image (3,486,368 B) | 9 | 7 are 4-byte windows overlapping **Thumb-2 instruction bytes** (`0x900FD6B4`, `0x901071E8`, `0x90107414`, `0x9010DBF8`, `0x9010F4C4`, `0x90206148`, `0x90328010`); 2 are data-table words in symbol `pc2` (`0x90228A18=0x10400000`, `0x90228E18=0x10400002`, DES table). Symbol-delimited function-stream scan (31,617 kallsyms symbols): 0 immediate hits, 0 PC-literal-load hits. | No window store |
| Rootfs (594 files, 22,584,848 B) | 37 | 2 exec-section hits, both **bcmdhd.ko `.text`** file offsets `0x42E88`/`0x4FB9C` (VA `0x42E50`/`0x4FB64`, values `0xF0400080`/`0xF040003C`), each a 4-byte window spanning Thumb-2 `ldr.w`/`str.w` + `orr.w` bytes, not a literal; 17 non-exec data (`AbilityWiFi` `.rodata` 8, `libcrypto.so.1.0.0` `.rodata` 8, `libabbthost.a` non-exec 1); 18 outside parsed sections (Bluetooth `.hcd`/`fw` blobs and static archives). Exec scan: 751 sections, 11,284,698 B, 0 A32 MOVW/MOVT pairs constructing a target-range or gate address. | No window store |

**G1 verdict: PASS (scoped negative/consistency).** No held image contains an A9-style SCU-window
MMIO programmer. This is the expected consistency result given §2.1, not a surprise.

**Scope/blind spots:** aligned 4-byte raw literal search, A32 immediate-materialization chain scan
(APP/UPD/PA-0), Thumb-2 symbol-stream immediate/literal scan plus context classification
(kernel), and rootfs ELF exec-section scan with A32 MOVW/MOVT pair check; the rootfs mixes
Thumb-2 modules (the two raw exec hits are Thumb instruction windows). It does not rule out a
computed/indirect address, unaligned literal, a different (vendor) coherency block, or a store
outside the two scanned windows. The raw A32 pattern scan also finds data-region bit patterns
(APP 8 besides the real site, UPD 0 besides the real site, PA-0 0) that have no chained memory
access; no candidate chain reaches the window.

---

## 3. G2 — Load-bearing branch evidence (CPU0-readable)

All APP addresses use the repository's PROVISIONAL link base `VA = 0x40000000 + slice offset`.
All ranges below are end-exclusive `[start,end)`.

### 3.1 Gate word `[0x40E48C2C]` and result word `[0x40E48C30]`

- The gate base literal is `0x40007478 = 0x40E48C0C`; `0x40007314 ldr r4,[pc,#0x15c]` loads that
  base; `0x400073B0 ldr r3,[r4,#0x20]` (`E5943020`) reads **`[0x40E48C2C]`**.
- `0x400073B8 cmp r3,#0` (`E3530000`); `0x400073C0 beq 0x400073D8` (`0A000004`, target recomputed
  `0x400073D8`) skips `0x400073C4 bl 0x40007D80` (`EB00026D`, target recomputed `0x40007D80`).
- **Gate = 0:** goes to `0x400073D8 mov r3,#0` / `0x400073DC str r3,[r5,#0x24]` (`E5853024`),
  writing **`[0x40E48C30] = 0`**; release initiator is not called.
- **Gate != 0:** calls release initiator `0x40007D80`; then `0x400073C8 cmp r0,#0` (`E3500000`),
  `0x400073CC moveq r3,#1`, `0x400073D0 streq r3,[r4,#0x24]` (`05843024`), `0x400073D4 beq
  0x40007470` (return success). If `0x40007D80` returns nonzero, it falls through to `0x400073D8`
  and writes **`[0x40E48C30] = 0`**.
- Therefore **`[0x40E48C30] == 1` iff gate is nonzero and `0x40007D80` returned 0**; otherwise 0.
- A second gate read at `0x400073E0 ldr r3,[r5,#0x20]` (`E5953020`) controls fastboot-memory
  allocation/logging; the cmdline builder reads gate at `0x4000770C/0x40007710` and logs the
  fastboot-memory value from `+0x2c` only when nonzero.
- Result consumers: G at `0x40007774`/`0x4000777C ldr r2,[r3,#0x24]` (`E5932024`) and
  bootm-prepare at `0x400032CC ldr r3,[pc,#0x150]` → literal `0x40003424 = 0x40E48C30`, then
  `0x400032D0 ldr r3,[r3]`.

**Release initiator `0x40007D80` semantics (why result=1 is strong):**
- Sole direct caller `0x400073C4`; calls loader `0x400078E8` (sole caller `0x40007D84`).
- Loader failure → return 1 at `0x40007E44`; blob entry zero (`[0x40E48C60+0x10] == 0`) → return −1
  at `0x40007DB0`; both return before posting a mailbox request.
- Otherwise it runs cache maintenance, writes `0x100002F4 = 0x40000000` at `0x40007DC4`, posts
  `0x20B` at `0x40007DEC`/`0x40007DF0`, polls mailbox until `0x30B` (`0x40007E30`/`34`/`38`,
  no timeout), then returns 0 at `0x40007E3C`.
- Restore A (`0x40007E58`, sole direct caller `0x400014E0`) writes `0x30B` at `0x40007EA8`/`0x40007EAC`
  before its CP15 restore block (`0x40007ED4..0x40007F70`) and then branches to the blob entry.
  So **result=1 proves CPU1 reached restore A's ack point** (the `0x30B` write)—and then follows the
  direct path to the CP15 restore/ACTLR write, subject to the routine completing as written.

### 3.2 Gate writer search — no held writer found (scoped negative)

- Exact word `0x40E48C2C` appears **0 times** in APP, UPD, PA-0, kernel Image, and the 594-file
  rootfs.
- No A32 MOVW/MOVT pair constructs `0x40E48C2C` in APP/UPD/PA-0/Image or rootfs executable sections.
- The base literal `0x40E48C0C` has **17 literal slots** and **21 code LDR-literal references**
  (all checked); in the reference windows there is **no** A32 store `[base,#0x20]`.
- The gate lies in BSS beyond the APP file end (`0x40E38400`) and inside the in-image loader clear
  range `[0x40E37C00,0x40E68880)` (T-285; literals `0x40000B1C=0x00E37C00`,
  `0x40000B2C=0x00E68858`). That clear path is host-gated (T285/T267-S1n), so normal-boot
  initialization is **UNKNOWN**.
- **Thus the gate's writer and initial value are UNKNOWN/not found in held bytes.** Possible
  alternatives not excluded: computed/indirect pointer store, device/DMA fill, a stage outside the
  held slices, or an unheld boot path. The live value must be read.

### 3.3 Blob A ACTLR field `0x40E48D20`

- Blob A base **`0x40E48C60`** (literal slots `0x40007D48`, `0x40007E4C`, `0x40007FA8`), struct
  layout per T-054: entry `+0x10` (`0x40E48C70`), CP15 fields `+0xBC..+0xF0`.
- Loader `0x400078E8` reads device staging and copies `0xF4` bytes into `0x40E48C60`
  (`0x40007998 mov r2,#0xF4`, `0x4000799C mov r0,r6`, `0x400079A0 bl 0x40008B8C`).
- **`0x40E48C60 + 0xC0 = 0x40E48D20`**: `0x40007F5C` reloads base from `0x40007FA8`;
  `0x40007F60 ldr r3,[r3,#0xC0]` (`E59330C0`); `0x40007F64 mcr p15,0,r3,c1,c0,1` (`EE013F30`,
  ACTLR). Adjacent `0x40007F6C/70` load `+0xBC` and write SCTLR.
- Restore A checks entry `+0x10` nonzero, writes ack `0x30B`, then restores CP15 and jumps via
  `bx r4` to the blob entry; the sibling restore is not involved.
- No exact literal `0x40E48D20` occurs in any held image (0); the field is runtime-saved from a
  device-loaded blob whose producer is **UNKNOWN** (T-054's indirect device read at
  `sl+0x20000`/`sl+0x40000`, magic `0x1F`). Its live value cannot be fixed statically.

### 3.4 Blob B ACTLR field `0x5FC041B0` and the region it lives in

- Global pair `[0x40D5DC40] = 0xFC`, `[0x40D5DC44] = 0x100` (raw APP words at these addresses).
  Getters `0x40002B38` and `0x40002B68` load `[0x40D5DC40]` and `[0x40D5DC40+4]` (raw:
  `E59F3010`/`E5930000`/`E12FFF1E` and `E59F3010`/`E5930004`/`E12FFF1E`).
- Restore B base: `((0xFC + 0x100) << 20) + 0x40000000 + 0x4100 = 0x5FC04100`; mailbox is the same
  formula with `+0x4000` → **`0x5FC04000`**; blob B is **mailbox + 0x100**. Raw restore-B sequence:
  `0x40008288 lsl r4,r0,#0x14`, `0x4000828C add r4,r4,#0x40000000`, `0x40008290 add r4,r4,#0x4100`,
  `0x40008294 ldr r5,[r4]`.
- Restore B writes ack `0x308` at `0x400082DC`/`0x400082E0`, then restores CP15 fields
  `0x40008300..0x40008368`: **`0x4000835C ldr r3,[r4,#0xB0]` (`E59430B0`)**,
  **`0x40008360 mcr p15,0,r3,c1,c0,1` (`EE013F30`)**; `+0xAC` SCTLR at `0x40008364/68`.
  **`0x5FC04100 + 0xB0 = 0x5FC041B0`**.
- Trigger/selector: restore B's sole direct caller is `0x400014FC` (`amp_boot_main` mailbox
  `0x208` branch). Independently, state dispatch `0x400083B4` switches on state byte
  **`[0x40E48D58]`** (literal `0x400085C4`, table `0x400083D0`, 8 entries; index 4 → `0x4000849C`);
  state 4 writes `0x100002F4 = 0x40000000` at `0x400084A4`, posts mailbox `0x208` at
  `0x400084D4/D8`, polls for `0x308` at `0x40008518/1C`, then writes state byte `1` at
  `0x4000859C/A4`. **Gate `+0x20` is not read on the restore B path.**
- No exact literal `0x5FC041B0` occurs in held images (0); blob B (`0x5FC04100`) has no held writer
  (T-054; mailbox+0x100, outside APP slice). Producer and value are **UNKNOWN**.
- **Region:** `0x5FC041B0` is in the identity-mapped **shared AMP mailbox / DRAM-top** block at
  `0x5FC04000` (T-018/T-054; base derived from DRAM-size globals), inside the live `0x5FC` 1 MiB
  section `0x5FC00000..0x5FCFFFFF`. It is within the `0x400..0x77F` 896 MiB iCatos/ThreadX
  identity partition (T-285), not the Linux 124 MiB read-only window `0x780..0x7FB` and not the
  4 MiB sharemem window.

### 3.5 CPU0 live-L1 readability

Using the committed F99 live CPU0 L1 map (SHA above; 1,030 entries, checksum `0x75339074`):

| Addresses | L1 index | Descriptor | Decode |
|---|---|---|---|
| `0x40E48C2C` (gate), `0x40E48C30` (result), `0x40E48D20` (blob A ACTLR), `0x40E48D58` (state byte) | `0x40E` | `0x40E15406` | section, base `0x40E00000` identity, AP=`001` (PL1 RW / PL0 RW), XN=0, domain 0, TEX=101 C=0 B=1 S=1 |
| `0x5FC04000` (mailbox), `0x5FC041B0` (blob B ACTLR) | `0x5FC` | `0x5FC15406` | section, base `0x5FC00000` identity, AP=`001` (PL1 RW / PL0 RW), XN=0, domain 0, same attrs |

Both sections are present, identity, PL1 read/write; **no remap is required** for a CPU0 ThreadX
PL1 session to read any of the six addresses. Memory type under `TRE=0` (`TEX=101`) is
indeterminate at descriptor level (T-218/T-285), but that does not block a PL1 read. Caveats:
the map is the CPU0 ThreadX capture from F99; the live session must be in that same map/context
(or re-confirm the two descriptors); the F99 map is not re-measured here.

### 3.6 Exact CPU0-only read set and corrected branch decision

**Read set (all in the live CPU0 ThreadX map; `0x40E`/`0x5FC` sections above):**

| Address | Size | Field |
|---|---:|---|
| `0x40E48C2C` | 4 B | gate `[base+0x20]` |
| `0x40E48C30` | 4 B | result `[base+0x24]` (restore-A completion flag) |
| `0x40E48D20` | 4 B | blob A ACTLR field `[0x40E48C60+0xC0]` |
| `0x40E48D58` | 1 B | boot-state byte (state dispatch) |
| `0x5FC04000` | 4 B | shared AMP mailbox word |
| `0x5FC041B0` | 4 B | blob B ACTLR field `[0x5FC04100+0xB0]` |

(Optional corroboration, not required: blob A entry `0x40E48C70 = [0x40E48C60+0x10]`, blob B entry
`0x5FC04100`.)

**Decision logic (CPU0-only; record raw words):**

1. **`[0x40E48C30] == 1` → restore A completed its ack path.** This implies gate `[0x40E48C2C] != 0`
   and `0x40007D80` returned 0 after the no-timeout poll saw `0x30B`. CPU1's restored ACTLR is the
   live value at **`[0x40E48D20]`** (read in the same session). A's ack is written at
   `0x40007EAC` before the direct CP15 restore; the inference assumes the restore sequence
   completes as written.
2. **`[0x40E48C2C] == 0` and `[0x40E48C30] == 0` → restore A was skipped by the gate.** If the
   mailbox is not `0x308` (and there is no B evidence), the normal path ran; CPU1's normal
   activation helper writes `ACTLR=0x6040` (`SMP=1`) at `0x40001440` (T-418 validation V2). This
   is a static normal-path fact, not a CPU0-read CPU1 ACTLR.
3. **`[0x40E48C2C] != 0` and `[0x40E48C30] == 0` → release A failed before posting the mailbox
   request** (loader failure return 1, or zero blob entry return −1; once it posts `0x20B` the poll
   has no timeout and can only return 0 after `0x30B`). No restore A proof; check B markers.
4. **`[0x5FC04000] == 0x308` → restore B ack reached.** Restore B writes `0x308` at `0x400082E0`
   before its CP15 restore; CPU1's ACTLR is the live value at **`[0x5FC041B0]`**. (State byte
   `[0x40E48D58] == 1` is written by the state-4 handler only after it observes `0x308`, but state
   byte 1 is shared boot-state storage and is **not unique evidence of restore B by itself**;
   mailbox `0x308` is the direct marker.)
5. **Both A and B markers, stale values, or mailbox `≠0x308`: record all six raw words and treat
   the final CPU1 ACTLR as ambiguous** rather than assuming a branch order. Gate/result/BSS and
   mailbox values persist in DRAM, the mailbox is a reused protocol word (normal boot
   `0x200`/`0x201`/`0x202`/`0x302`/`0x204`/`0x304`/`0x20A`/`0x30A` etc.), and no held code clears
   the gate/result fields; the producer of gate/blob values is outside the held slices. A later
   mailbox write can overwrite `0x308`/`0x30B`.
6. **If restoration ran, its value is the live blob field, not automatically `0x6040`:** read
   `[0x40E48D20]` (A) or `[0x5FC041B0]` (B) and inspect bit 6 (`SMP`) before any coherence claim.

**Corrected go/no-go:** the go evidence is the six-address CPU0 read above, interpreted by this
table (primary: result flag + gate for A; mailbox + blob B for B; blob fields for the ACTLR
value). There is no SCU-register leg and no P1/SCU probe; G3 is dropped.

---

## 4. Added — what live `ACTLR.SMP=1` implies for Cortex-A7 coherence

Sources: ARM DDI0464F r0p5 (Cortex-A7 MPCore TRM), §2.5 "Multiprocessing", §2.5.1 "Multiprocessor
bring-up", §4.3.31 / Table 4-60 (ACTLR), §7.2 (SCU), §8.2.1 / Table 8-1 (GIC map), §4.3.56 /
Table 4-76 (CBAR).

- `0x6040` decodes as **bit 6 (`SMP`) = 1**, bits [14:13] (`L1PCTL`) = `0b11`, all other bits 0
  (verified by the script; this is the value the normal activation helper and reset path write:
  APP `0x4000143C` `movw r3,#0x6040` / `0x40001440 mcr ACTLR`; PA-0/UPD likewise per T-418).
- DDI0464F §2.5: setting `ACTLR.SMP` switches a core from AMP to SMP mode, "where shared cacheable
  data is coherently maintained across all participating cores", and AMP brings individual
  processors in and out of the coherency domain. §2.5.1 lists the SMP bring-up sequence per core:
  set `ACTLR.SMP=1`, then enable the data cache (no SCU-enable register).
- DDI0464F Table 4-60 §4.3.31: bit [6] `SMP` "Enables coherent requests to the processor"; 0
  disables coherent requests (when disabled, loads to cacheable memory are not cached by the
  processor, and certain Load-Exclusive forms precise-abort; the bit must be set before caches/MMU
  and only cleared during power-down). §7.2 describes the SCU as ACE/L2 coherency logic with no
  software register map; §8.2.1 reserves `PERIPHBASE+0x0000–0x0FFF`; CBAR is the GIC base.
- **Implication if CPU1's live ACTLR.SMP=1:** CPU1 is in the SMP coherency domain with coherent
  requests enabled; together with CPU0's `ACTLR.SMP=1` and a cacheable, shareable mapping for the
  target memory (and caches enabled), shared cacheable data is coherently maintained across the
  participating cores by hardware—there is no separate SCU enable bit to read. Conversely if the
  live restored blob field has bit 6 = 0, coherent requests are disabled (Table 4-60), so the
  PoC-clean/coherency claim is not supported. The mapping-attribute half (shareable/cacheable,
  e.g. the T-226/T-227 window) remains required; `ACTLR.SMP=1` alone does not make non-shareable,
  non-cacheable or Device memory coherent.

This is the architectural rule; the live CPU1 ACTLR value is still obtained by the §3.6 read set.

---

## 5. Reproduction and self-test

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
.venv/bin/python3 scripts/disassembly/t419_scu_census_and_branch.py             # 19 check IDs, 19/19 PASS, exit 0
.venv/bin/python3 scripts/disassembly/t419_scu_census_and_branch.py --self-test # 19/19 + 24/24 mutants, exit 0
```

- **Unique check IDs:** 19 (`G1-01`..`G1-08`, `G2-01`..`G2-11`), all PASS; assertions are grouped
  under these IDs (e.g. `G2-05` carries gate literal / reference / writer negatives, `G2-09` the
  map fingerprint + descriptor decode + address containment).
- **Mutants:** 24, each byte/word-level address/base/operand or descriptor mutation in memory,
  every one bites its named check. They include: gate base literal `0x40E48C0C→0x40E48C10`; gate
  load `+0x20→+0x24`; release BL target changed; result literal `0x40E48C30→0x40E48C34`; result
  store/read offset `+0x24→+0x20`; restore-A caller target; injected gate literal; load→store
  `+0x20`; blob-A base/offset/mcr; DRAM-size global `0xFC→0xFD`; blob-B offset/ack; state-byte
  literal; state table entry 4; state-4 mailbox literal; L1 `0x5FC` AP clear; L1 `0x40E` base
  change; L1 fingerprint change; plus G1 materialization/raw-word mutants.
- The script never writes files; it reads only the pinned inputs and the L1 map.

---

## 6. Alternative interpretations / blind spots

- **Gate writer:** "no held writer" is scoped to exact literal words, A32 MOVW/MOVT pairs,
  A32 `str [base,#0x20]` across all LDR-literal base reference windows, and byte-searches across
  the held images. It does **not** rule out computed/indirect stores, DMA/device writes, a stage
  outside the held APP/UPD/PA-0/kernel/rootfs, or an unheld boot-ROM page beyond PA-0. The BSS
  clear path is host-gated; live gate initialization is UNKNOWN.
- **Result=1 proof boundary:** result=1 proves the release poll observed `0x30B`, which restore A
  wrote at `0x40007EAC` before its CP15 restore. It does not literally observe completion of the
  later ACTLR write; the static direct sequence supports the ACTLR inference if the restore
  routine completes.
- **Mailbox/state reuse:** mailbox `0x5FC04000` is used by normal boot and multiple handlers;
  `0x308` can be overwritten by later traffic. State byte `1` is not unique to restore B. Both
  A and B can write `0x100002F4` and the same mailbox; if both markers appear, final ACTLR/branch
  order is not established statically.
- **L1 readability:** depends on the live CPU0 ThreadX map matching the committed F99 capture and
  the session being PL1; a different context/map (e.g., Linux) has a different translation view
  (`0x5FC` is not the Linux 124 MiB RO window; Linux `0xF1000000` is a different alias per
  T-134). Memory Type (Normal vs Device) under `TRE=0` is indeterminate from the descriptor.
- **No live values:** gate, result, blob A/B fields, mailbox, state byte and CPU1 ACTLR were not
  read from hardware in this task; they remain runtime facts. No claim is made that a session has
  run or that the values are currently in any particular state.

---

## 7. Handoff / single best input for T-420

- **Result grades:** G1 **PASS (scoped negative/consistency)**; G2 static facts **CONFIRMED**
  (`0x40E48C2C` gate, `0x40E48C30` result, `0x40E48D20` blob A ACTLR, `0x5FC041B0` blob B ACTLR,
  restore A/B paths, CPU0 L1 readability), with **gate writer / blob values / live branch UNKNOWN**;
  added ACTLR.SMP coherence citation **PASS**; G3 **dropped**. No canonical Linear changes made.
- **Single best input for T-420's corrected design:** a CPU0-only read of the **six-address set**
  `0x40E48C2C` (4 B), `0x40E48C30` (4 B), `0x40E48D20` (4 B), `0x40E48D58` (1 B), `0x5FC04000`
  (4 B), `0x5FC041B0` (4 B), interpreted by §3.6 (read gate+result to classify A vs skipped/failed;
  read mailbox+state to detect B; read the relevant blob ACTLR field for the restored value; use
  the same session's live map/context). No SCU probe or G3 remap is needed.
- **Next smallest experiment:** design T-420's approved read-only CPU0 session around that six-word
  read set (plus optional blob entry checks). If result=1, classify A and inspect
  `[0x40E48D20]` bit 6; else if mailbox `0x308`, classify B and inspect `[0x5FC041B0]` bit 6;
  else if gate=result=0 and no B marker, label the normal path statically; otherwise mark
  ambiguous. Then apply §4's DDI0464F SMP/coverage rule together with CPU0's own ACTLR and the
  target memory's shareable/cacheable attributes.

*Offline, read-only. Report defects; do not fix them in others' files. The lead owns canonical
grades and Linear integration.*
