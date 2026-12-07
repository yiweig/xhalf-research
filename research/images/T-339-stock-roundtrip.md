# T-339 — stock round-trip proof and container destination map (2.00 `FPUPDATE.DAT`)

> **Dated lead note 2026-12-07 (owner direction §C.2; history below unchanged):** this
> report belongs to **T-339 (XHF-571)** — the modification-phase stock round-trip.
> An earlier, unrelated task shares the number: **T-339 (XHF-569)**, the dual-image-thread
> validation, report `research/validation/T-339.md`. The collision is a lead dedupe error
> (a paginated Linear search treated as exhaustive); neither task, report or file is
> renumbered. **Convention: cite the issue ID alongside every T-339 reference in new
> prose.**


**Task:** T-339 (Linear `XHF-571`) · **Owner:** image-builder · **Date:** 2026-12-06
**Scope:** one focused pass. Read-only on `firmware/original/`. **No modified image was
built.** The only built artifact is the byte-identical stock rebuild in the git-ignored
`build/images/` tree. No live work, no device, no flashing, no card writes.

**Question:** can the stock 2.00 `FPUPDATE.DAT` be reproduced byte-for-byte from its
parsed parts, and where does each container region land on the camera?

**Path deviation (permission, not preference).** The issue suggested
`research/update-pipeline/T-339-stock-roundtrip.md` and
`scripts/update-pipeline/t339_roundtrip.py`. The deployed `image-builder` permission set
allows edits only under `research/images/*`, `scripts/images/*` and `build/images/*`; the
`update-pipeline/` paths are denied by the tool, not by choice. This report and the
script therefore live at the role-permitted paths (below). The rebuilt image also uses a
proof-artifact name, not `…FPUPDATE.DAT`, per the role's naming rule.

---

## 0. Verdict summary

| # | Deliverable | Verdict | Where |
|---|---|---|---|
| 1 | Byte-identical round-trip proof (11 parts, every byte once, reassembled) | **PASS** — rebuilt SHA-256 `3c1c6629…5d68` == stock; streaming byte compare equal | §2 |
| 2 | Container destination map, every row graded with its basis | **PASS** — 11 rows, no row ungraded (CONFIRMED control/source rows; destination rows whose physical target is driver-internal stay UNKNOWN by task scope) | §3 |
| 3 | Protected-region list with reasons and citations | **PASS** | §4 |
| 4 | Does the update install the resource volume (`A:\RO_RES`)? | **PASS** — yes, as a whole-volume image; HDR3 is a backup/verify list, not the carrier | §5 |

**Artifacts**

| Artifact | Path | Size | SHA-256 |
|---|---|---|---|
| Script (committed) | `scripts/images/t339_roundtrip.py` | 23,726 B | `b63c85329f7f9b9839ab280bfbe29d460e1477626fbe76d9b3ecd05c28d64826` |
| Parts inventory (committed) | `research/images/t339-parts-inventory.json` | 4,878 B | `9aab0148c71402b9616d0c57ddee5f592452cf9e7f0f3fd8a8264f85902c6f09` |
| Rebuilt image (**git-ignored, not committed**) | `build/images/T-339-stock-roundtrip-rebuild.dat` | 165,795,434 B | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

---

## 1. Inputs and provenance (verified in-run)

| Input | Size | SHA-256 | Check |
|---|---|---|---|
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | size + `SHA256SUMS` line + recomputed digest, all equal |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (UPD) | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | recomputed, equals checkpoint 3 §6.3 pin |
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (APP) | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed, equals checkpoint 3 §6.3 pin |

The two extracted-slice checks are optional in the script (they are absent-safe) but both
fired in this run. The script aborts with exit 2 before parsing if the stock size, the
`SHA256SUMS` line or the recomputed digest drifts from the pin.

Tools: CPython 3.14.6, stdlib only; `scripts/disassembly/t119_flow.py` + capstone 5.0.7
(repo venv) for read-only disassembly of the UPD slice. Prior evidence quoted, not
re-derived: T-119 (§3, §5 stage table), T-122 (validation), T-121 (checksum), T-001
(container map), T-007 (FAT parse), T-013 (zImage/SquashFS geometry), checkpoint 3
§3.4/§3.5. VA convention: `VA = 0x40000000 + slice_offset` (PROVISIONAL mapping inherited
from T-033/T-034; no claim here depends on a physical address).

---

## 2. Deliverable 1 — the byte-identical round-trip

### 2.1 The decomposition (11 parts, end-exclusive ranges)

Every byte of the 165,795,434-byte file belongs to exactly one part; the part list is
derived from the container bytes (header offsets, HDR1/HDR2/HDR3 structure, `firstburn`
geometry) and then compared with pinned values. `HDR3 + 0x20 + 21×0x70 == DRAMPAR3V`
and `extent + 0x500 == size` are the two structural identities that close the tiling.

| Part | Range `[start,end)` | Size (B) | SHA-256 | Role |
|---|---|---:|---|---|
| P0 `container_header` | `[0x000000,0x000200)` | 512 | `9e3118a4754c020b5ae09d9d818ecd4d0bb34e08e679fbb572a02f563d75c6f3` | 512-byte `SUNP BURN FILE` header (control) |
| P1 `updater_code` | `[0x000200,0x000A2C00)` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | UPD updater code (frozen 4/4 versions) |
| P2 `hdr1` | `[0x000A2C00,0x000A3C00)` | 4,096 | `561cf7699f396b2f369cd50e9f58e823f645412e3ab9f8740f4e875aefcc130b` | HDR1 4 KiB slot: geometry + stage-control fields |
| P3 `hdr2` | `[0x000A3C00,0x000A3D20)` | 288 | `69edc5231a0305051c75fe796caafb47f1213fc93ade35b69b0b869cca0444ac` | HDR2 preamble: 2 XOR-0x7A volume records |
| P4 `volume_A` | `[0x000A3D20,0x078A3D20)` | 125,829,120 | `2d693dbf7bf96aed2f5455bf3af39381f59071691d879ab364518051f5fcb05f` | FAT16 volume A (`RO_RES` resource volume) |
| P5 `volume_B` | `[0x078A3D20,0x082A3D20)` | 10,485,760 | `b8827f21b399642484767a357ba0dfb67403bc6b5eb4ed40aceb73ada65eba89` | FAT16 volume B (`USER_RES` user volume) |
| P6 `linux_raw_image` | `[0x082A3D20,0x08FE3D20)` | 13,893,632 | `9207675155ecad52f9167105bdb2cdd9f630e37edee4afdf1a85a34d456f4783` | `firstburn` geometry + zImage + SquashFS |
| P7 `app_image` | `[0x08FE3D20,0x09E1C120)` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | APP image (Firmware1 source) |
| P8 `hdr3` | `[0x09E1C120,0x09E1CA70)` | 2,384 | `7cd46e1ea118be690550c095a5f74b2aeb80fa1b1d2465e953fe279ae0442ff3` | HDR3: 21 resource paths (backup/verify list) |
| P9 `drampar3v` | `[0x09E1CA70,0x09E1D16A)` | 1,786 | `97cc52ee2732967b8d8e4a0ac38ae44e4589120cf716ac39446f73e8e1f8858a` | DRAMPAR3V parameter block |
| P10 `trailer` | `[0x09E1D16A,0x09E1D66A)` | 1,280 | `5dba09a03aa61629638f6a861da21910d83674777a86dd222c29af6ebb9d69c3` | 0x500 trailer (outside the checksum) |

Cross-version anchors that fired: P1 equals the UPD slice hash and P7 the APP slice hash
(both pinned at checkpoint 3 §6.3); P8 and P10 hashes match the container-map §5.5 /
§6 values for 1.30/2.00 (`7cd46e1e…`, `5dba09a0…`). Internal cross-checks, all of which
could have failed: HDR1 `+0x74/+0x78` volume sizes equal the decoded HDR2 record sizes and
the two BPB-derived lengths (245,760×512 and 20,480×512); the `firstburn` values equal the
zImage `end−start` and the SquashFS `bytes_used`, and the SquashFS start equals
`zImage + value3`; the zImage magic `0x016F2818` is at `+0x24` and its `end` field equals
the range length.

### 2.2 Tiling and reassembly proof (actual run)

The script asserts `start == previous end` for all 11 parts and `last end == file size`,
then reads each part into its own bytes, writes them in order to the output file, and
hashes the result. Actual output (abridged):

```
PASS input provenance: firmware/original/2.00/FPUPDATE.DAT size=165795434 sha256=3c1c6629…5d68
  P0_container_header  [0x00000000,0x00000200)          512 B  9e3118a4…
  P1_updater_code      [0x00000200,0x000a2c00)      666,112 B  4bdcdb06…
  …
  P10_trailer          [0x09e1d16a,0x09e1d66a)        1,280 B  5dba09a0…
PASS rebuilt image build/images/T-339-stock-roundtrip-rebuild.dat sha256=3c1c6629…5d68
PASS parts inventory written to research/images/t339-parts-inventory.json
```

* Size: 165,795,434 B = stock size.
* SHA-256(reassembled) = `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`
  = SHA-256(stock), computed both from the written stream and re-read from the file.
* Streaming byte compare of the rebuilt file against the stock file: **no first
  difference**.
* Exit 0.

### 2.3 Fail-closed / mutant gates (`--self-test`, actual run)

| Gate | Expected | Observed |
|---|---|---|
| Pinned stock SHA mutated | exit 2 before parsing | `StopInput` — rejected |
| `extent` +4 in the header | layout rule fails | `CheckFail: extent 0x9e1d16e + 0x500 != size` |
| HDR1 magic bit flip | HDR1 magic fails | `CheckFail: HDR1 magic` |
| HDR2 record-0 size +0x1000 (encoded word) | record size ≠ HDR1/BPB size | `CheckFail: HDR2 rec0 size 0x7801000 != 0x7800000` |
| One data byte `0x100000` `0x02→0xFD` | additive sum `0xFB` exactly | `sum 0x000000fb` |
| One bit in the `0x1FC` correction word | additive sum `0x1` exactly | `sum 0x00000001` |
| Part tiling shifted by 4 bytes | gap/overlap detected | `CheckFail: gap/overlap at P4_volume_A` |

All seven gates bit; exit 0. The mutations are in-memory only; no modified image exists.

---

## 3. Deliverable 2 — the container destination map

### 3.1 The engine write order (quoted; not re-derived)

T-119 §5, validated by T-122 §3, gives the forward-only order:
**backup files → header checksum1 repair (op 3, conditional) → prepare/geometry (op 0) →
Firmware1 → Firmware2 (guarded) → resource files / disk image → rawC → DRAM parameters
(op 7) → backup reconciliation → optional auto power-off.** A later failure leaves
earlier writes in place; the three-attempt retry rewrites, never rolls back (T-119 §5,
`0x18690/0x186B4`, `0x1A0CC/0x1A0D4`; checkpoint 3 §3.4).

**What the 2.00 container actually exercises** (this task's addition, from the stage
guards):
* Firmware1 **runs**: guard `[parser+0x1C] = 0x08FE3D20 ≠ 0` (`0x40018AE0`–`0x40018AF4`).
* Firmware2 **is skipped**: guard `[parser+0x234] = HDR1[0xA0] = 0 ≠ 1`
  (`0x40018B38`–`0x40018B44`), log `"keep original Firmware2"` (`0x40018B7C`). The
  engine's code order still reads FW1 before FW2; 2.00 simply has no FW2 section.
* The "res files" loop runs over **2** HDR2 records (`0x4001973C`–`0x4001974C`, count
  `[parser+0x25C] = HDR2[0x10] = 2`).

### 3.2 The parser field map — the new HDR-record-to-stage linkage

`r4` at every engine site is the **parser object**, not the raw container header. The
parser (`0x40016758`–`0x40016BE8`) copies the first 0x200 bytes verbatim to object
offset 0 (`0x400167B0`–`0x400167BC`), then **synthesises** fields at +0x210…+0x280 from
HDR1/HDR2/HDR3. T-119's `[container+0x22C/+0x234/+0x244/+0x25C/+0x264]` readings are
these synthesised fields.
Grade: **CONFIRMED** (byte-level disassembly; all ranges end-exclusive slice offsets).

| Parser field | Source | Value in 2.00 | Used by |
|---|---|---|---|
| `+0x000…+0x200` | container header `[0,0x200)` | — | checksum length `+0x10`; FW1/rawC/DRAM offsets `+0x1C/+0x20/+0x28`; HDR3 `+0x24` |
| `+0x210,+0x214,…,+0x234` | `HDR1[0x10,0x20,…,0xA0]` (stride 0x10, 10 words; `0x40016864`–`0x40016890`) | `+0x214=5` (storage mode), `+0x21C=0xFFFFFFFF`, `+0x22C=1` (read-back on), `+0x230=0`, `+0x234=0` (FW2 flag) | storage gate, read-back gates, FW2 guard |
| `+0x238/+0x23C/+0x240` | `HDR1[0x74..0x80)` (`0x40016844`–`0x40016850`) | volume-A size, volume-B size, `0x04000000` | geometry/size-fit |
| `+0x244/+0x248` | `HDR1[0xA4..0xAC)` (`0x40016854`–`0x40016860`) | **0 / 0** (declared FW1/FW2 lengths) | worker length (0 → fallback formula) |
| `+0x24C…+0x25C` | `HDR2[0x00..0x14)` (`0x40016894`–`0x400168D8`) | HDR2 magic copy; `+0x25C = 2` (record count) | res/disk loop bound |
| `+0x260` | decoded HDR2 record array, `count×0x80` (`0x400168DC`–`0x40016934`; XOR-0x7A at `0x4001695C`) | 2 records, 0x80 stride | res/disk loop (`0x40018B90`) |
| `+0x264` | decoded HDR3 record array, `count×0x80` (`0x40016A5C`–`0x40016BC0`; stride expansion `0x70→0x80`, `"%04x.BIN"` name) | 21 records | backup stage (`0x400186E0`) and reconciliation (`0x40019E20`) only |
| `+0x268…+0x280` | 0x18-byte descriptor copy (`0x400167A4`); `+0x278` file-buffer pointer, `+0x27C` file length | — | checksum/read fallbacks |

### 3.3 Region → destination

Destination rows that depend on the runtime driver (`[fd+0x60]`, `0x400433BC`,
`0x40040798`, the rawC handler table `0x400A3A6C`) are **UNKNOWN** for the physical
medium/address, exactly as scoped by the task. "Source range" means the container bytes
the stage reads; "destination" means the engine's write target as named by its own code
and log strings.

| Region | Destination | Stage / site | Grade | Basis |
|---|---|---|---|---|
| **P0** header | **none** — control block copied verbatim into the parser object | parser `0x400167B0`; checksum length `0x40018330` | **CONFIRMED** (control) | header copy, field reads; no write site references it as data |
| **P1** UPD | **none** — it *is* the running updater; no held stage sources it | — | **CONFIRMED** (bounded negative) | all stage source loads resolve to header fields outside `[0x200,0xA2C00)`; no parser field points there |
| **P2** HDR1 | **none** — control (mode 5, read-back 1, FW2 flag 0, declared lengths 0, volume sizes) | parser `0x40016844`–`0x40016890` | **CONFIRMED** (control) | field map §3.2; guards `0x40018B38`, `0x40017920`, `0x40018464` |
| **P3** HDR2 | **none** — control: two volume records `{tag, …, src offset +0x70, size +0x74}` | parser `0x40016894`–`0x4001696C` | **CONFIRMED** (control) | XOR-0x7A decode at `0x4001695C`; record start/size equal the two BPB volumes |
| **P4** volume A | **A: volume write** — whole 125,829,120-byte image | res/disk loop rec 0: `0x40018BA4`, drive select `0x40017BD4` (`0x40018C14`), raw arm `0x40018DB8` / fs arm `0x40018F88`–`0x40019290` | **CONFIRMED source + drive-letter destination; physical medium/address UNKNOWN** | record 0 `[0xA3D20,0x78A3D20)`; BPB length 245,760×512; logs `"write %c completed."` `0x40018F24`, `"verify disk image %c OK."` `0x40018F50`; driver internals not audited |
| **P5** volume B | **B: volume write** — whole 10,485,760-byte image | res/disk loop rec 1 (same sites) | **CONFIRMED source + destination; medium UNKNOWN** | record 1 `[0x78A3D20,0x82A3D20)`; BPB length 20,480×512 |
| **P6** Linux raw image | **rawC / raw Linux partition** — whole 13,893,632-byte image | rawC stage `0x4001976C`–`0x40019900`; length `0x400197A4`–`0x400197DC`; handler via `0x400A3A6C` | **source CONFIRMED; destination PROVISIONAL; medium UNKNOWN** | length = header `0x1C − 0x20` = 0xD40000 (FW1 offset is the next structure); the handler validates the existing `"RawCBoot"` 0x1000 block, then the stage writes the region chunk-wise with read-back (`0x19900`–`0x19A50`); T-119 §5.2 marks the handler direction PROVISIONAL |
| **P7** APP image | **Firmware1 slot** — op 2 prepare, op 6 chunk write, op 5 read-back (gated), op 3 metadata | guard `0x40018AE0`; worker `0x400176CC`; length fallback `0x40017618`–`0x40017650` | **source + slot name CONFIRMED; physical write UNKNOWN** | length = `HDR3 offset − FW1 offset` = 0xE38400; logs `"update Firmware1."` `0x40018AF8`, `"verify fw failed"` `0x400179F4`; op semantics PROVISIONAL (T-119 §5.1) |
| **P8** HDR3 | **none as payload** — decoded to a RAM array; drives the backup of the *current* files to `?:/IBACKUP` and the reconciliation check | `0x40016B24` (array pointer `[r4+0x264]`); backup `0x400186E0`; reconcile `0x40019E20` | **CONFIRMED** (control/list) | `[r4+0x264]` is read at exactly those two sites (`0x186E0`, `0x19E20`); records carry names only — every field after the NUL path is zero except the known two-byte `"IN"` artefact in record 3 (T-001 §5.5) |
| **P9** DRAMPAR3V | **DRAM parameters** — op 7 after a `"DRAMPAR3"` magic check | `0x40019B8C`–`0x40019CF4` | **source CONFIRMED; destination op 7; persistence UNKNOWN** | length = extent − header `0x28` = 0x6FA; T-119 §5.3 / T-122 §3 uphold persistence UNKNOWN |
| **P10** trailer | **none found** — no offset field or parser read reaches it; outside the checksum domain | — | **UNKNOWN → protected** | bounded negative over the parser field reads and all stage source loads; blind spots named in §7 |

### 3.4 Linkage notes that matter for modification planning

* **The APP length is structural, not declared.** `HDR1[0xA4] = 0`, so the worker's length
  is `next_structure − FW1_offset`, where "next structure" is HDR3 if non-zero, else
  DRAMPAR3V, else the FW2 offset, else the extent (`0x40017618`–`0x40017650`). For 2.00
  that is `0x09E1C120 − 0x08FE3D20 = 0xE38400`. A modified APP must therefore keep its
  *size* equal to `HDR3_offset − APP_offset`, or the container header must be changed to
  move HDR3 — which is a protected control change.
* **The rawC length is the same trick**: `0x08FE3D20 − 0x082A3D20 = 0xD40000`. The
  `firstburn` block is the head of that region (43 text bytes + zeros to `+0x20000`), then
  zImage (4 MiB slot), then SquashFS, then a 70,912-byte zero gap.
* **HDR3 is a list, not a payload manifest.** 21 names, 0x70 stride, no offset/length
  fields; the parser expands them to a 0x80-stride RAM array with a `"%04x.BIN"` tail and
  hands the array only to the backup/reconciliation stages.
* **The res/disk loop is one loop with two arms.** For each HDR2 record it resolves a
  drive letter (`0x40017BD4` returns `'A'`/`'B'`), then takes either the filesystem arm
  (`0x40018F88`, write via `0x40040798`, `"verify res file %s failed"` `0x4001965C`) or
  the raw-sector arm (`0x40018DB8`, write via `0x400433BC`, `"verify disk image %c OK."`).
  Both arms read the source bytes from the record's `[+0x70,+0x74)` container range.
  T-119's stages 6 and 7 are these two arms, not two payloads.
* **The HDR2 decode is real text.** XOR-0x7A of the two records gives the tags
  `060916:build<sign>a?` and `060916:build<sign>b?` (the trailing `0x3F` is the same
  "unset" byte T-119 notes at `0x16E88`), followed by zeros and the `+0x70/+0x74`
  offset/size pair. This is a build-stamp plus volume-geometry record, not ciphertext.

---

## 4. Deliverable 3 — protected-region list

The builder must refuse to emit any image that differs from stock in these regions.
Ranges are end-exclusive container offsets.

| Region | Why protected | Basis |
|---|---|---|
| **P0 `[0x000,0x200)` container header** | Copied verbatim into the parser object; its fields select every stage's source and the checksum domain. A wrong `0x14/0x18/0x1C/0x20/0x24/0x28` sends a stage to the wrong bytes; a wrong `0x10` changes both the checksum domain and the DRAM length; `0x1FC` is the checksum itself. | parser `0x400167B0`–`0x400167BC`; checksum `0x40018330`; DRAM length `0x40019BB0`–`0x40019BBC` |
| **P1 `[0x200,0xA2C00)` first stage (UPD)** | It is the updater that performs the update — the code whose guards, op order and read-back semantics T-119/T-122 validated. It is byte-identical in 1.01/1.20/1.30/2.00. Changing it replaces the running updater before any other write, with no rollback, and invalidates the entire validation basis. No held stage writes it, so a builder gains nothing and risks everything. | container-map §7.3 (4/4 identical); T-119/T-122; AGENTS.md ("Never change the first-stage (UPD) bytes") |
| **P2 `[0xA2C00,0xA3C00)` HDR1** | Stage-control block: storage mode (5 = `Nand`), read-back enable (`0x80 = 1`), auto-power-off, FW2 flag (`0xA0 = 0`), declared FW1/FW2 lengths (`0xA4/0xA8 = 0`), and the volume sizes. Clearing `0x80` disables every read-back check; setting `0xA0` arms a FW2 write with no FW2 payload; changing the sizes breaks the geometry gate. | parser `0x40016844`–`0x40016890`; guards `0x40018B38`, `0x40017920`, `0x40018464`; T-119 §5 |
| **P3 `[0xA3C00,0xA3D20)` HDR2** | The two decoded records supply the *source offset and length* of the whole-volume writes. A changed record can point a 100+ MiB write at arbitrary container bytes or length — the most direct write-safety hazard in the container. | parser `0x40016894`–`0x4001696C`; loop `0x40018B90`/`0x4001973C`; body `0x40018BBC` |
| **P8 `[0x9E1C120,0x9E1CA70)` HDR3** | The backup/reconciliation list. Changing it silently changes which device files are backed up before the write and which are checked afterwards. It carries no payload, so no legitimate modification needs to change it. | `[r4+0x264]` reads only at `0x400186E0` and `0x40019E20`; T-001 §5.5 |
| **P10 `[0x9E1D16A,0x9E1D66A)` trailer** | Destination **UNKNOWN** — no held reference to it, and it lies outside the additive-checksum domain (`[0, extent)`), so any change there is invisible to the engine. Per the task rule, UNKNOWN ⇒ protected. | checksum domain T-121 §2; parser/engine source-load audit §3.3 |

Deliberately **not** on the protected list (these are the legitimate modification
targets): P4 volume A, P5 volume B, P6 the Linux raw image, P7 the APP image, P9
DRAMPAR3V — each subject to its own checks (§6) and to the flash-readiness review.

### 4.1 What the updater writes to the first stage or the NAND reserved-block header

* **First stage (UPD): no container region is written to it by any held stage** — bounded
  negative. Every stage source load resolves to a header field: FW1 `[0x1C]`, rawC
  `[0x20,0x1C)`, DRAM `[0x28,extent)`, volumes via the HDR2 records. None lies in
  `[0x200,0xA2C00)`. Blind spot: the driver internals behind `[fd+0x60]` are not audited
  (task budget), so a driver-side self-write cannot be excluded; it would not be sourced
  from the container, and P1 is protected regardless.
* **NAND reserved-block header: no container region is copied to it.** The header is
  on-device. The FW worker computes a **16-bit additive byte sum per chunk**
  (`0x400178A0 blx 0x4006B108`, T-119 §5.1) and at end-of-image calls op 3
  (`0x40017AE0`/`0x40017AE8`) to store checksum/metadata; the conditional "checksum1
  repair" stage also uses op 3 (`0x400188C8`). The captured header's `+0x1C = 0xE38400`
  equals the APP length derived above, consistent with S1's "filled by op 0xA"
  (checkpoint 3 §3.3). **Grade PROVISIONAL**: that op 3 is the reserved-header writer is
  inferred from the op-0xA/op-3 pairing and the length match; the exact op-3 semantics
  remain a runtime target (T-119 §5.1, T-122 §3). Consequence for builders: an APP
  modification does **not** require patching a header region — the updater recomputes
  the sum — and no container region should ever be edited "to fix the header".

---

## 5. Deliverable 4 — does the update install the resource volume (`A:\RO_RES`)?

**Yes.** The engine's "update res files" stage (`0x40018B84` log, loop at `0x4001973C`)
iterates the two HDR2 volume records and writes **each volume image as a whole**, from
the exact container range the record names:

* record 0: source `[0x000A3D20,0x078A3D20)` = 125,829,120 B = volume A, whose FAT16 root
  contains `RO_RES` and the full resource tree (T-007 §5, SETTLED: `A:\RO_RES` names land
  in volume A's root);
* record 1: source `[0x078A3D20,0x082A3D20)` = 10,485,760 B = volume B (`USER_RES`).

The records' `+0x70/+0x74` equal the volume start/size exactly, and the same values equal
HDR1 `+0x74/+0x78` and the two BPB-derived lengths — three independent structures agree.
Grade for the source-range identity: **CONFIRMED**.

**How the HDR3-named resources land:** they are *contents of volume A's image*, not
separate payloads. HDR3 carries only paths (every field after the NUL path is zero, except
the known two-byte `"IN"` artefact in record 3), is decoded into a RAM array, and is used
solely by the backup stage (copy the *current* device files to `?:/IBACKUP`) and by
reconciliation. There is no per-file resource payload anywhere in the container. Grade:
**CONFIRMED** (HDR3 structure + `[r4+0x264]` use sites).

**Does the disk-image stage carry them too?** There is one loop, not two payload paths.
Per record it takes either the filesystem arm (T-119's "resource files") or the
raw-sector arm (T-119's "disk image"); both read from the same container volume range.
So the disk-image arm *does* carry the HDR3-named files when it is the arm taken — as
part of volume A — but there is no second, independent copy of them. Grade: **CONFIRMED**
for the shared source range; the per-target arm selection (a runtime string comparison at
`0x40017B8C` against globals `0x4009DE18/+4`) is **UNKNOWN** in meaning.

**Consequence for data-only mods:** structurally possible — replace bytes inside volume A
(and/or B) and keep the FAT16 metadata consistent (FAT1 is the authoritative copy; FAT2 is
a pristine template in all four stock images, T-007 §4.3). The whole-volume write replaces
the volume, so partial in-place edits are not the model: the container's volume image *is*
the new volume. Whether the camera mounts that volume as the runtime `A:` remains
**PROVISIONAL** (T-007's scope note; the drive-letter assignment is runtime). No modified
image was built here.

---

## 6. Checksums (actual run)

| Check | Value | Result |
|---|---|---|
| 32-bit additive sum over `[0x00000000,0x09E1D16A)`, implementation A (`struct`, 1 MiB chunks) | `0x00000000` | PASS |
| Same, implementation B (`array('I')`, 4 MiB chunks) | `0x00000000` | PASS (implementations agree) |
| Stored word `0x1FC` | `0x03B263C0` | equals `−(sum of other words) mod 2³²` = `0x03B263C0` |
| Trailer excluded | `[0x9E1D16A,0x9E1D66A)` = `0x500` | PASS (outside the domain) |
| Layout rule | `extent + 0x500 = file size` | PASS |
| Mutant: data byte `0x100000` `0x02→0xFD` | `0x000000FB` | PASS (exact delta) |
| Mutant: `0x1FC` bit 0 flipped | `0x00000001` | PASS (exact delta) |

The rebuild changes nothing, so no checksum field was recomputed — the proof is that the
stock checksum reproduces with two independent implementations and the correction-word
relation holds. A future modified image changes the correction word at `0x1FC` (and any
other check the change disturbs); the builder must recompute it inside the same run and
fail closed on any nonzero total.

Known checks a modified image would face (unchanged, from checkpoint 3 §3.5): the
container additive sum (pre-write, enforced); the HDR1/HDR2/HDR3 magics; the size-fit
gates; the rawC `"RawCBoot"` + 0x1000 sum (on the *existing device* block); the APP's
in-slice backdoor checksum at boot (T-336/T-338); the first stage's 16-bit sum at load
vs the op-4-supplied expected value (T-308/T-309); the ROM's conditional `0x223C` verify
on the ROM→first-stage leg (T-334/T-335). The last three are installed-side checks, not
container checks, and none was exercised here (no modified image).

---

## 7. What this does NOT establish (bounded negatives and blind spots)

* **Physical destinations are UNKNOWN.** `[fd+0x60]` op 6/7, `0x400433BC`,
  `0x40040798` and the rawC handler table `0x400A3A6C` are runtime targets; "Firmware1
  slot", "raw Linux partition", "A:/B: volume" are the engine's own names, not proven
  silicon addresses. Driver internals were deliberately not audited (task budget).
* **The NAND reserved-block header is not read here.** Its current on-flash values are
  UNKNOWN (checkpoint 3 §4); the `0xE38400` length match is with the *captured* header.
* **The per-record arm choice** (`0x40017B8C` string comparison against `0x4009DE18/+4`)
  is UNKNOWN in meaning; it changes how a volume is written, not what bytes are sourced.
* **The trailer's purpose** remains UNKNOWN; this task adds only the bounded negative
  that no held parser/stage reference reaches it.
* **No architecture, execution or boot claim** is made about any region; this is a
  structural/byte analysis. No firmware bytes were executed.
* The VA mapping `0x40000000 + slice_offset` is inherited PROVISIONAL; no destination row
  depends on a physical address.

---

## 8. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# full proof: provenance → parse → tile → checksums → reassemble → compare → inventory
python3 scripts/images/t339_roundtrip.py

# fail-closed mutant gates only (no output image)
python3 scripts/images/t339_roundtrip.py --self-test

# independent spot checks
shasum -a 256 firmware/original/2.00/FPUPDATE.DAT \
               build/images/T-339-stock-roundtrip-rebuild.dat   # both 3c1c6629…5d68
cmp firmware/original/2.00/FPUPDATE.DAT build/images/T-339-stock-roundtrip-rebuild.dat
```

Script and inventory SHA-256 are recorded in §0; the script is deterministic (no
timestamps, no environment-dependent values) and writes only the two declared outputs.
Originals were opened `rb` only; `firmware/original/` was re-hashed after the run and is
unchanged.

---

## 9. Handoff — what the independent validator should re-derive first

1. **The two structural identities** that close the tiling: `extent + 0x500 == size` and
   `HDR3 + 0x20 + count×0x70 == DRAMPAR3V` (both fail on a one-byte offset drift; the
   self-test shows the gates bite).
2. **The HDR2 record decode**: XOR-0x7A at `0x4001695C`, 2 records of 0x80 at
   `HDR2+0x20`, `[+0x70]=start`, `[+0x74]=size`, and the equality with the two BPB
   lengths. This is the load-bearing evidence for the whole-volume destination rows.
3. **The parser field map** (§3.2): re-read `0x40016844`–`0x40016890`,
   `0x40016894`–`0x4001696C`, `0x40016A5C`–`0x40016BC0` and confirm that `[r4+0x264]`
   is read only at `0x400186E0` and `0x40019E20`.
4. **The length fallbacks**: `0x40017618`–`0x40017650` (FW1 = next structure − offset;
   `HDR1[0xA4]=0`) and `0x400197A4`–`0x400197DC` (rawC = `0x1C − 0x20`).
5. **Independent checksum re-implementation** (different language or chunking) plus the
   two exact-delta mutants, and a byte compare of the rebuilt image against stock.

---

## 10. Refinements for the lead to reconcile with T-119 (not promoted here)

These are byte-level refinements from this task's linkage work; T-119's *ordering* claims
stand (and T-122 validated them). The lead decides whether any becomes a canonical
correction.

1. **`[container+0x2xx]` fields are parser-object fields, not container offsets.**
   `+0x210…+0x234` come from HDR1 (stride 0x10), `+0x238…+0x248` from HDR1 `+0x74/+0xA4`,
   `+0x24C…+0x260` from HDR2, `+0x264` from HDR3. The backup-stage guard is therefore
   "the HDR3 list exists", not "a container backup flag is set".
2. **2.00 skips Firmware2.** `HDR1[0xA0] = 0`, so `[parser+0x234] ≠ 1` and the engine logs
   `"keep original Firmware2"`; only Firmware1 is written. The checkpoint's "then
   Firmware2" describes the code order, not the 2.00 payload.
3. **T-119's stage 6 and stage 7 are two arms of one loop** over the two HDR2 volume
   records; the "resource files" stage installs the whole volume images, and HDR3 is a
   backup/reconciliation list rather than a resource payload manifest.
4. **The rawC stage's source is the whole 0xD40000-byte Linux raw image**
   `[firstburn, APP)`, not a 0x1000 block; the 0x1000 `"RawCBoot"` block is the handler's
   on-device validation unit.

No Notion record, frozen ledger, Linear issue/status/label/hypothesis/finding, or other
agent's report/script was modified. No firmware was extracted, executed, written or
deployed; no card or removable medium was touched.
