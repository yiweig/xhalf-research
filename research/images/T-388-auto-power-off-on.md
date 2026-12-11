# T-388 (XHF-624) — first candidate modified update image: AUTO POWER OFF option 6 OFF → ON

**Task:** T-388 (Linear `XHF-624`) · **Owner:** image-builder · **Date:** 2026-12-11
**Mode:** offline, Tier 1 build only. No flash, no card copy, no camera, no live round, no
execution of firmware. `firmware/original/` opened read-only and re-hashed; the candidate image
was written only into the git-ignored `build/images/` tree. No Linear/Notion write.

**Builder:** `python3 scripts/images/t388_build_candidate.py` → exit 0.
**Self-test:** `python3 scripts/images/t388_build_candidate.py --self-test` → **8/8 mutant gates
bit**, plus the clean-build control, exit 0.

---

## 0. Verdict

| # | Deliverable | Verdict | Where |
|---|---|---|---|
| 1 | Stock 2.00 `FPUPDATE.DAT` round-trips byte-for-byte from its 11 parts (F117 proof, re-run fresh **and** re-derived in-memory) | **PASS** — both report/return `3c1c6629…5d68` | §2 |
| 2 | Candidate built with **only** the declared 2-byte APP edit + the recomputed `0x1FC` correction word | **PASS** — output `4f99be99…1907`, 165,795,434 B | §3 |
| 3 | Protected regions byte-identical to stock (UPD, HDR1, HDR2, HDR3, trailer; header except `0x1FC`) | **PASS** — all six identical | §4 |
| 4 | Diff map vs stock is exactly the declared 3-class set | **PASS** — 2 maximal runs: `[0x1FC,0x1FE)` + `[0x9BC0A94,0x9BC0A96)` and nothing else | §5 |
| 5 | Container additive sum recomputed and independently checked | **PASS** — sum `0x00000000`, `0x1FC = 0x03B26176` | §6 |
| 6 | Verifier entry point + field locations stated for the validator | **PASS** (with the limits in §7) | §7 |

**Artifacts**

| Artifact | Path | Size | SHA-256 |
|---|---|---:|---|
| Candidate image (**git-ignored, not committed**) | `build/images/T-388-auto-power-off-on-candidate.dat` | 165,795,434 B | `4f99be999d861cbad15020d79832c06233d72bd52a57c817580e6189bce71907` |
| Manifest (committed, hashes only) | `research/images/t388-build-manifest.json` | — | see §9 |
| Builder (committed) | `scripts/images/t388_build_candidate.py` | — | `477ebdeaea3af8023c75326add594986dcb2ead791d542f7b3c7d55d20b5a59a` |

---

## 1. Inputs and provenance (verified in-run)

| Input | Size | SHA-256 | Check |
|---|---:|---|---|
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | size + `SHA256SUMS` line + recomputed digest, all equal; re-hashed after the run, unchanged |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (UPD) | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | recomputed, equals checkpoint 3 §6.3 pin |
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (APP) | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed, equals checkpoint 3 §6.3 pin; container P7 range byte-equal to this slice |

Tools: repo venv CPython 3.12.12, stdlib only for the builder. VA convention `VA = 0x40000000 +
slice_offset` (PROVISIONAL repository mapping; no claim here depends on a physical address).

---

## 2. The stock round-trip (standing rule) — PASS

Two independent proofs fired in the same run:

1. **Fresh F117 re-run.** The builder executes the committed `scripts/images/t339_roundtrip.py`
   as a subprocess; it exits 0 and prints
   `PASS rebuilt image build/images/T-339-stock-roundtrip-rebuild.dat sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`.
2. **In-memory re-derivation.** The builder re-derives the 11 parts from the container bytes
   (header offsets, HDR1/HDR2/HDR3 structure, `firstburn`/zImage/SquashFS geometry), asserts they
   tile `[0, 165,795,434)` exactly, reassembles them, and asserts
   `SHA-256(reassembled) == 3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`
   (== stock). Part hashes are in the manifest; they match T-339 (XHF-571).

No modified image is emitted unless both pass (exit 1 on any mismatch; exit 2 on input drift).

---

## 3. The edit and the build

**The edit** (owner route, from the validated T-377 census §12), in the APP part:

| Item | Value |
|---|---|
| Array | `0x40BDCD6A`, six LE `u16` = `282,283,284,285,286,287` (`5 MIN,2 MIN,1 MIN,30 SEC,15 SEC,OFF`) |
| Element | index 5 (the `OFF` cell) |
| APP file offset / VA | `0x00BDCD74` / `0x40BDCD74` |
| Container range | **`[0x09BC0A94, 0x09BC0A96)`** |
| Old bytes | `1F 01` (LE `0x011F` = 287, `OFF`) |
| New bytes | **`69 03`** (LE `0x0369` = 873, `ON`) |
| Other APP bytes changed | none |
| Container correction word | `0x1FC` recomputed (§6) |

**Note on the container offset.** The task prompt wrote the container range as
`[0x9AC0A94,0x9AC0A96)`. The correct value is `APP_OFF + 0xBDCD74 = 0x08FE3D20 + 0x00BDCD74 =
0x09BC0A94`; the prompt's value is `0x100000` low (a typo, not a second site). The builder
verifies the site holds `1F 01` and that the container P7 range equals the pinned APP slice before
editing, so the typo cannot select a wrong byte.

**Build mechanics.** The builder copies stock, writes the 2-byte edit, sets `0x1FC` to the
recomputed value (§6), and writes the result. Every other byte is a copy of stock.

---

## 4. Protected regions (never changed)

Ranges are end-exclusive container offsets. The P0 exception is the single recomputed correction
word at `0x1FC` (owner rule 2026-12-07). All rows below were compared byte-for-byte against stock
and are identical.

| Region | Why protected | Basis (citation) | Candidate |
|---|---|---|---|
| **P0 `[0x000,0x1FC)` header (except the correction word)** | Control block: its fields select every stage's source and the checksum domain; `0x10` also sets the additive-sum domain. | parser `0x400167B0`–`0x400167BC`; checksum `0x40018330`; T-339 §4 | **identical** |
| **P1 `[0x200,0xA2C00)` first stage (UPD)** | The updater that performs the update; byte-identical across 1.01/1.20/1.30/2.00. No held stage writes it. | container-map §7.3; T-119/T-122; AGENTS.md ("Never change the first-stage (UPD) bytes") | **identical** |
| **P2 `[0xA2C00,0xA3C00)` HDR1** | Stage-control block (storage mode, read-back enable, FW2 flag, declared lengths, volume sizes). | parser `0x40016844`–`0x40016890`; T-339 §4 | **identical** |
| **P3 `[0xA3C00,0xA3D20)` HDR2** | The two XOR-0x7A records supply the source offset and length of the whole-volume writes. | parser `0x40016894`–`0x4001696C`; T-339 §4 | **identical** |
| **P8 `[0x9E1C120,0x9E1CA70)` HDR3** | Backup/reconciliation list; changes which device files are backed up and checked. | `[r4+0x264]` reads only at `0x400186E0` and `0x40019E20`; T-339 §4 | **identical** |
| **P10 `[0x9E1D16A,0x9E1D66A)` trailer** | Destination UNKNOWN and outside the additive-sum domain ⇒ protected by rule. | T-339 §4; T-121 §2 | **identical** |

The **UPD and the NAND reserved-block header are never touched**: UPD is copied through
byte-identically; the NAND header is a device-side structure, not a container region (the updater
recomputes it at flash time). The only sanctioned header change is the `0x1FC` word, whose
recomputation is proven correct in §6.

---

## 5. Diff map vs stock (actual, independently rechecked with `cmp -l`)

Exactly four bytes differ, in two maximal runs:

| `[start,end)` | Size | Stock bytes | Candidate bytes | Change class |
|---|---:|---|---|---|
| `[0x000001FC,0x000001FE)` | 2 B | `c0 63` | `76 61` | recomputed container correction word (`0x1FC` field `[0x1FC,0x200)`; the upper 2 bytes happened to be unchanged) |
| `[0x09BC0A94,0x09BC0A96)` | 2 B | `1f 01` | `69 03` | the 2-byte AUTO POWER OFF ID edit (APP part P7) |

`cmp -l` (1-based, octal) reports exactly positions `509, 510` (offsets `0x1FC,0x1FD`) and
`163318421, 163318422` (offsets `0x9BC0A94, 0x9BC0A95`), agreeing with the builder's run
enumeration. **No other changed byte exists**; the builder's `assert_expected_diff` fails closed on
any run outside the declared classes (self-test §8 gate 4 proves it bites).

---

## 6. Checksums (actual run, two independent implementations)

| Check | Result |
|---|---|
| 32-bit additive sum over `[0x00000000, u32LE@0x10 = 0x09E1D16A)`, impl A (`struct`, 1 MiB) | **`0x00000000`** |
| Same, impl B (`array('I')`, 4 MiB) | **`0x00000000`** |
| Stored correction word `0x1FC` | `0x03B26176` (stock `0x03B263C0`) |
| Independent re-implementation (16-byte rows, separate process) | **`0x00000000`**, `0x1FC = 0x03B26176` |
| Domain excludes the trailer | `[0x09E1D16A,0x09E1D66A)` = `0x500` B outside the sum; unchanged |

The delta is exact: the 2-byte edit changes the LE word at `0x9BC0A94` by `0x0369 − 0x011F =
0x24A`, and the correction word moves by `−0x24A` (`0x03B263C0 → 0x03B26176`), so the total stays 0.

---

## 7. The APP's boot-time verifier — entry point and field locations (for the validator)

This is what the flash-readiness review must drive with the **actual check code** (owner
requirement; a reimplementation is not acceptable). The verifier's statically-known shape, and the
field locations, are:

| Item | Location | What it is |
|---|---|---|
| **Entry point** | **`0x40000338`** | The APP's in-slice "backdoor image" verifier, entered on every handoff from the `+0x200` trampoline at `0x4000022C` (checkpoint 3 §3.5; T-336 §3.2; T-267 §1.1). |
| Gate | `0x4000081C` (called at `0x40000340`) | Reads `[0x10004054]` bit 1 and the NAND reserved header at `0x3F000000`; derives `AD0/AD4/AD8/ADC` and stores them to **runtime RAM** `0x40000AD0..0x40000ADC`. Bit 1 = 0 (the measured/expected arm) selects `+0x14/+0x1C`; with the captured header that is `AD0=0x63600, AD4=0x71C2, AD8=0x200, ADC=0`. These are **not image bytes**. |
| Checksum accumulator | `0x40000ADC` (runtime) | `ADC` is the additive accumulator; written/read at run time (`0x40000524`). |
| Direct byte-sum loop | `0x40000474..0x4000049C` | `ldrb ip,[r0,r3]; add r2,r2,ip` over `[0x40000000 + sector<<9 …]`, sectors bounded by `AD8`. |
| In-image candidate stored checksum | table base **file offset `0x0B00`** (VA `0x40000B00`); compared word **file offset `0x0B94`** (VA `0x40000B94`) = `0x00008E05` | Reached only on the non-sentinel path at `0x40000580..0x4000059C` (`uxth(r7)` vs this table word) after `cmp r7,#0x88888888`. The table is recorded by T-119 §7 as **runtime-initialised**, and its consumer hook table `0x40000BC0` is all zero in the image. |
| Installed-image checksum | NAND reserved-block header (device-side) | The updater computes a per-chunk 16-bit sum and stores checksum/metadata via op 3 at flash time (T-339 §4.1; checkpoint 3 §3.3). **Not a container-image field.** |
| First-stage load sum | device-side (op-4 value) | The `:DEF_FW2` arm's 16-bit sum over the loaded APP vs the op-4-supplied expected value (checkpoint 3 §3.5). **Not a container-image field.** |

**Static coverage result for this edit.** An offline emulation of `0x40000338` with the captured
NAND-header state (bit 1 = 0; `+0x0C=0x40000`, `+0x14=0x31B`, `+0x1C=0xE38400` → `AD8=0x200`)
reaches the accept path **without entering the direct byte-sum loop** (its sector-index condition
`r0 < AD8` is never satisfied), so the loop reads no image byte. The fixed regions the record
attributes to the in-image sum are `[0x40E37C00,0x40E38274)` (the `0x674`-byte bootstrap blob),
`[0x1F0,0x200)` and the `[0x10004054]` register. The edit at **`0xBDCD74` is outside all of
them**, and outside the `AD8`-bounded loop coverage.

**Consequence for the build.** This builder recomputes **no image-side verifier field**. The only
recomputed container field is `0x1FC`. (The task brief anticipated a "recomputed verifier field";
the held evidence does not place a static stored APP checksum inside the container that this edit
disturbs — see the limits below.)

**What the validator should do first (the honest residual).** Drive the **actual** code at
`0x40000338` over the stock image and over the candidate image, with the captured NAND-header
state, and with a one-byte negative control inside a region the check really sums (e.g. a byte in
`[0x40E37C00,0x40E38274)`) to prove the check bites; then confirm the `0xBDCD74` edit yields the
same verdict as stock. The runtime ROM/medium-dependent parts (`0x4E34` / `0xB24` low-VA services)
are **not** emulated here and must be modelled by the review; this report does not claim the
candidate passes the on-camera check, only that no static container field covers the edit.

---

## 8. Self-test (mutant gates, actual run — 8/8 bit + clean-build control)

| Gate | Expected | Observed |
|---|---|---|
| Stock SHA mutated | exit 2 before parsing | `StopInput` |
| Edit site mutated away from `1F 01` | refuse to build | `CheckFail: edit site … does not hold … 1f01` |
| Clean build | diff map accepts the declared set | 2 runs, both declared |
| Extra byte change in volume A | reject | `diff map has 3 runs; at most 2 declared classes` |
| UPD byte change (`0x210`) | reject | `protected region P1_updater_code_UPD differs` |
| Header byte change (`0x10`) | reject | `protected region P0_header_except_correction_word differs` |
| Stale `0x1FC` | reject | `sum non-zero` |
| Data-byte flip with stale sum | reject | `sum 0x1 != 0` |
| Part-tiling shift | reject | `gap/overlap at P4_volume_A` |

The mutations are in-memory only; the self-test writes no image.

---

## 9. Manifest

`research/images/t388-build-manifest.json` (committed; hashes/provenance only — no bytes) records:
input container + slices (paths, sizes, SHA-256), the F117 round-trip (11 parts + hashes, both
proofs), the edit (offsets, old/new bytes, decoded values), the correction word (old/new, both
implementations), the protected-region table, the diff map, the verifier field locations, and the
output (path, size, SHA-256, git-ignored, not a deployable name). Its builder SHA is
`477ebdeaea3af8023c75326add594986dcb2ead791d542f7b3c7d55d20b5a59a` (self-hash at write time; the
script was not edited afterwards).

---

## 10. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# full build + all checks (round-trip, edit, protected, diff, checksum, manifest)
.venv/bin/python3 scripts/images/t388_build_candidate.py

# mutant gates only (no output image)
.venv/bin/python3 scripts/images/t388_build_candidate.py --self-test

# independent spot checks
shasum -a 256 build/images/T-388-auto-power-off-on-candidate.dat     # 4f99be99…1907
cmp -l firmware/original/2.00/FPUPDATE.DAT \
       build/images/T-388-auto-power-off-on-candidate.dat            # exactly 4 byte positions
```

The builder is deterministic (no timestamps, no environment-dependent values) and writes only
`build/images/T-388-auto-power-off-on-candidate.dat` (git-ignored) and
`research/images/t388-build-manifest.json`. It never writes to a removable medium and never opens
`firmware/original/` for writing (re-hashed after the run: unchanged).

---

## 11. What this does NOT establish (bounded negatives and handoff)

* **Not flash-ready by itself.** This is a Tier-1 build. It has not been emulated with the actual
  check code end-to-end, and no flash-readiness review exists yet. Nothing may be copied to a card
  or flashed until the independent-validator report covers **this exact SHA-256**
  (`4f99be99…1907`).
* **The runtime ROM/medium-dependent verifier legs are not modelled.** `0x40000338` calls low-VA
  ROM services (`0x4E34` block read, `0xB24`); this report does not claim to reproduce their
  effect. The validator must model them or drive the real code.
* **The in-image stage table's purpose is inherited from T-119 §7** (runtime-initialised, hooks
  zero); this task did not re-derive the multiboot stage semantics. The `0x8E05` word at file
  offset `0xB94` is named as the compared field on the non-sentinel path but is **not** recomputed
  here, and the evidence does not show it covers the edit.
* **No on-camera rendering claim.** The visible effect ("ON" in the AUTO POWER OFF option's sixth
  cell) is the owner's Tier-3 observation, not established here.
* **Physical destinations and the NAND header's current on-flash values remain UNKNOWN**
  (inherited; T-339 §7, checkpoint 3 §4).

### Return to the lead

- **Candidate image:** `build/images/T-388-auto-power-off-on-candidate.dat`, 165,795,434 B,
  SHA-256 `4f99be999d861cbad15020d79832c06233d72bd52a57c817580e6189bce71907`.
- **Round-trip:** PASS — fresh `t339_roundtrip.py` re-run and in-memory 11-part reassembly both
  give `3c1c6629…5d68`.
- **Diff map:** exactly `[0x1FC,0x1FE)` (correction word; field `[0x1FC,0x200)`) and
  `[0x9BC0A94,0x9BC0A96)` (the 2-byte edit) — 4 bytes total, nothing else.
- **Protected check:** UPD, HDR1, HDR2, HDR3, trailer, and header `[0,0x1FC)` all byte-identical
  to stock.
- **Checksums:** container additive sum = 0 (two implementations + an independent third);
  `0x1FC = 0x03B26176`.
- **Verifier for the review:** entry `0x40000338`; gate `0x4000081C`; accumulator `AD0..ADC` at
  RAM `0x40000AD0..0x40000ADC`; in-image stage table at file offset `0xB00` (compared word at
  file offset `0xB94`, `0x8E05`, non-sentinel path only); the authoritative installed-image
  checksum is the NAND-header value the updater recomputes at flash time. **No image-side verifier
  field is recomputed for this edit.**
- **Deviation:** the prompt's container range `0x9AC0A94` is `0x100000` low; the correct edit site
  is `0x9BC0A94` (verified against `1F 01` and the pinned APP slice). The builder pins the site,
  so the typo cannot select a wrong byte.
