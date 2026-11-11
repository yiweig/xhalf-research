# Version manifest — Fujifilm X half (X-HF1) `FPUPDATE.DAT`

**Task:** T-004 · **Owner:** firmware-diff · **Date:** 2026-11-11
**Scope:** read-only cross-version comparison of the four owner-supplied images.
No byte was executed, extracted, disassembled or decrypted, and no project file
outside `research/version-diff/` and `scripts/version-diff/` was created or
modified.
**Tool:** `scripts/version-diff/fpdiff.py` 1.0.0 (CPython 3.14.6, stdlib only);
commands and versions in §6 and `research/version-diff/evidence-log.txt`.

All byte ranges are `[start, end)` absolute file offsets in hexadecimal,
end-exclusive. Evidence grades per `AGENTS.md`.

---

## 1. Identity of the four inputs (re-verified by me, not inherited)

| # | Path (relative to repo root) | Bytes | Bytes (hex) | SHA-256 (full) | `shasum -c` | Owner-authoritative label |
|---|---|---|---|---|---|---|
| 1 | `firmware/original/1.01/FPUPDATE.DAT` | 162,254,474 | `0x9ABCE8A` | `a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d` | OK | 1.01 |
| 2 | `firmware/original/1.20/FPUPDATE.DAT` | 163,727,242 | `0x9C2478A` | `a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9` | OK | 1.20 |
| 3 | `firmware/original/1.30/FPUPDATE.DAT` | 163,630,698 | `0x9C0CE6A` | `72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b` | OK | 1.30 |
| 4 | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `0x9E1D66A` | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | OK | 2.00 |

* **No mismatch to report.** Every size and SHA-256 above equals the values in
  the T-004 brief and in the per-folder `SHA256SUMS` files
  (`shasum -a 256 -c SHA256SUMS` → 4× `OK`, evidence-log §0).
* **Source:** owner-supplied images under `firmware/original/`; the per-folder
  `SHA256SUMS` files were present before this task and agree.
* **Version labels:** directory labels are **owner-confirmed authoritative**
  (`findings/confirmed.md` item 6, 2026-11-11). They are not re-litigated here.
* **Separate fact, not a challenge to the labels:** there is **no in-file
  release identifier**. The only per-version plaintext numbers are the
  `firstburn` block values (§2), which do not map onto `1.01/1.20/1.30/2.00`;
  `0.001.000` in the 1.20+ trailer is a container-format string present in
  three files; `SIDC_DEVICE_VERSION`/`VISION_ID` strings are templates. This
  matters for the diff only in that **no changed range can be tied to a release
  number by reading the image**.

---

## 2. Structure offsets I aligned by (read from each file at run time)

`fpdiff.py manifest` re-reads the container header and checks every pointer
against its expected magic (16-byte `SUNP BURN FILE` at 0; `SUNP BURN HDR 1`
at slot `0x14`; `SUNP BURN HDR 2` at `0x18`; `firstburn` at `0x20`;
`SUNP BURN HDR 3` at `0x24`; `DRAMPAR3V` at `0x28`) and checks
`HDR3 + 0x20 + count*0x70 == DRAMPAR3V`. All checks passed 4/4.

| Field / structure | 1.01 | 1.20 | 1.30 | 2.00 | Stable? |
|---|---|---|---|---|---|
| header `[0x000,0x200)` magic | `SUNP BURN FILE\0\0` | same | same | same | **yes** (magic) |
| `0x10` content length | `0x9ABCE8A` | `0x9C2428A` | `0x9C0C96A` | `0x9E1D16A` | no (per file) |
| `0x14` → HDR1 | `0xA2C00` | `0xA2C00` | `0xA2C00` | `0xA2C00` | **yes** |
| `0x18` → HDR2 | `0xA3C00` | `0xA3C00` | `0xA3C00` | `0xA3C00` | **yes** |
| `0x1C` → branch-table-like target | `0x8D43D20` | `0x8EA3D20` | `0x8E83D20` | `0x8FE3D20` | no |
| `0x20` → `firstburn` | `0x82A3D20` | `0x82A3D20` | `0x82A3D20` | `0x82A3D20` | **yes** |
| `0x24` → HDR3 | `0x9ABBF20` | `0x9C23320` | `0x9C0B920` | `0x9E1C120` | no |
| `0x28` → DRAMPAR3V | `0x9ABC790` | `0x9C23B90` | `0x9C0C270` | `0x9E1CA70` | no |
| `0x1FC` (unknown u32) | `0x17A50ADE` | `0xBD97FB5C` | `0x7D95B06C` | `0x03B263C0` | no |
| HDR3 count (`HDR3+0x10`) | 19 | 19 | 21 | 21 | changes at 1.30 |
| HDR3 record range | `[0x9ABBF40,0x9ABC790)` | `[0x9C23340,0x9C23B90)` | `[0x9C0B940,0x9C0C270)` | `[0x9E1C140,0x9E1CA70)` | follows HDR3 |
| `firstburn` text block | `[0x82A3D20,0x82A3D4C)` | same extent | same extent | same extent | **offset yes, text no** |
| trailer `0x500` | **absent** | `[0x9C2428A,0x9C2478A)` | `[0x9C0C96A,0x9C0CE6A)` | `[0x9E1D16A,0x9E1D66A)` | presence changes at 1.20 |
| `0x10` vs file size | equal (no trailer) | size − `0x500` | size − `0x500` | size − `0x500` | rule stable from 1.20 |

`0x10`/`0x1C`/`0x24`/`0x28` were also cross-checked with `xxd 2025-08-24`
(`xxd -s 0 -l 0x30`, `xxd -s 0x1FC -l 4 -p`); the little-endian readings agree
with the script.

**Alignment basis used for the reports.** Everything up to `0x82A3D20`
(header, loader, HDR1, HDR2, volume A, volume B) is at the **same absolute
offset in all four files** and is aligned trivially. After `0x82A3D20` every
structure moves, so the reports align by (a) same absolute offset for the
mechanical `diff`, and (b) named structure / relative offset for `regiondiff`,
which is the correct alignment for HDR3, DRAMPAR3V and the trailer.

`firstburn` text per file (observed, quoted verbatim; meaning **UNKNOWN**):

```
1.01  firstburn\n2170928\n8433915\n2490368\n33554432\n
1.20  firstburn\n2170872\n8185766\n4194304\n33554432\n
1.30  firstburn\n2170880\n8104968\n4194304\n33554432\n
2.00  firstburn\n2084976\n9497344\n4194304\n33554432\n
```

---

## 3. Per-region SHA-256 — what is stable across versions and what is not

Region extents are the per-file validated ones; the hash is over the whole
region. `—` = structure absent.

| Region | 1.01 | 1.20 | 1.30 | 2.00 |
|---|---|---|---|---|
| `header` `[0,0x200)` | `facc15e2f4b408e2…` | `dc86d8a965e5de96…` | `88374f7dda6feeff…` | `9e3118a4754c020b…` |
| `loader` `[0x200,0xA2C00)` | `4bdcdb060c89dcaa…` | **same** | **same** | **same** |
| `HDR1` `[0xA2C00,0xA3C00)` | `561cf7699f396b2f…` | **same** | **same** | **same** |
| `HDR2` `[0xA3C00,0xA3D20)` | `69edc5231a030505…` | **same** | **same** | **same** |
| `volumeA` `[0xA3D20,0x78A3D20)` | `533b06863fa8a9ae…` | `c32d28e31747b646…` | `4024bf4eaf298575…` | `2d693dbf7bf96aed…` |
| `volumeB` `[0x78A3D20,0x82A3D20)` | `2f6aa6d98ffd92ac…` | **same** | `b8827f21b3996424…` | **same** |
| `firstburn` 44 B | `ae7d2517…` | `369b9e22…` | `a2d363ad…` | `f39fa7c2…` |
| `payload(post-firstburn)` | `f3674ecfca8f2b5e…` | `2b25cffb5b74f55d…` | `1fc24e1cc434d43f…` | `721519f3976c2d47…` |
| `HDR3` | `fa086c85223290cc…` | **same** | `7cd46e1ea118be69…` | **same** |
| `DRAMPAR3V` (0x6FA B) | `97cc52ee2732967b…` | **same** | **same** | **same** |
| `trailer` (0x500 B) | — | `94b77dfa802f9160…` | `501c6fbfd6e2ba9c…` | `5dba09a03aa61629…` |

Full hashes: `research/version-diff/evidence-log.txt` §2.

**Stable across all four images (CONFIRMED, byte-identical):** the 666,112-byte
loader, HDR1, HDR2, and the 1,786-byte DRAMPAR3V block (the last at
version-dependent absolute offsets). This reproduces C4's loader hash
independently.

**Stable in pairs:** `volumeB` is identical 1.01↔1.20 and identical
1.30↔2.00, but differs between the two groups by exactly 3 × 4 KiB cells
(`[0x78B1000,0x78B4000)`, §changed-ranges). `HDR3` is identical 1.01↔1.20 and
identical 1.30↔2.00.

**Changed in every version:** header, volume A, `firstburn` text, and the
post-`firstburn` payload. The trailer (present from 1.20) differs in every
version that has it.

**Size accounting (arithmetic identity, CONFIRMED):**

| | 1.01 | 1.20 | 1.30 | 2.00 |
|---|---|---|---|---|
| file size | `0x9ABCE8A` | `0x9C2478A` | `0x9C0CE6A` | `0x9E1D66A` |
| content length `0x10` | `0x9ABCE8A` | `0x9C2428A` | `0x9C0C96A` | `0x9E1D16A` |
| trailer | 0 | `0x500` | `0x500` | `0x500` |
| payload region length | `0x18181D4` | `0x197F5D4` | `0x1967BD4` | `0x1B783D4` |
| HDR3+DRAM+trailer | `0x870+0x6FA` | `0x870+0x6FA+0x500` | `0x950+0x6FA+0x500` | `0x950+0x6FA+0x500` |

Every one of the four files satisfies
`0x82A3D4C + len(payload) + len(HDR3) + 0x6FA + trailer == file size`
(`0x82A3D4C` = end of the 44-byte `firstburn` text block, identical in all
four); a wrong HDR3 count or payload end would break it.

---

## 4. Parser validation across all four versions

`fpdiff.py` was run on **all four** images for `manifest`, `regions`, `diff`
(×4 pairs), `regiondiff`, `mapblocks`, `anchors` and `shift`. Results:

| Check | 1.01 | 1.20 | 1.30 | 2.00 |
|---|---|---|---|---|
| container magic | PASS | PASS | PASS | PASS |
| 6 header pointers land on expected magic | PASS 6/6 | PASS 6/6 | PASS 6/6 | PASS 6/6 |
| `HDR3+0x20+count*0x70 == DRAMPAR3V` | PASS | PASS | PASS | PASS |
| `0x10 + trailer == file size` | PASS (0) | PASS (0x500) | PASS (0x500) | PASS (0x500) |
| `firstburn` NUL-terminated within 0x1000 | PASS | PASS | PASS | PASS |
| region map contiguous and covers `[0,size)` | PASS | PASS | PASS | PASS |
| forced error: out-of-range `--domain` | exits 1 | — | — | — |
| forced error: missing input | exits 1 | — | — | — |
| forced error: `--out` outside allowed roots | exits 1 | — | — | — |

Special cases handled: four different lengths (§changed-ranges defines the
suffix basis), absent trailer in 1.01, HDR3 count 19 vs 21, the 2.00 `0x00`
fill run, and `firstburn` text whose digits change length (no field is
fixed-width — the block is NUL-terminated).

---

## 5. Anything uncertain about provenance?

* **Labels:** owner-authoritative; no independent in-file release identifier.
  This is recorded, not treated as a defect.
* **Image provenance beyond the owner:** the four files' origin (download vs
  dump) is not established by anything I can check locally; the per-folder
  `SHA256SUMS` only proves the bytes are internally consistent, not where they
  came from. Not material to a byte diff.
* **`0x1C` target / `0x1FC` / `firstburn` numbers:** purpose UNKNOWN. Nothing
  in `changed-ranges.md` depends on their meaning.

---

## 6. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
sh scripts/version-diff/run-all.sh          # everything below, into evidence-log.txt
python3 scripts/version-diff/fpdiff.py manifest firmware/original/*/FPUPDATE.DAT
python3 scripts/version-diff/fpdiff.py regions  firmware/original/*/FPUPDATE.DAT
```

Recorded tool versions: `fpdiff 1.0.0`; `Python 3.14.6`; `shasum 6.02`;
`xxd 2025-08-24 by Juergen Weigert et al.`; host `Darwin arm64`.
