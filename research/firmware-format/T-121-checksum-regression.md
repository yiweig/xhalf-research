# T-121 — Reusable read-only additive-checksum regression and corruption controls

**Task:** T-121 (`firmware-container`) · **Date:** 2026-11-15
**Question:** can the already-established additive container checksum be
consolidated into a deterministic, read-only regression over all four
originals, with in-memory corruption controls that fail closed — without
re-investigating the checksum or the trailer?
**Scope:** read-only byte verification of the four owner-supplied originals.
No extraction, no materialised component, no modified package, no execution,
no device interaction, no crypto/key work, no authentication bypass.
Synthetic corruption exists only inside `bytearray`/`BytesIO` copies and is
never written to disk.

**Tool:** `scripts/firmware-format/t121_checksum_regression.py`
(CPython 3.14.6, stdlib only; macOS 26.6.2 / Darwin 25.6.0).
Cross-check of the independent T-014 implementation: `tests/t014-checksum.pl`
(Perl v5.34.1, `Digest::SHA`), exit 0.
**Status:** proposed for T-122 independent validation. No Notion status,
finding grade or frozen ledger was changed by this task.

---

## 0. Result

**PASS — 76/76 checks**, exit 0, in 12.7 s wall time:

* all four images match their pinned size and SHA-256 **before and after**;
* the declared LE-u32 sum over `[0, u32@0x10)` is `0x00000000` in all four;
* the `extent + 0x500 == file size` / `extent == file size` layout rule holds;
* every in-memory corruption control changes the total by the exact arithmetic
  delta, and a recomputed correction word restores zero;
* all three algorithm discriminants (BE words, dropped partial word,
  trailer included) remain non-zero, including exact pinned values;
* the truncated/mis-sized fixtures and a simulated pinned-size drift fail
  closed (no false PASS).

**Checksum valid ≠ cryptographically signed/authentic.** This tool verifies
one additive integrity relation. It establishes nothing about a signature, a
key, a producer identity, or whether any updater enforces `0x1FC`.

---

## 1. Inputs and pinned provenance

Pinned from `research/firmware-format/container-map.md` §1 and
`findings/confirmed.md` item 15. Values below are re-read by the script, not
hand-copied.

| Path | File bytes | Hex | SHA-256 | `extent` @0x10 | `stored` @0x1FC | trailer |
|---|---:|---|---|---:|---:|---:|
| `firmware/original/1.01/FPUPDATE.DAT` | 162,254,474 | `0x9ABCE8A` | `a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d` | `0x9ABCE8A` | `0x17A50ADE` | none |
| `firmware/original/1.20/FPUPDATE.DAT` | 163,727,242 | `0x9C2478A` | `a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9` | `0x9C2428A` | `0xBD97FB5C` | `0x500` |
| `firmware/original/1.30/FPUPDATE.DAT` | 163,630,698 | `0x9C0CE6A` | `72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b` | `0x9C0C96A` | `0x7D95B06C` | `0x500` |
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `0x9E1D66A` | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | `0x9E1D16A` | `0x03B263C0` | `0x500` |

`extent` is the container's own content length. `extent % 4 == 2` for all four
images, so the final partial word is always exercised.

The script checks size and SHA-256 **before any arithmetic** and exits `2`
(STOP) on any drift; it does not silently redefine the range from a changed
header. All four extents and stored words are separately pinned and checked.

---

## 2. Exact algorithm verified

Domain `[0, T)` with `T = u32 little-endian @ 0x10`; all ranges absolute and
end-exclusive.

1. Read `T` from file offset `0x10` (4 bytes LE).
2. Interpret `[0, T)` as little-endian u32 words. `0x1FC` lies inside this
   range and is included as an ordinary word.
3. Sum all words modulo 2³².
4. The final partial word (`T % 4 == 2` here) is zero-padded on the right to
   4 bytes and added once.
5. The `0x500` trailer, when present, is **outside** the domain and is not
   summed. For 1.01 there is no trailer; `T == file size`.
6. Require total `== 0` mod 2³².

Because the stored word is inside the summed range, this is equivalent to

```
stored_word(0x1FC) == -(sum of all other words in [0,T))  mod 2^32
```

Implementation notes: 1 MiB chunks (multiple of 4, so no word straddles a
chunk), stdlib `array('I')` with an explicit byteswap for the BE discriminant,
per-chunk masked accumulation, and an explicit `int.from_bytes(tail + zeros,
byteorder)` for the partial word. Reads are read-only `rb`; the stream is
re-seeked for each independent pass.

This is the same relation reported by T-013 §5 and re-derived by T-117 §5; the
task consolidates it and does not re-open its interpretation.

---

## 3. Checksum and layout results (actual run)

```
== checksum and trailer layout ==
PASS 1.01: extent field == pinned value                            0x9ABCE8A (162,254,474 B)
PASS 1.01: stored word at 0x1FC == pinned value                    0x17A50ADE
PASS 1.01: layout rule (extent == size)                            extent=0x9ABCE8A size=0x9ABCE8A
PASS 1.01: sum LE u32 over [0,0x9ABCE8A) == 0 mod 2**32            total=0x00000000
PASS 1.20: extent field == pinned value                            0x9C2428A (163,725,962 B)
PASS 1.20: stored word at 0x1FC == pinned value                    0xBD97FB5C
PASS 1.20: layout rule (extent + 0x500 == size)                    extent=0x9C2428A size=0x9C2478A
PASS 1.20: sum LE u32 over [0,0x9C2428A) == 0 mod 2**32            total=0x00000000
PASS 1.30: extent field == pinned value                            0x9C0C96A (163,629,418 B)
PASS 1.30: stored word at 0x1FC == pinned value                    0x7D95B06C
PASS 1.30: layout rule (extent + 0x500 == size)                    extent=0x9C0C96A size=0x9C0CE6A
PASS 1.30: sum LE u32 over [0,0x9C0C96A) == 0 mod 2**32            total=0x00000000
PASS 2.00: extent field == pinned value                            0x9E1D16A (165,794,154 B)
PASS 2.00: stored word at 0x1FC == pinned value                    0x03B263C0
PASS 2.00: layout rule (extent + 0x500 == size)                    extent=0x9E1D16A size=0x9E1D66A
PASS 2.00: sum LE u32 over [0,0x9E1D16A) == 0 mod 2**32            total=0x00000000
```

The layout rule is a **sanity check on scope**, not new trailer analysis:
1.20/1.30/2.00 satisfy `T + 0x500 = file size`; 1.01 satisfies `T = file size`.

---

## 4. In-memory negative controls (nothing written)

Offset `0x100000` is inside every extent and away from the header. `0x02 → 0xFD`
is the same byte control documented in T-013 §5 for 2.00; it is repeated here
for all four images.

### 4.1 Data byte outside the checksum field

| Image | Offset | Original → patched | Expected word delta | Observed total | Result |
|---|---|---:|---:|---:|---|
| 1.01 | `0x100000` | `0x02 → 0xFD` | `0x000000FB` | `0x000000FB` | PASS |
| 1.20 | `0x100000` | `0x02 → 0xFD` | `0x000000FB` | `0x000000FB` | PASS |
| 1.30 | `0x100000` | `0x02 → 0xFD` | `0x000000FB` | `0x000000FB` | PASS |
| 2.00 | `0x100000` | `0x02 → 0xFD` | `0x000000FB` | `0x000000FB` | PASS |

This is the discriminating additive behaviour: the total moves by exactly the
value change of the containing word, not by a hash-like avalanche.

### 4.2 Correction field `0x1FC`

A single-byte change in the stored correction word changes validity by exactly
its arithmetic delta (a decrease borrows; e.g. `0xDE → 0x21` is `-0xBD` =
`0xFFFFFF43`, not `+0x43`). An earlier draft of the script used a mod-256
delta; the self-test caught it, and the committed version uses a mod-2³²
subtraction.

| Image | `0x1FC` byte | Original → patched | Expected delta | Observed total | Result |
|---|---|---:|---:|---:|---|
| 1.01 | `0x1FC` | `0xDE → 0x21` | `0xFFFFFF43` | `0xFFFFFF43` | PASS |
| 1.20 | `0x1FC` | `0x5C → 0xA3` | `0x00000047` | `0x00000047` | PASS |
| 1.30 | `0x1FC` | `0x6C → 0x93` | `0x00000027` | `0x00000027` | PASS |
| 2.00 | `0x1FC` | `0xC0 → 0x3F` | `0xFFFFFF7F` | `0xFFFFFF7F` | PASS |

### 4.3 Corrected scope: one word repairs the data change

For each image the data-byte patch above was combined, in the same in-memory
pass, with a recomputed full correction word
`stored_new = (stored_old − delta) mod 2³²`:

| Image | Recomputed `0x1FC` | Total under combined patch | Result |
|---|---:|---:|---|
| 1.01 | `0x17A509E3` | `0x00000000` | PASS |
| 1.20 | `0xBD97FA61` | `0x00000000` | PASS |
| 1.30 | `0x7D95AF71` | `0x00000000` | PASS |
| 2.00 | `0x03B262C5` | `0x00000000` | PASS |

This demonstrates the field is exactly a correction word for the declared
scope, and that the generator can be reproduced from the other words — without
writing a package. These values are printed only; no modified image is
produced or stored.

### 4.4 On-disk bytes unchanged

After each control the script re-read `0x100000` and `0x1FC` from disk and
confirmed the original bytes. All four passed. The full-file SHA-256 was then
recomputed and compared with the start-of-run value (§7).

---

## 5. Fail-closed controls

All synthetic; no firmware copy is created.

| Control | Expected | Observed |
|---|---|---|
| Synthetic extent `0x1002`, declared LE form | total `0` | PASS |
| Truncated buffer (`0x800` bytes) with declared extent `0x1002` | `ShortBuffer`, no PASS | PASS (raised) |
| `extent + 0x500 == size` | accepted | PASS |
| Trailer missing but declared present | rejected | PASS |
| Trailer present but declared absent | rejected | PASS |
| Simulated pinned-size drift (`PINNED["1.01"]["size"] += 1` in memory only) | exit `2`, no arithmetic | exit `2`, no checksum section |

The last row was run as a one-off harness check by importing the script and
mutating the in-memory pin dictionary; the committed defaults were not changed
and no file was touched. It proves the provenance gate stops before computing
a checksum.

---

## 6. Algorithm discriminants

Each alternative was computed over the same declared domain unless stated.
All must remain non-zero; the declared form alone is zero.

| Image | Declared LE (`[0,T)`, tail padded) | BE words, tail zero-extended | BE complete words only | LE, final partial word dropped | LE over `[0, EOF)`, trailer included |
|---|---:|---:|---:|---:|---:|
| 1.01 | `0x00000000` | `0xDE5AE8C8` | `0xDE5BE8C8` | `0xFFFF0001` | `0x00000000`¹ |
| 1.20 | `0x00000000` | `0x39C1BE3E` | `0x39C2BE3E` | `0xFFFF0001` | `0x0BBEB062` |
| 1.30 | `0x00000000` | `0xF30872D0` | `0xF30972D0` | `0xFFFF0001` | `0x2215EA88` |
| 2.00 | `0x00000000` | `0x46BA21FA` | `0x46BB21FA` | `0xFFFF0001` | `0x9CE73B94` |

¹ 1.01 has no trailer, so "whole file" is the same domain; zero by
construction, not an independent pass.

**Reconciliation of two prior BE columns (consolidation finding, not a
contradiction).** T-013 §5 reports BE totals `0xDE5AE8C8`, `0x39C1BE3E`,
`0xF30872D0`, `0x46BA21FA`; T-117 §5 reports `0xDE5BE8C8`, `0x39C2BE3E`,
`0xF30972D0`, `0x46BB21FA`. Both are reproducible, under different tail
conventions:

* T-013's values equal **BE words with the partial tail zero-extended**
  (this script's `be_pad`);
* T-117's values equal **BE over complete words only** (`be_complete`).

Adding zero-extended tail `0xFFFF0000` in BE is equivalent to adding `+0x10000`
mod 2³², which is exactly the observed per-file difference. The dropped tail
LE control is `0xFFFF0001` in all four because the extent ends `FF FF` and
`0xFFFF0001 + 0x0000FFFF = 0x100000000`. None of this affects the declared LE
result, which is the only form that sums to zero. T-122 should pin the tail
convention explicitly when quoting a BE discriminator.

---

## 7. Before/after integrity

Full-file SHA-256 at start and after all passes:

```
1.01  a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d  before == after
1.20  a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9  before == after
1.30  72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b  before == after
2.00  3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68  before == after
```

These are identical to the pinned values. `firmware/original/` was opened `rb`
only; no file under it was created, modified, renamed or deleted.

---

## 8. Reproduce

```sh
# full regression: self-test + provenance + checksums + controls + discriminants
python3 scripts/firmware-format/t121_checksum_regression.py
# exit 0 = PASS, 1 = a check failed, 2 = STOP on input provenance

# synthetic arithmetic/fail-closed self-test only (opens no firmware)
python3 scripts/firmware-format/t121_checksum_regression.py --self-test

# independent implementation cross-check used for this report
perl tests/t014-checksum.pl          # exit 0
```

Measured on this machine: full run 12.7 s wall (12.38 s user), 76/76 PASS;
self-test 12/12 PASS.

Script artifact for pinning: 22,624 bytes,
SHA-256 `19f1b18d3f4faac25f3cd04d22512c9d7b36e08924fcba43a8395469f8cd94e5`.

---

## 9. What is established, and what is not

**Established (arithmetic, 4/4):**
* `0x1FC` is an additive LE-u32 correction word over exactly `[0, u32@0x10)`,
  with the stored word inside the range, the partial final word zero-padded,
  and the `0x500` trailer excluded.
* The relation is exactly `stored = −Σ(other words) mod 2³²`; a single data
  change is repaired by recomputing that one word.
* The scope rule is consistent with the known trailer boundary: `extent +
  0x500 = size` for trailered images, `extent = size` for 1.01.

**Not established / explicitly out of scope:**
* That the checksum is a cryptographic signature, MAC, or authentication of
  origin. It is a plain additive checksum with no key.
* That any updater, bootloader or camera enforces the field. T-118 owns
  behaviour; this task deliberately did not investigate it.
* Anything about the `0x500` trailer's meaning or cryptographic status. It is
  outside the checksum domain, so this checksum cannot protect it.
* That a package with a recomputed correction word would be accepted, or could
  be installed. No package is generated, and none may be.

**Checksum valid ≠ cryptographically signed/authentic.**

---

## 10. Independent validation target for T-122

Proposed, minimal and falsifiable:

1. Reimplement the relation independently (different language, e.g. Perl/C, or
   different chunking) and reproduce the four zero totals plus the pinned
   `stored` words from §1.
2. Re-run the same in-memory controls and check the exact deltas of §4.1–4.2
   and the recomputed correction words of §4.3. A control that merely yields
   "non-zero" without matching the delta is insufficient.
3. Confirm the discriminant values of §6 **with the tail convention stated**,
   and confirm the T-013/T-117 BE reconciliation.
4. Confirm the fail-closed paths: truncated buffer, mis-sized layout, and
   provenance STOP. Check that no firmware file is written (hashes before and
   after, plus `git status`/mtime if desired).
5. Confirm the disclaimer and scope: no signature/authenticity/enforcement
   claim is made or implied.

Artifacts: `scripts/firmware-format/t121_checksum_regression.py` (this report's
only script) and this file.
