# Independent validation — T-003 (claims C1–C6)

**Validator:** independent-validator (subagent), task **T-003**
**Date:** 2026-11-11
**Scope:** try to break the six claims handed over from T-001 (`research/firmware-format/container-map.md`) and T-002 (`research/icatch/hardware-evidence.md`). Not to defend them.
**Status of this document:** validation only. Nothing here overrides `findings/confirmed.md`; the coordinator promotes.

---

## 0. Environment and tooling (recorded before measurement)

```
$ python3 -VV
Python 3.14.6 (v3.14.6:c63aec69bd5, Jun 10 2026, 08:07:54) [Clang 21.0.0 (clang-2100.1.1.101)]

$ sw_vers
ProductName:    macOS
ProductVersion: 26.6.2
BuildVersion:   25G83
$ uname -m
arm64

$ xxd -v
xxd 2025-08-24 by Juergen Weigert et al.

$ curl --version | head -1
curl 8.7.1 (x86_64-apple-darwin25.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 ...

$ shasum -a 256   # Perl shasum, macOS
```

**Independence.** `tests/verify_claims_c1_c5.py` does **not** import, exec, or shell out to
`scripts/firmware-format/fpupdate_inspect.py`. Method differences:

| T-001 inspector | this validator |
|---|---|
| `mmap` + slice reads | `open()` + `seek()`/`read()` only |
| `struct.unpack("<I", …)` | `int.from_bytes(…, "little")` |
| forward fill-run probe | **backward** `rstrip(b"\xff")` from each boundary |
| `find_fill_runs` with `min_len` | maximal-run scan + explicit maximality assertions |
| grep-style counts | `bytes.find()` offset lists (overlap-aware) |
| 1 ad-hoc script, single implementation | Python implementation **plus** `xxd` / `tail|head|shasum` / `grep -abo` cross-checks |

Key numbers below were therefore observed with at least two unrelated tools.

### 0.1 Input integrity (`PASS`, no mismatch)

```
$ shasum -a 256 firmware/original/*/FPUPDATE.DAT
a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d  firmware/original/1.01/FPUPDATE.DAT  162254474 B
a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9  firmware/original/1.20/FPUPDATE.DAT  163727242 B
72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b  firmware/original/1.30/FPUPDATE.DAT  163630698 B
3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68  firmware/original/2.00/FPUPDATE.DAT  165795434 B
```

All four **sizes and SHA-256 values match** the task brief. Re-checked after all work: identical,
and mtimes are still `Nov 11 09:30:15 2026` → **no write touched `firmware/original/`**. The
script refuses to run if any hash differs (`exit 1`).

---

## 1. Verdict table

| Claim | Verdict | Independent reproduction method | Evidence path | Caveat / what would change it |
|---|---|---|---|---|
| **C1** — header magic; u32 LE pointer table lands on named structures | **PASS (core)** 24/24 | `tests/verify_claims_c1_c5.py` §c1: read 7 u32 slots at `0x10..0x2B` both endiannesses, seek each LE target and compare identifier bytes; `xxd -s 0 -l 0x30` cross-check | `findings/validation.md` §2 | **Sub-assertion C1b FAILS**: "BE would be out of file range" is false for slots `0x14`/`0x18` (§2.3). Also a **miscount** (§2.2). Promote the pointer mapping; do **not** promote the BE argument. |
| **C1b** — "the big-endian reading would be out of file range" | **FAIL** | same script, BE survey over 28 slot readings | §2.3 | BE of `0x14` = `0x2c0a00`, of `0x18` = `0x3c0a00`, both `< filesize` in all 4 files. Would flip to PASS only if the claim is restricted to slots `0x10,0x1C,0x20,0x24,0x28`. |
| **C2** — FAT16 A `[0xA3D20,0x78A3D20)` + B `[0x78A3D20,0x82A3D20)`; BPB sizes = HDR1 `+0x74/+0x78`; `0xFF` fill ends on both boundaries | **PASS** 5/5 | independent 11-field BPB validity decoder; `total_sectors×bps` vs HDR1 fields; backward maximal `0xFF` run scan; `xxd` at both boundaries | §3 | One **doc typo** in T-001 §5.3 (`0x78A51E`; correct `0x78A3F1E`) — does not affect the claim. |
| **C3** — `HDR3 + 0x20 + count×0x70 == DRAMPAR3V`, counts 19/19/21/21 | **PASS** 3/3 | identity recomputed 4/4; **plus** an independent structural check that all 80 records start `A:\`/`B:\`; strides `0x40/0x60/0x80` as negative controls | §4 | None material. |
| **C4** — `0x10` = filesize (1.01) / filesize−`0x500`; `[0x200,0xA2C00)` identical, sha256 `4bdcdb06…8976` | **PASS** 2/2 | length arithmetic 4/4; region hash 4/4 reproduced **twice** (Python and `tail -c +513 \| head -c 666112 \| shasum`); 1-byte-shift negative control | §5 | Range hash pins the exact boundaries (shifted windows differ). |
| **C5-bytes** — string offsets/counts in §3.2 of the iCatch doc | **PASS** 4/4 | Python overlap-aware offset scan; `grep -a -b -o` cross-check; occurrence-count vs line-count demonstrated | §6 | Offsets are **version-dependent**; only the 2.00 values were claimed and only those are asserted. |
| **C5-interpretation** — "does this prove the fitted SoC is V50A?" | **PASS (negative)** — it does **not** | reasoning from the observed 5-entry table + family-token survey | §6.2 | Strengthens T-002's own "INCONCLUSIVE" on V50A. Not evidence either way about the fitted part. |
| **C6** — three SHA-256 values match FCC exhibit metadata (8068450/8068454/8068469) | **INCONCLUSIVE** | `fccid.io` document pages (mirror) read directly; primary `apps.fcc.gov` returns **403** | §7 | Mirror **is** consistent with all three hashes/sizes/page counts. It is not the FCC. Upgrade path in §7.3. |

Machine summary of the run (exit code **0**):

```
== SUMMARY (core checks) ==
  C1   PASS  (4/4 checks)
  C2   PASS  (5/5 checks)
  C3   PASS  (3/3 checks)
  C4   PASS  (2/2 checks)
  C5b  PASS  (4/4 checks)

== SUMMARY (negative controls) ==
  NEG-BE                 OK
  NEG-BPB-SHIFT          OK
  NEG-SIZE               OK
  NEG-STRIDE-0x40        OK
  NEG-STRIDE-0x60        OK
  NEG-STRIDE-0x80        OK
  NEG-LOADER-SHIFT       OK

RESULT: PASS - all core checks and all negative controls behaved as required
```

Reproduce everything in this document with:

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 tests/verify_claims_c1_c5.py ; echo "exit=$?"
```

---

## 2. C1 — header magic and the u32 slot table

### 2.1 What reproduces (PASS)

`[0x000,0x010)` is `53 55 4e 50 20 42 55 52 4e 20 46 49 4c 45 00 00`
(`SUNP BURN FILE\0\0`) in all four files.

Slot values read LE (`xxd -s 0 -l 0x30`, 2.00, corroborated by the script for all 4):

```
00000000: 5355 4e50 2042 5552 4e20 4649 4c45 0000  SUNP BURN FILE..
00000010: 6ad1 e109 002c 0a00 003c 0a00 203d fe08  j....,...<.. =..
00000020: 203d 2a08 20c1 e109 70ca e109 0000 0000   =*. ...p.......
```

| slot | 1.01 | 1.20 | 1.30 | 2.00 | target bytes at LE offset |
|---|---|---|---|---|---|
| `0x10` | `0x9abce8a` | `0x9c2428a` | `0x9c0c96a` | `0x9e1d16a` | `EOF` (1.01) / trailer blob (1.20+) |
| `0x14` | `0xa2c00` | `0xa2c00` | `0xa2c00` | `0xa2c00` | `SUNP BURN HDR 1\0` |
| `0x18` | `0xa3c00` | `0xa3c00` | `0xa3c00` | `0xa3c00` | `SUNP BURN HDR 2\0` |
| `0x1C` | `0x8d43d20` | `0x8ea3d20` | `0x8e83d20` | `0x8fe3d20` | `ae 03 00 ea …` (branch table) |
| `0x20` | `0x82a3d20` | `0x82a3d20` | `0x82a3d20` | `0x82a3d20` | `firstburn\n…` |
| `0x24` | `0x9abbf20` | `0x9c23320` | `0x9c0b920` | `0x9e1c120` | `SUNP BURN HDR 3\0` |
| `0x28` | `0x9abc790` | `0x9c23b90` | `0x9c0c270` | `0x9e1ca70` | `DRAMPAR3V` |

**6 pointers × 4 files = 24/24 targets hold the expected identifier bytes.** Note the `0x1C`
target is identical in pattern (`ae 03 00 ea …`) in **all four** files, not just 1.01 as the
source document showed — that is a small strengthening of T-001's claim.

### 2.2 Miscount found (documentation defect, bytes unaffected)

* The brief's wording — "six u32 LE fields at `0x10,0x14,0x18,0x1C,0x20,0x24,0x28`" — lists
  **seven** offsets. `[0x10,0x2C)` is 28 bytes = **7 u32 slots**.
* The correct decomposition is **1 length slot (`0x10`) + 6 pointer slots**.
* `container-map.md` §2 ("a table of six 32-bit little-endian absolute offsets") is right if
  "six" means pointers, but §3 then tabulates **seven** rows; the brief conflated the two.
* `0x10` is **not** an offset to a named structure. Verified: it equals EOF in 1.01 (no bytes to
  read at the target) and lands on the high-entropy trailer blob in 1.20/1.30/2.00
  (`04 62 e2 30 c9 b1 78 52 …` for 1.20). So "seven fields … are absolute offsets landing on
  named structures" is wrong for slot `0x10`; "six pointer slots" is right.

**Recommended promotion wording:** *"Seven u32 LE slots at `[0x10,0x2C)`: slot `0x10` is a content
length; slots `0x14/0x18/0x1C/0x20/0x24/0x28` are absolute offsets that land on
`SUNP BURN HDR 1`, `SUNP BURN HDR 2`, a branch table, `firstburn`, `SUNP BURN HDR 3`,
`DRAMPAR3V` respectively, in all four files (24/24)."*

### 2.3 C1b FAIL — the big-endian argument is false as stated

The claim: *"the big-endian reading of these fields would be out of file range"*
(container-map §3.1: *"Only the LE reading is in range for all six fields in all four files"*).

Observed, over 7 slots × 4 files = 28 readings:

```
big-endian survey: 8/28 slot readings are still < filesize; 20/28 are out of range
  BE in range: 1.01 slot 0x14 -> 0x2c0a00
  BE in range: 1.01 slot 0x18 -> 0x3c0a00
  BE in range: 1.20 slot 0x14 -> 0x2c0a00
  ... (same two slots in all four files)
```

`0x14` holds `00 2c 0a 00`; read big-endian that is `0x002c0a00` = 2,886,144, which is **inside**
a 162 MB file. Same for `0x18` (`0x003c0a00`). So the range argument does not hold for
`0x14`/`0x18`, and §3.1's four quoted BE values are only the `0x10` slot, not "the values".

Why LE still wins — the correct argument is the **pointer-target test**, not range:

```
$ xxd -s 0x2c0a00 -l 0x20 firmware/original/1.01/FPUPDATE.DAT
002c0a00: 599b 57dd ca0e 38ad cf07 e876 22f5 6f34   Y.W...8....v".o4
$ xxd -s 0x3c0a00 -l 0x20 firmware/original/1.01/FPUPDATE.DAT
003c0a00: 7667 ef28 2680 3a4f 811e 1dd3 7c6d f0f1   vg.(&.:O....|m..
```

High-entropy payload, no identifier. Whereas every LE target begins with a printable `SUNP…` /
`firstburn` / `DRAMPAR3V` string or the branch-table pattern. **24/24 LE hits vs 0/24 BE hits** is
the discriminating evidence.

**Verdict:** C1 core **PASS**; C1b **FAIL**. A claim that cites a false supporting argument should
not be promoted verbatim even though its conclusion survives.

---

## 3. C2 — the two FAT16 volumes (PASS)

Independent 11-field BPB decoder (`jump`, bytes/sector, sectors/cluster, reserved, numFATs, root
entries, media, sectors/FAT, total sectors, `55 AA` at `+0x1FE`, `FSTYPE`), applied at both
boundaries in all four files:

```
-- 1.01
   BPB A @0xa3d20: valid=True bps=512 spc=4 fats=2 fatsz=240 root=512 tot=245760 -> 0x7800000 sig=55aa fstype=b'FAT16   ' oem=b'ICATCH  '
   BPB B @0x78a3d20: valid=True bps=512 spc=2 fats=2 fatsz=40 root=512 tot=20480 -> 0xa00000 sig=55aa fstype=b'FAT16   ' oem=b'ICATCH  '
   HDR1 +0x74=0x7800000 (+0x78=0xa00000) | BPA=0x7800000 BPB=0xa00000
   FF run ending at 0x78a3d20: start=0x665b720 len=0x1248600 last byte=0xff
   FF run ending at 0x82a3d20: start=0x78b3120 len=0x9f0c00 last byte=0xff
-- 1.20   ... identical geometry; FF starts 0x6652720 / 0x78b3120
-- 1.30   ... identical geometry; FF starts 0x6655f20 / 0x78b3920
-- 2.00   ... identical geometry; FF starts 0x7095f20 / 0x78b3920
```

`xxd` cross-check (1.01) — `0xFF` fill ends exactly on each boundary:

```
078a3d10: ffff ffff ffff ffff ffff ffff ffff ffff
078a3d20: e900 0049 4341 5443 4820 2000 0202 0100   <- BPB B
082a3d10: ffff ffff ffff ffff ffff ffff ffff ffff
082a3d20: 6669 7273 7462 7572 6e0a 3231 3730 3932   <- "firstburn"
```

BPB field bytes, `xxd -s 0xA3D20 -l 0x40` (1.01): `e9 00 00 | "ICATCH  " | 00 02 | 04 | 01 00 |
02 | 00 02 | 00 00 | f8 | f0 00 | 3f 00 | 10 00 | 3f 00 00 00` then `00 c0 03 00` at `+0x20`
= 245,760 → ×512 = `0x7800000`. Boot signature `55 aa` at `0xA3F1E`.

**The four independent facts T-001 cited all reproduce**: (1) self-consistent FAT16 geometry;
(2) `total_sectors×512 == HDR1 +0x74/+0x78`; (3) the `0xFF` run stops exactly on both boundaries
(now confirmed with maximality assertions: the byte before the run start is non-`0xFF`, the
boundary byte is non-`0xFF`); (4) a second, differently-geometried BPB starts exactly at
`0x78A3D20`.

Negative controls:
* BPB parsed at `boundary+512` → **invalid** at all four boundaries (no `55 AA` at `+0x1FE`,
  bytes/sector nonsense). So the `+0` alignment is not arbitrary.
* BPB-derived size ≠ `0x0780000+0x200` → the equality is not tautological.

### 3.1 Documentation typo found

`container-map.md` §5.3 says the volume-B boot signature is at **`0x78A51E`**. Observed:

```
$ xxd -s $((0x78A3D20+0x1FE)) -l 2 firmware/original/1.01/FPUPDATE.DAT
078a3f1e: 55aa
```

`0x78A3D20 + 0x1FE = 0x78A3F1E`, not `0x78A51E` (off by `0x600`). §5.2's volume-A value
(`0xA3F1E`) is correct. The claim as handed to me ("55 AA at +0x1FE") is correct; only the
source document's absolute number is wrong. **Fix before promoting.**

---

## 4. C3 — HDR3 stride identity (PASS)

```
1.01: HDR3=0x9abbf20 count=19 span=0x850 pred=0x9abc790 DRAM=0x9abc790 -> MATCH   records 19/19
1.20: HDR3=0x9c23320 count=19 span=0x850 pred=0x9c23b90 DRAM=0x9c23b90 -> MATCH   records 19/19
1.30: HDR3=0x9c0b920 count=21 span=0x930 pred=0x9c0c270 DRAM=0x9c0c270 -> MATCH   records 21/21
2.00: HDR3=0x9e1c120 count=21 span=0x930 pred=0x9e1ca70 DRAM=0x9e1ca70 -> MATCH   records 21/21
```

Beyond re-running the arithmetic, I added an **independent structural check** that does not use the
identity at all: if `0x70` is the true stride, every record must begin with a drive path. All **80
of 80** records begin with `A:\` or `B:\`. With a wrong stride the walk would land mid-record.

Negative controls (required to fail):

```
<control NEG-STRIDE-0x40> OK   fails in all 4 files
<control NEG-STRIDE-0x60> OK   fails in all 4 files
<control NEG-STRIDE-0x80> OK   fails in all 4 files
```

`0x70` is the only stride among the tested set that satisfies the identity in 4/4 — and the only one
that lands on 80/80 well-formed path strings. **PASS.**

---

## 5. C4 — content length and the frozen loader region (PASS)

```
1.01: 0x10=162254474 size=162254474 size-0x10=0x0   loader_sha256=4bdcdb06…8976
1.20: 0x10=163725962 size=163727242 size-0x10=0x500 loader_sha256=4bdcdb06…8976
1.30: 0x10=163629418 size=163630698 size-0x10=0x500 loader_sha256=4bdcdb06…8976
2.00: 0x10=165794154 size=165795434 size-0x10=0x500 loader_sha256=4bdcdb06…8976
```

Cross-checked with no Python at all:

```sh
for v in 1.01 1.20 1.30 2.00; do
  tail -c +513 firmware/original/$v/FPUPDATE.DAT | head -c 666112 | shasum -a 256
done
# all four: 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
```

Negative control: `[0x201,0xA2C00)`, `[0x200,0xA2BFF)` and `[0x201,0xA2BFF)` all hash differently
→ the stated hash pins the exact range rather than "some large constant region".

Note the internal consistency that makes C4 more than arithmetic: in 1.20+ the value at `0x10` is
exactly the offset whose bytes are the trailer blob (`04 62 e2 30 c9 b1 78 52 …` for 1.20, matching
T-001's §6 hexdump) while in 1.01 there are zero bytes remaining. **PASS.**

---

## 6. C5 — bytes and interpretation

### 6.1 C5-bytes (PASS, 4/4)

Python offset scan and `grep -a -b -o` agree exactly.

| Assertion | 1.01 | 1.20 | 1.30 | 2.00 |
|---|---|---|---|---|
| `Supported by iCatchtek, INC` | 1 hit @`0x976a729` | 1 @`0x98d0729` | 1 @`0x98b6729` | 1 @**`0x9AC2011`** → `[0x9AC2011,0x9AC202C)` ✔ |
| `V50M\0V50A\0V50MS\0V50AS\0V38A\0` | 1 @`0x9768762` | 1 @`0x98ce762` | 1 @`0x98b4762` | 1 @**`0x9ABFFE2`** → `[0x9ABFFE2,0x9ABFFFD)` ✔ |
| `IMX283` | 3 | 3 | 3 | 3 |
| `LPDDR3` / `DDR3L` / `Nanya` | 1 / 0 / 0 | 1 / 0 / 0 | 1 / 0 / 0 | 1 / 0 / 0 |

```
$ LC_ALL=C grep -a -b -o -- "Supported by iCatchtek, INC" firmware/original/2.00/FPUPDATE.DAT
162275345:Supported by iCatchtek, INC        # 162275345 = 0x9AC2011, end 0x9AC202C
$ LC_ALL=C grep -a -b -o -- "IMX283" firmware/original/2.00/FPUPDATE.DAT
162373793 / 162373840 / 162373875            # 0x9ADA0A1 / 0x9ADA0D0 / 0x9ADA0F3
```

**Counting caveat confirmed empirically** (T-002 §3.2's warning is real and worth keeping):

```
1.01  IMX283: grep -c=2   grep -a -o|wc -l=3
1.20  IMX283: grep -c=2   grep -a -o|wc -l=3
1.30  IMX283: grep -c=2   grep -a -o|wc -l=3
2.00  IMX283: grep -c=2   grep -a -o|wc -l=3
```

`grep -c` counts *lines*; three occurrences sit on two lines. Any future agent using `-c` on these
images will undercount. The claim's "exactly 3 times" is correct **only** under occurrence
counting, which is the stated method.

**One reading correction:** T-002's table lists `V50A: 2`. That 2 is a **substring artefact**:

```
'V50A' substring hits=2 of which inside 'V50AS'=1 -> standalone 'V50A' = 1
```

There is exactly **one** standalone `V50A` token (plus the `V50A` prefix of `V50AS`). This matters
because "V50A appears twice" could otherwise read as two independent pieces of evidence.

Adjacent counts in T-002's table also reproduce exactly in 2.00: `iCatch`=15, `ICATCH`=6,
`icatch`=3297, `SPCA`=3.

### 6.2 C5-interpretation (PASS as a negative claim)

**Question:** does any of this prove the fitted SoC is specifically `V50A`? **No.** My own
reasoning, from the bytes:

1. **The table demonstrably lists alternatives that cannot coexist on one board.** It contains
   `V38A` — a different family member — next to `V50M/V50A/V50MS/V50AS`. A single installed SoC
   cannot be all five. Therefore the table is an *enumeration of supported parts*, not a record of
   the fitted one. Presence of a name in such a table carries no information about which entry is
   used at runtime.
2. **The context is a support/HAL string pool, not a build configuration.** Extracted literally:

   ```
   nd rawc ipc option, opcode %d↵[m|V50M|V50A|V50MS|V50AS|V38A|OTP_NO_USE|OTP_INVALID|halFlashIrqReg|…
   ```

   (`|` = `0x00`.) That is a NUL-separated `char*` list followed by OTP status strings and a flash
   HAL symbol — the shape of a "name for chip ID" lookup table consumed by a runtime dispatch, not
   a compile-time selection.
3. **The file is a shared SDK image.** It also contains `SPCA6350` and ~3.3 k case-insensitive
   `icatch` hits; the same binary references parts that are certainly not in this camera. A name in
   this binary is not proof of use — the same argument T-002 itself applies to the sensor.
4. **The variant suffix may not even be readable on the package.** T-002 §3.3 records that iCatch
   silicon has historically been marked `SPCAxxxx`, not `Vxx`. So the "`V50A` marking" premise in
   `fcc-notes.md` is itself unverified.
5. **Nothing in the bytes ties `V50A` to a code path that executes.** Proving that would require
   finding the chip-ID read (eFuse/OTP) and the dispatch that consumes it — out of scope here, and
   not attempted.

So the correct grade for "the fitted SoC is V50A" remains **INCONCLUSIVE**, exactly as T-002
concluded. What the bytes *do* support is the weaker, family-level statement: this is iCatch V50
platform code that knows about a part called `V50A`.

### 6.3 What would upgrade C5 (both parts)

* **Bytes:** nothing — already PASS, and the offsets are stable and reproducible.
* **Interpretation:** (a) a readable laser marking with package size and board reference designator
  from an FCC internal photo (T-006); **or** (b) static evidence that a specific variant branch is
  taken — e.g. the OTP/chip-ID read whose return value selects one entry, with the constant
  comparison visible. Until then `V50A` is a supported-part name, not an installed part.

---

## 7. C6 — FCC exhibit hashes (INCONCLUSIVE)

### 7.1 What I actually read

I fetched the three **mirror** document pages (`fccid.io`, not fcc.gov). Verbatim metadata
fields observed:

| Doc ID | Document Type | Pages | File Size | File SHA-256 (mirror) | Matches `fcc-notes.md` §2? |
|---|---|---|---|---|---|
| 8068450 | Internal Photos | 12 | 5,681,481 | `3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257` | **YES** |
| 8068454 | Internal Photos | 11 | 5,734,684 | `4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac` | **YES** |
| 8068469 | Internal Photos | 7 | 3,171,540 | `79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee` | **YES** |

So all three published hashes, all three sizes, and all three page counts in `fcc-notes.md` §2 are
**reproduced from a public source**. Applicant (`Fuji Film Corporation`), FRN `0018418608`, test
firm `DEKRA … LinKou`, `Composite Device: Yes`, and `Available 2025-08-25` also reproduce.

### 7.2 Why this is not a PASS

* `fccid.io` is a **third-party mirror**. It is not the FCC, and its hash field is not an FCC
  attestation. A mirror that names its own cached files after their hash (`…/m/<sha256>.png`) is
  self-consistent by construction, so this is weaker than an independent second source.
* The **primary** FCC route is unreachable from this environment:

  ```
  $ curl -sS -I -m 25 -A "Mozilla/5.0" "https://apps.fcc.gov/eas/GetApplicationAttachment.html?id=8068450"
  HTTP/2 403
  server: AkamaiGHost

  $ curl -sS -I -m 25 -A "Mozilla/5.0" "https://fccid.io/pdf.php?id=8068450"
  HTTP/2 403
  cf-mitigated: challenge          # Cloudflare challenge; no body transfer possible
  ```

  A `webfetch` of the primary URL also returned `403`. So I could **not** download a PDF body and
  hash it locally; the claim is verified at the level of *metadata on a mirror*, nothing stronger.

### 7.3 What would turn C6 into a PASS

Any **one** of:

1. A response from `apps.fcc.gov` / `fcc.gov` (not `fccid.io`) that yields the document bytes;
   then `shasum -a 256` of the body must equal the published value. This is the only true primary
   check.
2. The coordinator's **T-006 download** producing local PDFs whose local SHA-256 equals these
   three values. That proves the *served bytes* match the published hashes and makes the metadata
   trustworthy in practice — but it still does not prove the FCC itself published those hashes, so
   I would grade that "PASS (mirror-served bytes)" rather than "CONFIRMED by FCC".
3. A second, independent mirror (e.g. `fcc.report`, `fccid.ai`) reporting the same hash. Also 403
   from here; would need a different network vantage point.

**Not a blocker for the firmware work.** Every C1–C5 verdict is independent of C6.

### 7.4 Incidental inconsistency noticed (outside C1–C6, flagged not resolved)

`hardware-evidence.md` §1.3 states the application record shows **`Long-Term Confidentiality: Yes`**.
All three mirror document pages I read show `Long-Term Confidentiality: **No**`. These may refer to
different scopes (per-exhibit field vs. application-level letter), but the two statements as
written conflict. Since the block diagrams are nonetheless **"Metadata only"** (i.e. not
downloadable) on the mirror, the *practical* conclusion T-002 drew — assume those exhibits are
unavailable — still stands. I did not edit `hardware-evidence.md`; the coordinator may want the
wording aligned. **Not part of C6 and not a verdict on it.**

---

## 8. Defects found in the source documents (actionable)

| # | Document / location | Defect | Fix |
|---|---|---|---|
| D1 | `container-map.md` §3.1 and T-003 brief | "BE reading is out of file range" / "only LE is in range for all six fields" — **false** for slots `0x14`/`0x18` (BE = `0x2c0a00`, `0x3c0a00`, both in range) | Delete the range argument; keep the pointer-target argument (24/24 vs 0/24) |
| D2 | T-003 brief / `container-map.md` §2–§3 | "six u32 fields at `0x10..0x28`" — there are **7** slots (1 length + 6 pointers) | Say "seven slots: one length + six pointers" |
| D3 | `container-map.md` §5.3 | volume-B boot signature printed as `0x78A51E`; actual `0x78A3F1E` | Correct the absolute offset |
| D4 | `hardware-evidence.md` §3.2 table | `V50A: 2` counts the `V50A` prefix inside `V50AS`; standalone count is **1** | Use token counts, or annotate the substring artefact |
| D5 | `hardware-evidence.md` §1.3 vs mirror pages | `Long-Term Confidentiality: Yes` not reproduced (mirror shows `No`) | Reconcile scope or soften wording (see §7.4) |

None of D1–D5 changes the *conclusion* of the affected claim; D1 and D2 are wording defects that a
careful reader would trip over, and D3 is an arithmetic slip that would break a future automated
check built from the document.

---

## 9. Self-audit — bugs I found in my own validator (kept, per `AGENTS.md`)

Preserved deliberately; both produced **wrong output before being fixed**, and neither was ever
used as evidence for a verdict.

1. **First C5 run reported a false FAIL.** I asserted that the `iCatchtek` string and the variant
   table sit at the *same* absolute offset in all four files. They do not — the payload shifts
   (`0x976a729` → `0x98d0729` → `0x98b6729` → `0x9AC2011`). The claim only names offsets for
   **2.00**. Fixed: exact ranges asserted for 2.00 only; presence-exactly-once asserted for all.
   *Lesson: an over-strict test manufactures failures; the offsets were version-dependent all
   along, and the original agent was right to only quote 2.00.*
2. **First `0xFF` run scan reported every run as exactly `0x400000`.** My backward scan used
   `len(chunk.rstrip(b"\xff")) != n` as "found a non-FF byte", but `trimmed == 0` means the *whole
   chunk* is `0xFF`. It returned after the first 4 MiB chunk in every file. Fixed to `trimmed != 0`.
   After the fix the run starts became `0x665b720 / 0x6652720 / 0x6655f20 / 0x7095f20`, which
   **independently reproduce T-001's §7.1 table** — a check I had not originally intended to make.
   *Lesson: the buggy version also made C2.5 pass; a check whose failure mode is "passes with a
   constant" proves nothing. The maximality assertions added afterwards close that hole.*

A third, harmless issue (a `NameError` in a format string and a `b''`-at-EOF boundary case) is
visible in the iteration history but never affected a reported value.

---

## 10. Files

| Path | Role |
|---|---|
| `tests/verify_claims_c1_c5.py` | the independent verifier (Python stdlib only, read-only, exit 0/2) |
| `findings/validation.md` | this report |

Written by me: those two paths only. No file under `firmware/original/`, `firmware/extracted/`,
`research/`, `scripts/`, `hardware/`, or `findings/{confirmed,hypotheses,failed-attempts}.md` was
created or modified.

---

## 11. Bottom line for the coordinator

* **Safe to promote now:** the container skeleton — header magic, the **six** LE pointer slots and
  their 24/24 targets, the two FAT16 volumes with sizes `0x7800000`/`0xA00000`, the `0xFF` erase
  boundaries, the HDR3 `0x70` stride with counts 19/19/21/21, the `0x10` length/trailer relation,
  and the frozen `[0x200,0xA2C00)` loader hash. All were reproduced with an independent
  implementation plus a second, non-Python tool, with negative controls that fail as required.
* **Promote with corrected wording:** C1 (drop the big-endian range argument; fix the "six vs
  seven" count), and fix D3/D4 in the source documents.
* **Do not promote:** "BE is out of range" (false), and "the fitted SoC is V50A" (INCONCLUSIVE —
  the bytes show a *support table*, not an installed part).
* **Deferred:** C6 stays INCONCLUSIVE until a non-mirror source is reachable; it does not block
  T-004/T-005.

---
---

# T-009 addendum — re-grade of C6 against the local FCC PDFs

**Validator:** independent-validator (subagent), task **T-009** (narrow follow-up to T-003)
**Date:** 2026-11-11 (measurements 18:52–19:05 UTC)
**Question:** do the three owner-supplied PDFs now present locally hash to the three values in
`hardware/fcc-notes.md` §2, and *precisely what does that establish*?
**Relation to T-003:** §7 above is left untouched. This addendum only re-grades C6 with local bytes
and restates the scope. Nothing here overrides `findings/confirmed.md`; the coordinator promotes.

**REA applicability (explicit):** the REA-verification section of my agent definition **does not
apply** to this task, and I did not force REA use. C6 is a document-integrity claim about three PDF
files, not a claim derived from REA; PDFs are not executable components; there is no function
address, cross-reference, instruction sequence or pseudocode to check; and importing a PDF (or any
`FPUPDATE.DAT`) into a disassembler is both pointless and prohibited by `AGENTS.md`. Hashing bytes
and reading document metadata is the appropriate tool for this claim. Rea was neither connected nor
needed, and no target was imported.

---

## A.0 What was measured (inputs)

```
$ stat -f '%N  %z bytes  mtime=%Sm' -t '%Y-%m-%d %H:%M:%S' hardware/fcc-filings/*.pdf
hardware/fcc-filings/Internal-Photos-Part-1-8068450.pdf  5681481 bytes  mtime=2026-11-11 10:42:19
hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf  5734684 bytes  mtime=2026-11-11 10:42:19
hardware/fcc-filings/Internal-Photos-Part-3-8068469.pdf  3171540 bytes  mtime=2026-11-11 10:42:19
```

`hardware/fcc-filings/` contains exactly these three files and nothing else. All three carry an
mtime of 10:42:19 on 2026-11-11, i.e. before this task ran; my work touched nothing in that
directory (re-`stat` after all work: identical, see §A.2.3).

---

## A.1 Claim restated as a testable assertion

> **C6-local.** For each part `P ∈ {1,2,3}`, the file
> `hardware/fcc-filings/Internal-Photos-Part-<P>-<docid>.pdf` has (i) `len(file)` equal to the size
> and (ii) `SHA-256(file)` equal to the digest recorded for `P` in `hardware/fcc-notes.md` §2:
> Part 1 `5,681,481` / `3eaa871c…08d257`; Part 2 `5,734,684` / `4cc17d82…0371ac`;
> Part 3 `3,171,540` / `79097cd2…dcfee`.

| | Observation | Verdict it forces |
|---|---|---|
| **Expected if true** | all 3 sizes and all 192 hex characters (3×64) match; files distinct from each other; hashes stable across re-reads and tools | **PASS** |
| **Contradictory** | any size differing by ≥1 byte, or any differing hex character in any digest | **FAIL** (stop; do not hunt for replacement files) |
| **Contradictory (weaker)** | two of three parts hashing identically (renamed duplicate), or a digest stable under one tool but not another | **INCONCLUSIVE**, tool or fixture problem |
| **Not a valid contradiction** | a file that opens/looks wrong, or whose metadata names a different applicant — that bears on *content identity*, not on this hash claim (§A.6) | does not change C6-local's grade |

---

## A.2 Independent reproduction

### A.2.1 Tooling and independence

The coordinator used `shasum -a 256` (macOS Perl `Digest::SHA`). I did **not** reuse that as my
evidence. Primary measurement is my own script, Python `hashlib`:

```
$ python3 -VV
Python 3.14.6 (v3.14.6:c63aec69bd5, Jun 10 2026, 08:07:54) [Clang 21.0.0 (clang-2100.1.1.101)]

$ python3 -c 'import hashlib; print(hashlib.sha256)'
<built-in function openssl_sha256>          # i.e. CPython delegates to OpenSSL

$ openssl version
LibreSSL 3.3.6
```

**Honest independence accounting.** Three tools were run, but only **two** distinct SHA-256
implementations:

| Tool | SHA-256 core | Independent of my primary? |
|---|---|---|
| `tests/verify_fcc_pdfs.py` (`hashlib`) | OpenSSL | — (primary) |
| `openssl dgst -sha256` | OpenSSL | **No** — same core; its agreement rules out plumbing/usage errors, not an OpenSSL bug |
| `shasum -a 256` | Perl `Digest::SHA` (own C code) | **Yes** |

So the real cross-implementation check is **hashlib vs Perl `shasum`**, and it agrees. I state this
rather than claiming three independent implementations. The script itself uses `open(path,"rb")`
plus a 1 MiB read loop — no `mmap`, no write handle, no temp file, no shell-out for the primary
digest, so it also differs from the coordinator's plumbing.

### A.2.2 Verbatim run and full observed output

```
$ cd /Users/yiweigao/Code/scratch/xhalf-research
$ python3 tests/verify_fcc_pdfs.py ; echo "exit=$?"
python: 3.14.6
--- Part 1  hardware/fcc-filings/Internal-Photos-Part-1-8068450.pdf
    bytes   observed=5681481            expected=5681481            OK
    sha256  observed=3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257
            expected=3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257
            hashlib==expected  OK
            openssl x-check     OK
    header  b'%PDF-1.6\r'
--- Part 2  hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf
    bytes   observed=5734684            expected=5734684            OK
    sha256  observed=4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac
            expected=4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac
            hashlib==expected  OK
            openssl x-check     OK
    header  b'%PDF-1.6\r'
--- Part 3  hardware/fcc-filings/Internal-Photos-Part-3-8068469.pdf
    bytes   observed=3171540            expected=3171540            OK
    sha256  observed=79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee
            expected=79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee
            hashlib==expected  OK
            openssl x-check     OK
    header  b'%PDF-1.6\r'

RESULT: PASS - all three local files match the recorded size and SHA-256
exit=0
```

**First attempt, no retries, no file substitution.** All three parts matched on the first run.

Cross-checks with the two other implementations (run for comparison, not as my primary evidence):

```
$ openssl dgst -sha256 hardware/fcc-filings/*.pdf
SHA256(...Part-1-8068450.pdf)= 3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257
SHA256(...Part-2-8068454.pdf)= 4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac
SHA256(...Part-3-8068469.pdf)= 79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee

$ shasum -a 256 hardware/fcc-filings/*.pdf      # identical three lines
```

Three tools agree. Two of them (`hashlib`, `openssl`) share the OpenSSL core and therefore agree
partly by construction; the load-bearing agreement is with Perl `shasum`, whose SHA-256 is a
separate implementation (see the table in §A.2.1).

### A.2.3 Re-verification after all further work

Re-ran the same command after the structural checks of §A.3: `exit=0`, identical digests, and
`stat` mtimes still `2026-11-11 10:42:19` → **no write touched `hardware/fcc-filings/`**. The
script hard-codes the three expected values and `exit 1`s on any difference.

### A.2.4 Negative controls (checks that the check can fail)

```
$ python3 tests/verify_fcc_pdfs.py --selftest ; echo "exit=$?"
selftest A stable re-read            : OK
selftest B 1-byte change changes hash: OK
selftest C wrong expected rejected   : OK
RESULT: PASS - comparison logic can fail
exit=0
```

* **A** — re-reading the same path yields the same digest (rules out nondeterminism / short reads).
* **B** — `sha256(b"\x00"*64) != sha256(b"\x00"*63 + b"\x01")`: the digest is sensitive to a
  single-byte change, so a match is not "a match because hashing is broken".
* **C** — the same comparison path, given a wrong expected value, reports a mismatch (i.e. the
  `OK` in §A.2.2 is not produced by an always-true predicate).
* Extra, data-level: the three observed digests are **pairwise distinct** and the sizes differ, so
  no part is a renamed copy of another; and a "same file, different name" fixture would have failed.

---

## A.3 Bounded document sanity

### A.3.1 Header and end-of-file structure

| Part | first 9 bytes | last bytes | `startxref` → target |
|---|---|---|---|
| 1 | `%PDF-1.6\r` | `…startxref\r\n5673682\r\n%%EOF\r\n` | `0x5692D2`: `xref\r\n0 382\r\n…` |
| 2 | `%PDF-1.6\r` | `…startxref\r\n5725925\r\n%%EOF\r\n` | `0x575EE5`: `xref\r\n0 430\r\n…` |
| 3 | `%PDF-1.6\r` | `…startxref\r\n3168281\r\n%%EOF\r\n` | `0x305819`: `xref\r\n0 155\r\n…` |

**PDF 1.6** in all three; each file ends in a proper `%%EOF`, and its `startxref` offset is inside
the file and lands on a real `xref` table:

```
Part 1: size 5,681,481  startxref 5,673,682 (0x5692D2)  -> 7,799 bytes before EOF   xref\r\n0 382
Part 2: size 5,734,684  startxref 5,725,925 (0x575EE5)  -> 8,759 bytes before EOF   xref\r\n0 430
Part 3: size 3,171,540  startxref 3,168,281 (0x305819)  -> 3,259 bytes before EOF   xref\r\n0 155
```

> **Self-audit (kept, per `AGENTS.md`):** my first draft of this paragraph asserted that Part 1's
> `startxref` was *out of range*, because I compared a decimal offset against a hex size in my head.
> It is not: 5,673,682 < 5,681,481, and the bytes at that offset are `xref`. The false sentence was
> replaced, not silently deleted, because on re-reading I could not tell whether I had mis-read the
> `xxd` output or mis-divided by 16. **No verdict in this addendum depended on it** — the
> file-completeness conclusion rests on `%%EOF` plus a valid `xref` in all three files, which was
> observed directly either way.

### A.3.2 Page counts — 12 / 11 / 7 (three ways, all agreeing)

No `pdfinfo`/`mutool`/`qpdf`/`ghostscript`, and **no** `fitz`/`pypdf`/`PyPDF2`/`pdfminer` in
`python3` (checked; all `ModuleNotFoundError`). I did **not** speculate by grepping `/Type /Page`
in raw bytes. Instead I used two system-supplied parsers plus the documents' own printed numbering:

```
$ swift --version
swift-driver version: 1.168.6 Apple Swift version 6.4.2 (swiftlang-6.4.2.1.9 clang-2100.4.1.1)

$ swift tests/verify_fcc_pdf_structure.swift hardware/fcc-filings/*.pdf ; echo "exit=$?"
== ...Part-1-8068450.pdf
   pages: 12   locked: false   encrypted: false
   printed pagination: first=[Page: 11 of 40]  last=[Page: 22 of 40]
   Title: Microsoft Word - 24A0408R-Product Photos 佳能-Version (V1.0) - 投
   Author: A316164
   Creator: PScript5.dll Version 5.2.2
   Producer: Acrobat Distiller 17.0 (Windows)
   CreationDate: 2025-02-18 07:24:20 +0000
   ModDate: 2025-02-18 07:24:21 +0000
== ...Part-2-8068454.pdf
   pages: 11   locked: false   encrypted: false
   printed pagination: first=[Page: 23 of 40]  last=[Page: 33 of 40]
   (same Title/Author/Creator/Producer; CreationDate 2025-02-18 07:24:21)
== ...Part-3-8068469.pdf
   pages: 7   locked: false   encrypted: false
   printed pagination: first=[Page: 34 of 40]  last=[Page: 40 of 40]
   (same Title/Author/Creator/Producer; CreationDate 2025-02-18 07:24:21)
exit=0

$ for f in hardware/fcc-filings/*.pdf; do mdls -name kMDItemNumberOfPages "$f"; done
Part 1: kMDItemNumberOfPages = 12
Part 2: kMDItemNumberOfPages = 11
Part 3: kMDItemNumberOfPages =  7
```

| Part | PDFKit `pageCount` | Spotlight `kMDItemNumberOfPages` | printed labels | `fcc-notes.md` §2 | consistent? |
|---|---|---|---|---|---|
| 1 | 12 | 12 | 11→22 (12 pages) | 12 | **yes** |
| 2 | 11 | 11 | 23→33 (11 pages) | 11 | **yes** |
| 3 | 7 | 7 | 34→40 (7 pages) | 7 | **yes** |

**12 / 11 / 7 reproduces.** The third, strongest form of the check is internal: the three files are
consecutive slices of one 40-page report — Part 1 covers printed pages 11–22, Part 2 pages 23–33,
Part 3 pages 34–40, contiguous with no gap or overlap. A 12/11/7 split that was miscounted would
almost certainly break that adjacency.

*Caveat:* PDFKit and the Spotlight importer are both Apple code, so this is not two fully
independent parsers; it is two independent *routes* plus the documents' own pagination, and it is
bounded to "how many pages, and are they contiguous", nothing about page content.

---

## A.4 Provenance — what evidence exists, and what does not

The files are **owner-supplied**; the coordinator says so and I have no contrary evidence. I looked
for local traces of a download source rather than assuming one:

```
$ xattr hardware/fcc-filings/*.pdf
com.apple.provenance            # all three files, same attribute
$ xattr -px com.apple.provenance <each file>
01 02 00 66 5D EE CE 59 9D 39 5F     # identical in all three; opaque, non-textual

$ mdls -name kMDItemWhereFroms -name kMDItemFSCreationDate <each file>
kMDItemWhereFroms     = (null)       # all three
kMDItemFSCreationDate = 2026-11-11 18:42:19 +0000   # all three
```

* **No `com.apple.quarantine`** attribute and **no `kMDItemWhereFroms`** → macOS recorded **no
  source URL** for these files.
* The identical opaque `com.apple.provenance` token and identical creation timestamp show only that
  all three were produced by the same local operation at the same moment. That is consistent with an
  owner copying them into the repo; it says nothing about where they came from.
* **I have no evidence of their download source.** I make no claim that they came from `fcc.gov`,
  from `fccid.io`, from a ZIP, or from a re-share. Anyone who wants that should ask the owner for the
  URL and the download date — that is the only way to get it.

---

## A.5 Verdicts

| Sub-claim | Verdict | Basis |
|---|---|---|
| **(a) C6-local** — the three local files' bytes hash (SHA-256) to the three `fcc-notes.md` §2 values, at sizes 5,681,481 / 5,734,684 / 3,171,540 | **PASS (3/3 parts)** | Python `hashlib` primary, Perl `shasum` cross-check (the one genuinely independent implementation — see §A.2.1); sizes exact; `--selftest` shows the comparison can fail; re-verified unchanged after all work (§A.2) |
| **(a′) page counts 12 / 11 / 7** | **PASS** (bounded) | PDFKit `pageCount`, Spotlight metadata, contiguous printed pagination 11–22 / 23–33 / 34–40 (§A.3.2) |
| **(b) "the FCC published these hashes"** | **INCONCLUSIVE — and probably mis-stated** | see §A.5.1 |

Per part: **Part 1 PASS, Part 2 PASS, Part 3 PASS** for (a).

### A.5.1 Claim (b): can owner-supplied files ever establish it? **No.**

Three separate reasons, in increasing order of importance:

1. **Hash equality is content-only and symmetric.** `SHA-256(local) == X` says the local bytes are
   the bytes that were hashed to produce `X`. It carries no information about *who* produced `X`.
   No amount of local hashing can turn a digest into an attribution.
2. **The trust anchor is unchanged from T-003 — it is still `fccid.io`.** The values in
   `fcc-notes.md` §2 were obtained (T-003 §7.1) from `fccid.io` document-metadata pages; T-003
   observed the same three values there. So what is now established is a chain:
   `fccid.io metadata field` = `fcc-notes.md §2` = `local file bytes`. That chain is only as good as
   the mirror's hashing and its docID→file mapping. It is a real strengthening — the local objects
   are demonstrably the objects the mirror describes — but the anchor did not move.
3. **"The FCC published these hashes" is likely false in the literal sense.** The FCC's EAS
   publishes *documents*, not SHA-256 digests, as far as anything observed here shows. The only
   place any of these three digests was ever *seen published* is a third-party mirror's metadata
   page. So even a perfect `fcc.gov` download would establish "*FCC-served bytes hash to these
   values*", not "*the FCC published these hashes*". The proposition attributes an act to the FCC
   that no observation supports.

One documented probe of the primary route, re-run today, still blocked — so (b) remains untestable
from this environment:

```
$ date -u
Wed Nov 11 18:58:36 UTC 2026
$ curl -sS -o /dev/null -D - -m 20 -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" \
    "https://apps.fcc.gov/eas/GetApplicationAttachment.html?id=8068450"
HTTP/2 403
server: AkamaiGHost
content-type: text/html
content-length: 410
```

No response body was fetched; nothing was hashed from it. This is one attempt, not an effort to
work around the block.

### A.5.2 Re-reading my own T-003 §7.3 wording

T-003 §7.3 upgrade path #2 said: *"The coordinator's T-006 download producing local PDFs whose local
SHA-256 equals these three values … I would grade that 'PASS (mirror-served bytes)' rather than
'CONFIRMED by FCC'."*

That prediction was directionally right and its caveat was right, but **one word in it is now
wrong: "mirror-served"**. The local files are *owner-supplied* with no recorded source (§A.4), so I
cannot say they were served by the mirror. The accurate label for what I have now measured is:

> **PASS (local bytes match the pre-recorded values, which trace to `fccid.io` metadata; owner-supplied
> copies, source URL unknown; not an FCC attestation).**

So: the *scope* I predicted in §7.3 has been achieved for the byte-identity half; the *provenance
adjective* I used was too strong and is corrected here rather than quietly reused.

---

## A.6 Caveat for the photo-inspection line (T-008) — flagged, not resolved, not my verdict

In the course of the bounded sanity check I read document **metadata and the text layer** (not
photographs, not chip markings — that is T-008's scope and I did not touch it). Two facts the
coordinator should see before relying on these documents as "the X half's internal photos":

1. **PDF `Title` metadata names a Canon document:** `Microsoft Word - 24A0408R-Product Photos
   佳能-Version (V1.0) - 投` (佳能 = "Canon"), `Author: A316164`,
   `Creator: PScript5.dll Version 5.2.2`, `Producer: Acrobat Distiller 17.0 (Windows)`,
   created 2025-02-18 07:24 UTC.
2. **The extractable text names no applicant.** The text layer is a short per-page template; page 1
   of each part reads exactly `Report No.: 24A0408R-Product Photos` / `(N) EUT Photo` /
   `Page: N of 40` (80 characters). Across all pages, `24A0408R` occurs exactly 12/11/7 times — once
   per page, which independently re-confirms the page counts.
   Searches for `W2Z-02100008`, `W2Z02100008`, `X-HF1`, `FF240003`, `Fujifilm`, `FUJIFILM` return
   **0 hits** as ASCII, UTF-16LE and UTF-16BE in all three files.

   *Negative control on my own probe:* a bare 3-character `W2Z` search does return 0/1/1 hits.
   For random bytes the expected count of a given 3-byte ASCII string in a ~5.7 MB file is
   ≈ 5.7e6 / 256³ ≈ 0.34, so those hits are **chance, not evidence** — which is exactly why the
   13-character needle matters and why "Part 1 has no W2Z" must *not* be read as "Part 1 is a
   different device".

Two competing explanations, both consistent with the bytes:

* **(i) Right documents, recycled template.** DEKRA (the test lab of record) reused a Word template
  from an earlier Canon filing; the `Title` field is leftover template text. This is common in test-lab
  reports and would explain "Product Photos" (vs FCC's exhibit label "Internal Photos") and the
  absence of any applicant string in a photo-only text layer.
* **(ii) Wrong documents.** The PDFs are a Canon product-photo report that does not depict an X half.

**I cannot distinguish (i) from (ii) without looking at the images, which is T-008's task.** What I
*can* say is that the documents are internally coherent (one 40-page report, contiguous slices) and
that they are byte-identical to what the recorded hashes describe — so if the coordinator's docID
mapping is right, they are the files the mirror associates with 8068450/8068454/8068469. **What
would settle it:** at least one page showing the FCC ID label `W2Z-02100008` and/or the model
`X-HF1` / `FF240003` (T-008). Until then, T-008's component identifications should not be described
as "confirmed from the X half's FCC photos" — they would be "read from owner-supplied PDFs whose
applicant identity is not yet corroborated from the page content".

---

## A.7 What would still upgrade the remaining scope

| Goal | What would do it |
|---|---|
| (b) FCC-served bytes | A `fcc.gov`/`apps.fcc.gov` response yielding the document body, hashed locally to the same three digests. Requires a network vantage point that is not Akamai-403'd (e.g. owner's machine, or a jurisdiction/IP where EAS is reachable). |
| (b) FCC *published hashes* | Would require an FCC-published digest list or signed receipt. I have seen no evidence such a thing exists for EAS exhibits; absent that, this sub-claim should be **reworded**, not pursued. |
| Provenance of the local copies | Owner statement of download URL + date, or a browser download record. Cannot be recovered locally (§A.4). |
| Document identity (are these the X half?) | T-008 visual check for `W2Z-02100008` / `X-HF1` / `FF240003` on a page. |
| A truly third-party page-count check | Install `poppler-utils` or `pypdf` (not installed, and not installed by me), or fetch the mirror's page count again. Current evidence is three agreeing routes, two of them Apple's. |

---

## A.8 Files

| Path | Role | Status |
|---|---|---|
| `tests/verify_fcc_pdfs.py` | independent hash/size/header verifier, Python stdlib only, read-only, exit 0/1/2, `--selftest` negative controls | **new (T-009)** |
| `tests/verify_fcc_pdf_structure.swift` | bounded PDFKit structural check: page count, printed pagination, Info metadata; read-only | **new (T-009)** |
| `findings/validation.md` | this addendum appended; T-003 §§0–11 untouched | appended |

`tests/verify_claims_c1_c5.py` (T-003) was **not** modified — C1–C5 behaviour is exactly as it was,
so its exit-0 result is still reproducible as documented in §0.

Nothing was written to `firmware/`, `hardware/`, `research/`, `scripts/`, or
`findings/{confirmed,hypotheses,failed-attempts}.md`; the three PDFs are read-only inputs and their
mtimes are unchanged.

---

## A.9 Proposed corrections for the coordinator (not applied by me)

**`findings/confirmed.md` item 7** — the substance stands; two edits are needed (the "pending"
clause is now false, and "published" should be attributed). Proposed replacement:

> 7. **Local FCC photo PDFs match the recorded hashes (T-009 re-graded).** The three owner-supplied
>    files under `hardware/fcc-filings/` hash to the values recorded in `hardware/fcc-notes.md` §2:
>    Part 1 `3eaa871c…08d257` (5,681,481 B), Part 2 `4cc17d82…0371ac` (5,734,684 B), Part 3
>    `79097cd2…dcfee` (3,171,540 B); all `%PDF-1.6`, page counts 12/11/7 confirmed three ways
>    (PDFKit, Spotlight metadata, contiguous printed pagination 11–22 / 23–33 / 34–40 of one 40-page
>    `Report No.: 24A0408R-Product Photos`). Independently re-graded by T-009 with Python `hashlib`
>    plus a Perl `shasum` cross-check and negative controls (`tests/verify_fcc_pdfs.py`, exit 0).
>    **Scope:** this establishes that the local bytes are the bytes described by the `fccid.io`
>    metadata from which §2's values were taken (T-003 §7.1). It
>    does **not** establish that the FCC published these hashes or that the FCC served these bytes:
>    no primary `fcc.gov` source is reachable (403, re-probed by T-009 2026-11-11 18:58 UTC), the
>    local files' download source is not recorded, and the PDFs' own metadata/text layer names no
>    applicant (Title reads `…Product Photos 佳能…`; no `W2Z-02100008`/`X-HF1` anywhere in text or
>    bytes). Photo *contents* remain unverified — see T-008.

**`hardware/fcc-notes.md` §2 heading** ("Published SHA-256 hashes of the three photographic PDFs")
should say **by whom**: *"SHA-256 values recorded from the `fccid.io` mirror's document metadata
(not an FCC-published attestation). Verify downloaded copies against these before analysis."*

**Overall C6 grade I would record:** `PASS (scoped)` for the byte-identity claim, `INCONCLUSIVE` for
the FCC-attribution claim — i.e. C6 as originally worded is **half-validated**, and the half that
is now validated is the half the photo work actually depends on.

---
---

# T-010 addendum — independent re-verification of T-008's photographic claims (V1–V6)

**Validator:** independent-validator (subagent), task **T-010** (follow-up to T-003 / T-009)
**Date:** 2026-11-11
**Subject:** `research/icatch/photo-inspection.md` (T-008), claims V1–V6 as restated in the T-010 brief.
**Stance:** attempt to **break** the claims. T-008's text was treated as a hypothesis to test, never as
evidence. Every transcription below is my own reading of the 1:1 renders.
**Status of this document:** validation only. Nothing here overrides `findings/confirmed.md`; the
coordinator promotes. T-003 (§§0–11) and T-009 (A.0–A.9) are untouched; this is an append.

**REA applicability (explicit, per my updated agent definition).** The REA-verification section
**does not apply** to this task and I did not use REA. V1–V6 are claims about what ink/oxide is
visible in photographed packages, not about functions, addresses, cross-references, instruction
sequences or pseudocode derived from REA; there is no binary function to inspect, no address to
resolve, and no REA evidence trail to re-trace. Importing a PDF, PNG or `FPUPDATE.DAT` into a
disassembler would be meaningless and is prohibited by `AGENTS.md` §Reverse Engineering Tooling.
The applicable independence rules for *this* task are (i) my own eyes on the pixels, (ii) my own
parser for the PDF container, (iii) negative controls that could have produced FAIL. All three were
used. The only firmware fact I lean on (the `V50M/V50A/V50MS/V50AS/V38A` table) is a byte fact I
verified myself in T-003 §6.1 and re-ran today (§B.4.3) — not an REA-derived claim.

---

## B.0 Method — what "independent" means here, and its limits

### B.0.1 Tooling actually used

| Purpose | Tool | Notes |
|---|---|---|
| Read renders / crops | the file-reading tool (renders the PNG to me at native size) | no OCR, no vision API, no text extraction of markings |
| Integer crops (viewing aids only) | `sips -c H W --cropOffset Y X` | **crop only, zero resampling**; outputs deleted after use, hashes recorded in §B.8 |
| PDF page/caption/resource extraction | **my own** `tests/t010-provenance.py` (stdlib only) | does not import/exec `research/icatch/scripts/*` |
| Raw image-object extraction | same script (`dct` mode) | pulls `DCTDecode` streams straight out of the PDF |
| Hash checks | `shasum -a 256`, Python `hashlib` | two implementations (Perl `Digest::SHA`, OpenSSL) |
| External spec sanity (V5 only) | `websearch` → `fujifilm-x.com`, `fujifilm-dsc.com` | official Fujifilm pages; used only to grade the *model link*, see §B.2.5 |

**No upscales.** T-008's `*-2x` / `*-3x` crops were deliberately never opened. Everything I report
was read from `research/icatch/pages/*.png` (the 1:1 strip reassemblies) or from integer crops of
those files, or from strip JPEGs extracted directly from the PDF.

### B.0.2 My parsing of the container differs from T-008's

`tests/t010-provenance.py` walks `N 0 obj` records, takes each page dict, inflates its `/Contents`
and recovers the `Tj`/`TJ` strings, and reads `/Resources` → `/XObject` name→object maps. Two
implementation facts worth recording because they are failure modes:

* These PDFs use **bare-CR line endings** (`%PDF-1.6\r`, `1 0 obj\r<<…`). My first object regex
  anchored on `^` under `re.MULTILINE` (which only matches after `\n`) and found **0 pages** — a
  silent false negative. Fixed to anchor on `[\r\n]`; then 12/11/7 pages. **This bug existed only in
  my own tool and was fixed before any verdict below** (self-audit, per `AGENTS.md`).
* `/Resources` is an *indirect* object on these pages, so an inline `/XObject` grep finds nothing
  (`xobjects=0` on every page dict). The strip→page mapping must be resolved through the resource
  object; T-008's sidecars do this correctly, and I re-derived it independently (§B.1).

### B.0.3 Blinding — honest disclosure

**I was not blinded.** The claims (including the exact expected strings `V50A`,
`NT5CC256M16ER-EK`, `TC58NVG2S0H`, `AP6256`) were in my brief before I looked at any image. A
reader who knows the expected string is a bad instrument. I mitigated this three ways and state the
residual risk rather than hiding it:

1. **Projection control (CTRL-1, §B.7):** on the lower-magnification whole-board frame of the *same
   package* (photo 54) the marking is **not** legible — I could not read `V50A` there. If I were
   reading the claim rather than the pixels, that frame would also have "said" `V50A`.
2. **Character-level alternatives** are enumerated per claim (§B.2); where two readings survive I
   say so and downgrade, instead of rounding to the claim (this produced two INCONCLUSIVE
   sub-results: the `SYN43456` suffix and the `I/1` in `M?FKM96:00`).
3. **A second, non-visual check on the same bytes** (§B.1): the strip JPEGs pulled out of the PDF by
   my parser show the same fragments, so at least the *content* is not an artefact of T-008's assembly.

Residual limitation: a genuinely blinded second reader is still absent. Nothing in this addendum
substitutes for one, and the markings below should be treated as "reproduced by an unblinded but
adversarial reader", not "double-blind confirmed".

---

## B.1 Provenance spot-check — do these PNGs come from those PDFs?

I did not take the sidecars' word for it. Chain re-derived from the PDF bytes upward.

### B.1.1 Source files (re-hashed today)

```
$ shasum -a 256 hardware/fcc-filings/*.pdf
3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257  …Part-1-8068450.pdf   5681481 B
4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac  …Part-2-8068454.pdf   5734684 B
79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee  …Part-3-8068469.pdf   3171540 B
```

Identical to T-009 §A.2.2. No writes: mtimes still `2026-11-11 10:42:19`.

### B.1.2 Page → caption mapping, extracted by me

`python3 tests/t010-provenance.py pages <pdf>` recovers the complete text layer. Across **all 30
pages** the only strings are:

```
'Report No.: 24A0408R-Product Photos'   'Page: N of 40'   '(2N-1) EUT Photo'   '(2N) EUT Photo'
```

plus `RF Module` / `RF ANT` on **Part 1 p.9 (= report p.19, photos 37/38)** and **Part 2 p.10
(= report p.32, photos 63/64)**. Pagination reproduces exactly: Part 1 = pp. 11–22 (photos 21–44),
Part 2 = pp. 23–33 (45–66), Part 3 = pp. 34–40 (67–80) — 30 pages, 60 photos, contiguous.

So the two key renders tie to captions as follows, **from my extraction, not T-008's table**:

| Render | Sidecar `src_pdf` / `pdf_page` / `figure_index` | My caption extraction of that PDF page | Photo no. |
|---|---|---|---|
| `pages/p2-p08-f1.png` | Part 2, page 8, fig 1 | Part 2 page **8** of the file = printed **`Page: 30 of 40`**, captions `(59) EUT Photo` / `(60) EUT Photo` | **60** (lower) ✔ |
| `pages/p2-p07-f1.png` | Part 2, page 7, fig 1 | printed **`Page: 29 of 40`**, captions `(57)` / `(58)` | **58** ✔ |
| `pages/p3-p07-f0.png` | Part 3, page 7, fig 0 | printed **`Page: 40 of 40`**, captions `(79)` / `(80)` | **79** ✔ |

### B.1.3 Strip objects → page resources → sidecar, resolved independently

Page object 176 is the document's 8th page (its dict: `/Contents 183 0 R /Resources 184 0 R
/Type/Page`, and its contents print `Page: 30 of 40`). Resource object **184** contains:

```
/XObject<</Im1 200 0 R /Im501 336 0 R … /Im510 345 0 R  /Im511 346 0 R … /Im520 355 0 R>>
```

which is **exactly** the object-number set in T-008's two sidecars for that page
(`p2-p08-f0.json` = Im501…Im510 = objs 336–345; `p2-p08-f1.json` = Im511…Im520 = objs 346–355).
The sidecars' per-strip `cm` matrices also place all 10 strips at the same `e=117.18`, `a=375.137`
with `f` descending by 28.02 pt — a vertical stack of 1564×117 strips, i.e. the figures are
reassembled bottom-up, consistent with the printed `y0`.

### B.1.4 Content-level check: strip JPEGs pulled straight from the PDF

I extracted four `DCTDecode` streams by object number, wrote them as `.jpg`, and looked at them.
Nothing in this path touches `mkfig.py` or `sips`:

```
$ python3 tests/t010-provenance.py dct hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf 350 351 340 341 tests/t010-crops/raw
obj 350: bytes=25147 jpeg_soi=True filter=DCTDecode W=1564 H=117 sha256=fce0b5ab…c6b357
obj 351: bytes=23627 jpeg_soi=True filter=DCTDecode W=1564 H=117 sha256=677fdcfc…e6fba8c
obj 340: bytes=28057 jpeg_soi=True filter=DCTDecode W=1564 H=117 sha256=745e8c35…7eb66eff
obj 341: bytes=29392 jpeg_soi=True filter=DCTDecode W=1564 H=117 sha256=b75ca2d7…73f1eab
```

What those four strips show (my reading):

* **obj 350 / 351** (page 8, second figure = photo 60): the SoC body with the rotated marking
  fragments `…:00` and `…96:00` plus the top of an `A` — i.e. the same marking column as
  `p2-p08-f1.png`, in the expected vertical band.
* **obj 340 / 341** (page 8, first figure = photo 59): `V50A` and the house-mark at the right of the
  strip (the SoC), and `227` / `-EK` / `L TW` on the DRAM — the same objects as `p2-p08-f0.png`.

**Conclusion (PASS):** the renders are the embedded JPEG strips of the pages the sidecars claim,
and the markings live in the PDF's own image streams. A wrong-page or wrong-figure mix-up would have
to survive caption text, resource-dictionary object numbers, strip geometry **and** raw-stream
content simultaneously.

### B.1.5 Derived-file hash spot-check (recomputed today)

```
cf042a12349c1d2c329519388e8e66492f8646a7eb5556f0dcd1487dbb007476  pages/p2-p08-f1.png   = manifest line 73 ✔
36ae8f919dfe3fcb431792913326acfb92385e0feb4e049374256262db27f9d9  pages/p2-p07-f1.png   = manifest line 71 ✔
1e9096478e197075dc247d16b19f2a0963c3573f94bfddfa4a26dae6635180ed  pages/p2-p08-f0.png   = manifest line 72 ✔
1c19d425c49a7f0998646d951140f34fd3e18ff977474b4e2b2edc6b46ea0115  pages/p2-p05-f0.png   = manifest line 66 ✔
8ac2e16d9ae33a27fe4b6f0b3f56a5134b14cf12d79b74e3170e720298511d87  pages/p2-p05-f1.png   = manifest line 67 ✔
2391c3fa3297a5940037cc73f0bc49ac25edc2d2458d1589ef2921766e8ab7e6  pages/p2-p10-f0.png   = manifest line 76 ✔
c69567f39805aef42f03b8bbdf141c224433b1b01c1c235965d7818518a421c8  pages/p2-p11-f0.png   = manifest line 78 ✔
98da7b78420d4581e83f5c897ffb011c3fa666cb8d2b3e85ee7653caecb7bca4  pages/p1-p09-f0.png   = manifest line 58 ✔
5959f8de8183a98893d9e9ed6f679bd66b6205c0a10e63310a11cf55d17369c1  pages/p1-p08-f1.png   = manifest line 57 ✔
d1b9bd565eb6a8ff69305e70807645b6c3e14eb2c0b736a0745a798b9bb1e213  pages/p3-p07-f0.png   = manifest line 92 ✔
4f4bfd9b4c263684b7a0e3f65f8409775c784cb828367c33bc427af31585dc41  pages/p3-p05-f0.png   = manifest line 88 ✔
1e7b625ab439138e0b3c41abf83e5b5c939ed432b7e7a02dc905a0888e841fb6  pages/p3-p05-f1.png   = manifest line 89 ✔
```

12/12 match the manifest. The manifest is consistent with the tree, so the images I read are the
images T-008 says they are.

---

## B.2 Per-claim verdicts

Verdict vocabulary is the brief's: **PASS** (reproduced by me from the images), **FAIL** (images
contradict it), **INCONCLUSIVE** (not resolvable at 1:1, or not resolvable by this route).

### B.2.1 V1 — SoC marking `V50A` on the largest area-array package — **PASS (marking) / PROVISIONAL (function)**

**Restated testably.** *In `pages/p2-p08-f1.png` (= Part 2, PDF p.8, lower figure, photo 60) the
largest IC is a square package with no visible leads, and its laser marking reads, on three rotated
lines, `V50A` / `M?FKM96:00` / `2329`, plus a vendor house-mark. In `p2-p05-f1.png` (whole board,
photo 54) this package is the largest IC in either view.*

| | |
|---|---|
| **Expected if true** | four legible characters `V50A`; `2329`; a non-textual logo; no gull-wing leads; package area clearly greater than the DRAM/NAND beside it |
| **Contradictory** | `V50A` is not there, or is part of a longer/other string; package is leaded; a bigger IC exists |
| **Images inspected** | `pages/p2-p08-f1.png` (1:1, full frame); crop `soc-mark.png`, 300×420 at (570,450), sha256 `7517b035…461e2`; crop `soc-house.png`, 300×300 at (570,780), sha256 `cc39530a…5b052`; `pages/p2-p05-f1.png` (1:1, full frame); raw strips `obj350`, `obj351` from the PDF (§B.1.4) |

**My transcription (character by character).**

```
line 1:  V  5  0  A                       # all four glyphs unambiguous
line 2:  M  [I|1]  F  K  M  9  6  :  0  0 # 2nd char NOT resolvable: I and 1 share a glyph here
line 3:  2  3  2  9                       # 9 confirmed by closed bowl + straight tail
mark:    crest/shield outline enclosing a circle enclosing a vertical almond/leaf shape
```

* Line 1 alternative readings considered: `VSOA` — rejected, the `5` has the flat top bar and lower
  bowl that `S` lacks, and the second glyph's top stroke is horizontal-flat, not curved; `V5OA` —
  rejected, the third glyph is the narrow digit `0` as used in `2329`, not the wider letter `O`.
* Line 2: I record `M[I|1]FKM96:00`. The `:` is two dots (not `;` or `,`), and the trailing `00` is
  clear. **This matches T-008's own flagged ambiguity** — no disagreement, but the character is
  genuinely unresolved at 1:1 and should never be promoted to a definite `I` or `1`.
* Package: square, flat, **no leads** on any visible edge (BGA/LGA class — balls face the board and
  are not photographed). In `p2-p05-f1.png` it is visibly the largest package: clearly greater in
  area than either NANYA (≈1.6:1 rectangle) and than the NAND, and there is no second BGA of that
  class on either board side.
* House-mark: my reading is a **shield/crest outline enclosing a circle containing a vertical
  almond/leaf**, not "a circle with a central dot". Cosmetic disagreement only (§B.3), the point
  T-008 needs — a branded, non-generic part — survives.

**Strongest alternative reading that survives.** *The marking is not necessarily the part name.*
`V50A` could be a die/lot/revision code that happens to coincide with a name in iCatch firmware;
nothing on the package says "SoC". Likewise "largest BGA + adjacent NAND + adjacent DRAM" is a very
strong inference to "application processor" but not a proof — an ISP, a companion die or a
multi-die package would look similar. This is exactly why **T-008's split (marking CONFIRMED,
"is the application processor" PROVISIONAL) is the right split**, and I endorse it (§B.4.1).

**Verdict.** **PASS** that the photograph shows a leadless square package marked `V50A` /
`M[I|1]FKM96:00` / `2329` + house-mark, and that it is the widest IC visible. **PROVISIONAL
(strong)** that this device is the camera's application processor. Reproduced from the 1:1 render
*and* from raw PDF strips, so provenance is not the weak link; interpretation is.

**What would change it.** A second unblinded-free reader disagreeing on any of `V`, `5`, `0`, `A`;
an iCatch datasheet/package drawing naming a `V50A` in a 15–18 mm BGA; any legible `Uxx`
designator; or a bottom-side photo showing a second large die site.

---

### B.2.2 V2 — two distinct `NT5CC256M16ER-EK` packages, one per board side — **PASS**

**Restated testably.** *There exist two physically distinct packages, each marked `NANYA 2227` /
`NT5CC256M16ER-EK` / `21606100EP L TW`, one on each side of the main board: DRAM#1 beside the SoC
(photos 54/59) and DRAM#2 in a different neighbourhood (photos 53/58). Consequently the
`fcc-notes.md` §3.2 "2× Nanya DDR3L ⇒ 1 GiB" line is restored and H6's LPDDR3 premise is
contradicted **for the photographed unit**.*

| | |
|---|---|
| **Expected if true** | identical full part strings on two packages; the two sightings belong to **different, non-overlapping** board neighbourhoods; a whole-board frame per side, each showing only **one** NANYA |
| **Contradictory** | the two sightings resolve to the same package (same side / same neighbourhood); or one label differs; or a third NANYA appears |
| **Images inspected** | `pages/p2-p08-f0.png` (photo 59, 1:1); `pages/p2-p07-f1.png` (photo 58, 1:1); `pages/p2-p05-f0.png` (photo 53, whole board, 1:1); `pages/p2-p05-f1.png` (photo 54, whole board, 1:1); crops `dram1-mark.png` 380×560 @(540,500) sha256 `a94695af…cdb0a`, `dram2-mark.png` 400×640 @(440,300) sha256 `eefb24d6…2337`, `p53-dram2-neighbourhood.png` 420×460 @(300,320) sha256 `7b5c892a…28f4`; raw strips `obj340`,`obj341` |

**My transcription — both packages read identically:**

```
NANYA 2227
NT5CC256M16ER-EK        # 3rd glyph is the digit 5 (flat top bar), not S
21606100EP L TW         # "TW" = Taiwan assembly; 5th glyph 6, then 1 0 0
```

Alternative readings considered: `N15CC…` (i.e. `1` for `T`) — rejected *only weakly*: at 1:1 the
second glyph's crossbar is present but the glyph is narrow; `NT5CC` is the form consistent with
Nanya's `NT5C` prefix family and with T-008's reading. I flag this because `T`/`1` confusion is
exactly the kind of thing that survives a single reader. `-EK` vs `-EX`: the final pair is clearly
`EK`.

**The distinctness argument — rebuilt by me, not adopted from T-008.** This is the crux, because the
labels are *byte-identical in content* (same lot `2227`, same `21606100EP`) and therefore prove
nothing by themselves (CTRL-4):

1. **Photos 53 and 54 are both complete-board framings.** In each, all four board edges are visible
   against the cutting mat; both boards measure ≈6 × 5 cm against the 1 cm grid. They are the same
   PCB, shown whole.
2. **Their component sets are mutually exclusive.** Photo 54 contains the `V50A` package and the
   NAND; photo 53 contains **neither, anywhere in frame**. Photo 53 contains a shielded I/O can
   (USB-C class) at one edge; photo 54 shows no such can. A single face of a board cannot both
   contain and not contain a 15–18 mm BGA. **Therefore 53 and 54 are opposite faces.** (If they were
   instead two *different* boards, the two DRAMs would be even more certainly distinct — the
   conclusion survives either way.)
3. **Photo 59 is photo 54's side, rotated ~180° and zoomed.** Independent anchors: the red battery
   wires are top-right in 54 and bottom-left in 59; the SoC is centre-left in 54 and at the right
   edge in 59; the DRAM is upper-right in 54 and lower-left in 59; the NAND sits between them in
   both. A 180° rotation maps all four consistently. So photos 59/60 = face B.
4. **Photo 58 is photo 53's neighbourhood.** Both frames contain the same **2-D code `M9EQ4`** with
   its dotted alignment marks, the same long multi-contact connector, and the same metal I/O can
   (bottom-right in 58, top-left in 53 — again a rotation). So 53/58 = face A, one physical package.
5. **No frame anywhere shows two NANYA packages at once**: the whole-board views each show exactly
   one, and the macros are too tight to contain both. So the count is 2, not 3, and not 1.

**One descriptor I could not reproduce.** T-008 calls DRAM#2's neighbour an "SD-card socket". At 1:1
that neighbour is a long (~1.4 cm) low-profile connector with a row of fine contacts; I cannot tell
an FFC/board-to-board connector from a card socket at this resolution, and the X half's SD interface
is on a *separate* board per Part 1 p.11 (`PGS SD CARD BD`). **Treat "beside the SD socket" as
unverified prose.** It does not carry V2: the distinctness rests on (1)–(5).

**Capacity.** `NT5CC256M16ER-EK` decodes as 256M × 16 = 4 Gbit = 512 MiB per package, so 2 ⇒ 1 GiB.
That is a datasheet-convention inference, **not** read off the photo; it agrees with
`fcc-notes.md` §3.2. I did not open the Nanya datasheet this session; T-009/T-008 did not either as
far as I can see. The 32-bit (2 × x16) bus claim is likewise *not* observable here — the ball field
faces the board and no photo shows routing (T-008 says so too, and I confirm no photo in the set
shows it).

**Verdict.** **PASS** — two distinct packages, both carrying the claimed full part number, one per
board face; 1 GiB follows under the stated part decode. H6's "LPDDR3-based / possibly in-package"
premise is contradicted **for the photographed unit**; the *X-half-specific* falsification inherits
the DUT caveat (§B.2.5) — see §B.4.2 for the wording I recommend.

**What would turn it into FAIL.** A whole-board frame showing two NANYA packages on one face (would
imply 3 total and break the "one per side" story); a legible second label differing in part number;
or evidence that photo 53's board is not the main board.

---

### B.2.3 V3 — NAND `TC58NVG2S0H` + `BA16` — **PASS**

**Restated.** *In photo 59 (`p2-p08-f0.png`) a package is marked with the Toshiba `F` mark,
`1927KLE`, `ZN3516 CHINA`, `TC58NVG2S0H`, `BA16`, with a pin-1 dot.*

| | |
|---|---|
| Expected | all four text groups legible; Toshiba logo; pin-1 dot |
| Contradictory | a different part number, or `BA16` absent |
| Inspected | `pages/p2-p08-f0.png` (1:1); crop `nand-mark.png` 420×360 @(540,110) sha256 `71fbb244…8994`; raw strip `obj340` |

**My transcription.**

```
[F logo]  1927KLE
ZN3516 CHINA
TC58NVG2S0H
        BA16          # 3rd char: 1 or I — same glyph as the 1 in 1927, so "1" is the better reading
[white pin-1 dot, bottom-left]
```

Alternatives considered: `TC58NVG2SOH` (`O` for `0`) — Toshiba's part numbering uses digit `0`
here, and the glyph matches the `0` in `ZN3516`'s… (no zero there) and in `S0H`, so `S0H` stands;
`BAI6` vs `BA16` — unresolved at glyph level, recorded as a minor transcription ambiguity (§B.3).
`BA16` semantics remain **UNKNOWN** — I did not consult a Toshiba document, and capacity is not
asserted here.

**Verdict: PASS** (presence and characters as claimed). No alternative reading threatens it.

---

### B.2.4 V4 — AP6256 module containing Synaptics SYN43456, fitted in situ — **PASS (module + prefix) / INCONCLUSIVE (suffix)**

**Restated.** *(a) In photo 63 a module shield reads `AP6256` / `L3184034L` / `2415`. (b) In photo 65
the shield is off and a leadless chip inside the module's shield frame reads `SYNAPTICS` /
`SYN43456…` / `2404003 P35` / `ST5GA` / `01-045-04`. (c) The same marking set is visible on a module
fitted beside the lens in photo 37.*

| | |
|---|---|
| Expected | three shield lines legible; `SYNAPTICS` + `SYN43456` prefix legible; chip inside the shield footprint; same shield text in situ |
| Contradictory | different module name; chip outside the module; no Synaptics device |
| Inspected | `pages/p2-p10-f0.png` (photo 63, 1:1); crop `ap6256-shield.png` 360×340 @(600,280) sha256 `56f0c837…5dd0c`; `pages/p2-p11-f0.png` (photo 65, 1:1); crops `syn-chip.png` 340×340 @(610,310) sha256 `64f31d0b…82ff`, `syn-part.png` 200×340 @(660,320) sha256 `b026e333…2d5`; `pages/p1-p09-f0.png` (photo 37, 1:1) + crop `insitu-module.png` 340×300 @(1090,470) sha256 `04ac2d3f…fceb`; `pages/p1-p08-f1.png` (photo 36, 1:1, also shows the module) |

**My transcriptions.**

```
photo 63 shield:   AP6256 / L3184034L / 2415                      # all three lines unambiguous
photo 37 shield:   AP6256 / L3184034L / 2415   (rotated 90°)     # same three lines, in situ
photo 65 chip:     SYNAPTICS
                   SYN43456XKUB6        <-- my reading; suffix unresolved
                   2404003 P35
                   ST5GA                 (2nd char could be 1: S15GA)
                   01-045-04             (final char partly obscured by flux/corrosion)
                   [white pin-1 dot, top-right]
```

**Disagreement with T-008 on the suffix (explicit).** T-008's primary string is
`SYN43456XVUBG` with "chars 10–14 least certain; could read `XKUB6`". I read **`XKUB6`**
(`X`,`K`,`U`,`B`,`6`) and cannot see `VUBG`: the 10th character shows two diagonals meeting a stem
(K) rather than a simple V, and the last character is closed at the bottom like `6`, not open like
`G`. **But at 1:1 these glyphs are ~8 px wide and I do not trust either reading.** Verdict for the
suffix: **INCONCLUSIVE**. Consequence: none for V4's substance — the identification that matters is
`SYNAPTICS` + `SYN43456`, both of which are clear, and package-level marking strings of this kind
change with package/revision anyway.

**Composition claim (AP6256 *contains* SYN43456).** Supported by geometry, not by a datasheet: in
photo 65 the chip sits on the green module PCB **inside** the silver shield-frame footprint whose
size matches the shield in photo 63, on the same blue carrier. Alternative considered: the SYN
device could be a separate IC on the carrier *outside* the module — rejected, it is inside the
solder-frame outline. This is an inference from co-location; a module datasheet would make it a
fact. (External corroboration, not evidence: AMPAK's AP6256 is a 43456-based combo, and Synaptics
acquired Broadcom's wireless-IoT line — consistent, but I did not verify either document.)

**"The same module in situ."** Photo 37 shows an identical marking set (`AP6256/L3184034L/2415`)
on a module mounted beside the lens, on the page the report itself labels `RF Module` / `RF ANT`
(verified in my text extraction, §B.1.2). Strictly, "the same module" can only mean *same part*, not
*same physical unit* — that distinction is unprovable from photos and irrelevant to the claim.

**Verdict: PASS** that an AMPAK `AP6256` module (`L3184034L`, `2415`) carrying a Synaptics
`SYN43456…` device is fitted; **INCONCLUSIVE** on the 5-character suffix.

---

### B.2.5 V5 — DUT identity: no FCC ID label; Fujinon nameplate; NP-W126S battery — **PASS (bounded) / split justified**

**Restated.** *(a) No page in the three PDFs shows `W2Z-02100008`, `FF240003`, `X-HF1` or any FCC ID
label. (b) Photo 36's nameplate reads `FUJINON ASPHERICAL LENS` / `SUPER EBC f=10.8mm 1:2.8`.
(c) Photo 79's battery reads `FUJIFILM` / `NP-W126S`.*

| | |
|---|---|
| Expected | those two label texts exactly; zero label/FCC-ID exhibits; text layer free of the four strings |
| Contradictory | a label page exists; nameplate/battery text differs |
| Inspected | `pages/p1-p08-f1.png` (photo 36, 1:1) + crop `lens-nameplate.png` 460×300 @(590,110) sha256 `7c6d190a…cd53`; `pages/p3-p07-f0.png` (photo 79, 1:1); `pages/p1-p09-f0.png` (photo 37); the 60-cell contact sheet `pages/contact-all-30pages.png`; text layer of all 30 pages (§B.1.2) |

**My transcriptions.**

```
lens:    FUJINON ASPHERICAL LENS
         SUPER EBC  f=10.8mm 1:2.8
battery: FUJIFILM · 產品名稱: 可充式鋰電池組 · 產品型號: NP-W126S
         額定電壓: 7.2 V · 額定容量: 1200mAh · 製造日期: 2024年1月
         JAPAN ONLY · LI-ion 20 · 中國製造 / MADE IN CHINA · R33950
         進口商: 恆昶實業股份有限公司 · 台北市民權東路6段38號 · (02) 2791-1188
         2LMP16/37/48 保固貼紙, 撕毀無效
```

**Negative claim (a).** My own extraction of all 30 pages yields **only** template text (§B.1.2):
no `W2Z-02100008`, no `FF240003`, no `X-HF1`, no applicant name, no model name. The contact sheet
shows no regulatory-label exhibit — the only label-like subjects are the two battery faces. This
reproduces T-008's claim.

> **Scope limit, stated because it is the easy place to over-claim:** the contact sheet is 300 px
> per cell. That is enough to rule out a *label photograph* (a sticker close-up would be obvious),
> but **not** enough to rule out a 2 mm FCC-ID silkscreen on a PCB. So (a) is verified as "no label
> exhibit", and remains unverified as "no FCC ID string anywhere on any board". The claim as worded
> is the former, and internally-photo exhibits normally exclude the label exhibit — expected, as
> T-008 says.

**External spec check (the only place I left the documents).** Fujifilm's own pages confirm the
X half (product number `FF240003`) is `FUJINON` fixed 10.8 mm (32 mm equiv) F2.8 + supplied
`NP-W126S`; NP-W126S nominal capacity is **1260 mAh (min. 1200 mAh)**, nominal 7.2 V. So:
* the lens+battery combination is genuinely the X half's, not a coincidental compact's;
* the `1200mAh` on the label is **not** an anomaly — it is the minimum rating that Fujifilm itself
  publishes, so a Japan/Taiwan-market label printing it is normal (CTRL-5, §B.7).

**Is T-008's grading split justified?** **Yes.** "The photographed unit is a Fujifilm camera bearing
the X half's lens nameplate and battery" is a direct observation and deserves `CONFIRMED`.
"No regulatory identifier is legible → model-level identity cannot be `CONFIRMED`" is also correct,
and `PROVISIONAL (strong)` is the right cap: the lens+battery+`FF240003` combination is specific, but
a regional variant or a pre-production unit could share it, and nothing in the exhibit names the
model. I would add one sentence T-008 implies but does not state: **the page content positively
contradicts the `佳能`/Canon `Title` string**, which is what downgrades explanation (ii) in my
T-009 §A.6 ("wrong documents") rather than merely leaving it open.

**Verdict: PASS** for (a), (b), (c) as bounded above; **split justified**.

---

### B.2.6 V6 — sensor not identified by the photos — **PASS (the correct outcome is INCONCLUSIVE)**

**Restated.** *No photograph shows a readable sensor part number: photo 75 shows the die behind a
glass window, photo 76 a stamped metal can, and the flex codes are assembly/flex identifiers. The
correct outcome is INCONCLUSIVE, not a negative result against IMX283.*

| | |
|---|---|
| Expected | no `IMX…`/`OV…`-style sensor PID anywhere; die face blank/glazed; can opaque |
| Contradictory | a sensor PID legible in any frame |
| Inspected | `pages/p3-p05-f0.png` (photo 75, 1:1) + crop `sensor-flex-code.png` 260×320 @(1130,380) sha256 `3a351fbe…734c`; `pages/p3-p05-f1.png` (photo 76, 1:1); contact sheet for the rest |

**My transcription (flex).** `…D1620ZA/X1 18` (prefix obscured at the crop edge, reads `OVL`/`0VL`),
`94VTM-0` (UL flammability code), `mk1V3`. No sensor vendor string anywhere; the die face behind the
glass carries no marking in the visible band; photo 76's can is plain metal with 4 tabs and a flex
tongue.

**Alternative considered:** `D1620ZA` could be read as a device number. Rejected as a *sensor* PID:
the X half's sensor is a 1-inch-class device, whereas this string sits on the orange flex next to
`94VTM-0` (a UL film rating) and `mk1V3` (a flex revision) — i.e. a flex/assembly code block. Even
if it were a part number it names the flex, not the die.

**Verdict: PASS** — i.e. T-008's *INCONCLUSIVE* is the correct grade, and it is **not** evidence
against H5. H5 stays `PROVISIONAL (strong), firmware-only`. Note the asymmetry for the coordinator:
this claim's PASS means "the check failed to resolve", so nothing about the sensor should be
promoted from it.

---

## B.3 Transcription disagreements with T-008 (complete list, including harmless ones)

| # | Item | T-008 | My reading | Effect on verdict |
|---|---|---|---|---|
| 1 | Synaptics suffix | `SYN43456XVUBG` (chars 10–14 uncertain, "could read `XKUB6`") | `SYN43456XKUB6`; 2 of 5 suffix glyphs not trustworthy | None on V4 substance; suffix stays INCONCLUSIVE. **Do not promote the full string.** |
| 2 | NAND 4-char code | `BA16` (unflagged) | `BA16`, 3rd char `1`/`I` ambiguous | None; flagged as character risk |
| 3 | `ST5GA` | `ST5GA` | `ST5GA` (could be `S15GA`) | None |
| 4 | SoC line 2 | `MIFKM96:00` primary, `M1FKM96:00` alt | unresolved `M[I|1]FKM96:00` | None — same ambiguity, recorded as unresolved |
| 5 | SoC house-mark | "shield containing a dot/eye" | crest/shield enclosing a circle enclosing an almond/leaf | Cosmetic |
| 6 | `S0011A` as a **side-A** marker | §3 table: side A (photo 53) carries `S0011A`; side B carries `YG03A0QE40J111` | **`S0011A` also appears on side B** (`p2-p08-f0.png`, rotated, beside the FPC connector — crop `p59-left-silkscreen.png` 220×380 @(170,190), sha256 `88ae5743…231b`) | Weakens that *descriptor*; **strengthens** same-PCB/opposite-side reading (a board part number printed on both faces). V2 unaffected. |
| 7 | DRAM#2 "beside the SD socket" | asserted | connector type not determinable at 1:1; SD interface is on a separate board per Part 1 p.11 | Descriptor unverified; V2 does not depend on it |
| 8 | `01-045-04` | 7 chars | same, final char partly obscured | None |
| 9 | DRAM line 3 | `21606100EP L TW` | identical | None |
| 10 | Package size ≈17 mm | ≈17.0–17.5 mm, ±8 % | not re-measured (out of scope for V1) — but note T-008's own "unresolved tension" vs the 15×15 mm V50M brief remains live | Does not affect V1/DDR3L; **does** weaken the variant narrowing (§B.4.4) |

Item 6 is the only disagreement with *structural* content, and it points the opposite way from a
refutation: it makes the "same PCB, two faces" reading stronger.

---

## B.4 Are T-008's grading splits justified? (the coordinator's actual question)

### B.4.1 `CONFIRMED` marking vs `PROVISIONAL` "this is the application processor" — **justified**

The two statements have different failure modes. "Those characters are printed on that package in
that photograph" is a bounded observation I reproduced from two independent pixel paths and whose
provenance I re-derived from the PDF's own object graph. "That package is the CPU" is an inference
resting on three unverified links: (i) largest BGA + adjacent NAND/DRAM ⇒ processor; (ii) `V50A` is
a part name rather than a lot/revision code; (iii) the firmware token is about *this* silicon. None
of (i)–(iii) is established by a photograph. Splitting the grade is correct and I would resist any
attempt to promote the functional claim as `CONFIRMED`.

### B.4.2 But `H6 FALSIFIED` is graded too strongly — **inconsistent with T-008's own caveat**

§7.6 of T-008 writes "**H6 … FALSIFIED**", flat, while §2.3 caps every model-level claim at
`PROVISIONAL (strong)` because no page carries a regulatory identifier. H6 is a claim *about the
X half*. What I verified is: **on the photographed unit**, two `NT5CC256M16ER-EK` DDR3L packages are
fitted, which contradicts H6's "LPDDR3-based, possibly in-package" premise. The step from that to
"H6 is falsified for the X half" runs through the DUT identification, which is `PROVISIONAL`.
Recommended wording in §B.6. This is the single most actionable grading defect in T-008.

### B.4.3 The firmware cross-check (§6.5 of T-008) is real but weak — and slightly circular

The co-occurrence is genuine: I re-ran it today —

```
$ LC_ALL=C grep -a -b -o -- "V50M.V50A.V50MS.V50AS.V38A" firmware/original/2.00/FPUPDATE.DAT
162267106:V50M V50A V50MS V50AS V38A          # 162267106 = 0x9ABFFE2, matches T-003 §6.1
```

— so the token exists exactly where T-003 recorded it. But three limits apply, all previously
established in my T-003 §6.2 and none of them removed by the photo:

1. The table enumerates *alternative* parts that cannot coexist on one board (`V38A` is a different
   family). It is a dispatch/support list; membership carries almost no information about the fitted
   part.
2. `V50A` must be read carefully: `V50A` occurs once standalone plus once as the prefix of `V50AS`
   (T-003 D4). "Appears in firmware" ≠ "installed".
3. **Circularity risk:** T-002 proposed `V50A` *from* that firmware table; the photo is now read as
   `V50A` by readers who knew the expected string. The marking is the load-bearing evidence, and the
   firmware should be treated as *consistency*, not as independent corroboration. My unblinded
   reading suffers the same hazard, which is why CTRL-1 matters.

### B.4.4 `M`/`MS` excluded, `A` vs `AS` undiscriminated — the logic needs tightening

Two problems with §4.1, neither fatal:

* **Redundancy:** if the marking reads `V50A`, the DRAM topology adds nothing to excluding `M`/`MS` —
  the marking already names an `…A` part. The DRAM observation only matters if you doubt the
  marking's meaning, in which case it cannot simultaneously be trusted to name `A` rather than `AS`.
  Presenting the two as converging evidence for "A-class" overstates the case.
* **Unstated assumption:** "an in-package-DRAM part would not need external DDR3L" is plausible
  engineering judgement, not evidence. Nothing here proves a `V50M` *cannot* drive external DRAM.
  So grade "M/MS unlikely" as an inference, not a result.

T-008 is right that `A` vs `AS` is undiscriminated, and right to record the 17 mm-vs-15 mm tension
rather than smooth it. Recommendation: promote "marking reads `V50A`; `V50A` is a name in iCatch
firmware's variant table; the board carries external DDR3L rather than in-package DRAM", and do
**not** promote "the fitted part is V50A or V50AS, therefore not V50M/V50MS" as a conclusion.

---

## B.5 Defects / actionable items found

| # | Where | Issue | Suggested handling |
|---|---|---|---|
| T10-D1 | `photo-inspection.md` §7.6 | H6 graded `FALSIFIED` flat while model identity is `PROVISIONAL` | use the hedged wording in §B.6 |
| T10-D2 | `photo-inspection.md` §4.1 | "external DRAM ⇒ M/MS excluded" mixes an observation with an assumption, and is redundant with the marking | demote to inference; drop it from the promotion text |
| T10-D3 | `photo-inspection.md` §4.4 / §3 table | `SYN43456XVUBG` printed as the primary string | write `SYN43456` + "suffix unresolved (`XKUB6`/`XVUBG` both possible)" |
| T10-D4 | `photo-inspection.md` §3 table | `S0011A` treated as a side-A marker | note it also appears on side B (photo 59); it is a board-level silkscreen |
| T10-D5 | `photo-inspection.md` §3 table | "beside the SD socket" | delete or soften to "beside a long multi-contact connector; type not resolvable" |
| T10-D6 | `photo-inspection.md` §6.5 | firmware co-occurrence presented as corroboration | label it *consistency, not independent evidence*; note the circularity risk (§B.4.3) |
| T10-D7 | `photo-inspection.md` §2.1 | "no other current Fujifilm body uses that combination" — now checkable | replace with the Fujifilm spec citation (10.8 mm F2.8 / `NP-W126S` / product no. `FF240003`) |

---

## B.6 Recommended promotion wording (for the coordinator; nothing here is applied by me)

**V1 — promote the marking, not the function.**
> Main board SoC marking: `V50A` / `M[I|1]FKM96:00` / `2329` + vendor house-mark, laser-etched on a
> square **leadless** area-array package that is the largest IC on either board face. Read at 1:1 in
> `research/icatch/pages/p2-p08-f1.png` (Part 2, printed page 30, photo 60) and reproduced
> independently in T-010 from the PDF's own `DCTDecode` strips (object 350/351). The second character
> of line 2 is **not resolvable** (`I` or `1`). The identification of this package as the
> **application processor** is `PROVISIONAL` (largest BGA + adjacent NAND + two adjacent DRAMs, no
> reference designator legible); **CPU architecture remains UNKNOWN**.

**V2 — promote the observation; hedge the conclusion.**
> Two physically distinct DDR3L packages, one on each face of the main board, both marked
> `NANYA 2227 / NT5CC256M16ER-EK / 21606100EP L TW` (1 GiB aggregate under `fcc-notes.md` §3.2).
> Evidence: photo 59 (face B, beside the SoC), photo 58 + photo 53 (face A). Distinctness rests on
> face identity (whole-board framings 53/54 have mutually exclusive component sets; the `M9EQ4`
> 2-D code appears in 53 and 58 only), **not** on the labels, which are identical. T-010 reproduced
> this from 1:1 renders and from raw PDF strips. Bus width and whether both devices sit on the SoC's
> controller are **not** observable and remain unknown.

**H6 — do not write "FALSIFIED" without the DUT qualifier.**
> On the photographed unit, system RAM is 2 × `NT5CC256M16ER-EK` DDR3L. H6's premise (LPDDR3-based,
> possibly in-package) is therefore **contradicted for that unit**; because the unit's model-level
> identity is `PROVISIONAL`, the X-half-specific falsification is graded `PROVISIONAL (strong)`.

**V3 — promote as read.**
> NAND: `TC58NVG2S0H` + `BA16`, `1927KLE`, `ZN3516 CHINA`, Toshiba mark, pin-1 dot (photo 59). `BA16`
> semantics and device capacity are **unverified**.

**V4 — promote the module and the prefix only.**
> Wireless module: AMPAK `AP6256` (`L3184034L`, `2415`) with a Synaptics `SYN43456…` device inside
> its shield footprint (photos 63, 65); identical marking set fitted beside the lens (photo 37; page
> annotated `RF Module`/`RF ANT`). The 5-character suffix after `SYN43456` is **unresolved**
> (`XKUB6` per T-010, `XVUBG` per T-008) — do not promote it.

**V5 — promote the bounded identity statement.**
> The photographed unit is a **Fujifilm** camera carrying the X half's lens nameplate
> (`FUJINON ASPHERICAL LENS` / `SUPER EBC f=10.8mm 1:2.8`, photo 36) and a `FUJIFILM NP-W126S`
> battery (photo 79), with no `W2Z-02100008` / `FF240003` / `X-HF1` / FCC-ID label anywhere in the
> exhibit (30/30 page text layers contain only report template text, re-extracted by T-010).
> Model-level identity: `PROVISIONAL (strong)`. The PDF `Title` `…佳能…` is contradicted by page
> content and remains a template artefact.

**V6 — promote as a negative-route result.**
> The FCC photographs **do not identify the image sensor**: die behind a glass window (photo 75),
> stamped metal can (photo 76), flex codes `…D1620ZA/X1 18` / `94VTM-0` / `mk1V3` only. This is a
> **failed check, not a negative result**; H5 (`IMX283`, `PROVISIONAL strong`, firmware-only) is
> unchanged.

---

## B.7 Negative controls actually run (including two that could have produced FAIL)

| ID | Control | Result |
|---|---|---|
| **CTRL-1** | Projection control: apply V1 to the *lower-magnification* frame of the same package (`p2-p05-f1.png`, photo 54, 1:1) | `V50A` **not legible** there (only the faint house-mark). My V1 reading is therefore magnification-dependent, not claim-driven. |
| **CTRL-2** | Provenance control: extract raw `DCTDecode` strips from the PDF myself and read them (§B.1.4) | Same fragments (`…:00`, `…96:00`, `V50A`, `-EK`, `L TW`) → renders are not a substituted document. |
| **CTRL-3** | Side control (could have killed V2): are photos 53 and 54 the same board face? | **No** — 54 contains the 15–18 mm BGA and the NAND, 53 contains neither anywhere, both are complete-board framings of the same ~6×5 cm PCB. V2 survives; had this failed, V2 would be FAIL (one package, not two). |
| **CTRL-4** | Label-count trap: try to prove "two packages" from the labels alone | **Impossible** — both labels are identical down to the lot code. Count must come from topology. Recorded so no future reader treats "two readable labels" as independent evidence. |
| **CTRL-5** | Spec sanity on V5: battery label says `1200mAh`, retail NP-W126S is `1260mAh` — a real mismatch would undercut the battery identification | **No contradiction**: Fujifilm rates NP-W126S `1260 mAh (min. 1200 mAh)`; a JP/TW-market label printing the minimum is consistent. Control *failed to break* the claim, which is the correct outcome for a sound claim but is recorded so it is clear the check was made. |
| **CTRL-6** | Text-layer negative: search all 30 extracted page texts for `W2Z-02100008`, `FF240003`, `X-HF1` | 0 hits; only template strings + `RF Module`/`RF ANT`. |
| **CTRL-7** | Off-by-page control: does the sidecar's page/figure match the caption? | Yes for pages 8, 7 and Part 3 page 7 (§B.1.2). A one-page offset would have shown photo numbers off by two. |

---

## B.8 Files, artifacts, and reproducibility

| Path | Role |
|---|---|
| `tests/t010-provenance.py` | my own PDF object/page/`/Contents`/`/XObject` walker + `DCTDecode` strip extractor (stdlib only, read-only) |
| `tests/t010-crop.sh` | deterministic **integer** crops of the 1:1 renders (viewing aids; no resampling) |
| `findings/validation.md` | this addendum (T-003/T-009 untouched) |

Reproduce:

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 tests/t010-provenance.py pages hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf
python3 tests/t010-provenance.py dct   hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf \
        350 351 340 341 tests/t010-crops/raw
tests/t010-crop.sh "" tests/t010-crops
shasum -a 256 research/icatch/pages/p2-p08-f1.png research/icatch/pages/p2-p07-f1.png
```

Crop record (all coordinates are `offsetX,offsetY` into the named 1:1 render; crops are
interpolation-free, so their pixel content is a subset of the render's):

| crop | source render | W×H @ (x,y) | sha256 | used for |
|---|---|---|---|---|
| `soc-mark.png` | p2-p08-f1 | 300×420 @ (570,450) | `7517b035…461e2` | V1 |
| `soc-house.png` | p2-p08-f1 | 300×300 @ (570,780) | `cc39530a…5b052` | V1 |
| `dram1-mark.png` | p2-p08-f0 | 380×560 @ (540,500) | `a94695af…cdb0a` | V2 |
| `dram2-mark.png` | p2-p07-f1 | 400×640 @ (440,300) | `eefb24d6…2337` | V2 |
| `p53-dram2-neighbourhood.png` | p2-p05-f0 | 420×460 @ (300,320) | `7b5c892a…28f4` | V2 |
| `p59-left-silkscreen.png` | p2-p08-f0 | 220×380 @ (170,190) | `88ae5743…231b` | V2 / §B.3 item 6 |
| `nand-mark.png` | p2-p08-f0 | 420×360 @ (540,110) | `71fbb244…8994` | V3 |
| `ap6256-shield.png` | p2-p10-f0 | 360×340 @ (600,280) | `56f0c837…5dd0c` | V4 |
| `syn-chip.png` | p2-p11-f0 | 340×340 @ (610,310) | `64f31d0b…82ff` | V4 |
| `syn-part.png` | p2-p11-f0 | 200×340 @ (660,320) | `b026e333…2d5` | V4 |
| `insitu-module.png` | p1-p09-f0 | 340×300 @ (1090,470) | `04ac2d3f…fceb` | V4 |
| `lens-nameplate.png` | p1-p08-f1 | 460×300 @ (590,110) | `7c6d190a…cd53` | V5 |
| `sensor-flex-code.png` | p3-p05-f0 | 260×320 @ (1130,380) | `3a351fbe…734c` | V6 |
| `raw/strip-obj340.jpg` | Part 2 PDF, obj 340 | 1564×117 (raw) | `745e8c35…7eb66eff` | §B.1.4 |
| `raw/strip-obj341.jpg` | Part 2 PDF, obj 341 | 1564×117 (raw) | `b75ca2d7…73f1eab` | §B.1.4 |
| `raw/strip-obj350.jpg` | Part 2 PDF, obj 350 | 1564×117 (raw) | `fce0b5ab…c6b357` | §B.1.4 |
| `raw/strip-obj351.jpg` | Part 2 PDF, obj 351 | 1564×117 (raw) | `677fdcfc…e6fba8c` | §B.1.4 |

The crop PNGs and raw JPEGs were **deleted after inspection** (they are derived data; regenerate
with the two commands above and compare the hashes). Nothing under `research/`, `hardware/`,
`firmware/` or `findings/{confirmed,hypotheses,failed-attempts}.md` was created or modified.

### B.8.1 Self-audit (kept, per `AGENTS.md`)

* My first page enumerator returned **0 pages** because of bare-CR line endings in these PDFs
  (§B.0.2). It was fixed before any verdict; if I had trusted it, I would have reported
  "cannot tie sidecars to pages" as an evidence gap that did not exist.
* My first reading of the DRAM line 2 was `N15CC256M16ER-EK` (from the whole frame); re-reading the
  native crop made `NT5CC…` the better reading. Both readings are recorded because the `T`/`1`
  ambiguity is real and a different reader could legitimately land on either.
* I considered reporting the `1200mAh` battery label as a FAIL and did not, only after checking
  Fujifilm's published "1260 mAh (min. 1200 mAh)" rating (CTRL-5). Recording it because a validation
  report that only lists checks that *worked* is not a validation report.

---

## B.9 Bottom line for the coordinator

| Claim | Verdict | Promote? |
|---|---|---|
| **V1** `V50A` marking on the largest leadless package | **PASS** (marking) / PROVISIONAL (function) | **Yes**, marking only, with `M[I|1]FKM96:00` written as unresolved |
| **V2** two distinct `NT5CC256M16ER-EK`, one per face | **PASS** | **Yes**, with the distinctness argument stated as face identity, and the bus-width/routing caveat |
| **V3** NAND `TC58NVG2S0H` + `BA16` | **PASS** | **Yes**; `BA16` meaning and capacity stay UNKNOWN |
| **V4** `AP6256` + Synaptics `SYN43456…` in situ | **PASS** (module + prefix) / INCONCLUSIVE (suffix) | **Yes**, prefix only; do **not** promote `SYN43456XVUBG` |
| **V5** Fujifilm unit, no FCC-ID label, split grade | **PASS** (bounded); split **justified** | **Yes**; model identity stays PROVISIONAL (strong) |
| **V6** sensor unidentified → INCONCLUSIVE is correct | **PASS** | **Yes** as "photo route exhausted"; H5 untouched |

**Three things I would block if they appeared in `findings/confirmed.md` as written in T-008:**
1. "H6 **FALSIFIED**" without the DUT qualifier (T10-D1).
2. "`V50A` or `V50AS`, therefore not `V50M`/`V50MS`" as a photo-derived conclusion (T10-D2).
3. "`SYN43456XVUBG`" as the device string (T10-D3).

Everything else in T-008's photographic line reproduced from the pixels, including the parts of it
that were least convenient for T-008 (its own withdrawn RAM correction and its refusal to identify
the sensor). The weakest link in the whole chain is not any marking — it is that no page carries a
regulatory identifier, so every statement here is about "the photographed unit", and the step to
"the X half" is the one no photo in this exhibit can make.
