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
