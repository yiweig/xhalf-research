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

---
---

# T-011 addendum — independent re-verification of D1–D4 (filesystem map + 1.30→2.00 diff)

**Validator:** independent-validator (subagent), task **T-011** (follow-up to T-003 / T-009 / T-010)
**Date:** 2026-11-11
**Subjects:** `research/firmware-format/fat-parse.md` (T-007) and `research/version-diff/changed-ranges.md`
(T-004), claims D1–D4 as restated in the T-011 brief, plus the `0x78A51E` typo item.
**Stance:** attempt to **break** the claims. T-007's and T-004's text were treated as hypotheses, not
as evidence. Nothing below is taken on the author's authority; every number was measured here.
**Status of this document:** validation only. Nothing here overrides `findings/confirmed.md`; the
coordinator promotes. T-003 (§§0–11), T-009 (A.0–A.9) and T-010 (B.0–B.9) are untouched — this is an append.

**REA applicability (explicit, per my updated agent definition).** The REA-verification section
**does not apply** to this task and I did not use REA. D1–D4 are claims about FAT16 on-disk structures
and about byte-level differences between two firmware images. There is no REA-derived function,
address, cross-reference, instruction sequence or pseudocode being re-checked: `FPUPDATE.DAT` is a
container whose filesystem metadata is parsed with ordinary struct reads, and `AGENTS.md` forbids
importing the container (or any un-identified component) into a disassembler. The applicable
independence rules here are: my own parser, a different algorithmic route per claim, second-tool
cross-checks, and negative/positive controls that could have produced FAIL. All were used.
No firmware bytes were executed, disassembled, or extracted.

---

## 0. Inputs, tooling, and what "independent" means here

### 0.1 Input integrity — `PASS`, hard stop not triggered

Re-hashed before any analysis and again after all work (`shasum -a 256` + `stat`); sizes and digests
are exactly those in the brief:

```
$ shasum -a 256 firmware/original/*/FPUPDATE.DAT
a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d  firmware/original/1.01/FPUPDATE.DAT   162254474 B
a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9  firmware/original/1.20/FPUPDATE.DAT   163727242 B
72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b  firmware/original/1.30/FPUPDATE.DAT   163630698 B
3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68  firmware/original/2.00/FPUPDATE.DAT   165795434 B
```

mtimes unchanged (`Nov 11 09:30:15 2026`); `firmware/extracted/` still empty. The verifier re-checks
all four hashes at start and exits 1 on any mismatch — it did not, so no claim below is measured
against a substituted image.

### 0.2 Tooling versions (verbatim)

```
python3 -VV
Python 3.14.6 (v3.14.6:c63aec69bd5, Jun 10 2026, 08:07:54) [Clang 21.0.0 (clang-2100.1.1.101)]
shasum -v      -> 6.02   (Perl Digest::SHA; separate SHA-256 implementation from hashlib/OpenSSL)
dd, cmp, grep  -> BSD/macOS (grep: BSD grep, GNU compatible 2.6.0-FreeBSD)
xxd            -> xxd 2025-08-24 by Juergen Weigert et al.
sw_vers -productVersion -> 26.6.2 ;  uname -m -> arm64
```

### 0.3 Independence — how my method differs from the originals

I read both source scripts to understand what they *claim* to compute, then re-implemented the checks
without importing/execing/shelling out to either (`tests/t011-fs-diff-verify.py` does not reference
`fat_parse.py` or `fpdiff.py` in any form).

| Aspect | T-007 `fat_parse.py` | this verifier |
|---|---|---|
| Image access | `open()` + `seek()/read()` | `mmap(ACCESS_READ)` + `bytes` slices |
| BPB decode | `struct.unpack_from` into named attributes | explicit `(name, offset, width)` table + `int.from_bytes` |
| FAT decode | `struct.unpack_from("<H", …)` per entry | `array('H').frombytes` + host-endian swap |
| Directory walk | recursive, **no visited set** | recursive with global visited-directory-cluster set, cross-link detection, `.`/`..` parent checks |
| Chain check | `len(chain) >= need` (slack reported) | exact `len == ceil(size/cluster)` **and** terminator `EOC` |
| Completeness | not checked | allocated-cluster set vs tree-reachable set — a positive test that the tree is the whole volume |
| FAT2 alternative | argued narratively | measured: every file re-walked against FAT2; count of chains that close in EOC |
| D4(a) | `fpdiff shift`: whole-4 KiB-block equality, denominator = domain length | three measures: (1) my own re-implementation of that formula, (2) sampled byte coverage over a delta grid, (3) 64-byte exact-run coverage with low-entropy exclusion |
| D4(b) | 4096-only block lookup | block index at **4096 and 512** bytes (different granularity, so the 4096-multiple artefact is observable from outside) |
| D4(c) | string key = first 64 bytes of a run, duplicates dropped | string key = SHA-256 of the **whole** maximal run ≥64 B |

Non-Python cross-checks were run for the load-bearing hashes and for the 33.5 MB run (`dd | shasum`,
`grep -a -b -o`, `xxd`). Determinism: two consecutive full runs produced byte-identical output,
SHA-256 `ca175bb307c6630b262339e013740f42937277122294ebe5b587548d721f8483` (108 s each).

### 0.4 Machine summary of the run (exit code **1**, caused only by the two D4(a) claim failures)

```
  CTRL: PASS
  D1: PASS
  D2: PASS
  D3: PASS,FINDING
  D4a: PASS,FAIL
  D4b: PASS
  D4c: PASS
  D5: FINDING
  FAIL=2 INCONCLUSIVE=0 FINDING=2 PASS=80
```

Reproduce:

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 tests/t011-fs-diff-verify.py ; echo "exit=$?"
```

---

## 1. Verdict table

| Claim | Verdict | Independent method | Observed vs claimed | Caveat / what would change it |
|---|---|---|---|---|
| **D1** — BPB-only geometry; one live root entry `RO_RES`/`USER_RES` (attr `0x10`, cluster 2); root hashes fixed across versions | **PASS (4/4 files, both volumes)** | mmap BPB decode from an offset table; independent arithmetic; `dd\|shasum` for every region hash; `grep -abo` for the padded 8.3 names | geometry and all four hashes exact; 1 live entry each in 8/8 volume instances; 13 non-zero bytes per root; terminator at entry 1 | None material. Mapping stays **name-level** (drive-letter mount not proven), as T-007 itself scoped it |
| **D2** — FAT1 chains close exactly for the full tree (2,294 / 2,294 / 2,302 / 2,457); FAT2 is a pristine template with fixed hashes | **PASS (exact)** | own recursive walker + visited set + allocated-vs-reachable completeness + FAT2 re-walk | **2,294 / 2,294 / 2,302 / 2,457** exactly (A 2,293/2,293/2,299/2,454 + B 1/1/3/3); 0 slack, 0 non-EOC, 0 loops/bad/range, 0 cross-links, 0 bad `.`/`..`, 0 LFN errors; FAT2 hashes exact and `>entry 1` all zero | The "FAT1 authoritative" reading is not merely plausible — **FAT2 is measurably impossible**: 0/N chains close in EOC and FAT2[root cluster 2] = `0x0000` |
| **D3** — HDR3 is not a complete index: `UIBTGPS.BIN`/`UIBTRES.BIN` absent from B; `IQ\BOOTLSC.BIN` absent in 2.00 only; `LOG_DSC0/FMT0` exactly in 1.30/2.00 | **PASS (claim)** with a **FINDING** against the claimed search method | full tree (now proven complete by D2) + byte search in three encodings incl. the 8.3 storage form | all six name/version relations reproduce exactly; 0 hits for the two absent names in any encoding; positive controls found where present | T-007's full-name ASCII/UTF-16 search **cannot** detect 8.3-only names (demonstrated: `UIDATA.BIN` present, 0 full-name hits). The conclusion survives on the tree leg, and on my corrected 8.3-form search |
| **D4(a)** — "no single constant shift aligns most content; best +0x7000 = 37.90 % of non-fill bytes (49.26 % in volume A)" | **FAIL as worded** | (1) own re-implementation of fpdiff's formula; (2) sampled byte coverage over a 0x1000 delta grid; (3) 64-byte exact-run coverage, with window/low-entropy sensitivity sweeps | (1) reproduces **37.91 % / 49.27 %** — but numerator = bytes in *wholly identical non-constant 4 KiB blocks*, denominator = *domain length*, not non-fill bytes. Under the stated definition: **55.54 % / 69.05 %** (byte level) and **50.98 % / 65.47 %** (content level) | The argmax (+0x7000) and the piecewise structure are real; the percentage **label** and the derived 50 %-threshold conclusion are not. Would flip to PASS only if "of non-fill bytes" is replaced by "of domain bytes" *and* the conclusion is weakened to "no single delta explains everything" |
| **D4(b)** — 70.5 % of 1.30's unique non-fill 4 KiB blocks found in 2.00, 99.2 % moved; 33.5 MB run at exactly +0x7000 | **PASS** | own hash index at 4096 **and** 512; direct byte compare of the run; `dd\|shasum` on both slices + shifted controls | **70.55 %** found, **99.16 %** moved; volume A 88.64 % (claim 88.6 %), moved 99.97 %; at 512 B: 76.79 % / 97.31 %; run **0 unequal of 33,497,088**, equal SHA-256 `a8ad21b6…` | None. The 512 B result is *higher*, so the documented 4096-multiple undercount cannot be hiding a failure |
| **D4(c)** — payload retains ~0 % of 4 KiB blocks but ~96 % of distinct strings | **PASS** | own payload boundary (header slot `0x10`), block index, whole-run string keys | **5,905** unique blocks, **2 found, 5,903 absent** (claimed 5,903/5,905, exact); strings **98.35 %** shared (5,176/5,263) vs claimed 96.3 % (2,842/2,950) | String figure differs because my key is the whole run, not its first 64 B; direction and magnitude agree, so the two-instrument picture holds |
| **Typo item** — `fat-parse.md` §3.2 prints volume-B signature at `0x78A51E` | **CONFIRMED TYPO** | direct bytes at both offsets | `0x78A51E` = `47 e1`; `0x78A3F1E` (= `0x78A3D20+0x1FE`) = `55 aa` | `fat_parse.py` itself prints only the relative `+0x1FE`; the wrong absolute number is prose inherited from `container-map.md` §5.3 |

---

## 2. D1 — BPB-derived geometry and the root directories (**PASS**)

**Restated testably.** *Using only the 512 bytes at `0xA3D20` and `0x78A3D20`, and no other
configuration, volume A derives to a self-consistent FAT16 of 61,311 clusters with root
`[0xDFF20,0xE3F20)`; volume B to 10,183 clusters with root `[0x78ADF20,0x78B1F20)`. Each root holds
exactly one live entry (`RO_RES` / `USER_RES`, attr `0x10`, first cluster 2, size 0), a terminator at
entry 1 and 511 zero entries, identically in all four files; the two root regions hash to
`d986cfd2…` (A) and `16d7c624…` (B) in all four.*

**Expected if true:** the derived ranges land exactly on the validated container boundaries; root
region hashes stable across versions; one live entry per root. **Contradictory:** any BPB field
inconsistent, a root hash differing in any file, a second live entry, or a cluster outside
`2..max`.

**Observed (verbatim from the run):**

```
A: bps=512 spc=4 root=[0xDFF20,0xE3F20) data_start=0xE3F20 vol=[0xA3D20,0x78A3D20) clusters=61311 remainder=3 sector(s)
B: bps=512 spc=2 root=[0x78ADF20,0x78B1F20) data_start=0x78B1F20 vol=[0x78A3D20,0x82A3D20) clusters=10183 remainder=1 sector(s)
```

`dd | shasum` over the four regions, all four images (non-Python tool, separate SHA-256 core):

```
A root [0xDFF20,0xE3F20)   : d986cfd2810aec53a00abe256e4da91dc8cd08e4fb6f6091a0eb489dfec74cb5  (4/4 files)
B root [0x78ADF20,0x78B1F20): 16d7c624d85333a2160ceb836551dd3bfbe0c247b669ae25dac9a790201a3453  (4/4 files)
A BPB  [0xA3D20,0xA3F20)   : fc0917e3dd2a0010615ca104768141f35d364a35390025eb027485ba80dc07d9  (4/4 files)
B BPB  [0x78A3D20,0x78A3F20): e94d2277b0d6fb66dac538e1aa7a77e24184f5cae243b08ad4f097624a2083e2  (4/4 files)
```

Root entry bytes (`xxd`, 1.01 — metadata only):

```
000dff20: 524f 5f52 4553 2020 2020 2010 0000 0000  RO_RES     .....
000dff30: 0000 0000 0000 0000 0000 0200 0000 0000  ................
078adf20: 5553 4552 5f52 4553 2020 2010 0000 0000  USER_RES   .....
078adf30: 0000 0000 0000 0000 0000 0200 0000 0000  ................
```

That is 11 name bytes + attr `0x10` + cluster low byte `0x02` = **13 non-zero bytes per root**,
exactly as claimed; terminator at entry 1; 511 zero entries.

**Independent mapping evidence (not the parser's own output):**

```
$ LC_ALL=C grep -a -b -o -- "RO_RES     " firmware/original/1.01/FPUPDATE.DAT
917280:RO_RES         # 917280 = 0xDFF20  (volume A root entry 0)
$ LC_ALL=C grep -a -b -o -- "USER_RES   " firmware/original/1.01/FPUPDATE.DAT
126541600:USER_RES    # 126541600 = 0x78ADF20 (volume B root entry 0)
```

So the two HDR3 drive roots land on the two FAT roots by *byte position*, not by inference.

**Negative controls:** parsing a BPB at `0xA3D21`, `0xA3F20` (FAT1 start), `0x78A3D21` and `0x78A3F20`
is rejected by my validator with concrete field failures (e.g. `A+1: jump 000049, bytes/sector 1026,
fats 0, boot sig aaf8`; `B+512: bytes/sector 63480… sectors/FAT 0`). The root hash of
`[0xDFF21, 0xE3F21)` is `5528221f…`, i.e. the hash pins the exact boundaries.

**Caveat carried forward.** "A: → volume A / B: → volume B" is settled **at the path-name level**.
How the camera assigns drive letters at runtime is still not established by these bytes (T-007 said
the same in §8; I agree, and no additional evidence exists here).

---

## 3. D2 — chain closure, FAT2 template, and the "which FAT is authoritative" challenge (**PASS**)

**Restated testably.** *Walking the complete tree from the roots, every file entry with `size>0` has a
FAT1 chain whose length equals `ceil(size/cluster)` exactly, ending in EOC (no loops, no free links, no
bad/out-of-range marks); the totals are 2,294 / 2,294 / 2,302 / 2,457; FAT2 contains only entries 0/1
and has the same SHA-256 in all four files per volume (`031cac00…` A, `a48e8b45…` B).*

**Expected if true:** exact equality for every entry, zero defects, the claimed counts and hashes.
**Contradictory:** a single short/long chain, a non-EOC terminator, any out-of-range cluster, or a
different count.

**Observed** (per volume; totals across A+B):

| Version | A files | B files | **total** | claimed | A dirs | B dirs | dirs total (claim 81/81/81/87) | slack | non-EOC | loops/bad/range | cross-links | bad `.`/`..` | LFN errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1.01 | 2,293 | 1 | **2,294** | 2,294 | 79 | 2 | **81** | 0 | 0 | 0 | 0 | 0 | 0 |
| 1.20 | 2,293 | 1 | **2,294** | 2,294 | 79 | 2 | **81** | 0 | 0 | 0 | 0 | 0 | 0 |
| 1.30 | 2,299 | 3 | **2,302** | 2,302 | 79 | 2 | **81** | 0 | 0 | 0 | 0 | 0 | 0 |
| 2.00 | 2,454 | 3 | **2,457** | 2,457 | 85 | 2 | **87** | 0 | 0 | 0 | 0 | 0 | 0 |

These counts were produced three independent ways here: (i) the walker's file list; (ii) an exact
chain-length test that also requires the terminator to be EOC; (iii) the completeness test, which
closes the set (next paragraph). They are **not** averaged with T-007's numbers — they are separate
measurements that happen to agree to the unit.

**Completeness (a check T-007 did not run, and the strongest one here).** Every allocated FAT1 entry
must be reachable from the tree; otherwise an unseen directory could exist and D3's absence claims
would weaken:

```
1.01  allocated=51,951  tree_reachable=51,951  orphan=0
1.20  allocated=51,933  tree_reachable=51,933  orphan=0
1.30  allocated=51,940  tree_reachable=51,940  orphan=0
2.00  allocated=57,188  tree_reachable=57,188  orphan=0
volume B: 5/5, 5/5, 7/7, 7/7
```

Cross-check against T-007 §4.2's own accounting: 49,579 used + 2,372 EOC = 51,951 (1.01 A);
49,561+2,372 = 51,933; 49,562+2,378 = 51,940; 54,649+2,539 = 57,188; volume B 2+3 = 5 and 2+5 = 7.
My allocated-set sizes equal their used+EOC sums in all eight volume instances — a second,
differently-constructed agreement.

**FAT2 as template** — observed hashes are one value per volume across all four files, and the only
non-zero entries are 0/1:

```
FAT2 A (all 4): 031cac000f3f2e56b5d195df9297bb4113b1d823788d09a6ea59226d5c53f2b9
FAT2 B (all 4): a48e8b45307fa032ba2faa469017807ece68e19e9bed3102a758e5549a6fa046
first 16 bytes: f8 ff ff ff 00 00 00 00 00 00 00 00 00 00 00 00   (FAT[0]=0xFFF8, FAT[1]=0xFFFF, rest 0)
non-zero entries after index 1: 0 in all eight volume instances
```

**Challenging the FAT1-authoritative interpretation (the brief asked for this explicitly).**
Two alternatives were tested, not argued:

1. **Could the tree be consistent with FAT2?** No. Re-walking every file against FAT2:
   `files where FAT2 chain length == need AND ends in EOC: 0/2,293` (1.01 A), `0/2,299`, `0/2,454`,
   `0/1`, `0/3`; total chains ending in EOC under FAT2: **0 in all eight instances**. In addition
   `FAT2[2] = 0x0000`, i.e. FAT2 marks free the very cluster the root directory entry points at.
   This is a *measurement of impossibility*, stronger than T-007's narrative "would contradict".
2. **Could the tree be consistent with neither?** No: FAT1 satisfies 2,294–2,457 independent
   `length == ceil(size/cluster)` equalities with zero slack, all 51,951–57,188 allocated clusters are
   exactly the tree's clusters, every directory chain ends in EOC and every `..` resolves to its real
   parent. A single wrong table cannot produce thousands of independent exact equalities; the reported
   FAT1 hashes also differ per version in exactly the way a re-packed volume requires
   (A: `034d3828…`, `d2444d59…`, `e6dbdc9f…`, `d03de2b1…`; B: `2ac91eb5…` = `2ac91eb5…`, then
   `acf7c145…` = `acf7c145…`, matching T-007's version split).

**Caveat.** This establishes static consistency only. Whether a camera FAT driver tolerates the stale
FAT2 mirror is a runtime question, unchanged by anything here.

---

## 4. D3 — HDR3 is not a complete on-disk index (**PASS**, one methodological FINDING)

**Restated testably.** *`UIBTGPS.BIN` and `UIBTRES.BIN` do not exist anywhere in volume B's tree in any
of the four images; `IQ\BOOTLSC.BIN` exists in 1.01/1.20/1.30 but not 2.00; `LOG_DSC0.BIN` and
`LOG_FMT0.BIN` exist in volume B exactly in 1.30 and 2.00. Absence must be shown by a method that can
find a present name.*

**Tree leg (the load-bearing one, now backed by D2's completeness proof):**

```
tree UIBTGPS.BIN    1.01:A=-/B=-  1.20:A=-/B=-  1.30:A=-/B=-  2.00:A=-/B=-
tree UIBTRES.BIN    1.01:A=-/B=-  1.20:A=-/B=-  1.30:A=-/B=-  2.00:A=-/B=-
tree BOOTLSC.BIN    1.01:A=Y/B=-  1.20:A=Y/B=-  1.30:A=Y/B=-  2.00:A=-/B=-
tree LOG_DSC0.BIN   1.01:A=-/B=-  1.20:A=-/B=-  1.30:A=-/B=Y  2.00:A=-/B=Y
tree LOG_FMT0.BIN   1.01:A=-/B=-  1.20:A=-/B=-  1.30:A=-/B=Y  2.00:A=-/B=Y
tree UIDATA.BIN     1.01:A=-/B=Y  1.20:A=-/B=Y  1.30:A=-/B=Y  2.00:A=-/B=Y
tree COLD.BIN       1.01:A=Y/B=-  1.20:A=Y/B=-  1.30:A=Y/B=-  2.00:A=Y/B=-
```

**Byte-search leg, with the positive controls the brief demanded.** Three encodings per name, per
volume, per file: full 8.3 name as ASCII (`UIBTGPS.BIN`), the *actual 8.3 directory storage form*
(`UIBTGPS BIN`, space-padded 11 bytes), and UTF-16LE (LFN form).

| Probe (1.01 unless stated) | Result |
|---|---|
| `UIBTGPS.BIN` / `UIBTRES.BIN`, any encoding, volume B, all 4 files | **0 hits** (and 0 in volume A) |
| `UIBTGPS.BIN` ASCII, elsewhere in the file | **1 hit at `0x98487AA`** (post-`firstburn` payload region, outside both volumes) → the needle code *does* find this exact string where it exists |
| `UIDATA.BIN` ASCII, elsewhere in the file | **1 hit at `0x9792555`** (payload region, outside both volumes; `COLD.BIN` likewise at `0x97926DE`) |
| `UIDATA  BIN` (8.3 form) in volume B, 1.01 | **1 hit** at `0x78B1F60` (data start `0x78B1F20` + `0x40` = entry index 2 of `USER_RES`) — positive control |
| `COLD    BIN` (8.3 form) in volume A, 1.01 | **1 hit** at `0xE4A20` — positive control |
| `BOOTLSC BIN` in volume A | 1 hit in 1.01/1.20/1.30, **0 in 2.00** — corroborates the tree |
| `LOG_DSC0BIN` / `LOG_FMT0BIN` in volume B | 0 in 1.01/1.20, **1 each in 1.30 and 2.00** — corroborates the tree |

**FINDING T11-D1 (methodological defect in the source, conclusion unaffected).** The exact method
T-007 §7 describes — ASCII + UTF-16LE search for `UIBTGPS.BIN`/`UIBTRES.BIN` — **cannot detect a name
that is stored only in 8.3 form**, because such a name is stored as `UIBTGPS BIN` with no dot and no
LFN record. Proof that the method is blind here:

```
'UIDATA.BIN' (a file that IS present in volume B) -> 0 ASCII full-name hits in volume B
```

So "0 hits" for `UIBTGPS.BIN` as stated in T-007 was **not** evidence of absence; it would have been
0 even if the file existed. The *claim* survives because (a) the tree parse covers every allocated
cluster (D2 completeness: 0 orphans), and (b) with the correct 8.3 storage form the search returns
1 hit for the positive controls and 0 for the two absent names. T-007's conclusion is right; one of
its two stated proofs was unsound as described. This is the kind of silent false-negative the brief
asked me to look for, and it is recorded rather than repaired in their document.

---

## 5. D4(a) — "no single constant shift aligns most content" (**FAIL as worded**)

This is the one substantive claim that does **not** survive. Three different, independently
implemented measurements were made; all three agree on the *ranking* (+0x7000 is the best delta) and
disagree with the claim's *percentage and its conclusion*.

**Restated testably.** Two sub-assertions:
- **(a1, number)** "the best delta +0x7000 covers **37.90 % of non-fill bytes** overall and **49.26 %
  within volume A**".
- **(a2, conclusion)** "no single constant shift aligns most content", tested by T-004's own H7-a
  criterion: "any single constant delta aligns **≥ 50 % of non-fill bytes**" → reported FAIL.

**Expected if true:** under the stated denominator (non-fill bytes), the maximum over deltas should be
37.90 % / 49.26 % and strictly below 50 %. **Contradictory:** any delta covering ≥50 % of non-fill
bytes, or the same formula producing a materially different number.

### 5.1 Measurement 1 — re-implementation of fpdiff's formula: the numbers reproduce, the label does not

I re-implemented `fpdiff.py`'s `shift` arithmetic from its source definition: a 4 KiB block counts only
if the **whole block** is byte-identical at the delta; from identical blocks, bytes of *constant-byte*
blocks are subtracted; the denominator is the **whole domain length**.

```
domain volumeA [0xA3D20,0x78A3D20) length 125,829,120
  +0x7000 : 49.27 %  (identical block bytes 78,381,056; constant-block bytes 16,396,288)   [claim 49.26 %]
  +0x6000 :  8.64 %    +0x969000 : 7.46 %    +0xa40000 : 1.07 %    +0x0 : 0.45 %
domain whole [0x200,0x9C0CE6A) length 163,630,186
  +0x7000 : 37.91 %  (identical block bytes 90,861,568; constant-block bytes 28,844,032)    [claim 37.90 %]
  +0x6000 :  6.64 %    +0x969000 : 5.63 %    +0xa40000 : 0.80 %    +0x0 : 0.76 %
```

So **37.90 % / 49.26 % are exactly reproducible** — to 0.01 pp — and the claim's argmax and runner-up
(+0x6000 = 6.64 %) are correct. But the doc calls them "of non-fill bytes", and they are not:

* the **denominator** is the entire domain (163,630,186 / 125,829,120 bytes), including fill;
* the **numerator** requires a *whole 4 KiB block* to be identical and then subtracts constant-byte
  blocks, so it is a block-quantized "domain coverage", not a byte population.

(The doc's third number in the same row, `+0x969000 = 5.29 %`, I measure as **5.63 %** — a small
discrepancy in a secondary value, likely a different delta set or domain; it does not affect anything.)

### 5.2 Measurement 2 — sampled byte coverage under the *stated* definition

Sampling every 64th/512th byte (volume A / whole file), counting a position only if the 1.30 byte is
not `0x00`/`0xFF` and equals the 2.00 byte at `p+delta`, scanning a 0x1000 delta grid from 0 to
`+0x2800000` plus the named deltas:

```
volume A:  best +0x7000 = 69.05 %   (+0x7001 18.38 %, +0x6000 17.48 %, +0x969000 12.13 %)
whole   :  best +0x7000 = 55.54 %   (+0x7001 14.89 %, +0x6000 13.93 %, +0x969000 10.38 %)
```

Negative control: the deliberately wrong delta `+0x1000` scores 8.64 % / 6.87 %, far below the best —
the ~7–9 % floor is low-entropy byte repetition (constant-byte runs), not alignment, and is noted so
nobody reads it as signal.

### 5.3 Measurement 3 — content-level coverage (64-byte exact runs)

The fairest test of "aligns most **content**": a byte counts only if it lies inside a maximal run of
**≥64 consecutive equal bytes** at that delta, and low-entropy bytes (inside a run of ≥64 identical
bytes in 1.30) are excluded from the denominator. This is a stricter measure than 5.2 and a
shift-exact measure than 5.1:

```
volume A content bytes 78,823,912:
  +0x7000 65.47 %   +0x6000 10.06 %   +0x969000 9.88 %   +0xa40000 1.67 %
  +0x0 0.69 %   +0x1000 0.62 %   +0x7001 0.00 %   +0x20fc80 0.00 %
whole content bytes 101,236,795:
  +0x7000 50.98 %   +0x6000 7.83 %   +0x969000 8.35 %   +0xa40000 1.42 %
```

Sensitivity to my own parameters (recorded so the number is not a grid artefact):

| parameter sweep | volume A, +0x7000 | whole file, +0x7000 |
|---|---|---|
| run length 32 / 64 / 128 / 256 / 1024 | 65.21 / 65.47 / 65.69 / 66.26 / 67.06 % | 50.65 / 50.98 / 51.33 / 52.00 / 53.04 % |
| low-entropy threshold 16 / 32 / 64 / 256 | 64.81 / 65.21 / 65.47 / 66.40 % | 50.20 / 50.65 / 50.98 / 52.11 % |

The result is stable: **+0x7000 aligns 50.2–53.0 % of whole-file content bytes and 64.8–67.1 % of
volume A's content bytes.**

Positive control: inside the claimed 33.5 MB run, the same content measure gives **100.000 %** at
+0x7000, so the measure is capable of reporting near-complete alignment when alignment exists.

### 5.4 Verdict and exact discrepancy

* **(a1) FAIL as worded.** "37.90 % of non-fill bytes (49.26 % in volume A)" is a mislabel. The same
  quantity is (i) reproducible as **37.91 % / 49.27 % of the domain** under a whole-4 KiB-block test,
  and (ii) **55.54 % / 69.05 %** if the denominator really is non-fill bytes (byte level), or
  **50.98 % / 65.47 %** at content level. The number is a property of the *estimator*, not of the two
  images alone.
* **(a2) FAIL, by T-004's own stated threshold.** H7-a says "≥50 % of non-fill bytes" ⇒ the measured
  55.54 % / 69.05 % **meets** the criterion. Both alternative measures also put the best delta at or
  above 50 % (50.98 % whole file, 65.47 % volume A). Therefore "no single constant shift aligns most
  content" is contradicted as stated — marginally at file level, clearly inside volume A.
* **What remains true and important:** +0x7000 does not explain *everything* (51 % of file content),
  other content sits at other deltas (+0x6000 ≈ 8–10 %, +0x969000 ≈ 8–10 %), and the payload is not
  explained by any delta. T-004's own §4.4 table is consistent with mine — its `+0x7000` delta group
  is 14,653 blocks ≈ 60 MB inside a 120 MiB volume, i.e. ~50 % of volume A by itself. The `+0x7000`
  shift is **dominant in volume A, not absent**.
* **What would flip D4(a) to PASS:** rewriting it as "no single delta explains all content; the best
  delta +0x7000 aligns ~51 % of file content bytes (65 % within volume A) and ~38 % of the domain
  under a block-quantized test; at least five delta regimes exist". That statement is supported by
  all three measures. The "most content is *not* aligned" claim is not.

---

## 6. D4(b) — preservation and movement of 1.30 content in 2.00 (**PASS**)

**Restated.** *(i) 70.5 % of 1.30's unique non-fill 4 KiB blocks occur in 2.00, 99.2 % of the matched
blocks at a different offset; (ii) there is a contiguous 33.5 MB run at exactly `+0x7000`, A
`[0x2B6000,0x22A8000)` → B `[0x2BD000,0x22AF000)`.*

**Observed — block accounting (own hash index; duplicated block hashes excluded).**

| Granularity / domain | unique A blocks | found in B | moved | in place | claim |
|---|---|---|---|---|---|
| 4096 B, whole file | 28,829 | 20,338 (**70.55 %**) | 20,168 (**99.16 %** of found) | 170 | 70.5 % / 99.2 % |
| 4096 B, volume A | 22,758 | 20,173 (**88.64 %**) | 20,167 (99.97 %) | 6 | 88.6 % |
| 512 B, whole file | 221,024 | 169,725 (76.79 %) | 168,348 (99.19 %) | 1,377 | — |
| 512 B, volume A | 172,852 | 168,208 (97.31 %) | 168,122 (99.95 %) | 86 | — |

The 8× finer grid *raises* retention (70.55 → 76.79 %), so the documented 4096-multiple undercount can
only have made T-004's figure conservative. "Moved, not in place" is stable at 99.2 % on both grids.

**Observed — the 33.5 MB run (direct byte comparison, both directions).**

```
run claim : A[0x2B6000,0x22A8000) -> B[0x2BD000,0x22AF000), len 33,497,088 = 0x1FF2000, delta 0x7000
unequal bytes: 0 of 33,497,088
dd | shasum 1.30 @0x2B6000 len 0x1FF2000 : a8ad21b6c2473da0888acf9aa2691aa5dc71c0e2025463b58fd3d1f1c410839e
dd | shasum 2.00 @0x2BD000 len 0x1FF2000 : a8ad21b6c2473da0888acf9aa2691aa5dc71c0e2025463b58fd3d1f1c410839e
controls (same length, shifted starts): 0x2BC000 -> 593c756f… ; 0x2BE000 -> 30ea306d… ; 1.30 0x2B6001 -> 0a0dff34…
```

Boundary observation (not a verdict): the byte immediately before both run starts is `0x00` in both
files, and the first byte after both run ends is `0xf6` in both. The claimed bounds are therefore
4 KiB-grid extents, not proven maximal extents; this does not affect the claim, since equality holds
across all 33,497,088 bytes at the stated bounds.

**Verdict: PASS.** The claim is a byte fact, reproduced by a different block algorithm, a direct
comparison, and a separate hashing toolchain, with controls that fail as required.

---

## 7. D4(c) — payload rebuilt at block level, strings largely shared (**PASS**, keying caveat)

**Restated.** *In the post-`firstburn` payload (1.30 `[0x82A3D20,0x9C0C96A)`, 2.00
`[0x82A3D20,0x9E1D16A)`, end = header slot `0x10`), only 2 of 5,905 unique non-fill 4 KiB blocks are
found in 2.00 (5,903 absent), while 2,842 of 2,950 distinct printable strings (96.3 %) are preserved.*

**Observed:**

```
payload A [0x82A3D20,0x9C0C96A) len 26,643,530 ; B [0x82A3D20,0x9E1D16A) len 28,808,266
unique non-fill 4 KiB blocks = 5,905 ; found in 2.00 = 2 ; absent = 5,903 ; in place 2, moved 0
=> exactly the claimed 5,903 / 5,905
distinct printable runs >=64 B : A 5,263 ; B 5,248 ; shared 5,176 = 98.35 %
```

My string count is larger than T-004's because the key is the SHA-256 of the **whole** maximal run
rather than of its first 64 bytes, and duplicate keys are not dropped. The share (98.35 % vs 96.3 %)
moves in the same direction and magnitude, so the two-instrument picture — blocks gone, string table
largely intact — is reproduced. **Mechanism remains UNPROVEN**, as T-004 itself says; nothing here
supports "compiled", "re-serialised" or "encrypted" as an explanation.

---

## 8. The `0x78A51E` item — **typo confirmed**

```
$ xxd -s $((0x78A3D20+0x1E0)) -l 0x40 firmware/original/1.01/FPUPDATE.DAT
078a3f10: 0000 0000 0000 0000 0000 0000 0000 55aa  ..............U.
$ xxd -s $((0x78A51E-0x10)) -l 0x30 firmware/original/1.01/FPUPDATE.DAT
0078a50e: e58d 40dc bf36 2bd5 be06 7c5f d77e 1add
0078a51e: 47e1 ff00 39a3 b795 4868 cff1 0a00 e257
```

* `0x78A3D20 + 0x1FE = 0x78A3F1E` holds **`55 aa`** — the boot signature, in all four files.
* `0x78A51E` holds **`47 e1`** (high-entropy bytes) — wrong by exactly `0x600`.

`fat-parse.md` §3.2's `55 AA at 0x78A51E` is therefore a **typo**, inherited verbatim from
`container-map.md` §5.3 (T-003 already found and flagged that instance). The parser
`scripts/firmware-format/fat_parse.py` itself prints only the *relative* field `+0x1FE`
(`("boot signature", "+0x1FE", …)`), so the wrong absolute number is prose-only and no code depends on
it. `findings/confirmed.md` item 2 already carries the corrected `0x78A3F1E`.

---

## 9. Defects / actionable items (nothing applied by me)

| # | Where | Issue | Suggested handling |
|---|---|---|---|
| **T11-D1** | `fat-parse.md` §7 (2nd absence check) | "whole-volume ASCII + UTF-16LE search, 0 hits" cannot detect an 8.3-only name; `UIDATA.BIN` is present yet yields 0 full-name ASCII hits in volume B | Keep the tree parse as the primary evidence; if a byte search is cited, cite the 8.3 storage form (`UIBTGPS BIN`) and the `UIDATA  BIN`/`COLD    BIN` positive controls |
| **T11-D2** | `fat-parse.md` §3.2 | `55 AA at 0x78A51E`; actual `0x78A3F1E` | Correct the absolute offset (see §8) |
| **T11-D3** | `changed-ranges.md` §5.2 / §4.6 / §5.3 | "37.90 % of non-fill bytes (49.26 % in volume A)" is a block-quantized **domain** fraction; under the stated denominator the values are 55.54 % / 69.05 % (bytes) or 50.98 % / 65.47 % (content) | Restate with the estimator named; see wording in §10 |
| **T11-D4** | `changed-ranges.md` §5.2 row H7-a | Verdict "FAIL — no near-uniform shift" uses a ≥50 %-of-non-fill-bytes criterion that the measurement **meets** (55.54 % / 69.05 %) | Mark H7-a INCONCLUSIVE or PASS-marginal; keep the piecewise conclusion on the multi-delta evidence instead |

None of T11-D1..D4 changes the *structural* conclusions (D1/D2/D3, block retention, payload rebuild);
T11-D3/D4 change how strongly the "no dominant shift" sentence may be worded.

---

## 10. Recommended promotion wording (for the coordinator; nothing here is applied)

**Promote D1 as validated (filesystem map).**
> Both volumes parse from their BPBs alone in all four images: volume A `[0xA3D20,0x78A3D20)` = FAT16,
> 512 B/sector, 4 sectors/cluster, 240 sectors/FAT, 512 root entries, 245,760 sectors, 61,311 clusters,
> data start `0xE3F20`; volume B `[0x78A3D20,0x82A3D20)` = FAT16, 2 sectors/cluster, 40 sectors/FAT,
> 20,480 sectors, 10,183 clusters, data start `0x78B1F20`. Root A `[0xDFF20,0xE3F20)` holds exactly one
> live entry `RO_RES` (attr `0x10`, cluster 2, size 0) and root B `[0x78ADF20,0x78B1F20)` exactly one
> `USER_RES` (same), in all four files; root-region SHA-256 `d986cfd2…cb5` (A) and `16d7c624…453` (B)
> identical in all four. Validated independently by T-011 (`tests/t011-fs-diff-verify.py`; mmap parser,
> `dd|shasum` cross-check on every region hash, BPB-offset negative controls). Scope: the A:/B: mapping
> is established at the **path-name** level; runtime drive-letter assignment is not shown.

**Promote D2 with the completeness sentence added.**
> FAT1 is the authoritative allocation in all four images: every file entry with `size>0` has a chain
> whose length equals `ceil(size/cluster)` exactly and ends in EOC (2,294 / 2,294 / 2,302 / 2,457
> entries; zero slack; no loops, bad clusters or out-of-range links; 81 / 81 / 81 / 87 directories),
> and every allocated cluster is reachable from the tree (51,951 / 51,933 / 51,940 / 57,188 in volume A;
> 5 / 5 / 7 / 7 in volume B — zero orphans). FAT2 is a pristine template (only entries 0/1 set;
> SHA-256 `031cac00…2b9` A / `a48e8b45…046` B, identical in all four). A tree consistent with FAT2 is
> **impossible**: zero chains close in EOC under FAT2 and FAT2 marks the root entry's cluster 2 free.

**Promote D3, but cite the tree and the 8.3-form search, not the full-name search.**
> HDR3 is not a complete on-disk index. `B:\USER_RES\UIBTGPS.BIN` and `UIBTRES.BIN` exist nowhere in
> volume B in any of the four images (complete-tree parse with zero unreachable allocated clusters;
> zero hits in ASCII full-name, ASCII 8.3-storage and UTF-16LE searches). `A:\RO_RES\IQ\BOOTLSC.BIN`
> exists in 1.01/1.20/1.30 and is absent in 2.00; `LOG_DSC0.BIN`/`LOG_FMT0.BIN` exist in volume B only
> in 1.30/2.00. Note for later users: an ASCII search for `NAME.EXT` cannot see an 8.3-only entry —
> search the space-padded 11-byte form.

**Promote D4(b) as validated; promote D4(c) with the keying caveat.**
> 1.30→2.00: 70.55 % of 1.30's unique non-fill 4 KiB blocks are found in 2.00 and 99.16 % of those at a
> different offset (76.79 %/99.19 % at 512 B granularity); volume A alone 88.64 %/99.97 %. A contiguous
> 33,497,088-byte run is byte-identical at exactly `+0x7000` (A `[0x2B6000,0x22A8000)` →
> B `[0x2BD000,0x22AF000)`; 0 unequal bytes, equal SHA-256 `a8ad21b6…839e`; ±1/±0x1000 controls differ).
> The post-`firstburn` payload retains 2 of 5,905 unique 4 KiB blocks (5,903 absent) while 98.35 % of
> its distinct printable runs ≥64 B recur in 2.00 (T-004's first-64-byte keying gives 96.3 %); the
> mechanism remains UNPROVEN.

**Do NOT promote D4(a) as written. Replace with:**
> Best single delta is `+0x7000` under every measure. Its coverage is estimator-dependent:
> **37.9 % of the whole domain** (49.3 % of volume A) under a whole-4 KiB-block test — this is the
> figure T-004's tool prints, and it excludes constant-byte blocks from the numerator while dividing by
> the full domain — but **55.5 % of non-fill bytes** (69.1 % in volume A) at byte level and **51.0 % of
> content bytes** (65.5 % in volume A) at 64-byte-run level. At least five delta regimes exist
> (`+0x6000`, `+0x7000`, `+0x969000`, a `+0xA0xxxx–+0xA4xxxx` family, `-0x5A000`), so a single constant
> shift does **not** explain the whole image; but it does align **more than half** of file-level content
> bytes and about **two thirds** of volume A's, so "no single shift aligns most content" must not be
> promoted. H7 remains a bad two-way choice, but for the reason that the *dominant* horn (near-uniform
> shift within volume A) is substantially present, not absent.

---

## 11. Self-audit — bugs found in my own verifier (kept, per `AGENTS.md`)

All four were found and fixed **before** any verdict above was recorded; each is listed with the wrong
output it would have produced.

1. **`.`/`..` check compared against the wrong cluster.** My first walker compared a directory's `..`
   entry with the directory's *own* first cluster, producing 79–85 false "dot_errors" per volume and
   eight spurious D2 FAILs. Root cause: the recursion passed the child's cluster where the containing
   directory's cluster was needed. Fixed by carrying both `dir_cluster` and `parent_cluster`.
   *Lesson: an over-strict/wrong check manufactures a FAIL that looks like a finding; the byte facts
   (exact chains, zero slack) were right all along.*
2. **Nondeterministic block hashing.** The first `block_index` used Python's built-in `hash(bytes)`,
   which is salted per process (`PYTHONHASHSEED`) — the run would not have been reproducible. Replaced
   with `blake2b(digest_size=8)`.
3. **Window coverage silently truncated at the tail.** `window_cov` compared an 8 MiB tail chunk
   against a shorter B slice, so the last chunk XORed misaligned bytes and the in-run positive control
   read **76.0 %** instead of 100 %. Fixed by bounding the domain to `min(len(a), len(b)-delta)`;
   after the fix the control reads `100.000 %`.
4. **A delta-range guard disabled every non-zero delta.** `if d + len(areg) > len(breg): continue`
   skipped all positive deltas whenever the two regions had equal length, so the first report showed
   "window delta +0x0" as the best (0.69 %) and made the claim look strongly supported. Removed after
   the boundary fix in (3). *This is exactly the failure mode the brief warned about: a parser that
   agrees with itself. The corrected measurement is what produces the D4(a) FAIL.*

---

## 12. Files, reproduction, and limits

| Path | Role |
|---|---|
| `tests/t011-fs-diff-verify.py` | independent verifier for D1–D4 + typo item (Python stdlib only; mmap read-only; exit 1 on input-hash mismatch or a failed claim check; deterministic, output SHA-256 `ca175bb307c6630b262339e013740f42937277122294ebe5b587548d721f8483` over two runs) |
| `findings/validation.md` | this addendum (T-003/T-009/T-010 untouched) |

Reproduce:

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 tests/t011-fs-diff-verify.py ; echo "exit=$?"          # ~110 s, exit 1 = the two D4(a) FAILs

# non-Python cross-checks (streamed; no files written)
for v in 1.01 1.20 1.30 2.00; do
  dd if=firmware/original/$v/FPUPDATE.DAT bs=1 skip=$((0xDFF20))  count=$((0x4000)) 2>/dev/null | shasum -a 256
  dd if=firmware/original/$v/FPUPDATE.DAT bs=1 skip=$((0x78ADF20)) count=$((0x4000)) 2>/dev/null | shasum -a 256
  dd if=firmware/original/$v/FPUPDATE.DAT bs=1 skip=$((0xC1F20)) count=$((0x1E000)) 2>/dev/null | shasum -a 256
  dd if=firmware/original/$v/FPUPDATE.DAT bs=1 skip=$((0x78A8F20)) count=$((0x5000)) 2>/dev/null | shasum -a 256
done
LC_ALL=C grep -a -b -o -- "RO_RES     " firmware/original/1.01/FPUPDATE.DAT
LC_ALL=C grep -a -b -o -- "USER_RES   " firmware/original/1.01/FPUPDATE.DAT
```

**Limits, stated rather than hidden.**
* D1/D2/D3 are static structural facts; they say nothing about whether the camera mounts these volumes
  or would accept this image.
* D2's completeness test proves *no allocated cluster is unreachable*, which is what makes D3's absence
  claims sound for the bytes as they stand. It says nothing about history: a deleted entry (`0xE5`) is
  skipped by my parser and not counted, so "no name was ever written there and removed" is **not**
  claimed (and is not what D3 asserts).
* D4(a)'s delta grid is 0x1000-spaced plus named non-multiples; a delta at an unmeasured residue class
  could in principle score higher. Its coverage cannot exceed the content-level union, and the named
  candidates already account for the major regimes, but an exhaustive (non-grid) search is not claimed.
* D4(b)/(c) use my own uniqueness/keying rules (duplicate hashes excluded; whole-run string keys), so
  the percentages are not numerically identical to T-004's by construction — only the classifications
  are compared.
* No firmware bytes were extracted, copied to disk, executed, or imported into a disassembler.

---

## 13. Bottom line for the coordinator

| Claim | Verdict | One-line reason |
|---|---|---|
| **D1** | **PASS** | BPB-only geometry and both one-entry roots reproduce in 4/4 files; four region hashes exact with a second toolchain |
| **D2** | **PASS** | Counts 2,294/2,294/2,302/2,457 exact, zero slack/defects, zero unreachable allocated clusters; FAT2 provably cannot be the live table |
| **D3** | **PASS** (claim) / **FINDING** (method) | All six name/version relations reproduce; the described byte-search cannot see 8.3-only names — use the 8.3 form |
| **D4(a)** | **FAIL as worded** | 37.90 %/49.26 % reproduce only as a block-quantized *domain* fraction; under "non-fill bytes" the best delta covers 55.5 %/69.1 % (51.0 %/65.5 % content-level), meeting T-004's own ≥50 % threshold |
| **D4(b)** | **PASS** | 70.55 %/99.16 % (+88.64 % in volume A), robust at 512 B; 33.5 MB run byte-identical at +0x7000 (0 unequal; equal SHA-256) |
| **D4(c)** | **PASS** | 5,903/5,905 payload blocks absent (exact); 98.35 % of distinct runs shared (claim 96.3 %, different keying) |
| **`0x78A51E`** | **CONFIRMED TYPO** | `0x78A51E` = `47 e1`; `0x78A3F1E` = `55 aa`; off by `0x600`; prose-only, `fat_parse.py` prints `+0x1FE` |

---

## 14. T-014 addendum — independent validation of T-012 / T-013 claims E1–E5 (2026-11-11)

**Task:** T-014. **Inputs:** `firmware/original/*/FPUPDATE.DAT` (the four supplied images);
claim sources `research/disassembly/executable-candidates.md`, `research/disassembly/tool-reproduction.md`,
`research/firmware-format/linux-components.md` (read as claims, not authorities).
**Written by me:** this section and `tests/t014-verify.py`, `tests/t014-checksum.pl`,
`tests/t014-arch-differential.sh`. Nothing under `research/`, `scripts/`, `findings/confirmed.md`,
`hardware/` or the task board was edited; `firmware/original/` was opened `rb` only.

**REA applicability (explicit, per my updated definition).** The REA-verification section **does not
apply to this task and I did not use REA.** There is no extracted component to open: `AGENTS.md`
forbids importing `FPUPDATE.DAT` as executable code, and extraction is still an unapproved gate.
Consequently no REA function, address, xref, pseudocode or binary hash is being re-checked here —
E1–E5 are byte-range, header-field, instruction-decode and arithmetic claims that can all be tested
in place. My independence therefore comes from (a) new implementations written from scratch,
(b) a different language/toolchain per claim (Python stdlib, Perl 5, BSD `dd`/`shasum`, Apple LLVM),
(c) negative controls that could have produced FAIL, and (d) sampled decode that I did by hand.
Nothing was extracted, executed, emulated, decompressed or imported. **No byte of firmware was
executed.**

### 14.1 Verdict table

| Claim | Verdict | Scope / one-line reason |
|---|---|---|
| **E1** two executable-candidate ranges + lengths + SHA-256 (2.00) | **PASS** | both ranges reproduce their digests under three independent hash implementations; both boundaries are the container's own header slots, not arbitrary windows |
| **E2a** A32 branch/vector arithmetic at both starts; targets aligned/in-range; A32-LE beats BE/Thumb/A64 | **PASS** | 7/7 `B` entries at both starts, every target 4-aligned and in-range; word 0 → file 0x540 / 0x8FE4BE0 exactly; BE/Thumb/A64 controls fail on the same bytes |
| **E2b** A32-LE architecture, promotable? | **PASS (promotable, scoped)** | promotable as *"32-bit ARM, little-endian, over the decoded head/reset windows"* — not "every byte of the 14.9 MB is code" |
| **E2c** "ARMv7-specific", and the honesty of the v7/v8-A bounding | **INCONCLUSIVE for v7-vs-v8-A — and T-012's "legal under v7" wording is contradicted** | four `msr sp_irq/sp_fiq/sp_abt/sp_und` words at 0x8FE4C00–0x8FE4C0C are **not** encodable in baseline ARMv7-A (LLVM 21 decodes them as `<unknown>` under an armv7 model, assembles/decodes them only for armv7ve/armv8-A). Plain ARMv7-A is excluded; ARMv7VE and ARMv8-A A32 both remain possible. See **V-D1**. |
| **E2d** load base `0x40000000` | **PASS as a statistical claim / PROVISIONAL as a fact** | an independent (different, looser) instrument reproduces the direction (A 60×, B 13× over the nearest competing base); still **not** proven by a dereference, exactly as T-012's own §5 says |
| **E3** zImage + SquashFS ranges, hashes, headers, `bytes_used` | **PASS** | zImage magic unique at start+0x24 with `end−start` = range length; SquashFS 4.0 / zlib / `bytes_used` = range length with ordered in-range table offsets |
| **E4** `firstburn` value1/value2 (2.00 exact + cross-version) | **PASS** | 2.00 exact, and the **full 12/12** reproduced independently in all four versions (I exceeded the required sample because it was three extra 60-byte reads) |
| **E5** additive LE-u32 checksum at 0x1FC | **PASS** | totals 0 in all four versions under an independent Perl implementation; stored 2.00 word = 0x03B263C0; four negative controls behave as claimed |

**Highest-severity item is not a hash or a range: it is V-D1**, a wording/architecture error in
T-012 that would propagate into the extraction manifest's `ARM:LE:32:v7` language field.

### 14.2 Input gate — PASS, hard stop not triggered

```
$ stat -f '%N %z' firmware/original/*/FPUPDATE.DAT
firmware/original/1.01/FPUPDATE.DAT 162254474
firmware/original/1.20/FPUPDATE.DAT 163727242
firmware/original/1.30/FPUPDATE.DAT 163630698
firmware/original/2.00/FPUPDATE.DAT 165795434
$ shasum -a 256 firmware/original/*/FPUPDATE.DAT
a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d  …/1.01/FPUPDATE.DAT
a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9  …/1.20/FPUPDATE.DAT
72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b  …/1.30/FPUPDATE.DAT
3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68  …/2.00/FPUPDATE.DAT
```

All four match the brief → no STOP. Re-checked after all work: identical sums, sizes and mtimes
(`Nov 11 09:30:15 2026`); `firmware/extracted/` still empty.

Tooling (verbatim): Python `3.14.6 (v3.14.6:c63aec69bd5, Jun 10 2026) [Clang 21.0.0]`;
Capstone `5.0.7` (used only as a *cross-check* of my own decode); Perl `v5.34.1` (Digest::SHA);
BSD `dd`/`tail`/`head`/`shasum`; Apple clang `21.0.0 (clang-2100.4.1.1)` + Apple LLVM `21.0.0`
objdump; `xxd`; macOS 26.6.2 / arm64. Nothing installed.

### 14.3 E1 — ranges and digests (**PASS**)

Independent methods, none of them T-012's script: (i) my own `hashlib` range reader with explicit
`seek`/bounded reads; (ii) `dd bs=512 skip=1 count=1301 | shasum -a 256` for A and
`tail -c +… | head -c … | shasum -a 256` for B (a *different* command shape from T-012's for each
range, and a length-preserving shift control as well as a truncating one); (iii) `Digest::SHA` in
Perl inside `tests/t014-checksum.pl`.

| Range | Claimed | Observed | Verdict |
|---|---|---|---|
| A `[0x200,0xA2C00)` | 666,112 `0xA2A00`, `4bdcdb06…4048976` | length 0xA2A00 = 666,112; `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` (3/3 implementations) | **PASS** |
| B `[0x8FE3D20,0x9E1C120)` | 14,910,464 `0xE38400`, `80350bd2…2f1d923` | length 0xE38400 = 14,910,464; `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (3/3) | **PASS** |

Negative controls (hash sensitivity): A `start+4` (same end) → `2fd5b752…`; A `end−4` →
`93b242d8…`; A `start+4`, length preserved (`c1ddb1c3…`); B `start+4` → `dfec1fd8…`; B `end−4` →
`dda1c3c7…`; B `start+512`, length preserved → `202c7498…`. All differ, so the digests pin the
exact boundaries rather than "roughly this region".

Boundary corroboration read directly from the 2.00 container header (u32 LE at slot):

```
0x10=0x9E1D16A (extent, = the checksum field)   0x14=0x0A2C00   0x18=0x0A3D20   0x1C=0x8FE3D20
0x20=0x82A3D20 (firstburn)                      0x24=0x9E1C120  0x28=0x9E1CA70 (DRAMPAR3V)   0x2C=0
```

`0xA2C00` = `SUNP BURN HDR 1\0` and `0x9E1C120` = `SUNP BURN HDR 3\0` (direct `xxd` reads);
A's last 16 bytes are all `0x00`. So A is the whole gap between the 0x200 header and HDR1, and B
is exactly `slot 0x1C → slot 0x24`. This is independent of any legacy claim and it is the part of
E1 that makes the hashes meaningful.

### 14.4 E2 — branch arithmetic, vector tables, architecture (**PASS**, with V-D1)

**a) Own decoder, no disassembler.** I implemented A32 `B`/`BL` from the encoding
(`cond=0b1110`, bits27:25 `=0b101`, `L=bit24`, `target=pc+8+(imm24<<2)`) and decoded the first 16
words at both starts from `struct.unpack('<16I')`:

```
A [0x200]: EA0000CE EA00008F EA000092 EA000099 EA00009C EA0000A0 EA0000B9 E24EE004 …
  word0 → file 0x540  runtime 0x40000340   word1 0x448  word2 0x458  word3 0x478
  word4 0x488  word5 0x49C  word6 0x504   word7 = E24EE004 (sub lr,lr,#4) = handler code
B [0x8FE3D20]: EA0003AE EA000089 EA000090 EA00009B EA0000A6 EA0000B2 EA000620 E24EE004 …
  word0 → file 0x8FE4BE0 runtime 0x40000EC0  word1 0x8FE3F50 … word6 0x8FE55C0
  word7 = E24EE004 (handler code, not a branch)
```

14/14 computed targets are 4-aligned and inside their image; 7/7 words 0–6 are `B` at both starts;
word 7 is code at both starts. **Discriminating arithmetic controls:** dropping the `+8` PC bias
gives 0x538 (not 0x540); a "file 0 ↔ 0x40000000" mapping gives runtime 0x40000540 (not
0x40000340). Both alternatives fail the claim, so the agreement is not free.

**b) Sampled decode (mine + two decoders).** Direct `xxd` at A 0x540 and B 0x8FE4BE0, then decoded
by hand from the encodings and cross-checked with Capstone 5.0.7 and Apple LLVM 21 (the LLVM check
fed the words as `.inst` hex constants, not bytes from the image):

```
0x40000340 / 0x40000EC0  b01f10ee  mrc p15,#0,r1,c0,c0,#5
0x40000344 / 0x40000EC4  00d000e3  movw sp,#0
0x40000348 / 0x40000EC8  01df43e3  movt sp,#0x3f01          ; sp = 0x3F010000
0x4000034C               010011e3  tst  r1,#1
0x40000350               02db4d12  subne sp,sp,#0x800       ; imm12 0xB02: ror(0x02,22)=0x800
0x40000358               d2f021e3  msr cpsr_c,#0xd2
0x4000036C               110002f1  cps  #0x11
0x40000ECC               031011e2  ands r1,r1,#3
0x40000ED0               81d54de0  sub  sp,sp,r1,lsl #11
0x40000EE0..0x40000EEC   E121F303 E12DF202 E125F302 E127F302  msr sp_irq/sp_fiq/sp_abt/sp_und
```

Capstone and LLVM agree word-for-word on every word checked; `movt sp,#0x3F01` decodes as
imm4=0x3, imm12=0xF01 → 0x3F01, so `sp = 0x3F010000` is right. Sample scope: 0x30 bytes at A's
reset, 0x40 at B's; I did not re-derive T-012's 256-instruction coherence statistics.

**c) Negative controls on the identical bytes (own bit tests).**

| Reading | word 0 | Test | Observed | Result |
|---|---|---|---|---|
| BE A32 | `0xCE0000EA` (A) / `0xAE0300EA` (B) | AL `B`/`BL`? | cond 0xC, bits27:25=`111` → not a branch; **0/7** first words are AL branches | claimed target unreachable at instruction 0 |
| Thumb LE | first halfwords `0x00CE,0x008F,…` (A) / `0x03AE,0x0089,…` (B) | branch-form halfword? | none of the 7 table words starts a Thumb branch (16-bit `B`/cond-B/BLX or 32-bit `B.W`) | vector table gone |
| AArch64 LE | `0xEA0000CE` / `0xEA0003AE` | bits31:26 ∈ {000101,100101}? | `111010` → not B/BL; 0/7 | vector table gone |

These are deliberately *weaker* tests than T-012's instruction census and deliberately *stronger*
than "target out of range": under each alternative the first instruction cannot reach the claimed
reset address at all.

**d) The architecture-version question — V-D1 (the consequential discrepancy).**
My own shape test plus a two-direction LLVM differential show that B's reset handler contains four
instructions that are **not** part of baseline ARMv7-A:

```
$ sh tests/t014-arch-differential.sh
# tool: Apple clang version 21.0.0 (clang-2100.4.1.1)
== disasm: objdump --triple=armv7-none-eabi
  0: e121f303  <unknown>      4: e12df202  <unknown>
  8: e125f302  <unknown>      c: e127f302  <unknown>
== disasm: objdump --triple=armv7ve-none-eabi
  … msr sp_irq, r3 / msr sp_fiq, r2 / msr sp_abt, r2 / msr sp_und, r2
== disasm: objdump --triple=armv8a-none-eabi
  … msr sp_irq, r3 / msr sp_fiq, r2 / msr sp_abt, r2 / msr sp_und, r2
== asm: clang -target arm-none-eabi -march=armv7-a  ('msr sp_irq, r3')
  error: invalid operand for instruction
== asm: clang -target arm-none-eabi -march=armv7ve / armv8-a
  ACCEPTED
```

I also emitted the 128 words sampled at the two reset handlers (0x100 B each) as `.inst`
hex lines and disassembled them under both models: `armv7-none-eabi` reports **exactly 4** `<unknown>` words (these four);
`armv7ve-none-eabi` reports **0**, and the textual diff is exactly those four lines. Capstone 5.0.7
decodes them as banked `msr` under both.

Consequences: (i) T-012's §4.1/§6-C4 wording *"all decoded startup instructions are legal A32 under
v7"* and *"`ARM:LE:32:v7` is adequate — PASS"* is **wrong as stated** — plain ARMv7-A cannot encode
these four words; (ii) the v7-vs-v8-A question **remains INCONCLUSIVE** (v7VE and v8-A A32 both
explain the data), so T-012's INCONCLUSIVE bounding is right in substance but its "consistent with
v7" phrasing hid a real constraint. What would settle v7VE-vs-v8: a v8-only A32 instruction
(`ERET`, `HVC`, `SMC`, `LDA/STL` family) in genuinely decoded code, or a CPU-ID/board source. A
bounded check of the two 0x100-byte reset windows found no ERET/SMC/HVC-shaped word
(`w>>16 == 0xE14`, `0xE160006E`, `0xE1600070`), but absence there is not evidence. Note the
*instruction* claim above is tested with LLVM's models; I could not consult the ARM ARM text offline
and I could not test Ghidra, so "Ghidra v7 mis-decodes these" is not asserted — only "these
encodings are outside baseline v7".

**e) Load base — statistical claim graded, not promoted.** Independent naive instrument:
every 4-aligned word in the first 64 KiB of each image that decodes as `ldr Rt,[pc,#imm]`
(P=1,W=0,L=1,Rn=15) contributes the literal it would load; count literals whose value falls in
`[base, base+len)`:

| Image | 0x40000000 | 0x3F000000 | 0x50000000 | 0x20000000 | denominator |
|---|---:|---:|---:|---:|---:|
| A | **1,020** (662 distinct) | 17 (9) | 0 | 0 | 1,247 |
| B | **664** (417 distinct) | 50 (27) | 0 | 2 (1) | 1,310 |

This is a *different and looser* instrument than T-012's resynchronising Capstone sweep over
512 KiB (no code/data discrimination, so absolute counts are not comparable and I do not claim to
reproduce 6,352/5,493). It reproduces the direction and the margin (A 60×, B 13× over the nearest
competitor), which is all a statistical claim can be checked for. **It does not prove the base:**
no literal was followed to a dereference, and the `sp=0x3F010000` constant is consistent with,
not probative of, `0x40000000`. Grade: **PASS as statistical / PROVISIONAL as fact**; promotion
wording below keeps it explicitly provisional.

### 14.5 E3 — zImage and SquashFS (**PASS**)

Same three-path hashing (Python/`shasum`/Perl): zImage `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118`,
SquashFS `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` — both exact.
Shifted-start controls (`start+4`) differ: zImage `421f6411…6d37`, SquashFS `7ef800a7…524a`.

Header fields, read with `struct.unpack_from` and independently with `xxd`:

* zImage at `0x82C3D20`: `+0x24 = 0x016F2818`, `+0x28 = 0`, `+0x2C = 0x001FD070 = 2,084,976`;
  `end−start = 2,084,976 = 2,084,976 = range length`. Whole-file scan: the magic **occurs once**,
  at `0x82C3D44`; `hsqs` **occurs once**, at `0x86C3D20`.
* SquashFS at `0x86C3D20`: magic `hsqs`, version 4.0, compression 1, block_size 131,072 with
  block_log 17 (2^17 matches), flags 0x02C0 including NO_XATTR while `xattr_id_table_start` is the
  absent sentinel, `bytes_used = 9,497,344 = range length`, `id_table_start = 0x90EAF8 = bytes_used−8`,
  and the six table offsets satisfy `inode 0x909CD0 < dir 0x90BEF1 < frag 0x90E2D8 < lookup 0x90EAEA < id ≤ bytes_used`.
* In-memory negative control: `bytes_used+1 = 9,497,345 ≠ range length` → the equality is a real
  constraint, not a tautology. (A `hsqs`-only test would not survive the ordering/sentinel checks.)

I did not decompress, list or execute anything; no `unsquashfs`. So the *identifications* pass,
while "Linux 3.18.11" and "OpenWrt Chaos Calmer 15.05" stay INCONCLUSIVE — as T-013 itself says.
Spot check of the markers (whole 2.00 byte search, `grep -aob`): `SPCA6500 V000` 1× at `0x8FE3D60`
(B+0x40); `DRAM CODE` 2× at `0x510` (**inside A**, A+0x310) and `0x8FE3D6E` (B+0x4E). T-012's
caveat that `DRAM CODE` is not B-unique is **correct and important**: the string alone cannot
identify B; `SPCA6500 V000` is unique in 2.00.

### 14.6 E4 — `firstburn` geometry (**PASS**, 12/12 independently)

Read as text at 0x82A3D20 (43 bytes + NUL), then compared against fields parsed independently
(zImage `+0x28/+0x2C`, SquashFS `+40`) with the SquashFS start found by a `grep -aob hsqs` scan, not
by an assumed offset:

| Version | `firstburn` text | value1 vs zImage `end−start` | value2 vs `bytes_used` | value3 vs `hsqs − zImage start` |
|---|---|---|---|---|
| 1.01 | `firstburn 2170928 8433915 2490368 33554432` | 2,170,928 ✔ | 8,433,915 ✔ | `0x260000` = 2,490,368 ✔ |
| 1.20 | `… 2170872 8185766 4194304 33554432` | 2,170,872 ✔ | 8,185,766 ✔ | `0x400000` ✔ |
| 1.30 | `… 2170880 8104968 4194304 33554432` | 2,170,880 ✔ | 8,104,968 ✔ | `0x400000` ✔ |
| 2.00 | `… 2084976 9497344 4194304 33554432` | 2,084,976 ✔ | 9,497,344 ✔ | `0x400000` ✔ |

Each version also had the zImage magic at `0x82C3D44` and a 4.0 superblock at its single `hsqs`, so
the "analogous offsets" are demonstrated, not assumed. Negative controls: cross-pairing value1 with
`bytes_used` and value2 with the zImage length mismatches in every version — so the pass is not a
tautology. The 1.01 case (2,490,368 = `0x260000`, a non-round gap) is the useful one against a
hard-coded script. Value 4 = 33,554,432 remains unexplained and is not claimed.

### 14.7 E5 — additive checksum (**PASS**)

Independent implementation (`tests/t014-checksum.pl`, Perl 5.34 + `unpack "V*"`, `% 2**32`
accumulation, 4 MiB chunks) — a different language and code path from T-013's Python:

| Version | extent `u32@0x10` | size−extent | stored `u32@0x1FC` | total mod 2³² |
|---|---:|---:|---|---:|
| 1.01 | 162,254,474 | 0 (no trailer) | 0x17A50ADE | 0x00000000 |
| 1.20 | 163,725,962 | 0x500 | 0xBD97FB5C | 0x00000000 |
| 1.30 | 163,629,418 | 0x500 | 0x7D95B06C | 0x00000000 |
| 2.00 | 165,794,154 | 0x500 | **0x03B263C0** | 0x00000000 |

The 2.00 stored word was also read with `xxd -s 0x1FC -l 4` (`c0 63 b2 03`) — independent of
`struct`. Negative controls (2.00):

* (a) genuine **in-memory re-sum** with one word patched in the read buffer at a different offset
  from T-013's (0x2345678: byte 0x0D→0xF2, word 0x140F1F0D→0x140F1FF2): total = `0x000000E5` =
  delta → non-zero, and the disk byte re-read afterwards is still 0x0D;
* (b) BE words over the same extent: `0x46BA21FA`;
* (c) whole file including the 0x500 trailer: `0x9CE73B94`;
* (d) final 2-byte partial word dropped: `0xFFFF0001`.

(b)–(d) reproduce T-013's reported numbers exactly under my implementation — that is corroboration
of *their numbers*, not a re-run of their code. The zero total is equivalent to
`stored = −Σ(other words)`, which my script verifies directly (`−sum(others) = 0x03B263C0`). The
load-bearing details are real: dropping the partial word breaks it in every version, and including
the trailer breaks it in the three versions that have one.

Interpretation bound (as T-013 says): this establishes an additive correction word over exactly
`[0, u32@0x10)`; it does **not** establish enforcement by any updater, nor that 0x1FC is the only
integrity mechanism.

### 14.8 Discrepancies, defects, and things I could not test

**V-D1 (consequential, T-012 §4.1 and §6 row C4).** *"all decoded startup instructions are legal
A32 under v7"* / *"`ARM:LE:32:v7` is adequate — PASS (as a working assumption)"* — **contradicted**
for the four banked-MSR words at 0x8FE4C00–0x8FE4C0C (see §14.4d). Effect: the extraction manifest
must not label the decoder `ARM:LE:32:v7` without a note; recommend `ARM:LE:32:v8` as a decoding
superset (not a core-version claim), or v7 with banked-register support. Everything else in T-012's
§3.5 listing reproduces exactly.

**V-D2 (minor wording, T-012 §3.4).** *"B's first 0x50 bytes are code, then data"* is off:
code runs `+0x00..+0x3B`, a zero word occupies `+0x3C..+0x3F`, and the ASCII banner starts at
`+0x40` (`SPCA6500 V000\0` = +0x40..+0x4D, `DRAM CODE\0` = +0x4E..+0x57). `+0x50` is *inside* the
banner. T-012's conclusion (a data island, not dense code) holds; only the boundary numbers are
loose. This also explains why its 20-instruction Capstone window covered 5 data words.

**V-D3 (instrument difference, not a defect).** T-012's 6,352/5,493 literal counts are not
reproduced by my naive probe (1,020/664 over 64 KiB). The direction and margin agree; I did not
attempt to reproduce their exact instrument, and their honest note that the attempted dereference
falsifier was dominated by misdecoded data stands. The base stays PROVISIONAL.

**V-D4 (information, supports T-013).** My independent checksum implementation reproduces all three
of T-013's discriminator values exactly (BE / trailer-included / partial-word-dropped), which makes
an implementation bug in their numbers unlikely.

**Could not test / out of scope:** Ghidra decoding behaviour (not installed; the "Ghidra v7 adequate"
half of C4 is untested rather than falsified); ARM ARM normative text (no offline copy — the
v7/v7VE statement rests on LLVM 21's model in two directions); zImage/SquashFS contents (no
decompression, unapproved); ThreadX/AMP, DRAMPAR3V, trailer semantics (excluded); cross-version
byte-identity of A (settled in item 4, not re-derived).

### 14.9 Recommended promotion wording (for the coordinator; nothing here is applied by me)

1. **Two executable candidates.** "In FPUPDATE.DAT 2.00 two byte ranges are exactly the container's
   own component spans and reproduce their claimed digests: **A** `[0x200,0xA2C00)` 666,112 B
   SHA-256 `4bdcdb06…4048976` (end of the 0x200-byte header → `SUNP BURN HDR 1`) and **B**
   `[0x8FE3D20,0x9E1C120)` 14,910,464 B SHA-256 `80350bd2…2f1d923` (header slot 0x1C → slot 0x24 =
   `SUNP BURN HDR 3`). Both start with a 7-entry table of unconditional A32 `B` instructions whose
   targets are 4-aligned and inside the image, followed by handler code. Under the stated mapping
   'image byte 0 ↔ 0x40000000', entry 0 reaches file 0x540 / runtime 0x40000340 (A) and file
   0x8FE4BE0 / runtime 0x40000EC0 (B); 0x540 and 0x8FE4BE0 are **reset entry points**, while the
   image bases are 0x200 and 0x8FE3D20. These are **candidate executable images**: A32-LE code is
   the only tested reading under which both heads are coherent vector tables and the reset handlers
   are coherent privileged boot sequences. No function has been identified, no byte has been
   executed, and A is byte-identical in all four versions (item 4)."

2. **A32-LE (promotable) + its bounds.** "Both candidate images are **32-bit ARM (A32), little-endian**
   over the sampled head and reset windows: 7/7 vector entries are AL `B` with 4-aligned in-range
   targets; the reset handlers read CP15 MIDR (`mrc p15,0,r1,c0,c0,5`), load `sp = 0x3F010000` via
   `movw`/`movt`, configure CPSR/mode stacks, and (B) write banked `sp_irq/sp_fiq/sp_abt/sp_und`.
   On the same bytes, big-endian makes word 0 a non-branch (`0xCE0000EA` / `0xAE0300EA`), Thumb
   removes every branch from the table, and AArch64 has no `B`/`BL` there. **Bounds:** (i) the claim
   covers the decoded windows, not every byte of either range; (ii) the **instruction-set version is
   not settled**: four `msr <banked sp>` words at 0x8FE4C00–0x8FE4C0C are not encodable in baseline
   ARMv7-A (rejected by LLVM 21 under `armv7`, accepted under `armv7ve`/`armv8-A`), so plain ARMv7-A
   is excluded while **ARMv7VE vs ARMv8-A A32 remains INCONCLUSIVE**; (iii) the absolute base
   `0x40000000` is statistically supported (A 60×, B 13× literal-density margin over the nearest competing base) and
   **PROVISIONAL**, not proven by a dereference."

3. **zImage / SquashFS.** "In 2.00, `[0x82C3D20,0x84C0D90)` (2,084,976 B, SHA-256 `877dc1b0…5cd5118`)
   is structurally an ARM Linux zImage: `0x016F2818` occurs once in the file at start+0x24, and the
   header's start/end fields (0 and 0x1FD070) differ by exactly the range length.
   `[0x86C3D20,0x8FD2820)` (9,497,344 B, SHA-256 `8c8602a0…84b113`) is structurally a SquashFS 4.0
   filesystem: `hsqs` occurs once at the range start, version 4.0, compression id 1 (zlib),
   block_size 131,072 (= 2^block_log), `bytes_used` = 9,497,344 = range length, and all table
   offsets lie inside `bytes_used` and are strictly ordered. This resolves H8 **only for these two
   regions**; contents were not decompressed, so 'Linux 3.18.11' and 'OpenWrt Chaos Calmer 15.05'
   remain INCONCLUSIVE and are **not** counter-evidenced."

4. **`firstburn`.** "The `firstburn` text block at 0x82A3D20 (present in all four versions) records
   the geometry of exactly these two components: value1 = zImage `end−start`, value2 = SquashFS
   `bytes_used`, value3 = SquashFS start − zImage start. Verified 12/12 across 1.01/1.20/1.30/2.00
   (values above). Value4 = 0x2000000 is unexplained and unclaimed."

5. **Checksum.** "Header word 0x1FC is an **additive little-endian u32 correction word over exactly
   `[0, u32@0x10)`**: the LE-u32 sum of that extent, including the stored word itself, is 0 mod 2³²
   in all four versions (stored 0x17A50ADE / 0xBD97FB5C / 0x7D95B06C / **0x03B263C0**), with the
   final 2-byte partial word zero-padded and the 0x500 trailer excluded (extent = file size in 1.01;
   extent+0x500 = file size in the other three). BE-word, trailer-included, partial-word-dropped and
   single-patched-word controls all fail as expected. Not established: enforcement by an updater, or
   uniqueness of this integrity mechanism."

### 14.10 Is T-012's "extract candidate B first" sound?

Sound as the minimal next step, with two amendments:

1. **Fix the language field.** `ARM:LE:32:v8` (decoder superset) — or v7 with banked-register
   support — with the manifest note "decoder superset, not a core-version claim; baseline ARMv7-A
   cannot encode 4 reset-handler words" (V-D1). Base `0x40000000` stays marked PROVISIONAL.
2. **Add candidate A to the same approval.** It is 666,112 B (1/22 of B), byte-identical in all four
   versions, and shares the BSP lineage, so it is the cheapest decoder/architecture smoke test and
   gives a cross-version-stable REA target. B stays the higher-value substantive target; the
   proposed first B question (callees of the reset routine at 0x40000EC0) is well-scoped and, as
   T-012 notes, would also test the load-base assumption by requiring in-range callees. Keep the
   extractor rule "start at the image base (0x200 / 0x8FE3D20), never at the reset entry".

### 14.11 Files, reproduction, limits

| Path | Role |
|---|---|
| `tests/t014-verify.py` | E1–E4: own hashing/struct reads, own A32 branch decoder, BE/Thumb/A64 controls, naive LDR-literal base probe, sampled reset-window checks. 60 checks; exit 0 = all PASS; `61f5268bc3b5a380cb3a7edb2455d2d4e4154bc7a24bd26fb7fb5963793c90b1` over two runs |
| `tests/t014-checksum.pl` | E5 in Perl + third-path SHA-256 + 4 in-memory negative controls; deterministic (`3ed44c0b04452398f563b0f1baf32fb561ca5c684522475489ee8521044449ce` over two runs) |
| `tests/t014-arch-differential.sh` | the ARMv7-A vs ARMv7VE/ARMv8-A gating differential (4 instruction words already published in T-012's report; transient `.scratch/`, self-cleaning) |

Script digests (SHA-256, for the record): `t014-verify.py`
`405cbfe5251dd97d938f811211618efa021dac2fc93a5974c5b05f2278c299a5`; `t014-checksum.pl`
`291f3a73ac44fad349822b4eff0e0013ddeeb5ee002c26fc473a0e090ff7b17e`;
`t014-arch-differential.sh` `1aa49093da41b3e5e79dbcb644d7f533bf7a0bc4b3b7e5f35bdcfe6001b51c0e`.

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 tests/t014-verify.py ; echo "exit=$?"          # 60/60 PASS
perl    tests/t014-checksum.pl ; echo "exit=$?"        # exit 0, all checks PASS
sh      tests/t014-arch-differential.sh                # the V-D1 differential
```

**Limits.** (i) Scope is the claims E1–E5, not the whole reports; T-012's coherence statistics,
ThreadX/AMP, DRAMPAR3V, trailer semantics and SquashFS contents were not re-derived. (ii) E3-style
header work was done for 2.00 only (E4 covered all four versions, as it was three cheap reads).
(iii) Decode sampling is small and hand-checked; it supports "A32-LE and not BE/Thumb/A64" over the
sampled windows, not a whole-image census. (iv) The load-base claim remains statistical by
construction; my instrument is independent but weaker. (v) Architecture-version statements rest on
LLVM 21's model because no ARM ARM text or Ghidra is available offline. (vi) No extraction, no
decompression, no execution, no REA; `firmware/extracted/` still empty.

### 14.12 Self-audit — bugs in my own verifier (kept, per `AGENTS.md`)

1. **Banked-MSR shape mask omitted the condition nibble.** My first filter compared
   `(w>>20)&0xFFF == 0x12`, which can never match (the field is 0xE12 with cond=AL), so the script
   reported a spurious FAIL for the four words I had already read with `xxd`. Caught by comparing
   the filter against the literal `xxd` bytes; fixed to `0xE12` and narrowed to exclude `BX`
   (`bits19:16 != 0xF`, `bits7:4 == 0`), which otherwise matched `bx r1`/`bx lr` in A's handler.
2. **Meaningless denominator in the base probe.** A first version printed an "in-range fraction"
   computed against a base of 0; replaced with a true denominator (all in-image literals) — the
   table above shows numerator/denominator instead of a fake ratio.
3. **Weak first negative control for E5.** The first version applied the flip algebraically
   (`total + delta`) instead of re-summing; replaced with a genuine patched-buffer re-sum, at an
   offset (0x2345678) different from T-013's (0x100000), so it is not a copy of their control.
4. **Sandbox note.** My first attempt wrote a temporary decode fixture outside the workspace and was
   refused ("external_directory"); I then used a transient `.scratch/` inside the repo and deleted
   it. No firmware bytes were copied into the repo in binary form. Two firmware-derived text fixtures
   existed transiently: the 4-word `.inst` list inside `tests/t014-arch-differential.sh` (hex
   constants already quoted in T-012's report, recreated per run and removed) and, during
   investigation only, a 128-word `.inst` listing of the two 0x100-byte reset windows. Both were
   hex instruction listings, not byte copies, and both are gone (`tests/` contains no firmware
   bytes; `firmware/extracted/` is still empty).

### 14.13 Bottom line for the coordinator

**All five claim families reproduce.** E1, E3, E4 and E5 pass cleanly with independent
implementations and working negative controls; E2's branch/vector arithmetic and A32-LE reading
pass, including at the exact claimed reset addresses. One consequential correction is needed before
promotion: **the images are A32-LE, but not baseline ARMv7-A** — four banked-`msr` words in B's
reset handler require ARMv7VE or ARMv8-A, so the extraction language must be `ARM:LE:32:v8` (or
v7VE) and the "Ghidra v7 is adequate / all startup instructions legal under v7" wording must be
dropped. The load base `0x40000000` should be promoted only as **statistical/PROVISIONAL**, never as
proven. Two harmless wording items (V-D2, V-D3) need no verdict change. The "extract candidate B
first" proposal is sound; add A as a cheap smoke test and fix the language tag. Extraction itself
still requires owner approval; nothing was extracted, executed or imported here, and REA was not
applicable (no identified, approved component exists yet).

---

# T-016 addendum — independent re-verification of T-015 (provenance, reset window, H9a, decoder claims)

**Validator:** independent-validator (subagent), task **T-016**. **Date:** 2026-11-11.
**Inputs under test:** `firmware/original/2.00/FPUPDATE.DAT` (165,795,434 B,
`3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`),
`firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (666,112 B,
`4bdcdb06…4048976`), `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`
(14,910,464 B, `80350bd2…2f1d923`), `research/disassembly/{rea-first-pass.md,
function-index.md, extraction-manifest.md, tool-reproduction.md}`.
**Not in scope (by instruction):** ThreadX/AMP identification (H9c), E1–E5, other versions,
re-extraction, any execution of firmware bytes. Nothing under `firmware/` or `research/` was
modified; no function was renamed; no project/snapshot was retained.

---

## 16.0 Tools, settings, and what "independent" means here

| Tool | Version | Used for |
|---|---|---|
| REA MCP (`rea-agents`) | 6.7.0 (`/Users/yiweigao/.npm/_npx/a1722018f28f9df2/node_modules/rea-agents`) | independent REA pass on B: import settings, bytes, per-address decode, procedure info/callees/pseudocode, xrefs |
| Ghidra (deep provider) | 12.1.4, JDK 25.0.5, native decompiler `mac_arm_64` | as above, plus my own headless run under `ARM:LE:32:v7` **and** `ARM:LE:32:v8` |
| Capstone | 5.0.7 (Python 3.14.6) | my own linear decode of the 64-word window |
| Apple clang / LLVM (`objdump`) | 21.0.0 (clang-2100.4.1.1) | three-triple disassembly **and** assembler round-trip of the four MSR words |
| `shasum` 6.02 / BSD `tail`/`head`/`dd`/`xxd`/`od` | macOS 26.6.2 | independent provenance path |

**REA settings actually applied by me** (`open_binary`): `format: "raw-binary"`,
`architecture: "arm"`, `entry_point: "0x40000000"`, `provider_id: "ghidra"`. Reported by REA:
`language_id = ARM:LE:32:v7`, `compiler_spec = default`, mapping `[0x40000000, 0x40E383FF]`,
14,910,464 B, file offset 0, mapping SHA-256 = the B digest; source digest re-checked equal before
and after import. `close_binary` → `null` (no snapshot retained).

**Where my evidence is independent, and where it is not.** My Capstone listing, my own A32
branch/literal decoder, the LLVM assembler round-trip and the byte-level provenance path are
independent of T-015. My REA pass and my Ghidra headless run use **the same provider engine
(Ghidra 12.1.4) T-015 used**, so they reproduce the tool behaviour but cannot be called an
independent engine; for the decoder-gap question the decisive evidence is the LLVM round-trip,
not the repeated Ghidra observation. I wrote my own Ghidra script
(`tests/t016-ghidra/T016DecodeWords.java`, with `-noanalysis` + forced per-word `Disassembler`
calls) rather than re-running `DumpA32Ranges.java`, and my per-word decode of the window comes
from `tests/t016-verify.py`'s own decoder + Capstone, not from T-015's
`decode_reset_window.py`.

---

## 16.1 Verdict table

| # | Claim | Verdict | One-line reason |
|---|---|---|---|
| **a** | The two extracted files are byte-identical to `[0x200,0xA2C00)` and `[0x8FE3D20,0x9E1C120)` of the original, which is unchanged | **PASS** | hashes reproduce from the original by two unrelated paths; slice equality `==` on the container bytes; 5 shifted/length negative controls differ |
| **b** | The 64-word reset window really contains BL→{0x40001180, 0x4000147C, 0x400017C0}, the pool chain `[0x40000F78]=0x40000060 → [0x40000060]=0x4000148C` consumed by `bxne`, a `bx r1` through an out-of-image pointer, and a VBAR write of 0x40000000 | **PASS** | every value re-read from the bytes and independently decoded; two wording glosses (16.3.3) |
| **c** | The chain "genuinely upgrades" the base from statistical-only to chain-supported, still PROVISIONAL | **FAIL as worded** (claim reproduces; the *strength* claim does not) | the chain is coherent at **40,421** distinct bases, so it corroborates but does not discriminate; the load-bearing evidence is the VBAR constant, and even that establishes a **virtual** base only |
| **d1** | Ghidra v7 marks the four banked MSR words undefined, yields no callees and `halt_baddata`; v8 fails too; Capstone/LLVM decode them | **PASS** | reproduced under my own Ghidra v7/v8 run; LLVM armv7-a rejects the mnemonics while armv7ve/armv8-a round-trip to the **exact** firmware bytes; Ghidra 12.1.4 has no `v7VE` language and no banked-SP registers in its ARM SLEIGH |
| **d2** | Role 0x40001180 = cache/TLB maintenance | **supported** (label), one gloss unverified | CP15 `c8,c7,1`×2 + `c7,c5,6` + DMB/DSB/ISB + flag gate, all decoded |
| **d3** | Role 0x4000147C = CPU-variant veneer → MMU setup | **MMU setup: supported** / **"CPU-variant veneer": over-interpreted** | the veneer passes a *constant* `r0=1`; `r0` lands in TTBCR[2:0]; no instruction in the window links it to MIDR |
| **d4** | Role 0x400017C0 = MMIO init | **init sequence: supported** / **"MMIO": plausible-only** | guarded, idempotent writes to `0x10402000`/`0x10401400…1C`; MMIO-vs-RAM is not decidable from the instructions |
| **d5** | Role 0x4000148C = variant-specific continuation (hook) | **entry real: supported** / **purpose: plausible-only** | it is a branch target from the chain and from data pointer tables; prologue + MIDR read + `bl 0x400074AC` verified; "variant-specific continuation" is an inference |

---

## 16.2 (a) Provenance — **PASS**

Verbatim, from the repository root:

```
$ shasum -a 256 firmware/original/2.00/FPUPDATE.DAT
3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68  firmware/original/2.00/FPUPDATE.DAT
$ stat -f '%z' firmware/original/2.00/FPUPDATE.DAT
165795434
$ shasum -a 256 firmware/extracted/2.00/*.bin
80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923  …/main-app_0x8FE3D20-0x9E1C120.bin
4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976  …/updater_0x000200-0x0A2C00.bin

# independent path 1 (stream, no extraction script involved)
$ tail -c +513 firmware/original/2.00/FPUPDATE.DAT | head -c 666112 | shasum -a 256
4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976  -
$ tail -c +$((0x8FE3D20+1)) firmware/original/2.00/FPUPDATE.DAT | head -c 14910464 | shasum -a 256
80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923  -

# independent path 2 (byte equality on the in-memory container slice; tests/t016-verify.py part A)
PASS  A byte-identical to original[0x200,0xa2c00)
PASS  B byte-identical to original[0x8fe3d20,0x9e1c120)
PASS  A first byte [0xce vs 0xce]   PASS  A last byte [0x00 vs 0x00]
PASS  B first byte [0xae vs 0xae]   PASS  B last byte [0x00 vs 0x00]
```

Range arithmetic: `0xA2C00−0x200 = 0xA2A00 = 666,112` ✔; `0x9E1C120−0x8FE3D20 = 0xE38400 =
14,910,464` ✔. Both extracted sizes equal their claimed lengths exactly, so there is no
truncation or padding; nothing else was written in `firmware/extracted/2.00/` (exactly two files).
Original mtime/size/hash unchanged after this task.

**Negative controls (all differ, as required):**

| Control | SHA-256 |
|---|---|
| A start shifted +4 (bytes 0x204…, same length) | `c1ddb1c306360fcf285ac698300e4c07062527aa34247f4848643d010bf06fe7` |
| A start shifted +1 | `9cfae6ca52474f6571e3b800132746589138293dde181c9941aafce8dfae0d5d` |
| A length −1 | differs (asserted in script) |
| B start shifted +4 | `384777a339df3d0aba5063b649b193a082f9cda4712a59e55c2539c446838704` |
| B start shifted −4 | differs (asserted in script) |

**One note for the manifest, not a failure:** the two `SHA256SUMS`-style cross-checks prove the
*outputs* match the *original's* ranges; they cannot by themselves prove the ranges are the
container's intended component boundaries. That boundary claim is T-012/T-014's (E1), which I did
not re-derive (out of budget) — I only confirm no byte drift.

---

## 16.3 (b) The 64-word reset window — **PASS**, two glosses

Read out of the bytes (`xxd -s 0xEC0`, extracted B; identical at the original `0x8FE4BE0`):

```
00000ec0: b01f 10ee 00d0 00e3 01df 43e3 0310 11e2  00000ee0: 03f3 21e1 02f2 2de1 02f3 25e1 02f3 27e1
00000ef0: a200 00eb 6001 00eb 0020 a0e3 0027 0de5  00000f10: ef2f 0ee3 ef2f 4ee3 6f0e 4de2 0420 80e4
```

### 16.3.1 Transfers, recomputed by my own decoder (not Capstone operands)

| Site (runtime / file) | word | my target | Capstone | in image (file) |
|---|---|---|---|---|
| `0x40000EF0` / `0x0EF0` | `eb0000a2` | `0x40001180` | `bl #0x40001180` | yes (`0x1180`) |
| `0x40000EF4` / `0x0EF4` | `eb000160` | `0x4000147C` | `bl #0x4000147c` | yes (`0x147C`) |
| `0x40000F28` / `0x0F28` | `eb000224` | `0x400017C0` | `bl #0x400017c0` | yes (`0x17C0`) |
| `0x40000F24` / `0x40000F48` / `0x40000F6C` / `0x40000F94` / `0x40000FA0` / `0x40000FAC` | `1afffffc` / `ea00000b` / `0afffffb` / `1a000005` / `1a000002` / `eafffffc` | `0xF1C` / `0xF7C` / `0xF60` / `0xFB0` / `0xFB0` / `0xFA4` | same | yes |

`bx r1` at `0x40000F74` has `r1 ← [0x100002F0]` loaded at `0x40000F60`; `0x100002F0` is **below**
the image (`< 0x40000000`) and outside it. Ghidra v8 forced per-word decode of the whole window
agrees with my Capstone listing on all 60 words it decodes (see 16.5.2), and names the same three
`bl` targets, the same `bne/beq/b` targets and `bx r1`.

### 16.3.2 Literal pool and the two-level chain (values read from the bytes, not from a listing)

```
$ xxd -s 0x58 -l 0x18 firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
00000058: 00f0 20e3 00f0 20e3 8c14 0040 00f0 20e3   →  0x58 NOP, 0x5C NOP, 0x60 = 0x4000148C, 0x64 NOP
$ xxd -s 0xF78 -l 8 …                                    →  [0x40000F78] = 0x40000060
$ xxd -s 0x1488 -l 0x10 …                                →  0x1488 = 0xeaffffea, 0x148C = 0xf0452de9
```

* `ldr r0,[pc,#0x24]` at `0x40000F4C` → pool `0x40000F4C+8+0x24 = 0x40000F78` (my PC+8 arithmetic,
  separately confirmed by Ghidra printing `ldr r0,[0x40000f78]`);
* pool word `= 0x40000060` → file `0x60`, which holds `0x4000148C`;
* `0x4000148C` file `0x148C` = `0xE92D45F0` = `push {r4,r5,r6,r7,r8,r10,lr}` (T-015's
  `{…,sl,lr}` is the same list; `sl`=`r10`);
* `bxne r0` at `0x40000F58` with `cmp r0,#0` at `0x40000F54` — the chain is genuinely consumed.
* VBAR: `movw r3,#0` / `movt r3,#0x4000` at `0x40000F2C/30`, `mcr p15,0,r3,c12,c0,0` at
  `0x40000F34`, `isb sy` at `0x40000F38` — i.e. `VBAR = 0x40000000`, and image word 0 is
  `0xEA0003AE` = `b 0x40000EC0`.

**Corroboration T-015 did not have:** the same slot is loaded and dereferenced by at least one
other function. At `0x4008D750` `ldr r5,[pc,#0x50]` → pool `0x4008D7A8 = 0x40000060` (read from
bytes), and `0x4008D758 ldr r1,[r5]` reads it. So file `0x60` behaves like a global function-pointer
variable, not an incidental word — this supports T-015's "designed pointer slot" reading. (REA's
xref list for `0x40000060` returns 13 sites; the ones I checked are decompiler data-flow
references whose pool constant I verified independently.)

### 16.3.3 Glosses (no verdict change)

1. **"a BX r1 to an MMIO value"** — the *instruction* is verified; "MMIO" is an inference from an
   absolute address below the image. The window contains no device ID, no read-modify-write
   protocol, nothing that separates MMIO from RAM owned by another agent.
2. **"first 64 words"** — 63 code words + the data word at `0xF78`. T-015 states this themselves in
   §3.1/§6.5; anyone copying "64 instructions" loses that.

---

## 16.4 (c) H9a — the chain does **not** carry the weight claimed — **FAIL as worded**

Claim restated testably: *"The chain `[0x40000F78]=0x40000060 → [0x40000060]=0x4000148C → bxne r0`
is coherent at base 0x40000000 and incoherent at competing bases, therefore the base is now
supported by a dereference chain and no longer by statistics alone."*

**Reproduced:** the chain exists, is coherent at `0x40000000`, and fails at every specific
alternative T-015 tried, with these numbers (all recomputed):

| base | slot file offset `0x40000060−base` | word there | target in image? | coherent? |
|---|---|---|---|---|
| `0x40000000` | `0x60` | `0x4000148C` | yes (`0x148C`, a real prologue) | **yes** |
| `0x40000004` | `0x5C` | `0xE320F000` (NOP) | — | no |
| `0x3F000000` | `0x1000060` | *(past EOF of the 0xE38400 image)* | no | no |
| `0x3FF00000` | `0x100060` | `0x118080B3` | no (`0x100148C` > image) | no |
| `0x40100000` | negative | — | — | no |

**The problem:** coherency ≠ uniqueness. I enumerated *every* 4-aligned base for which the
dereferenced word is an in-image pointer (`tests/t016-verify.py` part C):

```
bases (4-aligned, any offset in the image) making the chain coherent: 40421
coherent-base span: 0x3f1c8770 .. 0x40000000  (14907540 bytes wide)
coherent bases within +/-0x1000 of 0x40000000: 28
```

Forty thousand bases satisfy T-015's test, including 28 within ±4 KiB. The reason is structural:
the test asks only "is the word at `0x40000060−B` a plausible in-image pointer", and a 14.9 MB
image is dense in such words. The three specific alternatives happened to fail, but failing three
samples does not make the test discriminating. So T-015 §3.5's sentence *"It is not an in-range
coincidence check on one value; both levels are in-image"* is the weak point: the second level
**is** an in-range check on one value, and the first level is fixed by construction.

**What actually does the work:** the VBAR constant plus the contiguous-load assumption. The reset
path enables the MMU (`SCTLR = 0x20C5187D`, bit 0 = 1) and *then* writes `VBAR = 0x40000000`,
immediately before exception handlers could matter. Since the image's only vector table is at file
offset 0 and the image carries absolute (non-relocatable) pointers, the firmware can only work if
file 0 sits at virtual address 0x40000000. That is a real upgrade over "statistics only" — but it
is an upgrade from the **VBAR constant**, not from the chain.

**And the address is virtual, not physical.** Because the MMU is on before the VBAR write, and
`TTBR0 = 0x3F00404A` points at translation tables at `0x3F004000` (below the image, not in the
extracted file), the evidence cannot reach a physical DRAM/flash address at all. "Runtime load
base 0x40000000" in `extraction-manifest.md` §4 and `function-index.md` should read "virtual
(linking) base".

**Recommended wording (for the coordinator; not applied by me):**

> **H9a — The image's link-time/virtual base is `0x40000000`: PROVISIONAL (strong).** Two
> independent in-image absolute constants agree: the reset path writes `VBAR = 0x40000000` (CP15
> `c12,c0,0`, followed by `ISB`) at a point where the image's own 7-entry vector table — at file
> offset 0 — is the only one that can serve it, and the two-level chain
> `[0x40000F78]=0x40000060 → [0x40000060]=0x4000148C → bxne r0` resolves to a real function
> prologue, at a slot that another function (`0x4008D730`) also loads and dereferences. The chain
> is **corroborative, not probative**: its coarse coherency test is satisfied by 40,421 distinct
> bases (span `0x3F1C8770..0x40000000`), so it constrains the base to the right neighbourhood but
> does not single out `0x40000000`. **The physical load address is UNKNOWN**, because the MMU is
> already enabled when the vector base is programmed and the translation tables (`TTBR0 =
> 0x3F00404A`) are outside the extracted image. Static analysis may use
> `file offset = VA − 0x40000000`; no claim about a physical address should be made.

**What would turn this into a pass at a higher grade:** a loader/boot-record or partition entry
that places this image at 0x40000000 (physical), or a translation-table walk for the 1 MiB section
covering 0x40000000 from a dumped TTBR0 table — neither is possible from these files.

---

## 16.5 (d) Decoder differential and the four tentative roles

### 16.5.1 The four banked-MSR words — **PASS**; a real Ghidra language gap, not a T-015 artefact

Tool: `tests/t016-arch.sh` (words read out of the firmware at run time with `od`, nothing
hard-coded) and `tests/t016-ghidra/T016DecodeWords.java` (my own script).

```
## direction 1: disassemble the firmware words under three triples
== objdump --triple=armv7-none-eabi
  0: e121f303 <unknown>   4: e12df202 <unknown>   8: e125f302 <unknown>   c: e127f302 <unknown>
== objdump --triple=armv7ve-none-eabi
  0: e121f303 msr sp_irq, r3   4: e12df202 msr sp_fiq, r2
  8: e125f302 msr sp_abt, r2   c: e127f302 msr sp_und, r2
== objdump --triple=armv8a-none-eabi
  (identical to armv7ve)

## direction 2: assemble the mnemonics, compare encodings with the firmware bytes
== clang -march=armv7-a    REJECTED: "invalid operand for instruction  msr sp_irq, r3"
== clang -march=armv7ve    accepted; encodings 03f321e102f22de102f325e102f327e1
                           ROUND-TRIP MATCH
== clang -march=armv8-a    accepted; ROUND-TRIP MATCH
## control: msr cpsr_c,#0xd2  accepted by all three (d2f021e3)
```

The round-trip is the part T-014/T-015 did not have: they established that the decoders *accept*
the words; I established that `msr sp_irq/sp_fiq/sp_abt/sp_und` **assemble back to exactly these
bytes** under v7VE and v8-A. Combined with the baseline-v7 rejection and the baseline-MSR control,
the "≥v7VE" bound rests on the encoding itself.

Ghidra side (my headless run, `-noanalysis`, forced per-word, project deleted):

```
$ analyzeHeadless <temp>/t016v8 t016v8 -import …/main-app_0x8FE3D20-0x9E1C120.bin \
    -processor ARM:LE:32:v8 -loader BinaryLoader -loader-baseAddr 0x40000000 -noanalysis \
    -scriptPath tests/t016-ghidra -postScript T016DecodeWords.java 0x40000EC0 0x40000FC0 …
LANGUAGE=ARM:LE:32:v8
0x40000ee0 03f321e1 UNDEFINED   0x40000ee4 02f22de1 UNDEFINED
0x40000ee8 02f325e1 UNDEFINED   0x40000eec 02f327e1 UNDEFINED
```

v7 behaves identically (same four words `UNDEFINED`, neighbours decoded). **Mechanism:** Ghidra
12.1.4's ARM language set is `ARM:{LE,BE}:32:{v4,v4t,v5,v5t,v6,v7,v8,v8-m,v8T,Cortex}` — there is
**no v7VE language**, and `grep -ril 'sp_irq' Ghidra/Processors/ARM/data/languages/` returns
nothing, i.e. the banked SP registers are not modelled in the SLEIGH source at all. So the gap is
in the language, not in the bytes, and "use `ARM:LE:32:v8` as a v7VE superset" cannot rescue the
four words — they stay undefined at any available language.

**Still UNKNOWN (H9b unchanged):** nothing sampled separates ARMv7VE from ARMv8-A A32; the four
MSRs are encodable in both.

### 16.5.2 Window agreement (my listing vs Ghidra v8) — 60/60 decoded words agree

Normalising mnemonics + numeric operands: Ghidra decoded 60 of 64 words; the only three textual
differences are `ldr r0,[pc,#0x24]` vs `ldr r0,[0x40000f78]` (same load; Ghidra resolves the
absolute target), `ldr r0,[r0]` vs `[r0,#0x0]`, and `sub lr,pc,#0x1c` vs `adr lr,0x40000f5c`
(same semantics). The data word `0xF78` is decoded as `andmi r0,r0,r0,rrx` by both linear
sweepers — a reminder that "it decodes" is not evidence that it is code.

### 16.5.3 Role grades, instruction by instruction

**`0x40001180` — cache/TLB maintenance helper: SUPPORTED** (with one unverified gloss).
Verified instructions: `stmdb sp!,{r4,lr}`; `ldrb r3,[0x10000100]`; early `ldmiane sp!,{r4,pc}`;
`dmb sy`; `bl 0x400010A0`; `dsb sy`; `mcr p15,0,r4,c8,c7,1` (r4 = 0 after the flag load) ;
`mcr p15,0,r3,c8,c7,1` with r3 = `0x3F000000`; `mcr p15,0,r3,c7,c5,6`; `dsb sy`; `isb sy`;
then `mov r0,#0`; `ldmia sp!,{r4,lr}`; **`b 0x4000114C`** (tail call, word `0xeaffffe0` at file
`0x11C4`). Two CP15 TLB-invalidate-by-MVA operations plus a cache/branch maintenance op and three
barriers is a maintenance sequence; the flag gate at `0x10000100` is real. **Gloss to drop or mark
unverified:** T-015's "instruction-cache maintenance" for `c7,c5,6` follows Ghidra's generic
`Instruction_cache(0,6)` decompiler name; under the ARMv7 encoding table `c7,c5,6` is BPIALL
(branch-predictor invalidate all). I could not machine-verify the mnemonic offline (LLVM 21 rejects
`bpiall`/`iciallu` as instructions in this toolchain), so do not assert either name; the role
"maintenance helper" is unaffected.

**`0x4000147C` → `0x4000143C` — MMU/control setup: SUPPORTED; "CPU-variant veneer":
OVER-INTERPRETED.** Verified: `mov r0,#1`; `b 0x4000143C` (and sibling `mov r0,#2; b 0x4000143C`);
`movw r3,#0x6040`; `mcr p15,0,r3,c1,c0,1` (ACTLR); `isb`; `ldr r3,[0x40001474]=0x3F00404A`;
`mcr p15,0,r3,c2,c0,0` (TTBR0); `orr r0,r0,#0x20`; `mcr p15,0,r0,c2,c0,2` (TTBCR);
`mcr p15,0,r3,c3,c0,0` with r3=1 (DACR); `ldr r3,[0x40001478]=0x20C5187D`;
`mcr p15,0,r3,c1,c0,0` (SCTLR: M=1, C=1, I=1 → MMU + caches enabled); `isb`; `bx lr`.
That *is* CP15 MMU/control setup, high confidence. But the word "CPU-variant": the only observed
call site passes the **constant** `r0 = 1`; the `r0 = 2` sibling has no caller in the window; and
`r0|0x20` lands in TTBCR[2:0] (the N field, i.e. the TTBR0/TTBR1 address split). **Nothing in the
window ties `r0` to MIDR** — the MIDR dispatch in the reset routine happens *after* these calls.
Wording: "parameterised entry selecting the TTBCR N field (0x21 vs 0x22)"; keep
"CPU-variant" out until a call site that derives `r0` from MIDR is found.

**`0x400017C0` — one-time init of an address block: SUPPORTED; "MMIO": PLAUSIBLE-ONLY.** Verified:
`ldr r3,[0x40001804]=0x10402000`; `ldr r2,[r3]`; `tst r2,#1`; `bxne lr` (guard bit);
`str #1`; `str #0xFF`; `ldr r1,[0x40001808]=0xE0E0E000`; `ldr r2,[0x4000180C]=0xE0E0E0E0`; four
`str r2` at `[r3,#-0xC00…-0xBF4]`; `str r1` at `[r3,#-0xBE8]`; `str r2` at `[r3,#-0xBE4]`;
`bx lr`. All targets are outside the image (`0x1040xxxx`), so this is a guarded, idempotent write
sequence into some external address block — verified. Whether that block is a peripheral register
file (MMIO) or memory owned by another agent is **not** determined by any of these instructions.

**`0x4000148C` — entry real; purpose PLAUSIBLE-ONLY.** Verified at instruction level: file `0x148C`
`0xE92D45F0` (prologue); `0x1494 mrc p15,0,r3,c0,c0,5` (MIDR); `0x1498 ands r3,r3,#3`;
`0x149C bne`; `0x14A0 ldr r4,[pc,#0x2C8]`; `0x14A4 bl 0x400074AC` (recomputed from the immediate).
Independently, Ghidra created `FUN_4000148c` from data references and three other sites
(`0x4008D758/0x4008D76C/0x4008D780`) point at it, so it is a genuine code entry used as a pointer
value elsewhere. "Variant-specific init continuation (hook)" fits the MIDR test but is an
inference; T-015's own confidence split ("moderate entry / low purpose") is the right shape.

---

## 16.6 Discrepancies and defects found (actionable)

| # | Item | Evidence | Suggested action |
|---|---|---|---|
| **D1** | H9a's chain is coherent at **40,421** bases, not just at 0x40000000; the sentence "it is not an in-range coincidence check" is false for the second level | `tests/t016-verify.py` part C output | adopt the 16.4 wording: VBAR is the anchor, the chain is corroboration |
| **D2** | "runtime load base" is stated as if physical; `SCTLR` (M=1) is set at `0x4000143C`, i.e. before `VBAR` is written, and `TTBR0=0x3F00404A` is outside the image | `0x40001468` `mcr …c1,c0,0` with `r3=0x20C5187D`; `0x4000144C` | say "virtual/linking base"; mark physical address UNKNOWN |
| **D3** | REA's `inspect_native_instruction` reports `status: "undecodable"` for addresses that are perfectly valid A32 but simply were never reached by the analysis: it returns that for `0x40000F4C` and `0x40000F28`, which decode as `ldr r0,[pc,#0x24]` / `bl 0x400017c0` under forced per-word decode | REA result + my headless log | never cite REA "undecodable" as "invalid encoding"; cross-check with a forced decode (my `T016DecodeWords.java`) |
| **D4** | Three of the six indexed entries (`0x4000147C`, `0x4000143C`, `0x400017C0`) do **not** exist as Ghidra functions in the default REA analysis, so `procedure_pseudo_code` on them errors with a misleading message ("File offset 0x4000… has no loaded source mapping") — it silently falls back to interpreting the argument as a *file offset* | REA errors on those three addresses; they are absent from `list_procedures` | create the functions explicitly (or accept that only disassembly is available) before quoting pseudocode; note the fallback in `tool-reproduction.md` |
| **D5** | T-015 §3.3's listing for `0x40001180` stops at `0x400011B8`, four instructions before the function end; the omitted tail (`0x11BC mov r0,#0`, `0x11C0 ldmia sp!,{r4,lr}`, `0x11C4 b 0x4000114C`) contains the second callee that T-015's index does list | `procedure_assembly(FUN_40001180)` = 72 B, `0x40001180..0x400011C7` | add the tail to the listing (the callee claim is correct; the listing is incomplete) |
| **D6** | Ghidra's raw import reports "entry points" at `0x0..0x1c` and `0xFFFF0000..0xFFFF001C` — language-defined ARM reset/high-vector entries that are **not** mapped in this image | `inspect_native_load_image` `entry_points` array | do not read those as file-derived entry points |
| **D7** | Cosmetic: `c7,c5,6` glossed as "instruction-cache"; Ghidra's own label is generic `Instruction_cache(0,6)` | 16.5.3 | mark the mnemonic unverified or drop the specific name |

No claim in `findings/confirmed.md` items 12–13 is contradicted by this pass. Item 13's
"`0x40000000` … PROVISIONAL — strongly supported statistically, not proven by a demonstrated
dereference chain" is now **stale in both directions**: a chain *is* demonstrated but is weak
evidence, and a stronger constraint (VBAR) exists. Recommend re-wording item 13's last sentence per
16.4 rather than promoting the base.

---

## 16.7 Negative controls actually run

| Control | Result |
|---|---|
| hash of A shifted +1 / +4 / length−1; B shifted ±4 | all differ (16.2) |
| chain at `0x3F000000`, `0x3FF00000`, `0x40100000`, `0x40000004` | all incoherent, with the arithmetic printed |
| chain coherency **enumerated** over every 4-aligned base | 40,421 bases pass → the test is weak (the control that fails is the *claim*) |
| MSR disassembly under `armv7` (baseline) | `<unknown>` ×4 |
| MSR assembly under `armv7-a` | rejected; baseline `msr cpsr_c,#0xd2` accepted under all three marches |
| Ghidra v7 **and** v8 per-word decode | 4 UNDEFINED, 60 decoded, 60/60 semantic agreement with Capstone |
| A's vector words 1–7, forced per-word decode | all decode as `b` to in-image targets (`0x248/0x258/0x278/0x288/0x29C/0x304`) and word 7 as `sub lr,lr,#4` → confirms T-015's "reachability artefact, not decode failure" |
| Capstone on the data word `0xF78` | decodes as `andmi …` → "decodes" ≠ "code" |

---

## 16.8 What was verified with which tool

| Finding | REA | Ghidra headless (my script) | Capstone | LLVM | direct bytes |
|---|---|---|---|---|---|
| import language `ARM:LE:32:v7`, mapping/base | ✔ | ✔ (v7, v8) | — | — | — |
| 4 words undefined in Ghidra | ✔ (`undecodable`) | ✔ (v7 and v8) | — | — | — |
| words are banked MSRs / need ≥v7VE | — | — | ✔ (decode) | ✔ (**round-trip**) | ✔ (bytes) |
| 3 BL targets, branches, `bx r1` | ✔ (BLs at 0xEF0/0xEF4) | ✔ | ✔ | — | ✔ (own decoder) |
| pool `0xF78 = 0x40000060`, slot `0x60 = 0x4000148C` | ✔ (`read_bytes`) | ✔ (resolved `ldr`) | — | — | ✔ (`xxd`) |
| `FUN_40000ec0` body 32 B, 0 callees, `halt_baddata` | ✔ | — | — | — | — |
| role instructions (CP15/TTBR/SCTLR/MMIO writes) | ✔ (pseudocode for 0x1180, 0x148C) | ✔ | ✔ | — | ✔ |
| Ghidra has no v7VE language / no banked SP in SLEIGH | — | ✔ (`ARM.ldefs`, `grep`) | — | — | — |

REA was **not** used as the sole evidence for anything; where REA and my other tools agreed it is
recorded as reproduction of the same engine, not independent confirmation.

---

## 16.9 Is "the six non-reset vector targets" a sound next bounded step?

**Sound, but only with a gate, and it is not the highest-yield step available.**

*Why sound:* it is cheap (six 4-aligned in-image targets in the first 0x340 bytes), deterministic,
requires no new permission, and the six targets are already identified in T-015's smoke test
(A: `0x248, 0x258, 0x278, 0x288, 0x29C, 0x304`; B analogous). It would confirm the table is a
standard 8-entry A-profile vector table (word 7 = `sub lr,lr,#4`, i.e. a return-address fixup) —
which is a genuine architecture-level fact, not a naming exercise.

*Why gated:* (i) these handlers are only reachable on exceptions, so **Ghidra will not create them
as functions** and the same "undecodable" trap in D3/D4 will fire again — the run must use forced
per-word/function creation, or the agent will report six false negatives; (ii) expected yield is
confirmation, not identification: if the six stubs collapse into one or two shared bodies (a common
failure-handler pattern), the experiment teaches almost nothing. **Pre-check before committing:**
decode the six heads (my `T016DecodeWords.java` does it in one run over A and B) and count distinct
bodies; if < 3 are distinct, stop.

*Higher-yield alternative in the same budget:* (a) resolve what `0x40001180`'s sibling
`0x4000114C` and the `0x10000100` flag byte are, and (b) determine whether the image contains
Thumb/BLX interworking at all (the one thing that would make "A32-only" statements unsafe for
future function work). Both bear directly on the extraction/analysis requirements, whereas the
vector stubs mostly restate the architecture.

Note that the vector experiment inevitably brushes H9c (an IRQ/FIQ handler is where an RTOS or an
AMP arrangement would show). Keep it scoped to "which exception, what the stub does", and grade
subsystem identity separately.

---

## 16.10 Files, reproduction, limits

| File | SHA-256 | Role |
|---|---|---|
| `tests/t016-verify.py` | `cfb3a4c3b06d89c1c6ec41456d59338e7d302d98f231fd6f0c0fa40a1679adc5` | provenance, window decode with own decoder, chain, base enumeration, MSR report; 60/60 checks, exit 0; identical output over two runs (`93c3208f1bc7c86b6a14e151ed37f570d218fe47c626e6f73af28089211cb591`) |
| `tests/t016-arch.sh` | `67ac02f91209f47cc3d8768dfdf6c1e249b9ba53a601065a9d9f190607239309` | three-triple LLVM differential + assembler round-trip + baseline control; deterministic (`dd9f10ad15c3571f8870da780a3eb3fa08126711ef543558272fa333fa901816`) |
| `tests/t016-ghidra/T016DecodeWords.java` | `145d12ba74b41858eef2ef4b33a388d1f650a7cc4fdfccc75920543d6f07f39f` | my own forced per-word Ghidra decode (v7/v8), `-noanalysis`, project deleted |

```
python3 tests/t016-verify.py            # 60/60 PASS, exit 0
sh      tests/t016-arch.sh              # differential + round-trip

T=/private/var/folders/…/T/opencode/t016-ghidra     # a '.'-prefixed project path is rejected by Ghidra
analyzeHeadless "$T" t016v7 -import firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
  -processor ARM:LE:32:v7 -loader BinaryLoader -loader-baseAddr 0x40000000 -noanalysis \
  -scriptPath tests/t016-ghidra -postScript T016DecodeWords.java \
  0x40000EC0 0x40000FC0 0x40001180 0x400011BC 0x4000143C 0x40001490 0x400017C0 0x4000180C \
  -deleteProject
# repeat with -processor ARM:LE:32:v8; same for A at 0x40000000..0x40000020
```

Nothing is written except stdout; no firmware bytes are committed (the shell script derives its
`.inst` words from the file at run time). Limits: (i) same provider engine as T-015 for the Ghidra
observations; (ii) base enumeration uses the coarse "target is an in-image value" test — a stricter
test would need code-entry criteria I did not justify; (iii) I inspected only the window and the
three callee heads, so "role" statements are about those bytes, not about the functions as a whole;
(iv) no execution, no emulation, no other versions, no ThreadX/AMP.

## 16.11 Self-audit — bugs in my own tests (kept)

1. My first `is_ldr_literal` mask used `(w>>24)&0xFF in (0x59,0x51)`, which can never match
   (the field is `0xE5` + transfer bits). It produced "0 LDR-literals" and a crash; fixed to the
   bit-field test, after which exactly one literal (`0xF4C`) is found. Caught by the empty result,
   not by inspection.
2. My first "BL target file offset" check compared two unrelated slices and reported three false
   FAILs; replaced with a 16-byte comparison against the container at `0x8FE3D20 + offset`.
3. I passed runtime addresses to a file-offset helper (negative struct offset crash) in the VBAR
   test; fixed.
4. In the REA exploration I printed 4-byte words with 8-byte address steps, producing mislabelled
   addresses for two reads; re-derived the same words with a correct local script before using
   them (16.3.2 numbers come from the corrected derivation).
5. I initially suspected T-015's claim that `0x40001180` calls `0x4000114C` was a decompiler
   artefact (no `bl` in the listing); the full body shows `b 0x4000114C` at `0x11C4`. Recorded
   because the suspicion was wrong and the claim was right.
6. **Document-handling error, repaired and reported (not hidden).** I first created this addendum
   with a whole-file write and thereby replaced the existing 2,748-line `findings/validation.md`
   instead of appending to it. I restored the file from `HEAD` (verified: 2,748 lines, tail
   identical to the version I had read before the write, `git status` clean for that path) and then
   appended this section. No text of the earlier sections was edited, and the restored file is
   byte-identical to `HEAD`; any uncommitted edits another agent might have had would have been
   lost, but line count and tail matched `HEAD` exactly, so on the available evidence none existed.

## 16.12 Bottom line for the coordinator

1. **(a) PASS** — both extracted files are byte-identical to their claimed container ranges and the
   original is unchanged; nothing needs re-extraction.
2. **(b) PASS** — every transfer, the pool chain and the VBAR constant in the 64-word window are
   real; only the "MMIO" and "64 instructions" glosses need care.
3. **(c) FAIL as worded** — the dereference chain is *corroborative, not probative* (40,421
   coherent bases). Adopt the 16.4 H9a wording: **virtual base 0x40000000, PROVISIONAL (strong),
   anchored on VBAR; physical address UNKNOWN (MMU is on before VBAR is written)**.
4. **(d) PASS** — the Ghidra gap is real and language-level (no v7VE language, no banked-SP
   registers, v8 fails too); the words round-trip through LLVM's v7VE/v8-A assembler exactly. Roles:
   `0x40001180` supported; `0x4000143C` MMU setup supported but "CPU-variant" over-interpreted;
   `0x400017C0` init supported, "MMIO" plausible-only; `0x4000148C` entry supported, purpose
   plausible-only.
5. Before the next static-analysis step, fix the two process items: **create the missing functions
   explicitly** (three of six indexed entries do not exist in the default analysis and
   `procedure_*` then silently treats the address as a file offset), and **stop reading REA
   "undecodable" as "invalid instruction"**.
6. The "six non-reset vector targets" experiment is sound but low-yield unless gated on
   distinctness; the cheaper high-yield step is the `0x4000114C` / `0x10000100` flag question and a
   Thumb/BLX census.
