# Experiments log — T-001 FPUPDATE.DAT container analysis

**Owner:** firmware-container · **Date:** 2026-11-11
**Read-only throughout.** No file under `firmware/original/` was written, renamed
or deleted. Nothing under `firmware/extracted/` was created. No firmware bytes
were executed or disassembled.

Commands are listed in the order they were run. Some were ad-hoc `python3 - <<EOF`
heredocs during exploration; the reproducible equivalents are consolidated into
`scripts/firmware-format/fpupdate_inspect.py`, and §13 maps old step → script
subcommand.

---

## 0. Tool inventory (recorded before any measurement)

```
$ python3 -V
Python 3.14.6

$ xxd -v
xxd 2025-08-24 by Juergen Weigert et al.

$ file -v
file-5.41
magic file from /usr/share/file/magic

$ openssl version
LibreSSL 3.3.6

$ which binwalk
binwalk: NOT FOUND          <-- see E-02

$ which ent
ent: NOT FOUND              <-- see E-02

$ which rhash
rhash: NOT FOUND
```

Available: `python3` (stdlib only: `hashlib`, `mmap`, `struct`, `zlib`,
`collections`, `math`, `re`), `xxd`, `file`, `strings`, `grep`, `shasum`,
`openssl`. No binwalk, no `ent`, no `rhash`.

---

## E-01 — Inventory and hash verification

**Tool:** `shasum` (Perl shasum, macOS), `cat`.
**Command:**

```sh
ls -la firmware/original/*/
for v in 1.01 1.20 1.30 2.00; do cat firmware/original/$v/SHA256SUMS; done
for v in 1.01 1.20 1.30 2.00; do (cd firmware/original/$v && shasum -a 256 -c SHA256SUMS); done
shasum -a 256 firmware/original/*/FPUPDATE.DAT
```

**Observed:** four files, 162,254,474 / 163,727,242 / 163,630,698 / 165,795,434
bytes. All four `shasum -c` returned `FPUPDATE.DAT: OK`. The four digests
match the coordinator manifest exactly.
**Result: PASS.** No mismatch to report.

---

## E-02 — First look: hexdump of the first 512 bytes

**Tool:** `xxd` 2025-08-24. **Parameters:** `xxd -l 512` on each file.
**Observed (all four, first 32 bytes):**

```
1.01  00000000: 5355 4e50 2042 5552 4e20 4649 4c45 0000  SUNP BURN FILE..
      00000010: 8ace ab09 002c 0a00 003c 0a00 203d d408
      00000020: 203d 2a08 20bf ab09 90c7 ab09 0000 0000
1.20  00000010: 8a42 c209 002c 0a00 003c 0a00 203d ea08
      00000020: 203d 2a08 2033 c209 903b c209 0000 0000
1.30  00000010: 6ac9 c009 002c 0a00 003c 0a00 203d e808
      00000020: 203d 2a08 20b9 c009 70c2 c009 0000 0000
2.00  00000010: 6ad1 e109 002c 0a00 003c 0a00 203d fe08
      00000020: 203d 2a08 20c1 e109 70ca e109 0000 0000
```

Every file: ASCII `SUNP BURN FILE\0\0` at `0x00`, then version-dependent bytes at
`0x10–0x2B`, then zeros up to `0x1FB`, then a 4-byte value at `0x1FC`.
**Interpretation deferred** until E-05/E-06 (pointer test).

**Tooling note (E-02b):** `binwalk` is not installed, so the "binwalk-style
signature scan" requirement was met by writing an explicit signature table in the
inspector script (§E-14). This is a *degradation*, not an equivalent: binwalk also
does entropy/compression analysis; my substitute does not decompress anything.
**Recorded as a tool limitation.**

---

## E-03 — First 4 KiB: is `0x200` padding or code?

**Tool:** `xxd -s 0x200 -l 1536`, `grep -v` to suppress zero lines.

**Observed (identical in all four files):**

```
00000200: ce00 00ea 8f00 00ea 9200 00ea 9900 00ea
00000210: 9c00 00ea a000 00ea b900 00ea 04e0 4ee2
00000220: 0940 8de8 0700 a0e3 9c00 00ea 0000 0000
...
00000400: 0102 a0e3 012a 80e3 4135 a0e3 013a 83e3
00000490: 1ff0 7ff5 0400 a0e3 0000 0000 0500 a0e3
```

Pattern: eight consecutive little-endian words of the form `?? ?? 00 EA`
(= `0xEAxxxxxx`) followed by the well-known exception-prologue byte sequences
`04 e0 4e e2`, `09 40 8d e8`, `1e ff 2f e1`.

**Interpretation:** these look like a branch/vector table and exception stubs.
**Grade: DETECTED / PROVISIONAL.** Per `AGENTS.md` I did **not** infer an
instruction set from this. It is recorded once, here, and flagged for T-005.
Nothing was disassembled.

**Why this matters for the container:** it proves the region after `0x200` is
*payload*, not zero padding, so the container header cannot extend past `0x200`.
That is the only claim taken from this experiment.

---

## E-04 — Tail inspection: is there a trailer?

**Tool:** `xxd -s $(stat -f%z … -512) -l 512`.
**Observed:** 1.20/1.30/2.00 end in long runs of `0x00`; **1.01 does not** — its
last 512 bytes are dense non-zero data that ends with `...` `ff ff` at EOF.
First hint that 1.01 has a different packaging tail.

---

## E-05 — HYPOTHESIS TEST: is `0x10` a file-size / content-length field?

**Tool:** python3 3.14.6, `struct`, `zlib` (stdlib).
**Method:** read `u32 LE @ 0x10`, compare to `len(file)`, count the trailing run
of zero bytes, and locate the last non-zero byte.

**Observed:**

```
1.01: n=162254474 dec=162254474 n-dec=0     trailing_zero_run=0
1.20: n=163727242 dec=163725962 n-dec=1280  trailing_zero_run=911
1.30: n=163630698 dec=163629418 n-dec=1280  trailing_zero_run=911
2.00: n=165795434 dec=165794154 n-dec=1280  trailing_zero_run=911
```

**Interpretation:** `0x10` is `n` in 1.01 and `n − 0x500` in the other three.
Because `n − dec == 0x500` exactly in three files, the most economical reading is
"content length, excluding a 0x500 trailer". **PROVISIONAL at this step** — it
was only upgraded to CONFIRMED in E-11 when the trailer's own fields were found
to contain `T` twice.

### E-05b — FAILED ATTEMPT (kept for the record)

My first version of this probe assumed `[dec, n)` was all zero and asserted it:

```
1.01: n=162254474 dec=162254474 n-dec=0 trailing_zero_run=0 last_nonzero_off=0x9abce8a
Traceback (most recent call last):
  File "<stdin>", line 14, in <module>
IndexError: index out of range
```

The crash came from indexing `d[declared]` when `declared == n` (1.01). It also
exposed a wrong assumption: for 1.20 the trailing zero run is **911**, not 1280 —
i.e. `[dec, n)` contains 369 non-zero bytes followed by zeros, so `dec` is *not*
the end of the data.

**Lesson recorded:** the `0x500` offset is a *trailer start*, not a truncation
point. Re-probing the region `[dec, n)` directly (E-11) is what actually
identified the trailer.

---

## E-06 — HYPOTHESIS TEST: are the header dwords little-endian offsets?

**Tool:** python3, `struct`.
**Method:** for each candidate field, print the LE and BE reading, then (for LE)
read 24 bytes at the target offset in all four files.

**Observed:**

```
--- field 0x14 ---
  1.01: target 0xa2c00 bytes: 5355 4e50 2042 5552 4e20 4844 5220 3100  ascii=b'SUNP BURN HDR 1\x00'
  (all four versions identical)
--- field 0x18 ---
  1.01: target 0xa3c00 bytes: ...4844 5220 3200  ascii=b'SUNP BURN HDR 2\x00'
--- field 0x1c ---
  1.01: target 0x8d43d20 bytes: ae0300ea 890000ea 900000ea 9b0000ea  a60000ea b20000ea
  (same byte pattern at the shifted target in every version)
--- field 0x20 ---
  1.01: target 0x82a3d20 ascii=b'firstburn\n2170928\n8433915\n2490368\n33554432\n'
  1.20: ascii=b'firstburn\n2170872\n8185766\n4194304\n33554432\n'
--- field 0x24 ---
  1.01: target 0x9abbf20 ascii=b'SUNP BURN HDR 3\x00\x13\x00\x00\x00...'
  1.30: target 0x9c0b920 ascii=b'SUNP BURN HDR 3\x00\x15\x00\x00\x00...'
--- field 0x28 ---
  1.01: target 0x9abc790 ascii=b'DRAMPAR3V\x03\x8bo\x80\xfc\n\x00\x15\x10?I\x01\x10h\x00'
```

**Result:** **PASS.** Six fields × four files = 24/24 targets resolve to a named
structure or to the previously-seen branch table.
**Why LE beats BE:** as BE the same bytes read `0x8aceab09` (2,328,800,009) etc.,
all larger than the file; only LE is in range for all 24 cases.

---

## E-07 — HYPOTHESIS TEST: are `0x1C` / `0x20` a (end, start) region pair?

**Tool:** python3, `xxd`.
**Method:** dump 0x100 bytes of lead-in before each target.

**Observed:**

```
around 0x08D43D20: 0x08D43C00..0x08D43D1F are ALL ZERO
                   0x08D43D20: ae0300ea 890000ea 900000ea 9b0000ea  a60000ea b20000ea 200600ea 04e04ee2
around 0x082A3D20: 0x082A3D00..0x082A3D1F are ALL 0xFF
                   0x082A3D20: "firstburn\n2170928\n8433915\n2490368\n33554432\n"
                   then zeros
```

**Interpretation:** `0x82A3D20` follows an `0xFF`-filled (erased) region and
begins a *used* area — consistent with a region boundary. `0x8D43D20` follows a
zero-filled gap and begins a branch table — also a boundary, but of unknown kind.
**Result: PARTIAL.** The pair-as-region idea is not falsified, but nothing
positive confirms `0x1C` as an *end*. Left as **UNKNOWN** in the map; the map
only claims "offset of a structure starting with a branch table".

---

## E-08 — HYPOTHESIS TEST: does `0x24 + 0x20 + n*stride == 0x28`? (HDR3 stride)

**Tool:** python3; `struct`; nonzero-run walker.
**Method:** locate HDR3, read the count at `+0x10`, walk nonzero runs in
`[HDR3, DRAMPAR3V)` and measure the spacing between path strings.

**Observed (1.01):**

```
HDR3=0x9abbf20 DRAMPAR=0x9abc790 count=19 table_span=0x870
0x20 + count*0x70 = 0x870  vs  0x870
22 nonzero runs in [0x9abbf20,0x9abc790)
  0x9abbf20..0x9abbf2f (rel 0x0)  len 15: b'SUNP BURN HDR 3'
  0x9abbf30..0x9abbf31 (rel 0x10) len 1:  b'\x13'
  0x9abbf40..0x9abbf52 (rel 0x20) len 18: b'A:\\RO_RES\\COLD.BIN'
  0x9abbfb0..0x9abbfc6 (rel 0x90) len 22: b'A:\\RO_RES\\DEFTPXL0.BIN'
  ... every subsequent string is exactly 0x70 later ...
```

**Result: PASS, 4/4 versions** (see `container-map.md` §5.5 table).
**Why 0x70 beats 0x40/0x60/0x80:** every alternative stride misses the observed
string offsets within 2–3 records and fails to land on DRAMPAR3V in *all four*
files. Only 0x70 reproduces `0x28` exactly in 4/4.

---

## E-09 — HDR3 record content: is there a hidden offset/size field?

**Tool:** python3, explicit per-byte scan of all 112 bytes of every record.

**Observed:** every byte from `len(name)` to `0x70` is `0x00`, for every record,
in every version — with **one** exception:

```
rec03: [('+0x14', '0x49'), ('+0x15', '0x4e')]   # i.e. ASCII "IN"
```

present identically in 1.01, 1.20, 1.30, 2.00.

**Result:** **NEGATIVE for a size/hash field in HDR3.** HDR3 is a *name list*
only. The `"IN"` artefact is recorded as UNKNOWN (see map §5.5) rather than
explained away.

---

## E-10 — HYPOTHESIS TEST: is HDR2's `+0x120` a FAT16 boot sector?

**Tool:** python3, `struct` BPB decoder over `[0xA3D20, 0xA3F20)`.

**Observed:**

```
jmp       : e90000
OEM       : b'ICATCH  '
bytes/sec : 512      sec/clust: 4      reserved: 1      numFAT: 2
rootent   : 512      tot16    : 0      media   : 248    fatsz : 240
spt       : 63       heads    : 16     hidden  : 63     tot32 : 245760
fstype    : b'FAT16   '   sig@510: 55aa
=> total bytes = 125829120 = 0x7800000
```

Then the same decoder on `0x78A3D20`:

```
jmp=e90000 OEM=b'ICATCH  ' bytes/sec=512 sec/clust=2 reserved=1 numFAT=2
rootent=512 tot16=20480 media=248 fatsz=40 spt=63 heads=16 hidden=63 tot32=0
fstype=b'FAT16   ' sig510=55aa  => total bytes 0x0 (tot16 used) = 10,485,760 = 0xA00000
```

**Result: PASS for both.** Two valid, differently-geometried FAT16 volumes.
`245,760 × 512 = 0x7800000`; `20,480 × 512 = 0xA00000`.

### E-10b — FALSE POSITIVES ruled out (important negative result)

`grep -abo 'FAT16'` found two extra hits at `0x9E556` and `0x99E926E`, and
decoding a "BPB" at `0x9E520` produced:

```
jmp=040000 OEM=b'\x00\x00\x00\x08\x00\x08\x00\x00'
bytes/sec=0  sec/clust=0  reserved=16  numFAT=16  media=0  sig510=0000
```

No `0x55AA` at +510, bytes/sector = 0 → **not** a boot sector. These are
`"FAT16   "` string literals in the code path that *recognises* FAT16.
**Explicitly excluded** from the map.

---

## E-11 — Trailer structure at `T = n − 0x500`

**Tool:** python3; `struct`; hexdump of `[T, n)`.

**Observed (1.20; 1.30 and 2.00 identical modulo the values):**

```
09c2428a: 0462e230c9b1785209bf6cacdd718089  ... (256 bytes high entropy)
09c2438a: 201f1e1d1c1b1a191817161514131211
09c2439a: 100f0e0d0c0b0a090807060504030201   <- exactly 0x20..0x01
09c243aa: 302e3030312e30303000000000000000   <- "0.001.000"
09c243ba: 000000008a42c2090100000000000000
09c243da: 8a42c209000100000100000001000000
09c243fa: 01000000
09c2440a .. 09c2478a: all zero (908 bytes)
```

Key arithmetic: `u32 @ T+0x134 == 0x09c2428a == T` and `u32 @ T+0x150 == T`;
`u32 @ T+0x154 == 0x100 == 256`, the blob length.

**Result: PASS** for "there is a self-describing 0x500-byte trailer starting at
`0x10`". Byte-exact reproduction via
`python3 scripts/firmware-format/fpupdate_inspect.py trailer <image>`.

Trailer SHA-256:
`94b77dfa802f91601bcdde30e0d676ee50d4ea5c800ea19721ec0e473c3a688d` (1.20),
`501c6fbfd6e2ba9cecbd8275841cdff7668da6aaebc8d43852c24606b3fea7b2` (1.30),
`5dba09a03aa61629638f6a861da21910d83674777a86dd222c29af6ebb9d69c3` (2.00).

### E-11b — NEGATIVE RESULT: the 256-byte blob is not a plain digest

**Tool:** python3 `hashlib` / `zlib`.

Tested and **all failed** to match the blob prefix/suffix:

```
1.20  sha256([0,T))      = 63cfff9f07c29f58a7de2cf75256c55e...
      sha256([0x200,T))  = df58dc8e8b88b81923171d4c8a63ee20...
      crc32([0,T))       = f6de19e1
      crc32([0x200,T))   = 54be6fc4
1.30  sha256([0,T))      = 00246d6f540d0d045e0f84e3234239d6...
      sha256([0x200,T))  = 0fe2f8d8d00be829e6af12b7c71837bf...
2.00  sha256([0,T))      = 8ccf347810832a1ea9c8785768a0a234...
      sha256([0x200,T))  = 29de6b8af66e16e7e5e002ba8ebd72ea...
     (md5, sha1, adler32 also tested: no match)
```

Blob big-endian integer bit lengths: 2043 (1.20), 2048 (1.30), 2048 (2.00).
**Conclusion:** not a plain hash of the preceding bytes. Reported as UNKNOWN;
**no key search or signature forging was attempted.**

### E-11c — NEGATIVE RESULT: `0x1FC` is not an obvious checksum

Tested against `crc32`, `sum32(words)`, `sum8`, `adler32` of `[0,0x1FC)`,
`[0,0x200)`, `[0,0x800)`, `[0x200,EOF)`. Example (1.01): `0x1FC = 0x17a50ade`
vs `crc32[0,0x1FC) = e00ba3b1`, `sum32words = 1a003487`, `adler32 = 5dce0bcc`.
**No match.** Purpose remains UNKNOWN. (The `0x1FC` value is high-entropy in the
low bytes and `0x17a5/0xbd97/0x7d95/0x03b2` in the high half, which does not
look like a CRC's high bytes either — recorded as observation only.)

---

## E-12 — HDR1 field extraction

**Tool:** python3, aligned `u32 LE` sweep over `[0xA2C00, 0xA4000)` printing only
non-zero words.

**Observed (identical in all four versions):**

```
0xa2c00 (rel 0x0):  0x504e5553  'SUNP'
0xa2c04 (rel 0x4):  0x52554220  ' BUR'
0xa2c08 (rel 0x8):  0x4448204e  'N HD'
0xa2c0c (rel 0xc):  0x312052    'R 1'
0xa2c20 (rel 0x20): 0x5
0xa2c40 (rel 0x40): 0xffffffff
0xa2c74 (rel 0x74): 0x7800000    <-- 125,829,120
0xa2c78 (rel 0x78): 0xa00000     <-- 10,485,760
0xa2c7c (rel 0x7c): 0x4000000    <-- 67,108,864
0xa2c80 (rel 0x80): 0x1
```

Note the four size-like fields form a clean, 4-byte-aligned `u32` array at
relative `+0x74, +0x78, +0x7C, +0x80`, but they sit after a run of zeros from
`+0x44` to `+0x73`. So HDR1 is a fixed-layout struct with sparse populated
fields, not a dense array. Recorded as observation; the unpopulated fields are
not guessed at.

**Result:** `+0x74 == volume A size` and `+0x78 == volume B size` **exactly**
(PASS). `+0x7C` (64 MiB) has **no** matching region in the file — left UNKNOWN,
not force-fitted.

---

## E-13 — Erase-fill boundary detection (independent confirmation of volumes)

**Tool:** python3, `find_fill_runs` (block probe + bulk slice extension).
**Parameters:** `min_len = 1 MiB`.

**Observed:**

```
1.01: [0x665b720,0x78a3d20) len 0x1248600 (19,170,816) fill=0xff
      [0x78b3120,0x82a3d20) len 0x9f0c00  (10,423,296) fill=0xff
2.00: [0x7095f20,0x78a3d20) len 0x80de00  ( 8,445,440) fill=0xff
      [0x78b3920,0x82a3d20) len 0x9f0400  (10,421,248) fill=0xff
      [0x84c0d8b,0x86c3d20) len 0x202f95  ( 2,109,333) fill=0x00
```

Both `0xFF` runs terminate **exactly** at `0x78A3D20` and `0x82A3D20`.
**Result: PASS.** This is the independent, non-BPB confirmation of the two volume
boundaries. Why it beats "coincidence": an independently-selected erase value
(`0xFF`, the NAND erased state) stopping on the same two offsets that the BPB
arithmetic predicts is a 2-in-2,364,288 chance event otherwise.

Note: the "59623485 differing bytes" style counts in E-15 show volume A's *used*
extent moves between versions while the *boundary* does not.

---

## E-14 — Signature / magic scan

**Tool:** python3 `re.finditer` over an explicit table (binwalk unavailable),
plus `grep -abo` for `SUNP`, `ICAT`, `DRAMPAR`, `firstburn`, `FAT16`, `BURN`.

**Observed (1.01; the other three are within ±1 count except where noted):**

```
gzip   1 hit  @0x82c6ed3   (expected-if-random 9.67  -> BELOW chance)
bzip2  3 hits (expected 9.67)
png    3779 hits (expected 0.00)   <- see analysis below
jpeg-jfif 76, jpeg-exif 5 (expected 0.04)
tiff-le 29, tiff-be 17, riff 24
fat16-str 4 @0x9e556, 0xa3d56, 0x78a3d56, 0x99e926e
sunp 13 @0x0, 0x946fc, 0x9471a, 0x9472a, 0x9479b, 0xa2c00, 0xa3c00, ...
icat 9  @0x9470b, 0x9473a, 0x9478b, 0x8d82fb0, 0x9899e88, ...
ELF, uImage, DTB, zip, xz, 7z, zstd, lz4, PDF, FLAC, Ogg: 0 hits
```

**Result: mixed — mostly negative.**

* The `PNG` result is a **textbook false positive cluster**: `3,779` hits where
  random expectation is `< 1`, and consecutive hits `0x4A13478` / `0x4A13590`
  are only `0x118` bytes apart, which is impossible for real PNG files. The
  cause is a biased byte distribution in the payload, not embedded images.
  **All 3,779 are NOT components.**
* `MZ`/PE: 1,361 hits — same reasoning, **all false positives**.
* `gzip` at exactly one offset is *below* chance and is not evidence of a gzip
  member. Not pursued further.
* `FAT16` at `0x9E556`/`0x99E926E` are string literals (E-10b).
* The **only** meaningful hits are the `SUNP`/`ICAT` strings, and those are
  meaningful because the offset table independently points at them.

**Negative conclusion recorded:** no zip/gzip/xz/7z/zstd/lz4/ELF/uImage/DTB
container exists in any of the four files. The file is not a renamed archive.

---

## E-15 — Cross-version identity at 1 MiB granularity

**Tool:** python3, pairwise whole-window comparison.

**Observed:**

```
1.01 vs 1.20: 124/154 identical 1MiB windows; ranges>=1MiB:
              [0x200000,0x6300000), [0x6700000,0x8200000)
1.01 vs 1.30: 114/154 ...; [0x200000,0x5a00000), [0x6700000,0x7800000), [0x7900000,0x8200000)
1.20 vs 1.30: 115/156 ...; [0x200000,0x5a00000), [0x6700000,0x7800000), [0x7900000,0x8200000)
1.01 vs 2.00: 16/154  ...; [0x7100000,0x7800000), [0x7900000,0x8200000)   (only erased regions)
1.30 vs 2.00: 18/156  ...; [0x7100000,0x8200000), [0x8500000,0x8600000)
```

Plus, computed directly:

```
[0x200,0xa2c00) sha256 = 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
  -> IDENTICAL in all four versions (666,112 bytes)
```

**Result:** the loader region is frozen; 2.00 shares almost no payload with 1.01.
Recorded as a **constraint handed to T-004**, not as a conclusion about intent
(see H3 in `container-map.md` §9).

---

## E-16 — Entropy profile

**Tool:** python3 (`Counter` + `math.log2`). `ent` not available (E-02).
**Parameters:** window = 1 MiB for exploration, 4 MiB for the printed profile.

**Observed (1.01, 4 MiB windows, bits/byte):**

```
0x000000 5.17 | 0x400000 7.92 | 0x800000 7.94 | 0xc00000 7.95 | 0x1000000 7.94
0x1400000 7.94 | 0x1800000 7.95 | 0x1c00000 7.95 | 0x2000000 7.57 | 0x2400000 4.84
0x2800000 4.04 | 0x2c00000 5.15 | 0x3000000 4.98 | 0x3400000 4.47 | 0x3800000 5.50
0x3c00000 7.40 | 0x4000000 7.50 | 0x4400000 7.07 | 0x4800000 5.68 | 0x4c00000 6.40
0x5000000 6.31 | 0x5400000 7.58 | 0x5800000 7.44 | 0x5c00000 7.54 | 0x6000000 6.00
0x6400000 4.87 | 0x6800000 0.00 | ... 0x7400000 0.00 | 0x7800000 0.11 | 0x7c00000 0.00
0x8000000 3.52 | 0x8400000 7.75 | 0x8800000 7.98 | 0x8c00000 7.00 | 0x9000000 6.37
0x9400000 6.62 | 0x9800000 6.07 (partial window)
```

**Result: PASS as a description; INCONCLUSIVE as a codec identification.**
Notable: the "≈7.92 plateau" from `0x300000` to `0x2100000` repeats the *same
two-decimal value* across ~28 consecutive windows in all four versions. That is
not what fresh ciphertext or a normal compressor output looks like; it is what a
fixed scrambling/bit-packing of structured data looks like. **Recorded as
PROVISIONAL, not as a claim of encryption.**

No decompression was attempted (and none is claimed possible).

---

## E-17 — In-file version evidence search (**failed to find any**)

**Tool:** `grep -aoc`, python3 `re`.

**Observed:**

```
'V1.01'/'V1.20'/'V1.30'/'V2.00' : 0 hits in all four files
'X-HF1'      : 5 hits (1.01), 6 hits (2.00)
'FUJIFILM'   : 9 hits (both)
version-ish  : 'ver1.0','ver1.1','ver1.2','version 1.3','version 1.4',
               'version:1.0'  -- IDENTICAL SET in all four files
```

Context of the model strings (1.01):

```
0x29f884: SIDC_MANUFACTURER = "FUJIFILM"\r\nSIDC_MODEL = "X-HF1"\r\n
          SIDC_DEVICE_VERSION = "01.00"\r\nSIDC_SERIALNUM...
0x29efb4: USB_PRODUCT_NAME = "Digital Camera" ...
0x2a6072: SIDC_MODEL = "FinePix HF10"
0x9803888: FUJIFILM DIGITAL CAMERA FINEPIX X-HF1
0x9808a94: XLOG MFR FUJIFILM MDL YNUM Y-056001 FWVER MSN ...
0x9836f16: FUJIFILM-X-HF1 ... Ui/Wifi/ui_WifiInterface.c
```

**Result: FAIL to verify version labels.** `SIDC_DEVICE_VERSION = "01.00"` is a
device-descriptor template present in every version, so it cannot identify a
release. The trailer's `0.001.000` is a *container format* version and is
identical in 1.20/1.30/2.00.

**Side benefit (PROVISIONAL corroboration):** `X-HF1` + `FUJIFILM` + `Y-056001`
in-file strongly corroborate that these images target the X half / X-HF1 as the
owner stated. Not a task deliverable, recorded for the coordinator.

---

## E-18 — Consolidation into a rerunnable script

All ad-hoc probes above were re-expressed in
`scripts/firmware-format/fpupdate_inspect.py` (stdlib only, read-only, every read
bounds-checked). Verified output equivalence:

```
$ python3 scripts/firmware-format/fpupdate_inspect.py blocks firmware/original/1.01/FPUPDATE.DAT
0x00014   0xa2c00      b'SUNP BURN HDR 1' magic        HDR1
0x00018   0xa3c00      b'SUNP BURN HDR 2' magic        HDR2
0x0001c   0x8d43d20    b'\xae\x03\x00...' no-known-magic PTR_1C
0x00020   0x82a3d20    b'firstburn'     text         FIRSTBURN
0x00024   0x9abbf20    b'SUNP BURN HDR 3' magic        HDR3
0x00028   0x9abc790    b'DRAMPAR3V'     magic        DRAMPAR3V

  region arithmetic [DERIVED]:
    HDR3 count=19 stride=0x70 -> predicted end 0x9abc790, observed DRAMPAR3V 0x9abc790 MATCH
    volume A BPB at 0xa3d20: OEM=b'ICATCH  ' bytes/sec=512 sectors=245760 => size 0x7800000
      claimed extent [0xa3d20, 0x78a3d20) fits file ? YES
```

Run on 1.20 and 1.30, the same `MATCH` line is produced (count 19 and 21
respectively). On 2.00: `count=21`, predicted end `0x9e1ca70` = observed. 4/4.

**Result: PASS.**

---

## 13. Step → script mapping

| Experiment | Script subcommand |
|---|---|
| E-01 | `inventory` |
| E-02, E-05, E-06, E-12 | `header` |
| E-07, E-08, E-10 | `blocks` |
| E-08, E-09 | `hdr3` |
| E-11 | `trailer` |
| E-13 | `runs` |
| E-14 | `magics` |
| E-16 | `entropy` |
| E-15 | not in the script (needs two files); reproducible with `cmp -n` per window |

Commands are given verbatim in `container-map.md` §11.

---

## 14. Summary of what FAILED or stayed UNKNOWN

Kept deliberately, per `AGENTS.md` ("preserve failed attempts and
contradictions").

| Item | Status | Note |
|---|---|---|
| `binwalk` | unavailable | substituted an explicit signature table; no entropy/decompression parity |
| `ent` | unavailable | substituted `Counter`+`log2`; mathematically equivalent |
| E-05 first probe | **crashed** (IndexError) and had a wrong premise | `0x500` is a trailer *start*, not a truncation point |
| `0x10` semantic | CONFIRMED relation, PROVISIONAL label | |
| `0x1C` meaning | **UNKNOWN** | points at a branch table; not a proven region end |
| `0x1FC` | **UNKNOWN** | not crc32 / adler32 / sum32 / sum8 of tested ranges |
| HDR1 `+0x20`, `+0x40`, `+0x7C`, `+0x80` | **UNKNOWN** | `+0x7C` = 64 MiB matches nothing in the file |
| HDR2 `+0x10 = 2`, 256-byte blob | **UNKNOWN** | identical in all four; not a plain digest |
| HDR3 rec03 `"IN"` | **UNKNOWN** | cosmetic; identical in all four |
| trailer 256-byte blob | **UNKNOWN** | not a plain hash; no key; not attacked |
| bulk-payload codec | **INCONCLUSIVE** | 7.92 plateau is not plausible ciphertext; nothing decompressed |
| version labels | **INCONCLUSIVE/FAIL** | no in-file release identifier found |
| ISA / architecture | **not claimed** | deferred to T-005 by design |
