# T-469 — the 6-stage / `.bss`-ban builder upgrade (post-Sitting-2)

**Task:** T-469 = XHF-718 (team XHF, read via Linear MCP read-only; status at read: *In Progress*; no Linear writes by this agent).
**Role:** image-builder. **Mode:** offline, Tier 0–1 only. The owner's HOLD stands: no live work, no flashing, no card, no `/Volumes/*`, no `firmware/` writes, no execution of firmware bytes. **Nothing built here is deployable or signed; the C1 re-site image was NOT built (owner's later decision).**
**Date:** 2026-12-30. **Python:** `.venv/bin/python3` (3.12.12, capstone 5.0.7).

**Verdict: PASS — 41/41 selftest checks; all required demonstrations reproduced.** The builder's `verify` reproduces the three live-proven stage words on the Sitting-2 image, proves the byte-identical stock round-trip, refuses the Sitting-2 cave via the hard `.bss` ban, and every address/base and range-boundary mutant bites.

**Deliverables (final hashes):**

| Artifact | Size | SHA-256 |
|---|---:|---|
| `scripts/images/t469_build_6stage.py` | 1,373 lines | `d302571214af6c307895dfd186d1d293fef35e119ff4dbacfe73fb68827cd349` |
| `research/images/t469-roundtrip-proof.json` | — | `dde23a9d3de58b840ed18cf6b9c60498b12cc6df522b4b029911b266e08edd92` |
| `research/images/t469-selftest-results.json` (41 checks, full reports) | — | `1e4d6f8a669c720ab3c23af0916256618ce0c289336981049517249850bb7528` |
| `research/images/t469-selftest-changespec.json` | — | `9525b49a41ad82645905a3f70ba853f4bd3ae934fc40ba2f2681b60c0ffd459e` |
| `research/images/t469-selftest-NOT-FOR-FLASH-manifest.json` | — | `43cdd849607aaf68afc0622b6708a818f6ba9bea33991e325fd65ae6aceb40ca` |
| `build/images/T-469-stock-roundtrip-candidate.dat` (git-ignored) | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (== stock) |
| `build/images/T-469-selftest-NOT-FOR-FLASH-candidate.dat` (git-ignored, **NOT FOR FLASH**, unsigned) | 165,795,434 | `c672e9c1073f4cdaf5aa655371fef41a9c0ddf9068c39fdae3f293d1955a623d` |

---

## 1. Inputs (all hash-verified in-run, fail-closed)

| Input | Size | SHA-256 |
|---|---:|---|
| Stock container `firmware/original/2.00/FPUPDATE.DAT` (read-only) | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD slice `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| Sitting-2 signed C1 `build/images/t461-c1-lever-fix-signed.dat` (**TEST INPUT only**) | 165,795,434 | `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f` |
| Machinery `scripts/images/t396_build_both.py` (SHA-pinned, imported) | 58,595 | `06475b5d35a9f393051b1cfa48a1c016702f5e652b3ad106488f2c8fc0555a8e` |
| Provenance `scripts/images/t339_roundtrip.py` (SHA-pinned, not executed) | 23,726 | `b63c85329f7f9b9839ab280bfbe29d460e1477626fbe76d9b3ecd05c28d64826` |
| `research/images/t339-parts-inventory.json` (SHA-pinned, cross-checked) | 4,878 | `9aab0148c71402b9616d0c57ddee5f592452cf9e7f0f3fd8a8264f85902c6f09` |

Notes:
- The task prompt's UPD SHA was truncated (62 hex chars, missing `a9`); the actual file matches the full repo pin `…79a9dcf4048976` (T-339/T-396/T-461 pin). Verified against the file, not the prompt.
- The stock `SHA256SUMS` line is checked before parsing (T-339 pattern).
- VA convention: `VA = 0x40000000 + APP file offset`; the APP part lives at container `[0x8FE3D20, 0x9E1C120)`. UPD shares the `0x40000000` link base (AGENTS.md false-lead warning) — it is **not addressable** in an APP-VA change spec; its immutability is enforced at container level (§6).
- Reused from T-396 (unchanged, SHA-pinned): the 11-part container parser, tiling check, both additive-sum implementations (`struct` 1 MiB / `array('I')` 4 MiB), the `0x1FC` recompute, and the diff-run machinery. **The 6-stage decode, the delta/absolute word recompute, the `.bss`/`.text` gates and all mutants are NEW code** — no inheritance of the "+0x200 word only" narrowing (Failure X126).

## 2. Stock round-trip proof (re-proven with the final builder)

Command: `.venv/bin/python3 scripts/images/t469_build_6stage.py roundtrip` → **exit 0**. Three independent proofs, all in `t469-roundtrip-proof.json`:

1. **(a) 11-part decomposition/reassembly** (every byte exactly once; tiling asserted): SHA-256 `3c1c6629…5d68` == stock. Every part hash equals the committed T-339 inventory (P0 `9e3118a4…`, P1 `4bdcdb06…` == UPD slice, P7 `80350bd2…` == APP slice, … P10 `5dba09a0…`).
2. **(b) Reconstruction FROM the extracted parts**: `stock[0:0x200] ‖ UPD slice ‖ stock[0xA2C00:0x8FE3D20] ‖ APP slice ‖ stock[0x9E1C120:]` → SHA-256 `3c1c6629…5d68`. (Asserts slice == container P1/P7 byte-for-byte first.)
3. **(c) Written file + streaming byte compare**: `build/images/T-469-stock-roundtrip-candidate.dat`, 165,795,434 B, SHA-256 `3c1c6629…5d68`, first-diff = none.

Output (abridged; full log in the results JSON):
```
PASS round-trip (a): 11-part decomposition/reassembly sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS round-trip: part hashes == T-339-parts-inventory.json
PASS round-trip (b): header + UPD slice + middle + APP slice + tail sha256=3c1c6629…5d68
PASS round-trip (c): build/images/T-469-stock-roundtrip-candidate.dat sha256=3c1c6629…5d68 (streaming byte compare clean)
```
The round-trip is re-run automatically before every `build` and inside `selftest` (hard rule 1: re-prove whenever the builder changes — the final 41/41 run re-proved it with script `d3025712…`).

## 3. The stage machinery, re-derived from bytes (not cited)

The script asserts **86 capstone instruction pins + 16 literal pins** in-run (`decode_all`), then derives the ranges from the table words. Any drift fails closed. Key evidence (all addresses VA; APP file offset = VA − 0x40000000):

### 3.1 The table at `0x40000B00` (all 44 words read from the pinned slice)

```
w0  0x00000006 (count=6)      w1  0x98400500 (stage mask)
w2  0x000071BD  w3  0x000071BE  w4  0x00000007  w5  0x000049ED  w6  0x00006AEB
w7  0x00E37C00 (.bss start)
w8  0x000005CC  w9  0x00005770  w10 0x00006B32  w11 0x00E68858   <- row 0
w12 0x0000069D  w13 0x00005791  w14 0x00006B65  w15 0x00E6A22C   <- row 1
w16 0x00000F69  w17 0x000058C2  w18 0x00006BD6  w19 0x00FD1138   <- row 2
w20 0x00001FFF  w21 0x00005C79  w22 0x0000701E  w23 0x013AB6EC   <- row 3
w24 0x00003360  w25 0x00006107  w26 0x000070BE  w27 0x014DA2A4   <- row 4
w28 0x000049ED  w29 0x00006AEB  w30 0x000071BD  w31 0x014FB780   <- row 5
w32 0x000B968C  w33 0x000D3858  w34 0x001ED174  w35 0x003FFCF0  w36 0x0066BF80
w37 0x00008E05  w38 0x0000BDE6  w39 0x0000CD8F  w40 0x0000D350
w41 0x00009677  w42 0x0000B757  w43 0x0001E211
```
Expected words = `w37..w42` = `[0x40000B94..0x40000BA8]` = stages **9/11/23/28/29/32**. Mask `0x98400500` → bits {8,10,22,27,28,31} → `ctz+1` (the `rbit`/`clz` at `0x4000F0FC/100`, `add r7,r3,#1` at `0x4000F114`) = {9,11,23,28,29,32}. Expected-word addressing: `0x4000F0C8..D4` computes `table + count*5*4` (= `0x40000B78`), `0x4000F23C ldr r0,[r3,#0x1C]` → `[0x40000B94]`, `+4` per stage (`0x4000F2F8`). The entry verifier's own index math (`0x4000058C..594`: `count*5+7` = 37) reads the same word.

### 3.2 thrMboot (`0x4000F064`) band decode — rows are 4 words, stride 4, from w8

Row reads `[r5+0x20]/[r5+0x24]/[r5+0x28]/[r5+0x2C]` at `0x4000F168/174/184/16C`; `r5 += 0x10` per stage (`0x4000F304`). Band sums via the hook+8 wrapper `0x4000EFE4` (loads `[hooks+8]`, `blx`):

- **A(k) = [prevA·512, w0·512)**, prevA starts at w8 = `0x5CC` (`ldr sb,[r5,#0x20]` `0x4000F0BC`), chained `sb = thisAend` (`ldr sb,[sp,#0x20]` `0x4000F2AC`); sum call `0x4000F1E0`.
- **B(k) = [prevB·512, w1·512)**, prevB starts at w9 = `0x5770` (`0x4000F088/90`), **chained** (`str r3,[sp,#0x14]` `0x4000F2BC`); sum call `0x4000F204`.
- **C(k) = [prevC·512, w2·512)**, prevC starts at w10 = `0x6B32` (`0x4000F094/9C`), **chained** (`str r3,[sp,#0x18]` `0x4000F2B0`); sum call `0x4000F214`.
- **D(k) = [prevD, align64(w3))** in **bytes**, prevD starts `align64(w11 = 0xE68858) = 0xE68880` (`add r8,#0x3f; bic #0x3f` `0x4000F0CC/E0`), chained `r8 = fp` (`0x4000F2B8`); `fp = align64(row w3)` (`0x4000F178/180`). **All D bands start at ≥ 0xE68880, beyond the .DAT APP end 0xE38400.**
- **Hole (stage 11 only):** literals `[0x4000F378] = 0x0098B3FF`, `[0x4000F37C] = 0x00ADA280`, `sdiv` by `0x200` (`0x4000F0A4/B4`) → sectors `[0x4C59, 0x56D1)`; fires once via the `sl` latch (`cmp r7,#9; movhi sl,#1` `0x4000F124/128`; sum `bl 0x4000EFE4` `0x4000F160`).
  **Boundary subtlety (corrects the task prompt's byte conversion):** the raw hi literal is `0xADA280`, but `sdiv` truncates to sector `0x56D1`, whose byte boundary is **`0xADA200`** — the hole is image bytes **`[0x98B200, 0xADA200)`**, not `[0x98B200, 0xADA280)`. (`0xADA280` is not sector-aligned; T-468's live-proven model uses sector×512.) The lo literal `0x98B3FF` likewise truncates to sector `0x4C59` → `0x98B200`.
- Compare: `hook+0xC = 0x4002A174` (installed from literal `[0x40000950]` by the accept-tail stores `0x40000920/928/930/938`, struct `[0x40000940] = 0x40000BC0`): `cmn r0,#1` (−1 → final path); stage path `ldrh r1,[0x40000C00]`, zero it, `cmp r1,r2` (**16-bit**); mismatch → return 1 → thrMboot `cmp r8,[0x4000F384]=0x12345678`, `bne 0x4000F290`, hang `b 0x4000F290`.
- Sum kernel: hook+8 = `0x40029E04`; its RAM leg and the FW1Updater both call **`0x40057D40` = `ldrb`/`add` loop ending `uxth r0,r2; bx lr`** — a 16-bit byte sum. Accumulator epilogue `0x4002A138..150`: `[0x40000C00] += fp`, `[0x40000C40] += fp` (pool `[0x4002A160] = 0x40000C00`).

**Stage 9 (entry):** row 0 = the entry ranges' end sectors, so all thrMboot stage-9 bands are empty (`A(9)=[0x5CC,0x5CC)` etc., D fp==r8 → skipped). The stage-9 word is the **`+0x200` entry verifier's total** (`0x4000022C b 0x40000338`; `uxth r1,r7` / `cmp` at `0x40000584/598`), computed over its six ranges (§3.3) — all in-file, so computed **absolutely**. (The runtime path that delivers the entry total into thrMboot's stage-9 accumulator `[0x40000C00]` was not fully traced — the accept tail zeroes it at `0x400008A8` and seeds `[0x40000C40] = AD+0xC` at `0x400008B8`; see §9. The word's required value is live-proven and entry-verifier-decoded, which is what the builder writes.)

### 3.3 Entry verifier ranges (T-463 decode re-derived; endpoints from the table words)

AD4 = `(hdr[0x1C] + 0x1FF) >> 9` with captured header `hdr[0x1C] = 0xE38400` → `0x71C2` (T-463 §1.1; gate `0x4000081C`); range-1 start clamp `cmp r0,#0xff; movls r0,#0x100` (`0x4000045C/60`); range-6 transition `mov r0,r8; ldr r8,[sp,#0xc]` (`0x40000440/444`):

| # | Sectors | Image bytes |
|---:|---|---|
| 1 | [0x100, 0x5CC) | [0x20000, 0xB9800) (RAM leg [0x20000,0x40000) + ROM leg [0x40000,0xB9800); split at AD8=0x200) |
| 2 | [0x56D1, 0x5770) | [0xADA200, 0xAEE000) |
| 3 | [0x49ED, 0x4C59) | [0x93DA00, 0x98B200) |
| 4 | [0x6AEB, 0x6B32) | [0xD5D600, 0xD66400) |
| 5 | [0x71BD, 0x71BE) | [0xE37A00, 0xE37C00) |
| 6 | [0x71BE, 0x71C2) | [0xE37C00, 0xE38400) — the **full 0x800 tail** (the X124/T-463 lesson: not just the 0x674 copy source) |

### 3.4 Structural proof: the checks tile the image

Entry ranges + all stage A/B/C bands + the hole, sorted, **tile `[0x20000, 0xE38400)` exactly with no gap or overlap** (asserted in `decode_all`). Every APP byte above the trampoline is summed by exactly one check. The table/expected region `[0xB00,0xBC0)` is below every summed start (0x20000), so writing the 6 words never perturbs any sum.

### 3.5 The `.bss` ban decode (the X127 mechanism, fresh from bytes)

Accept tail `0x40000684..0x400006C0`: `ldr r2,[pc,#0x10c]` → `[0x40000798] = 0x40000B00`; `r3 = [table+0x1C]` = **w7 = 0xE37C00**; `r2 = align64([table+0x2C] = w11 = 0xE68858)` = **0xE68880**; `+0x40000000` both; zero 16 B/iter (`str r2,[r3],#0x10` + stores at −0xC/−8/−4, r2=0) until equal. So **`.bss` = `[0x40E37C00, 0x40E68880)` is zeroed at boot before APP start** — any cave there becomes zeros (Sitting-2's `CORE#0 DEAD (UNDEF) @[40e38584]`). The builder's hard ban uses exactly these decoded bounds.
The `.text` cave gate uses **`[0x40001820, 0x40D5EFD0)`** = CodeSentry region 0, **live-proven** (T-371 R12 / runbook S80; checkpoint 4 §1; Finding F119; static loader pair `base=0x40001820, size=0xD5D7B0`, T-364/T-365).

## 4. The 6-word recompute: delta method validated against the live numbers — and a stronger result

Method (per the task): `new_word = stock_word + (new_partial − stock_partial) mod 2^16` over the in-file ranges; any identical beyond-file (D) content cancels. Both sum implementations (builtin `sum` over slices vs an explicit accumulation loop) must agree on every range of both images; stage 9 is absolute with a delta cross-check; every thrMboot stage is additionally **anchored absolutely against stock** (below).

**Sitting-2 signed container** (`verify` output; partials are the in-file A/B/C(+hole) sums):

| Stage | Stock word | Stock partial | Signed partial | Delta | Recomputed | Present in image | Live ground truth |
|---|---:|---:|---:|---:|---:|---:|---:|
| 9 (entry) | 0x8E05 | absolute 0x8E05 | absolute 0xDA0E | +0x4C09 | **0xDA0E** | 0x8E05 | **0xDA0E ✓** |
| 11 | 0xBDE6 | 0xBDE6 | 0xBDE6 | 0 | **0xBDE6** | 0xBDE6 | unchanged ✓ |
| 23 | 0xCD8F | 0xCD8F | 0xCD8F | 0 | **0xCD8F** | 0xCD8F | unchanged ✓ |
| 28 | 0xD350 | 0xD350 | 0xD2E6 | −0x6A | **0xD2E6** | 0xD350 | **0xD2E6 ✓** |
| 29 | 0x9677 | 0x9677 | 0x966B | −0x0C | **0x966B** | 0x9677 | **0x966B ✓** |
| 32 | 0xB757 | 0xB757 | 0xB757 | 0 | **0xB757** | 0xB757 | unchanged ✓ |

All three live-proven rescue words reproduced exactly; stages 11/23/32 delta 0. Stock `verify`: all six recomputed == present (delta 0 == identity; stage 11 absolute 0xBDE6).

### 4.1 NEW RESULT — correction to T-468 §2.3/§7 (the "D-band limitation" was a decode artifact)

With the **correctly chained** B/C starts (the stores at `0x4000F2B0/BC`), the in-file partials reproduce **all six stock table words exactly** — including stages 23/28/29/32. T-468's model used **fixed** B/C starts (`0x5770`/`0x6B32`) at every stage, double-counting the earlier stages' B/C prefixes; it attributed the gap to unseen D-band bytes. Check D5 proves the arithmetic for each stage k:

| Stage | Chained partial (== table) | T-468 fixed-start computed | Double-counted prefix | −prefix mod 2^16 | T-468 §7 "D constant" |
|---|---:|---:|---:|---:|---:|
| 23 | 0xCD8F | 0x81C2 | 0xB433 | 0x4BCD | 0x4BCD ✓ |
| 28 | 0xD350 | 0xBCCE | 0xE97E | **0x1682** | 0x1282 (**typo**, see below) |
| 29 | 0x9677 | 0x8E2F | 0xF7B8 | 0x0848 | 0x0848 ✓ |
| 32 | 0xB757 | 0x10B1 | 0x595A | 0xA6A6 | 0xA6A6 ✓ |

`fixed = (chained + prefix) mod 2^16` in every case. The prefixes are B `[0x5770·512, prevB)` + C `[0x6B32·512, prevC)` — identical in both images, which is why T-468's **deltas** (the rescue-critical content) were still correct.
**Two corrections for the lead:** (1) T-468 §7 limitation 1 ("absolutes need the owner's NAND-scale image") is superseded for the stock-anchored delta use: all six words are absolutely reproducible from the .DAT alone; the D-band contribution is **0 mod 2^16 for every stage** (inferred from the six exact reproductions + the tiling proof; the D bytes themselves remain unobserved — §9). (2) T-468 §7's stage-28 constant `0x1282` is a typo contradicted by its own §2.3 table (`0xD350 − 0xBCCE = 0x1682`). Neither affects the rescue card, which was byte-correct.
The builder keeps the delta method (per the task) and now also asserts `stock_partial == stock_word` for **every** thrMboot stage — any band-decode drift fails closed (the M2/M3 mutants bite through this anchor).

## 5. checksum1 / checksum2 (the FW1Updater's NAND-header values)

Re-derived: the FW1Updater loop `0x405EF200..0x405EF5A8` accumulates via the 16-bit byte-sum helper `0x40057D40` (pointer `[0x405EF61C]`) and writes both accumulators through **op 3** (`mov r0,#3` `0x405EF5A0`; `blx ip` `0x405EF5A8`) to the device-side NAND reserved-block header `+0x40/+0x44`. The split at image offset `0x40000` is verified numerically by exact reproduction of all four ground-truth values (not by a full register trace of every helper — §9). These are **not container fields**; the builder computes and reports the values a candidate will produce.

| Image | checksum1 (<0x40000) | checksum2 (≥0x40000) | Ground truth |
|---|---:|---:|---|
| Stock | **0x3828** | **0x3FA3** | T-468 §3 ✓ |
| Sitting-2 signed | **0x3829** | **0x8B36** | T-468 §3; `0x8B36` live-read at `[0x3F000044]` ✓ |
| T-469 synthetic candidate | 0x3829 | 0x3FA3 | V1 digit +1 moves cksum1 only |

## 6. Protected regions (never change) and the sanctioned exception

Container offsets, end-exclusive. Reused T-339/T-396/T-461 list **plus P9** (conservative addition: persistence UNKNOWN ⇒ protected by the role rule). Every row is asserted byte-identical to stock in `verify`/`build`; the NAND reserved-block header itself is **device-side** (the updater recomputes it at flash time via op 3; no container region is its destination — T-461 §5, T-339 §4.1).

| Region | Range | Why protected | Citation |
|---|---|---|---|
| P0 header except `0x1FC` | [0x000, 0x1FC) | control block; selects every stage source + the sum domain | T-339 §4; parser 0x400167B0; T-461 §5 |
| **P0 sanctioned exception** | [0x1FC, 0x200) | the 4-byte correction word; must equal the recomputed additive checksum (sum over [0, u32LE(0x10)) == 0) | owner rule 2026-12-07 (T-339/XHF-571); role hard rule 2 |
| P1 first stage (UPD) | [0x200, 0xA2C00) | the updater itself; frozen across versions; H13 recovery depends on it | container-map §7.3; T-119/T-122; AGENTS.md |
| P2 HDR1 | [0xA2C00, 0xA3C00) | stage-control (storage mode, read-back, FW2 flag, lengths) | T-339 §4; parser 0x40016844 |
| P3 HDR2 | [0xA3C00, 0xA3D20) | XOR-0x7A volume records: whole-volume write sources/lengths | T-339 §4; parser 0x40016894 |
| P8 HDR3 | [0x9E1C120, 0x9E1CA70) | backup/reconciliation list | T-339 §4; reads 0x400186E0/0x40019E20 |
| **P9 DRAMPAR3V (added)** | [0x9E1CA70, 0x9E1D16A) | op-7 source; **persistence UNKNOWN ⇒ protected by rule** | T-339 §5 (T-119 §5.3 / T-122 §3) |
| P10 trailer | [0x9E1D16A, 0x9E1D66A) | destination UNKNOWN; outside the sum domain | T-339 §4; T-121 §2 |

Both parts of the P0 exception are checked: (a) no differing header byte outside `[0x1FC,0x200)`; (b) recomputed sum == 0 under both implementations with the new word. The volumes (P4/P5), Linux raw image (P6) and APP part (P7) are editable only through declared change classes; any undeclared byte fails the diff gate. **The signed Sitting-2 image's 256-byte trailer V-slot `[0x9E1D16A,0x9E1D26A)` (the T-461 signature splice) is flagged as a protected-region difference** — by design: this builder emits unsigned candidates; signing/splicing is a separate owner-gated step outside its scope.

## 7. Sitting-2 refusal demonstration (the bricked image is REFUSED)

Command: `.venv/bin/python3 scripts/images/t469_build_6stage.py verify build/images/t461-c1-lever-fix-signed.dat` → **exit 1**, verdict **REFUSED**. Violations (full list in `t469-selftest-results.json` → `sitting2_signed_verify`):

1. **`.bss` ban (X127): 30 differing runs, union exactly `[0x40E38274, 0x40E38348)`** (the cave; 170 B; the run count is 30 because zero bytes inside the cave match stock). Each flagged `APP diff inside .bss (zeroed at boot; Failure X127)`.
2. **Stage words (X126): 3 mismatches** — stage 9 recomputed 0xDA0E vs present 0x8E05; stage 28 0xD2E6 vs 0xD350; stage 29 0x966B vs 0x9677.
3. **Protected region:** P10 trailer (the 256-B signature V-slot; §6).
4. Container sum passes (the signed image's `0x1FC` was recomputed by T-461): sum 0, `0x1FC = 0x02989A2CB`.

The derived diff (not trusted from the prompt): **36 runs / 436 bytes** = 4 B (`0x1FC`) + 176 B APP (V1 1 + site 3 + V2 1 + V3 1 + cave 170) + 256 B trailer V-slot. APP runs match the prompt's declared set exactly.

### 7.1 The X126 regression demonstration (word-only would have shipped it)

In memory: signed image + **only** the entry word patched (`0xB94 ← 0xDA0E`) + `0x1FC` recomputed. Then:
- the **T-461-era word-only check** (entry word recomputed vs present): **PASS** (0xDA0E == 0xDA0E);
- the **T-469 full 6-stage gate**: **FAILS stages 28/29** (0xD2E6≠0xD350, 0x966B≠0x9677) — exactly the Sitting-2 hang. Checks D3 (both PASS as demonstrations). No file emitted for this demo.

## 8. Mutants (all bite) and the boundary probes — 41/41 PASS

Command: `.venv/bin/python3 scripts/images/t469_build_6stage.py selftest` → **exit 0**, `selftest: 41/41 PASS`. Every mutant changes an **address/base/index or a range boundary**, not only a branch (AGENTS.md mutant gate).

| # | Mutant / probe | Result |
|---|---|---|
| D1 | stock verify: 0 violations; 6 words == stock (stage 11 absolute 0xBDE6); cksum 0x3828/0x3FA3 | PASS |
| D2 | signed: REFUSED; recompute == live [DA0E,BDE6,CD8F,D2E6,966B,B757]; cksum 0x3829/0x8B36; `.bss` ban fires (30 runs, union == cave); X126 stages 9/28/29 caught; trailer flagged; APP diff == 176 B | PASS (7 checks) |
| D3 | X126 regression: word-only PASS vs full-gate FAIL on the entry-fixed image | PASS (2 checks) |
| D5 | T-468 correction arithmetic (§4.1), incl. the 0x1282→0x1682 typo | PASS |
| **M1** | **stage-28 expected-word address +4** (reads `[0xBA4]`=0x9677 instead of `[0xBA0]`=0xD350) → stock check FAILS | PASS (bites) |
| **M2a** | **hole end 0x56D1→0x56D2** (+1 sector): stage-11 stock partial 0x527B ≠ 0xBDE6 → fail-closed | PASS (bites) |
| **M2b** | **hole start 0x4C59→0x4C5A**: partial 0x56DD ≠ 0xBDE6 | PASS (bites) |
| **M3** | **stage-11 A-band start +1 byte** (0xB9800→0xB9801): partial 0xBDB2 ≠ 0xBDE6 | PASS (bites) |
| M4a | cave @`0x40E37BF8` (below `.bss`, above `.text` end) → refused by the `.text` gate | PASS |
| M4b | cave @`0x40E37C00` (`.bss` start) → refused by the `.bss` ban | PASS |
| M4c | cave @`0x40E6887C` (`.bss` last word; beyond APP file end) → refused (APP-extents gate; `.bss` there is not file-backed) | PASS |
| M4c2 | cave @`0x40E383F8` (8 B ending exactly at APP end, inside `.bss`) → refused **by the ban itself** | PASS |
| M4d | cave @`0x40E68880` (`.bss` end, outside `.text`/APP) → refused | PASS |
| M4e | cave @`0x40200000`, 212 B (inside `.text`, outside `.bss`) → **ACCEPTED** by the gate (positive control) | PASS |
| **M4f** | **`.bss` BASE mutant**: base shifted to `0x40E38348` (cave end) wrongly clears the cave → proves the true refusal is base-sensitive | PASS (bites) |
| **M5** | **container-sum mutant**: one flipped APP payload byte (0x30000) with stale `0x1FC` → REFUSED (sum ≠ 0) | PASS (bites) |
| M6a–f | protected-region flips: UPD 0x210; header 0x100 (outside 0x1FC); extent byte 0x10 (fail-closed at parse); HDR1; HDR3 (mid-record); trailer; DRAMPAR3V → all REFUSED | PASS (7 checks) |
| M7a–d | build-spec refusals: `.bss`-touching **non-cave** edit (any class); builder-owned table region; low vector region (<0x40000200); beyond APP end | PASS (4 checks) |
| M8 | provenance drift (simulated pin mismatch) → StopInput (exit-2 class) | PASS |
| D4 | synthetic build: determinism (2 builds identical); written-file re-verify 0 violations; diff == 2 B; emit | PASS (3 checks + emit) |

## 9. What was NOT emulated or tested (honest scope)

- **No on-camera behaviour.** HOLD stands; nothing was flashed, booted, copied to a card, or sent to a device. The live numbers are the owner's bench ground truth (2026-12-30), reproduced statically.
- **D-band bytes unobserved.** The bands `[0xE68880, …)` lie beyond the .DAT APP extents. "D contribution ≡ 0 mod 2^16 for every stage" is **inferred** from the six exact stock-word reproductions + the tiling proof, not from reading those bytes. The delta method does not depend on this inference (identical content cancels); the absolute stock anchors do — if the device's D content ever differs from the stock install, the anchors would fail closed (safe direction).
- **The stage-9 accumulator delivery path** (how the entry total reaches thrMboot's `[0x40000C00]` compare, given the accept tail zeroes it and row-0 bands are empty) was **not fully traced** — likely the multiboot section-load hooks summing the entry section before stage 9, PROVISIONAL. The builder writes the entry-verifier total to `0xB94` — the value the `+0x200` verifier compares and the value the owner's live rescue used successfully.
- **The FW1Updater's op-3 write was not executed**; checksum1/2 semantics (split at 0x40000, 16-bit byte sums) are verified by exact reproduction of all four stock/signed ground-truth values, plus the helper/op-3 instruction pins — not a full register-level trace of the loop's NAND-read helpers.
- **No full boot emulation** (no unicorn; capstone pins + numeric reproduction only). The ROM legs (`0x4E34`, `0x788` flush, SP-Boot) are cited from T-463/T-468, not re-emulated.
- **No signing/splicing**: candidates are unsigned; the trailer stays protected. The signed test input's V-slot is flagged, not reproduced.
- **CodeSentry runtime interaction not re-verified here**: a flashed cave inside `.text` is written by the updater before CodeSentry is programmed (T-364/T-461 §9 argument, cited not re-proven). The `.text` gate is a placement rule, not a CodeSentry-safety proof.
- **The synthetic build is a build-path proof only** (V1 version digit; NOT FOR FLASH). No `.text` padding-run cave was emitted: identifying a provably-inert padding run was not done, so cave acceptance is proven at gate level (M4e) only. The C1 re-site was NOT built (owner's later decision).
- Checkpoint 3 §3.5's "multiboot hook implementation UNKNOWN (T-119)" is superseded by the T-463/T-468 decodes and this report's in-run re-derivation (hooks installed by the APP's own accept tail `0x40000918`; implementations at `0x40029E04`/`0x4002A174` are in the image).

## 10. The synthetic candidate (the only emitted build)

Spec `research/images/t469-selftest-changespec.json`: one declared benign change — **V1 FFSD_BRN revision digit** at VA `0x400009A0` (container `0x08FE46C0`), `'6'→'7'` (the T-392 §3.2/§6 declared version site; class `version-digit`, not a cave). Command: `.venv/bin/python3 scripts/images/t469_build_6stage.py build research/images/t469-selftest-changespec.json` → **exit 0**.

- Output: `build/images/T-469-selftest-NOT-FOR-FLASH-candidate.dat`, 165,795,434 B, SHA-256 **`c672e9c1073f4cdaf5aa655371fef41a9c0ddf9068c39fdae3f293d1955a623d`** (git-ignored; name cannot be deployed by accident; unsigned).
- **Byte-diff manifest vs stock: 2 runs / 2 bytes** — `[0x000001FC,0x000001FD)` `c0→bf` (correction word low byte; `0x03B263C0 → 0x03B263BF`, sum moves by +1 from the digit) and `[0x08FE46C0,0x08FE46C1)` `36→37` (V1). Every differing byte accounted for.
- All 6 stage words unchanged (V1 lies below every summed range): recomputed == present == stock. Container sum 0 (both impls). checksum1 0x3829 / checksum2 0x3FA3 (the values the updater would write). Protected regions identical; `.bss` untouched.
- `verify` on the written file: exit 0, zero violations. Determinism: two builds byte-identical; the `build`-mode output SHA equals the `selftest`-mode emit SHA.

## 11. Handoff to the lead / validator (T-470)

**Result: PASS.** Script `d302571214af6c307895dfd186d1d293fef35e119ff4dbacfe73fb68827cd349`; report this file; results JSON `1e4d6f8a…` (41 checks, full verify reports incl. the complete signed-image violation list and diff manifest). Files left uncommitted for the lead; `build/images/` outputs git-ignored (verified via `git check-ignore`). No other agent's files touched (the untracked `scripts/disassembly/t471_text_cave_scan.py` is T-471's, untouched).

**What the validator should re-derive first (in order):**
1. **The B/C chaining** (`0x4000F2B0/BC` stores) — it is the load-bearing correction to T-468 and the reason all six stock words anchor absolutely. Re-decode thrMboot's row reads and the `[sp+0x14]/[sp+0x18]` chains from bytes; then recompute the six stock partials and check them against the table words.
2. **The hole byte boundary**: sector `0x56D1 × 0x200 = 0xADA200` (the raw literal `0xADA280` truncates under `sdiv`). The task prompt's `[0x98B200,0xADA280)` is off by 0x80; using it would double-count 0x80 bytes into stage 11.
3. The entry verifier's six ranges (T-463) and the full-0x800 tail; the tiling identity (§3.4) as an independent structural check.
4. The `.bss` bounds from table w7/align64(w11) and the zero loop `0x40000684..6C0`; the `.text` gate's live provenance (T-371 R12).
5. Re-run the three live numbers on the signed image (0xDA0E/0xD2E6/0x966B) and cksum2 0x8B36 with fresh code; confirm the `.bss` ban fires on the cave union `[0x40E38274,0x40E38348)`.
6. The T-468 §7 stage-28 typo (0x1282 vs 0x1682) — minor, but it should be corrected on the canonical record by the lead.

**Remaining uncertainty:** §9 (D bytes unobserved; stage-9 accumulator delivery PROVISIONAL; no live testing). **Single best next experiment:** T-470's fresh-code validation of the chaining + the six absolute anchors; after that, the owner's C1 re-site decision can reuse this builder with a `.text`-resident cave design (the `.bss` ban now makes the Sitting-2 placement impossible to emit).