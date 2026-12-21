# T-463 — independent offline verification of the boot-verifier root cause (HOLD stands)

**Task:** XHF-711 (`T-463`, team `XHF`). **Date:** 2026-12-17. **Role:** disassembly-analyst. **Mode:** static, offline, read-only. **No live work, no camera, no USB, no flash, no build, no recovery attempt, no Linear/Notion write.** The owner's HOLD is engaged; the recovery fork is the owner's.

**Question (falsifiable, from the held bytes):** verify the owner's diagnosis of the C1 install's total-silence boot failure: the APP `+0x200` boot verifier `0x40000338` sums six sector ranges from table `0x40000B00`, the 6th range is the full tail `[0xE37C00,0xE38400)` (including the C1 cave `[0xE38274,0xE38348)`), stock sums `0x8E05`, the signed C1 image's APP part sums `0xDA0E`, the mismatch prints `cksum: da0e != 8e05` / `can't recovery` / the load-failed assert and drops to the BootROM SP-Boot console over UART0 before APP/LCD/LED/lens/USB init; and verify the three gate blind spots.

**Inputs (all hash-verified in-script; any mismatch prints `BLOCKED` and exits 2):**

| Input | Size | SHA-256 |
|---|---:|---|
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Signed C1 image `build/images/t461-c1-lever-fix-signed.dat` | 165,795,434 B | `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f` |
| Signed image APP part `[0x8FE3D20,0x9E1C120)` (derived) | 14,910,464 B | `7557e15704c6d2e25c36504bd80efd21f560b1e10f99a131cfc438f33e48c44a` |
| Held PA-0 composed boot-ROM page `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 B (`[0,0x10000)`) | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| PA-0 low readback `firmware/extracted/t326-pa0-readback-2026-12-05.bin` | 20,128 B (`[0x160,0x5000)`) | `cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf` |
| PA-0 hi readback `firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin` | 45,056 B (`[0x5000,0x10000)`) | `94aafee6f81ee6ac45fb511c29b79da4b2b58ad3411d0937659bdcc3e3e2212e` |
| Composition provenance `research/disassembly/T-334-page-composition.json` | 1,297 B | `7a2cdffe1b2233b261a23308c2aace442abe3a0a0b0c070c6af32a5701116908` |
| Vector source `research/captures/cprime-round1-capture-2026-12-02.txt` | 1,383 B (`[0,0x160)`) | `7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd` |
| Blind spot 1 `tests/t377_verifier_emulation.py` | — | `6254cfb4f95e3bb70b1a325b96a4bfa856e67bc8d50130d998f158c780f97836` |
| Blind spot 2 `research/images/T-461-c1-mod-image-build.md` | — | `8268a10f6d33cdea4f56f7a8114d6d7835f7750f45d6ff1c6af750b56265e669` |
| Blind spot 3 `tests/t461-readiness.py` | — | `ac27428d7283cf919b3032714a4eda47dc3b149f5bdc31cc78a0404e697a2d54` |
| T-402 evidence @ `21504b3` script `tests/t402_flashreadiness.py` | — | `8cd75f7ac7e7c713e21336e4e74d08872a1cc19d7197cba5074ade0aac874d20` |
| T-402 report `research/validation/T-402-flash-readiness.md` | — | `6ed70fa9fc9873d05f36be87708109e052f6977141de7c386bb4772f7764b0fb` |
| T-462 readiness report `research/validation/T-461-flash-readiness.md` | — | `2b1b7ca2303c547398bb36170c92b44d9094a9db6b4d40eb66c561c02b548ed0` |

The held PA-0 page is the T-334 composition: vector `[0,0x160)` + T-326 low readback `[0x160,0x5000)` + T-323/T-332 hi readback `[0x5000,0x10000)`. The script re-verifies that `composed[0x160:0x5000] == low` and `composed[0x5000:0x10000] == hi`; the hash chain matches T-330/T-334/checkpoint 3. The T-451 temp-area capture hygiene concerns the separate T-451 snapshot, not this PA-0 page.

**Task script:** `scripts/disassembly/t463_bootverifier_verification.py` — SHA-256 `748d2155ba043e6e38eb1b903581ebc0c9c342f3282a17b92b92bb6e5df4fd27`.
**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t463_bootverifier_verification.py --check` → **195 PASS, 0 FAIL** (exit 0; hash/size mismatch → `BLOCKED`, exit 2).

All ranges are `[start, end)`, end-exclusive. VAs for APP/container follow the repository's PROVISIONAL `VA = 0x40000000 + APP offset` mapping; PA-0 addresses are PA=VA (ROM identity mapping per T-330/T-334).

---

## 0. Verdict summary (V1–V5)

| Check | Verdict | Result |
|---|---|---|
| **V1 — verifier decoded** | **PASS** | Entry `0x40000338`; `+0x200` trampoline `0x40000200..0x4000022C b 0x40000338`; header gate `0x4000081c` under the captured header gives `AD0=0x63600`, `AD4=0x71C2`, `AD8=0x200`; table `0x40000B00` count `6`; all six logical sector ranges decoded (the 6th is `[0x71BE,0x71C2)` = `[0xE37C00,0xE38400)`, `r4=0`, `end_sec=0x71C2`, including the cave `[0xE38274,0xE38348)`); direct in-RAM loop `0x40000488`; BootROM `0x4E34` path; compare `0x40000598` against `table[count*5+7] = [0x40000B94] = 0x8E05`. |
| **V2 — sums recomputed** | **PASS** | Stock APP over all six ranges → `uxth(r7) = 0x8E05`; signed C1 APP part → `uxth(r7) = 0xDA0E`. Owner's exact numbers independently reproduced. Only the C1 cave lies in a summed range (range 6); delta `0x4C09`. |
| **V3 — BootROM assert path** | **PASS** (one wording nuance on the `%d` argument) | PA-0 `0x4E34` 16-bit accumulation at `0x4FF4..0x5000` confirmed; APP failure path prints `cksum: %04x != %04x` (`da0e != 8e05`), `can't recovery`, and assert table index 3 `(%d)ASSERT:load failed` (see §3 note); failure tail calls PA-0 `0x31D8`, prints `Entering SP-Boot\n`, loops on `0x2DF8`/`0x31E4`; UART0 registers `0x10000910..0x1000091C` confirmed; SP-Boot never returns to the loader/APP entry `0x40000000` → no APP/LCD/LED/lens/USB init (total silence). |
| **V4 — three gate blind spots** | **PASS** | (1) t377 emulation traps at first `blx` to `0x4E34` at `0x40000900`, summing only `[0x20000,0x40000)` (`r7=0xDEFAF5`), never ranges 2–6 or the compare; (2) T-461 narrowed coverage to the `0x674` copy source `[0xE37C00,0xE38274)` while verifier range 6 sums all `0x800` to `0xE38400`; (3) `tests/t461-readiness.py:138` uses `0x38274` (inside the direct sum range) instead of `0xE38274`. |
| **V5 — post-mortem note** | **NOTE only — no action** | A future correct build must recompute/update the verifier expected-sum word `[0x40000B94]` over the full decoded ranges (including the full 0x800 tail) alongside any APP-byte change — same class as the `0x1FC` correction word. HOLD stands; no build/recovery attempt. |

**Owner's numbers:** **confirmed exactly** — stock `0x8E05`, signed `0xDA0E`, 6th range end `0x71C2` / `[0xE37C00,0xE38400)` / cave `[0xE38274,0xE38348)`, `[0x40000B94]=0x8E05`, compare at `0x40000598`. No numeric contradiction found. The only nuance is the `%d` argument of the assert format string (see §3).

---

## 1. V1 — the verifier decoded (from the pinned APP slice)

### 1.1 Entry and header-derived AD record

- APP `+0x200`: `0x40000200 mov r0,#0x10000000`; writes `0x10001300 = 0x12345678` (`movw/movt` `0x40000220..0x40000228`), then **`0x4000022C b 0x40000338`** jumps to the verifier. The APP main vector is `0x40000000 b 0x40000ec0` (`0xEA0003AE`) — the normal APP entry.
- `0x40000338 ldr r6,[pc,#0x450]` → `0x40000AD0` (AD record); calls gate `0x4000081C` at `0x40000340`. `0x4000081C` reads `[0x10004054]` (`ldrh` via `0x400007F4/0x400007F8`), tests bit 1 (`0x40000828 tst r0,#2`); with bit 1 = 0 (the captured/stock arm) uses header `+0x14` and `+0x1C`, with `+0x0C` common:
  - `AD0 = (hdr[+0x14] × hdr[+0x0C]) >> 9` = `(0x31B × 0x40000) >> 9 = 0x63600` (`0x40000840/0x40000864`);
  - `AD4 = (hdr[+0x1C] + 0x1FC + 3) >> 9` = `(0xE38400 + 0x1FF) >> 9 = 0x71C2` (`0x40000848..0x40000868`);
  - `AD8 = hdr[+0x0C] >> 9 = 0x40000 >> 9 = 0x200` (`0x4000084C/0x4000085C`).
  These match the four-boot live record `AD0/AD4/AD8 = 0x63600/0x71C2/0x200` (T-293/T-312/T-336).

### 1.2 Table `0x40000B00` and the six sector ranges

- `0x40000364` loads table base `0x40000B00`; `[0x40000B00] = 6` (count). `[0x40000B04] = 0x98400500`; its isolated lowbit `(-x)&x = 0x100 < 0x200` selects the fallback branch `0x40000390/0x40000394` with literals `0x0098B3FF` and `0x00ADA280`, divided by `0x200`:
  - `r6 = 0x98B3FF / 0x200 = 0x4C59`;
  - `sb = 0xADA280 / 0x200 = 0x56D1`.
  (If lowbit ≥ 0x200 both are set to 0; not this image.)
- The range loop (`r4`/`sl` stepping through table fields, `0x400003FC..0x40000570`) yields six logical sector ranges; **range 1 is split at `AD8 = 0x200`** into an in-RAM byte loop `[0x100,0x200)` and a BootROM `0x4E34` read `[0x200,0x5CC)`:

| # | Sector range `[start,end)` | Byte range `[start×0x200, end×0x200)` | Source fields / mechanics | End_sec |
|---:|---|---|---|---:|
| 1 | `[0x100,0x5CC)` | `[0x20000,0xB9800)` | `table[4]=7` clamped to `0x100`; end `table[8]=0x5CC`; split at `AD8=0x200`: **RAM** `[0x100,0x200)` via `ldrb/add` loop + **ROM** `[0x200,0x5CC)` | `0x5CC` |
| 2 | `[0x56D1,0x5770)` | `[0xADA200,0xAEE000)` | start `sb=0x56D1` (`r4=5`, `r6≠0`), end `table[9]=0x5770` | `0x5770` |
| 3 | `[0x49ED,0x4C59)` | `[0x93DA00,0x98B200)` | start `fp = table[5]=0x49ED`, end `r6=0x4C59` (post-`0x40000534` reset `r8=r6, r0=fp, r6=0`) | `0x4C59` |
| 4 | `[0x6AEB,0x6B32)` | `[0xD5D600,0xD66400)` | start `table[6]=0x6AEB`, end `table[10]=0x6B32` | `0x6B32` |
| 5 | `[0x71BD,0x71BE)` | `[0xE37A00,0xE37C00)` | `table[2]=0x71BD`, `table[3]=0x71BE` | `0x71BE` |
| **6** | **`[0x71BE,0x71C2)`** | **`[0xE37C00,0xE38400)`** | at `0x40000440`: `r0 = previous end (0x71BE)`, `r8 = [sp+0xc] = AD4 = 0x71C2`, `r4 = r3 = 0`; ROM read to `0x400004a4` | **`0x71C2`** |

Range 6 byte interval is `[0xE37C00,0xE38400)` (0x800 B, 4 sectors of 0x200), which **contains the C1 cave `[0xE38274,0xE38348)`** (offset `+0x674` into the range; the cave ends at `0xE38348`, leaving 0xB8 bytes to the end of the range and 0x18C bytes after the `0x674` blob). The logical 6th range is reached with `r4=0`, matching the owner's statement exactly.

### 1.3 Accumulation mechanics and compare

- **In-RAM direct loop:** `0x40000474..0x4000049C`: `lsl r0,r0,#9; add r0,#0x40000000; ... ldrb ip,[r0,r3]; add r3,#1; add r2,r2,ip; cmp r3,r1; bne 0x40000488` sums bytes over `[0x40020000,0x40040000)` (range 1's RAM part) into `r2`, then `add r7,r7,r2`.
- **BootROM `0x4E34` calls:** at `0x400004C8 bl 0x400008E8`; `0x400008E8` pushes `{r3,lr}`, loads `ip = 0x00004E34` (`0x400008F0` pool), loads `[0x40000AD0] = AD0`, adds `AD0` to the sector argument (`0x400008F8 add r0,r0,r3`), sets `r3 = 0x3F000000`, and **`0x40000900 blx ip`** calls PA-0 `0x4E34`. The returned 16-bit value is added to `r7` (`0x400004D0..0x400004D8`: `mov r2,r0; cmp r0,#0x88888888; addeq r7,=0x88888888; addne r7,r7,r0`), with a `0xB24` cache flush and failure check (`cmn r2,#1`).
- **Compare:** at `0x40000574` compares `r7` with sentinel `0x88888888`; if not sentinel, `0x40000580..0x4000059C`:
  - `0x40000584 uxth r1,r7`;
  - `0x40000588 ldr r2,[r3]` (count=6); `add r2,r2,r2,lsl #2` (=30); `add r2,r2,#7` (=37); `ldr r2,[r3,r2,lsl #2]` = **`[0x40000B00 + 37×4] = [0x40000B94] = 0x8E05`**;
  - `0x40000598 cmp r1,r2`; `0x4000059C beq 0x400005E8` (accept tail).
  The expected word offset `0xB94` is outside every summed range (all ranges start at or after `0x20000`), so updating it does not perturb the sums.

---

## 2. V2 — sums recomputed with our own implementation

The script implements the decoded semantics: direct range uses a 32-bit byte sum added to `r7`; each ROM range's contribution is the 16-bit byte sum (mod 65536) of the image bytes over that sector range; final `uxth(r7)`. Per-piece results:

| Range | Byte interval | Stock low16 | Signed C1 low16 | Delta (signed−stock) |
|---|---|---:|---:|---:|
| 1 RAM part | `[0x20000,0x40000)` | `0xFAF5` (full 32-bit `0xDEFAF5`) | `0xFAF5` | 0 |
| 1 ROM part | `[0x40000,0xB9800)` | `0xADDE` | `0xADDE` | 0 |
| 2 | `[0xADA200,0xAEE000)` | `0x7B4D` | `0x7B4D` | 0 |
| 3 | `[0x93DA00,0x98B200)` | `0x7A82` | `0x7A82` | 0 |
| 4 | `[0xD5D600,0xD66400)` | `0xE7F9` | `0xE7F9` | 0 |
| 5 | `[0xE37A00,0xE37C00)` | `0x511B` | `0x511B` | 0 |
| **6** | **`[0xE37C00,0xE38400)`** | **`0xB64F`** | **`0x0258`** | **`+0x4C09`** |
| **Total `uxth(r7)`** | — | **`0x8E05`** | **`0xDA0E`** | **`+0x4C09`** |

- `uxth(stock) = 0x8E05` matches the hardcoded `[0x40000B94] = 0x8E05`.
- `uxth(signed APP part) = 0xDA0E` mismatches it.
- The signed APP part (extracted from the signed container at `[0x8FE3D20,0x9E1C120)`, SHA-256 `7557e157…c44a`) differs from stock in 176 bytes; only **170 bytes**, all in the cave `[0xE38274,0xE38348)` inside range 6, fall in any summed range. The site `0x20F76C` and V1/V2/V3 offsets (`0x9A0`, `0x486094`, `0x486228`) are outside all six ranges.
- Stock range-6 full byte sum is `0x2B64F` (low16 `0xB64F`), identical to the `0x674` blob sum `[0xE37C00,0xE38274)` because the remaining 0x18C tail bytes are zero in stock. In the signed image the full range sum is `0x30258` (low16 `0x0258`) — the cave tail contributes `+0x4C09` (the `0x674` blob sum stays `0x2B64F`).

**V2: PASS — owner's exact numbers independently reproduced.**

---

## 3. V3 — BootROM assert path and ordering (from the held PA-0 readback)

### 3.1 PA-0 readback provenance and `0x4E34` accumulation

The held composed PA-0 page `[0,0x10000)` (SHA-256 `772a6128…3211`) is the T-334 composition of the `[0,0x160)` vector capture, T-326 low readback `[0x160,0x5000)` and T-323/T-332 hi readback `[0x5000,0x10000)`; the script verifies both chunks match and hashes all three. In the page:

```
0x4FF0  cmp   r0, r2
0x4FF4  addne r8, r0, r8        ; accumulate per-block checksum/16-bit sum
0x4FF8  add   ip, ip, r3, lsl #9
0x4FFC  ldreq r8, [pc, #0x38]   ; = 0x88888888 (sentinel)
0x5000  uxthne r8, r8           ; 16-bit truncation each block
0x5004  rsb   sb, r3, sb
...
0x5028  mov   r0, r8            ; return
0x5030  pop   {r4-r8,sb,sl,fp,pc}
```

The per-block return comes from the selected read-path helper (`0x2558` returns low16/high16 of `[0x10004284]` and the `0x4AAC`/`0x4E34` path); the accumulation at `0x4FF4..0x5000` is the 16-bit saturating-truncating byte-sum style accumulation. Our image-byte range sums reproduce the owner's exact stock and signed totals (V2), confirming the effective semantics.

### 3.2 APP failure path strings and exit

At the mismatch (`0x40000598 cmp` not equal, `0x4000059C beq` not taken), the verifier executes:

- `0x400005A0 ldr r0,=0x40000A14` (`cksum: %04x != %04x\n`), `r1 = uxth(r7) = 0xDA0E`, `r2 = 0x8E05`, `blx 0x2700` printf → **`cksum: da0e != 8e05`** (lower-case `%04x` exactly as the owner states).
- `0x400005AC bl 0x40000910`; `0x40000910 mov r0,#1; bx lr` returns 1; `0x400005B0 subs r6,r0,#0` → `r6=1`, `0x400005B4 bne 0x400005D4` → `0x400005D4 ldr r0,=0x40000A31` (`can't recovery\n`), printf; then `0x400005DC mov r1,r6`, `0x400005E0 mov r3,#3`, `0x400005E4 b 0x40000778`.
- `0x40000778 ldr r2,=0x40000A00` (assertion message table); `0x4000077C ldr r0,[r2,r3,lsl #2]` → **table index 3** = `0x40000A95` = `(%d)ASSERT:load failed\n`; printf. **Wording nuance for the record:** the selector is index 3 (`r3=3` selects the load-failed assertion class, the record's "(3)ASSERT: load failed"); the `%d` vararg passed in `r1` at `0x400005DC` is `r6=1` (from `0x40000910` returning 1), so the literal format's `%d` would render `(1)` unless the record's `(3)` notation refers to the table index/assertion number. No byte string `(3)ASSERT` exists; the bytes are `(%d)ASSERT:load failed\n` at `0x40000A95`.
- `0x40000788 ldr r3,=0x000031D8`; `0x4000078C blx r3` calls PA-0 `0x31D8` (the success path instead does `0x40000760 mov r3,#0x40000000` then `b 0x4000078C` to enter APP main). PA-0 `0x31D8` prints `Entering SP-Boot\n` (literal `0xE163`), calls `0x2DF8` console line editor, and loops forever at `0x31E4 bl 0x2DF8; 0x31E8 b 0x31E4` — it never returns to the loader and never reaches APP entry `0x40000000 b 0x40000ec0`.

### 3.3 SP-Boot over UART0 and the pre-init death

- The PA-0 boot dispatcher `0x0D9C` at `0x0DB8/0x0DBC` loads `0x1C200` (115200) and calls `0x2D38`; `0x2D38` writes `[0x10000914]` divisor, `[0x10000910]` enable, sets bit 0 of `0x10000901`. `0x2FFC` toggles `[0x10000910]` 0→1 at `0x300C/0x3014`. TX writes `0x10000918` after polling `0x10000911 & 0x20` (`0x2D80/0x2DAC`); RX reads `0x1000091C` on `0x10000911 & 2` (`0x2DB8/0x2DC8`). This is the UART0 block `0x10000910..0x1000091C`; `0x31D8`'s printf/line-editor loops use it, so the failure is visible only on the UART0 console (SPBoot>), not on the camera LCD/LED/USB.
- All four loader copies (`0x5208` NAND: `0x533C add r3,r7,#0x200; 0x5340 blx r3`; `0x66CC` SPI: `0x692C/0x6940`; `0x8B1C` eMMC: `0x8E8C/0x8E94`; `0xA8D4` eSD: `0xAAB0/0xAAB8`) call the loaded image's `+0x200` callback after an I-cache flush `0xB24`; the final handoff is `0x1098 bl 0x788; 0x109C mov r3,#0x40000000; 0x10A0 blx r3`. On the verifier mismatch, the callback never returns to the loader; the APP entry `0x40000000` (and its LCD/LED/lens/USB init) is never reached. The camera's total silence is the expected pre-init death; the UART0 SP-Boot console is active (the owner's recovery route).

**V3: PASS** (with the `%d` assert-argument wording nuance noted).

---

## 4. V4 — the three gate blind spots verified

### 4.1 The emulation trap (`tests/t377_verifier_emulation.py`)

- File SHA-256 `6254cfb4…7836`; no `0x4E34` model exists in the source. `CPU.step` raises `Trap("blx to ROM/outside … (unemulated leg)")` whenever a register `blx` target lies outside the APP image (`lines 257-258` and `298-299`). The verifier's first external call is `0x40000900 blx ip` with `ip = 0x00004E34` (literal at `0x400008F0`), reached from `0x400004C8 bl 0x400008E8` after the direct in-RAM byte loop `[0x40020000,0x40040000)`.
- Therefore the harness executes only range 1's RAM part (`[0x20000,0x40000)`, accumulator `r7 = 0xDEFAF5`, `uxth = 0xFAF5`) and traps at `0x40000900`; it never executes ranges 2–6, never reaches the `uxth`/`cmp` at `0x40000584..0x4000059C`, and never checks the expected `0x8E05`. `main()` additionally hard-codes the claim `"loop read-range covers [0x40020000,0x40040000) only"` with a literal `True` (lines 583-584).
- That partial coverage was inherited as "executed verifier PASS / stock==candidate" in T-402 evidence @ `21504b3` (`tests/t402_flashreadiness.py` pins the t377 harness and asserts `r7 == 0xDEFaf5` at ROM-entry), T-461 build report §7.3 (which records the trap line but treats it as the accepted ROM-leg bound), and T-462 flash-readiness §2 (which re-ran the same harness).

**V4(1): PASS — only range 1 was ever summed; ranges 2–6 and the compare were never exercised.**

### 4.2 T-461's narrowing error (`research/images/T-461-c1-mod-image-build.md`)

- The build report §4 states the verifier region as the `0x674` memcpy `/bootstrp blob copy/sum source` `[0x00E37C00,0x00E38274)` (VA `[0x40E37C00,0x40E38274)`), says "the actual copy is 0x674 B ending at `0x40E38274`; the remaining 396 B `[0x40E38274,0x40E38400)` is the stock-zero pad where the T-455 design places the cave", and asserts the cave is disjoint from the copy source. It also lists "no image-side verifier field is recomputed" and only the `0x674` blob sum `0x2B64F`.
- The actual verifier range 6 is the full **4-sector / 0x800-byte** range `[0xE37C00,0xE38400)` (sector `[0x71BE,0x71C2)`), not the `0x674` copy source; the cave `[0xE38274,0xE38348)` is inside the omitted `0x18C` tail. The stock full-range sum `0x2B64F` happens to equal the `0x674` blob sum only because the tail is zero in stock; the signed cave changes the full-range sum to `0x30258` (low16 `0x0258`, delta `0x4C09`).

**V4(2): PASS — the narrowing statement is present in T-461 and is the exact missed coverage.**

### 4.3 The typo (`tests/t461-readiness.py:138`)

- Line 138: `flip_cave = bytearray(app_signed); flip_cave[0x38274] ^= 0xFF`. The literal is `0x38274` (230,004), not the cave offset `0xE38274` (14,910,068). `0x38274` lies inside the direct in-RAM sum range `[0x20000,0x40000)`; flipping its byte `0x40 → 0xBF` moves the direct accumulator `0xDEFAF5 → 0xDEFB74` — exactly the `0xDEFB74` log T-462 cited as "cave flip moves accumulator". The real cave offset `0xE38274` is outside the range the broken t377 harness reaches (it would be inert under the harness's trap, but under full semantics it changes range 6 by the cave delta).

**V4(3): PASS — the typo misattributed a direct-loop flip to the cave; corrected offset is `0xE38274`.**

---

## 5. V5 — post-mortem note (NOTE only; HOLD stands)

For the record only — **no build, no action, no recovery attempt**:

- A future correct build must recompute and update the verifier's expected-sum word **`[0x40000B94]`** alongside any APP-byte change in the summed ranges, exactly as it recomputes the container correction word `0x1FC`. The recomputation must cover the **full decoded six ranges**, including range 6's full `0x800` tail `[0xE37C00,0xE38400)` (the `0x674` copy source is not the verifier's sum boundary). The expected word at offset `0xB94` is outside all summed ranges, so updating it does not perturb the sum.
- Acceptance harnesses must be validated against the target's complete decoded behaviour before their verdicts gate anything: an emulator that traps at the first external call (`0x40000900 → 0x4E34`) cannot support a "stock == candidate" verifier claim; the full range loop, ROM-return accumulation, and `uxth`/`cmp` must be exercised (or independently reimplemented and checked against observed values). This complements Failure X124 (`lr=0` init) and X125 (F119 region check); the same "green emulation ≠ full coverage" class.

**The HOLD stands:** the camera is in the SP-Boot assert state, off and unopened; no `.brn`/H13/service action is taken here. The recovery fork (Fujifilm service vs internal UART `SPBoot>` route) is the owner's.

---

## 6. Self-check

1. **Bytes/operands/ranges:** every asserted instruction, table word, string, literal, compare, and range is asserted by the hash-gated script (`195 PASS, 0 FAIL`) over the pinned APP slice and PA-0 page; all ranges end-exclusive; the input hashes include the signed image, both PA-0 chunks, composition provenance, blind-spot files and T-402/T-461/T-462 evidence.
2. **Branch/CFG:** +0x200 trampoline, header gate, range loop paths (`r4=4/5/6/2/0`, the `sb`/`r6` fallback branch, the range-1 split, the range-6 `0x40000440` transition and the `0x40000598` compare/failure path) were decoded from bytes and reconstructed in `derive_ranges`/`verifier_sum`; the t377 trap is located at the first external `blx` after the direct loop.
3. **Source→destination flow:** PA-0 `[0,0x10000)` composition verified; `AD0` added to the ROM sector argument; `0x4E34` accumulation at `0x4FF4/0x5000`; destination byte ranges match the image byte ranges; the sum model reproduces both exact owner totals.
4. **Alternative interpretation / wording:** the only nuance is the `(%d)` assert-argument at `0x400005DC` (`r1=r6=1`) versus the owner's "(3)ASSERT" notation; reported above rather than hidden. The V3 assert class (table index 3) and all numeric values match.
5. **Labels/stop conditions:** V1/V2/V3/V4 **PASS**; V5 **NOTE only**; no hash mismatch (`BLOCKED` not triggered); no numeric contradiction with the owner; no live action; HOLD respected.

**Script:** `scripts/disassembly/t463_bootverifier_verification.py` (`195 PASS, 0 FAIL`; hash-gated, read-only).

---

## LEAD ADDENDUM (2026-12-21): the V5 future-build rule WIDENED (the owner's audit + T-468 @ `e1e7249`)

The V5 note above understated the required recomputation: a future correct build must recompute and
update **ALL SIX expected-sum words `[0x40000B94..0x40000BA8]`** — the entry word AND the five
`thrMboot` stage words (stages 11/23/28/29/32) — plus the final whole-APP checksum2 written at the
NAND header `+0x44`, over the full decoded ranges (including the stage-11 hole and the range tails
beyond the pinned slice). Updating only `[0x40000B94]` (the `0x1FC`-class correction) leaves
`thrMboot` failing at stage 28 on any APP-bytes change in stage 28/29's ranges — as the signed C1
demonstrated live. The X126 lesson extends: harnesses must be validated against the FULL decoded
semantics — and the full decoded semantics includes the post-handoff stages this record initially
mapped as "the" verifier.
