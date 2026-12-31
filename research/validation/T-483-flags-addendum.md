# T-483 follow-up addendum — flags/ModelErr + parser gate path, and op-3 chain re-verification

**Task:** T-483 follow-up addendum (context: XHF-735; **no Linear writes made**).
**Role:** `independent-validator`. **Date:** 2026-12-31.
**Mode:** offline, Tier 0 read-only. No camera, card, PTP, USB, flash, update, or boot action; no writes to `firmware/`, `build/`, or any other task's files.
**Artifact under review:** `build/images/t482-v1v3-proving-signed.dat`, 165,795,434 B,
SHA-256 `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4`.

**Verdict: PASS** (offline static + Unicorn emulative) for both addendum questions:

- **Part 1 (T-483 Condition 5, flags/parser sub-gap):** **closed statically and emulatively.**
  The full gate `0x40485F08` (early env-flag checks, inline parser `0x405AE6E4`, `flags & 0x20`
  ModelErr block, decision tree, return) and the parser were executed in fresh Unicorn 2.1.4
  on a stock-header + APP-prefix fake file for flags `0x2b`/`0x2f` × stock/V3 code ×
  stock/candidate file. The flags-bit-0x20 ModelErr path is reachable and returns `1` with
  status `(8,6)` on both a bad HW string (fourth byte 0) and a parser failure (`r6 == 0`).
- **Part 2 (T-483 Condition 2, op-3 handler/field mapping):** **closed statically and
  emulatively** for the decoded chain setter `0x405EF86C` → registrar `0x400BD608` →
  updater call site `0x405EF584..0x405EF5A8` → dispatcher `0x400BD434` → op-3 stub
  `0x400BD4F0` → handler `0x400C808C` → commit `0x400C7394`. The handler stores
  `+0x42=checksum1` / `+0x44=checksum2` (index 0) or `+0x46`/`+0x48` (index 1) and calls
  commit twice; the commit write tail is pinned statically. Remaining links are the
  unexecuted-on-silicon class listed below.

**No check in this addendum is `INCONCLUSIVE`.** Items that are outside static/emulative
scope are listed as not executed, not as PASS.

## What was NOT emulated or tested (read first)

- **No live camera, card, USB, flash, update, or boot action.** No H13/`SPBoot>` test.
- **Runtime descriptor value not observed on device.** The setter emulation substitutes a
  synthetic `0x40021C7C(1) -> 0xDEADBEEF`; which media descriptor the real getter returns
  on the live unit was not observed. The registrar emulation shows the template's `+0x60`
  field, not the live registration call `0x4004AF08` consuming it.
- **NAND programming body not executed.** Device methods `[dev+0x2c]` (header read),
  `[dev+0x34]` (erase) and `[dev+0x30]` (write) were not run on hardware or emulated
  internally. In handler emulation `0x400C72A4` (reserved-header read) and `0x400C7394`
  (commit) are stubbed; the commit tail is verified statically only.
- **Updater dynamic split not emulated.** `[sp+0x1C]` is set dynamically by the updater
  (T-485 §2). Fresh 16-bit byte sums at T-483's split `0x40000` match the seeded values
  (`0x3823/0x3F9D` candidate; `0x3828/0x3FA3` stock), but the live split value itself is
  not re-derived here.
- **Gate menu flow and other callers not emulated.** Only `0x40485F08` from entry with
  seeded environment flags and a synthetic file path was run. The three menu callers
  (`0x40486B8C`, `0x40498ED0`, `0x40499048`), the pre-install verify path, and the
  ThreadX↔Linux IPC bridge (PROVISIONAL in T-405) are unchanged from T-483 Condition 5.
- **Fake file I/O only.** The parser was run on a sparse fake file (stock container header
  `[0,0x20)` + APP prefix at `0x08FE3D20`, length `0x1EFF`), not through the real VFS or
  drivers.
- **T-485 rootfs negative census not re-run.** The 295-ELF scan for literal `0x413E4684`
  was not repeated here; it remains a T-485 bounded negative result.

## Reproduction, inputs, tools

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
.venv/bin/python3 -B tests/t483-flags-addendum.py
```

Observed: **exit 0**, final line **`SUMMARY: 132 PASS, 0 FAIL`**.

- Script: `tests/t483-flags-addendum.py`, 1,615 lines, SHA-256
  `d149b6e9438adb832e1b4b4c09bd0280220dec9a1b79889daf085ad353a4ed53`.
- Fresh code: imports only Python stdlib + Capstone + Unicorn; does **not** import
  `t485_op3_check.py`, `t483-flash-readiness.py`, `xhalf`, or any builder harness.
  `sys.dont_write_bytecode = True`.
- Tools: Python 3.12.12, Capstone 5.0.7, Unicorn 2.1.4.

Hash pins (script exits 2 on mismatch; all five printed `PIN OK`):

| Input | Size (B) | SHA-256 |
|---|---:|---|
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (APP slice; `VA = 0x40000000 + off`) | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (UPD slice) | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| `firmware/original/2.00/FPUPDATE.DAT` (stock container) | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| `build/images/t482-v1v3-proving-signed.dat` (signed candidate) | 165,795,434 | `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4` |
| `research/captures/t300-strap-block-2026-12-03.txt` (live capture) | 1,899 | `711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6` |

---

## Part 1 — gate `0x40485F08` and parser `0x405AE6E4`

### 1.1 Static pins and string/format corrections

- **Gate:** 98 instruction words pinned across `0x40485F08..0x40486270`; branch targets
  recomputed (`0x404861B8 -> 0x404861F8`, `0x404861C4 -> 0x404861D0`,
  `0x404861CC -> 0x404861F8`, `0x404861F4 -> 0x40486268`,
  `0x4048622C -> 0x4048624C`); BL targets recomputed to parser `0x405AE6E4`, snprintf
  `0x40007240` (twice), `0x405AE5F4`, `0x405AE61C`, logger `0x40004064`.
- **Parser:** 112 instruction words pinned across `0x405AE6E4..0x405AECAC`; BL targets
  recomputed to `0x4013F4AC` (open), `0x4013F598` (read, twice), `0x40022528` (memcmp,
  twice), `0x40150E20` (seek), `0x4006F450` (malloc), `0x40021768` (strcmp),
  `0x401C0624` (atoi), `0x40008B8C` (memcpy), `0x40059228` (memcmp), `0x4006F454`
  (free), `0x4013F604` (close).
- **Callers:** all three direct gate callers pass bit `0x20`: `0x40486B88 mov r2,#0x2b;
  0x40486B8C bl 0x40485F08`; `0x40498ECC mov r2,#0x2f; 0x40498ED0 bl 0x40485F08`;
  `0x40499040 mov r2,#0x2f; 0x40499048 bl 0x40485F08`.
- **String/format corrections verified from bytes:**
  - `0x40BA8822` is the **function name** `"SetupMenuVersionUpCheck"`, not a source file;
    the source file `"Ui/Setup/ui_SetupMain.c"` is at `0x40BABEDA`.
  - ModelErr format at `0x40BABF35` is
    `\x1b[1;37;41m[ERR]%s(L%u)-eErr:%d(ModelErr), eStage:%d\n` (contains the ANSI prefix).
  - OK/Older strings at `0x40BABF6D` / `0x40BABFA3`; snprintf format at `0x40BABECE`
    is `"%X.%02X%02X"`.
  - HW literal `0x40BE1341` = `"HW_KC36D10_B0"` (13 chars); the APP string at `0x9A2` is
    `"HW_KC36D10_B0\0"` (14 bytes copied by the parser), but the parser's `memcmp` length is
    `strlen(literal) = 13`. The HW mutant therefore changes APP `0x9AE` (last `'0' -> '1'`),
    which flips the 4th-byte result to 0.
- **Candidate diffs verified:** APP `0x9A0` `'6'->'7'` (V1); APP `0xBA4` `0x9677->0x9671`;
  APP `0x486228` `0xE3530006->0xE3530000` (V3); full version string `0x984..0x9B0`
  differs only at index 28 (`0x9A0`).

### 1.2 Emulation framework and stubs

Unicorn 2.1.4, ARM32, APP mapped at `0x40000000`; stack `0x50000000..0x50100000` (SP
`0x5007FF00`); fake handles `0x60000000`; heap `0x61000000`; structs/paths `0x63000000`;
return sentinel `0x70000000`; globals pages `0x10004000`, `0x10009000`, `0x413E1000`,
`0x413E4000`, `0x40E7A000`, `0x40E66000`, `0x40F12000`. Every stub is listed here with
its observed/decoded contract:

| Stub address | Behavior modeled |
|---|---|
| `0x40004064` | logger: records `(r0,r1,r2,r3)`, returns 0 |
| `0x40007240` | snprintf `%X.%02X%02X` (args `r3`, `[sp]`, `[sp+4]`); writes `dst`, returns length |
| `0x40008B8C` | `memcpy(dst,src,n)`; returns `dst` |
| `0x4000CDF0` | `memset(dst,val,n)`; returns `dst` |
| `0x40008CAC` | `strlen(p)` |
| `0x40022528`, `0x40059228` | `memcmp(a,b,n)`; records `(addr,a,b,n,eq)`; returns 0 or byte difference |
| `0x40021768` | `strcmp(a,b)` |
| `0x401C0624` | `atoi(p)` |
| `0x4006F450` | `malloc(n)`: bump allocator from `0x61000000`, zero-fills; records `(n,p)` |
| `0x4006F454` | `free(p)`: records, returns 0 |
| `0x4013F4AC` | `open(path,flags)`: assigns handles `0x60000001+`; records `(path,flags,h)`; returns handle |
| `0x4013F598` | `fread(h,buf,n)`: reads `FakeFile` at handle offset; records `(h,off,n,got)`; returns `got` |
| `0x40150E20` | seek: effective args are `r0=handle`, **`r2=offset`**, **`[sp]=whence`** (`r1`/`r3` ignored; verified by disassembling `0x40150E20`); records `(h,r1,r2,whence,new)`; returns 0 |
| `0x4013F604` | `fclose(h)` |
| `0x401316BC` | file-exists helper used by `0x405AE5F4`; returns 0 (= file exists, so `0x405AE5F4` returns 1) |

### 1.3 Parser emulation (`0x405AE6E4`, fresh Unicorn)

Fake file segments: `(0, container_header[0:0x20])` and `(0x08FE3D20, app_prefix[0:0x1EFF])`;
path `D:\firmware.dat`; 5th arg at `[sp]` points to a 4th-byte output byte pre-seeded `0xAA`.

| Case | `r0` | major/minor/rev | 4th | Notes |
|---|---:|---|---:|---|
| stock APP | `0x20000` | 2/0/6 | 1 | globals `*0x413E1440/44/48 = 2,0,6`; open flags `0x10`; reads `(0,0x20)` then `(0x08FE3D20,0x1EFF)`; seek `r2=0x08FE3D20, whence=0`; `malloc(0x1F00)`, 1 free, 1 close; memcmp lengths `[14,9,13]` |
| candidate APP | `0x20000` | 2/0/7 | 1 | V1 digit accepted |
| HW mutant APP `0x9AE` `'0'->'1'` | `0x20000` | 2/0/6 | 0 | `HW_KC36D10_B1`; memcmp 13 fails |
| bad container magic (`SUNP BURN FILF`) | `0` | — | `0xAA` | 1 open, 1 read (0x20 only), early return |

### 1.4 Full gate emulation (`0x40485F08` → return; parser runs inline)

Environment seeds for the continue path: `[0x40F12BD8]=0` (flags&1),
`[0x40E7A294]=0` and `[0x40E66968]=0` (flags&2), `[0x1000904C]=0` (flags&4);
`0x401316BC` returns 0 so `0x405AE5F4` returns 1 (flags&8); bit `0x10` is not set in either
flags value. Status bytes are `[struct+1],[struct+2]`; OK leaves them at 0 on a
zero-initialized struct.

| Code | File | Flags | `rc` | status `(b1,b2)` | CurrVer | NewVer | 4th | currstr / newstr |
|---|---|---|---:|---|---|---|---:|---|
| stock | stock | `0x2b` | 1 | `(8,5)` | (2,0,6) | (2,0,6) | 1 | `2.0006` / `2.0006` |
| stock | stock | `0x2f` | 1 | `(8,5)` | (2,0,6) | (2,0,6) | 1 | `2.0006` / `2.0006` |
| stock | candidate | `0x2b` | 0 | `(0,0)` | (2,0,6) | (2,0,7) | 1 | `2.0006` / `2.0007` |
| stock | candidate | `0x2f` | 0 | `(0,0)` | (2,0,6) | (2,0,7) | 1 | `2.0006` / `2.0007` |
| V3 | stock | `0x2b` | 0 | `(0,0)` | (2,0,6) | (2,0,6) | 1 | `2.0006` / `2.0006` |
| V3 | stock | `0x2f` | 0 | `(0,0)` | (2,0,6) | (2,0,6) | 1 | `2.0006` / `2.0006` |
| V3 | candidate | `0x2b` | 0 | `(0,0)` | (2,0,6) | (2,0,7) | 1 | `2.0006` / `2.0007` |
| V3 | candidate | `0x2f` | 0 | `(0,0)` | (2,0,6) | (2,0,7) | 1 | `2.0006` / `2.0007` |

Path assertions for all eight: CurrVer prologue `0x40486090`, parser `0x405AE6E4`,
flags-bit-0x20 test `0x404861B4`, decision tree `0x404861F8` all executed; ModelErr block
`0x404861D0` not executed. Early env-flag trace: bits 0/1/3 executed; bit 2
(`0x40486000`) executed only for `0x2f`; bit 4 branch body (`0x4048606C`) not executed.
Stock gate refuses stock 2.0.0.6 and accepts candidate 2.0.0.7; V3 gate accepts both.

**ModelErr paths and mutants (all observed):**

| Mutant / control | Change | Observed |
|---|---|---|
| HW string → ModelErr | APP `0x9AE` `'0'->'1'` | `rc=1`, status `(8,6)`, 4th=0; `0x404861D0` executed, `0x404861F8` not; log format `0x40BABF35` |
| Parser failure → ModelErr | bad `SUNP` magic; parser `r0=0`, 4th seeded 1 | `rc=1`, status `(8,6)`; `0x404861C8` and `0x404861D0` executed, `0x404861F8` not |
| Branch invert | `0x404861CC` `1A000009` (`bne`) → `0A000009` (`beq`) | `rc=1`, status `(8,6)`; ModelErr block executed, decision tree not |
| Threshold `#5` | `0x40486228` `E3530006` → `E3530005` | on (2,0,6): **`rc=0` status `(0,0)`**; on synthetic (2,0,5): `rc=1` `(8,5)` |
| Threshold `#6` | stock threshold | on (2,0,6): `rc=1` `(8,5)` |
| Threshold `#7` | `0x40486228` → `E3530007` | on candidate (2,0,7): `rc=1` `(8,5)` |
| Wrong-address patch | V3 word `E3530000` written at `0x40486224` (rev load) instead of `0x40486228` | stock (2,0,6): `rc=1` `(8,5)` (V3 has no effect) |
| Rev-load address mutant | `0x40486224` `ldrb [r4,#9]` → `[r4,#8]` (minor) with V3 code | candidate (2,0,7): `rc=1` `(8,5)` (reads 0, `0 <= 0` → Older) |
| Early bit-0 error control | seed `[0x40F12BD8]=1` | `rc=1`, status `(8,8)`; bit-1 check and parser not executed; log `0x40BABD5E` |

**Discrepancy recorded (honest):** the proposed expectation that a threshold `#5` mutant
would return `1` on stock `(2,0,6)` is inconsistent with the decoded `bls` (`<=`) at
`0x4048622C`. Observed: `cmp r3,#5` on `(2,0,6)` returns `0` (accepted), while `(2,0,5)`
returns `1`. The load-bearing threshold checks are therefore `#5` on `(2,0,5)` → 1,
`#6` on `(2,0,6)` → 1, and `#7` on `(2,0,7)` → 1.

---

## Part 2 — op-3 chain re-verification (fresh)

### 2.1 Static pins and literal census

| Site | Pins | Key result |
|---|---|---|
| Setter `0x405EF86C` | 10 words | pools `0x405EFBAC=0x40021C7C` (getter), `0x405EFBB0=0x413E4684` (slot); `blx r3` with `r0=1`; `str r0,[r4]` at `0x405EF890` |
| Registrar `0x400BD608` | 17 words | pool `0x400BD6C8=0x400BD434`; `str r2,[sp,#0x64]` (template base `sp+4` → `+0x60`); `bl 0x4004AF08` at `0x400BD69C` with `r0=sp+4`, `r1=0x64` |
| Updater call site / helper | 46 words | `0x405EF584 ldr r4,[pc,#0x84]` → `0x405EF610=0x413E4684`; `0x405EF588 ldr r2,[sp,#0x14]`; `0x405EF590 str r2,[sp]`; `0x405EF594 ldr ip,[r3,#0x60]`; `0x405EF598 ldr r2,[sp,#0x18]`; `0x405EF59C mov r3,sl`; `0x405EF5A0 mov r0,#3`; `0x405EF5A4 ldr r1,[sp,#0x20]`; `0x405EF5A8 blx ip`. Checksum helper `0x40057D40` at `0x405EF360` and `0x405EF37C`; `add sl,sl,r0` at `0x405EF368`; `[sp+0x14]` update at `0x405EF38C..394`. FW1 `0x405F03D4 mov r0,#0` / `0x405F03E4 bl 0x405EF18C`; FW2 `0x405F0424 mov r0,r5` (`r5==1`) / `0x405F0434 bl 0x405EF18C`; FW1 arm calls `0x405EF0D8` at `0x405EF1B8`; `0x405EF1BC str r0,[sp,#0x20]`. Direct BL callers of `0x405EF18C`: `[0x405F03E4, 0x405F0434]`. |
| Dispatcher `0x400BD434` | 22 words | table base `0x400BD454`; entry 3 at `0x400BD460 = 0x400BD4F0`; stub `0x400BD4F0 ldr r3,[sp,#0xc]; ldm r3,{r0,r1,r2,r3}; bl 0x400C808C`; op-0xA stub `0x400BD560` → `bl 0x400C72A4` |
| Handler `0x400C808C` | 48 words | prologue `r6=r0` (size), `sb=r1` (index), `sl=r2` (ck1), `r8=r3` (ck2); dev getter `0x400CBF18(1)` then `(-1)`; malloc `0x4000`; header read `0x400C72A4(buf,-1)`; copies dev `+0x38/+0x16C/+0x3C/+0x170`; index test `0x400C8124 cmp sb,#0`, `0x400C8144 bne 0x400C81C8`; index-0 stores `0x400C8148/4C/50`; index-1 stores `0x400C81C8/CC/D0`; commit calls at `0x400C8168` and `0x400C8190`, flags getter at `0x400C8154` and `0x400C8180`; return 0 at `0x400C8210` when `[0x40E66B34] != 1` |
| Header read `0x400C72A4` | 29 words | calls dev getter `0x400CBF18`, flags, `malloc(0x4000)`, device `+0x2c` read with `r2=0x20` units, `memcpy(...,0x4000)`, free |
| Commit `0x400C7394` | 40 words | signature `ldrh [r4,#8]` vs `movw r3,#0xbeef` at `0x400C73B0..B8`; dev `0x400CBF18(1)` at `0x400C73D0`, `[dev+2]` check at `0x400C73D4`; methods `[dev+0x30]→[sp+0x10]`, `[dev+0x28]→[sp+0xc]`, `[dev+0x34]→[sp+0x14]` at `0x400C73F0..7404`; `0x40057D40` at `0x400C76D0`, header `+0x40/+0x4a` writes at `0x400C7704/7708`; erase `0x400C787C` via `[sp+0x14]`; final write `0x400C78B4` via `[sp+0x10]` with `r0=dev`, `r1=[sp+0x1c]<<[dev+0x8c]`, `r2=0x20`, `r3=buffer`, stack arg `phase+0x7d00` |
| Boot reader `0x4002A174` | 35 words | flags getter `0x40057DCC` at `0x4002A184`; `tst r0,#2` at `0x4002A18C`; `movne r1,#0x24` / `moveq r1,#0x22` at `0x4002A190/194`; header base `0x40000C80` (`0x4002A1F0`); accumulator base `0x40000C00` (`0x4002A1F4`), `ldrh [r3,#0x40]` at `0x4002A1AC`; sentinel `0x88888888` (`0x4002A1F8`); error format `0x40ADF984` |
| Flags getter `0x40057DCC` | 4 words | `ldr r3,[pc,#4]` → `0x10004000`; `ldrh r0,[r3,#0x54]`; `bx lr` |
| UPD mirror (control) | 5 words | dispatcher `0x4001BB80`, stub `0x4001BC50 bl 0x4002DCE8`; handler `0x4002DCE8`; `strh sb,[r4,#0x42]` @ `0x4002DDAC`; `strh sl,[r4,#0x44]` @ `0x4002DDB0` |

Literal census (aligned 4-byte words): APP has **9** aligned literal copies of `0x413E4684`
(all in `0x405EE000..0x405F1000`); UPD has **0**. APP has exactly **1** aligned literal copy
of `0x400BD434`, at `0x400BD6C8`.

### 2.2 Setter, registrar, size helper emulations

| Emulation | Observed |
|---|---|
| Setter `0x405EF86C` (stub `0x40021C7C(1) -> 0xDEADBEEF`) | getter calls `[1]`; `[0x413E4684] = 0xDEADBEEF`; stopped at `0x405EF894` |
| Setter mutant `0x405EFBB0` `0x413E4684 -> 0x413E4688` | `[0x413E4684]=0`, `[0x413E4688]=0xDEADBEEF` (fails the original store check) |
| Registrar `0x400BD608` (stop at `0x400BD69C`) | SP after `sub 0x68` = `0x5007FE90`; `r0=sp+4=0x5007FE94`, `r1=0x64`; template `+0x60=0x400BD434`, `+0=1` |
| Registrar mutant `0x400BD6C8` `0x400BD434 -> 0x400BD420` | template `+0x60=0x400BD420` (fails) |
| Size helper `0x405EF0D8` (handle `+0x1c=0x08FE3D20`, `+0x24=0x09E1C120`) | returns `0xE38400` |
| Size helper mutant `0x405EF0E4` `ldr [r0,#0x24] -> [r0,#0x28]` (seed `+0x28=0x09E1C200`) | returns `0xE384E0` (fails) |

### 2.3 Updater → dispatcher → stub → handler emulation

Start `0x405EF584` with `sp=0x5007F000`, `[sp+0x14]=ck2=0x3F9D`, `[sp+0x18]=index=0`,
`[sp+0x20]=size=0xE38400`, `sl=ck1=0x3823`, `[0x413E4684]=0x63000000`,
`[0x63000060]=0x400BD434`.

- **Ordered watched PC sequence:** `0x405EF584 -> 0x405EF588 -> 0x405EF598 -> 0x405EF5A8
  -> 0x400BD434 -> 0x400BD440 -> 0x400BD44C -> 0x400BD4F0 -> 0x400BD4F4 -> 0x400BD4F8
  -> 0x400C808C` (stage-1 stop), then stage 2 runs `0x400C808C -> 0x400C80A4`.
- **Handler entry registers `r0..r3`:** `(0xE38400, 0, 0x3823, 0x3F9D)` = `(size, index,
  ck1, ck2)`.
- **Prologue unpack:** `r6=0xE38400`, `sb=0`, `sl=0x3823`, `r8=0x3F9D`.
- **Non-zero mapping control** (`ck1=0x1111`, `ck2=0x2222`, `size=0x4000`, `index=1`):
  entry `(0x4000, 1, 0x1111, 0x2222)`, unpack `(0x4000, 1, 0x1111, 0x2222)`.
- **Base mutant** `0x400BD440 add r2,sp,#0x1c` (`E28D201C`) → `add r2,sp,#0x18`
  (`E28D2018`): entry `(3, 0xE38400, 0, 0x3823)`, unpack `(r6=3, sb=0xE38400, sl=0, r8=0x3823)`
  (fails the mapping check; shows the `sp+0x1c` base is load-bearing).
- **Table-entry mutant** `0x400BD460` `0x400BD4F0 -> 0x400BD4D0`: reaches `0x400C7930`
  (op-2 handler); `0x400C808C` not visited.

### 2.4 Handler `0x400C808C` index-0 / index-1 emulation (commit stubbed)

Setup: `0x400CBF18(1) -> dev1 0x63000000` (`[dev1+0x88]=1`), `0x400CBF18(-1) -> dev2
0x63008000` (fields `+0x38/+0x16C/+0x3C/+0x170 = 0xBBBB0038/0xBBBB016C/0xBBBB003C/0xBBBB0170`);
`0x40020D28(0x4000) -> 0x61000000`; `0x400C72A4` stub fills buffer `0xAA` and sets
`[buf+8]=0xbeef`; `0x400C7394` commit stub records `(r0,r1)` and returns 0; `0x40020ECC`
free stub; `[0x40E66B34]=0`; real `0x40057DCC` runs reading `[0x10004054]=0x0100`.

| Case | Buffer stores | Other observations |
|---|---|---|
| index 0, `ck1=0x3823`, `ck2=0x3F9D`, `size=0xE38400` | `+0x1c=0xE38400`, `+0x42=0x3823`, `+0x44=0x3F9D`; index-1 slots untouched (`+0x20=0xAAAAAAAA`, `+0x46/+0x48=0xAAAA`) | dev fields copied from `0x400CBF18(-1)` object; calls: readhdr `(buf,-1)`, malloc `(0x4000,buf)`, commit `[(buf,1),(buf,0)]`, dev `[1,-1]`, real flags getter twice; index-0 arm executed, index-1 arm not; returns 0 |
| index 1, same values | `+0x20=0xE38400`, `+0x46=0x3823`, `+0x48=0x3F9D`; index-0 slots untouched (`+0x1c=0xAAAAAAAA`, `+0x42/+0x44=0xAAAA`) | index-1 arm executed, index-0 arm not; returns 0 |
| Mutant `0x400C814C` `strh sl,[r4,#0x42]` → `[r4,#0x46]` (`E1C4A4B6`) | `+0x42=0xAAAA`, `+0x46=0x3823` | fails the index-0 store check |
| Mutant `0x400C8124` `cmp sb,#0` → `cmp sb,#1` (`E3590001`) with index 0 | index-0 slots untouched; index-1 slots written (`+0x20=0xE38400`, `+0x46=0x3823`, `+0x48=0x3F9D`) | fails the index-0 arm selection |

### 2.5 Boot reader `0x4002A174` flags-bit-1 selection (real `0x40057DCC`)

`r0=-1` (final path); header copy at `0x40000C80`; accumulator `[0x40000C40]`;
`[0x10004054]` seeded per row and read by the real `0x40057DCC`.

| Case | `[0x10004054]` | acc | `+0x44` | `+0x48` | `r0` |
|---|---:|---:|---:|---:|---:|
| flags 0, matching `+0x44` | 0 | `0x3F9D` | `0x3F9D` | `0x3FA3` | 0 |
| flags 0, `+0x44` mismatch | 0 | `0x3F9D` | `0x3FA3` | `0x3F9D` | 1 |
| flags 2, `+0x44` matches, `+0x48` differs | 2 | `0x3F9D` | `0x3F9D` | `0x3FA3` | 1 |
| flags 2, `+0x48` matches | 2 | `0x3F9D` | `0x3FA3` | `0x3F9D` | 0 |
| stock acc `0x3FA3`, `+0x44` matches | 0 | `0x3FA3` | `0x3FA3` | `0x3FA3` | 0 |
| stock acc `0x3FA3`, `+0x44` mismatch | 0 | `0x3FA3` | `0x3F9D` | `0x3FA3` | 1 |
| **base mutant** `0x4002A1F0` `0x40000C80 -> 0x40000C7E` | 0 | `0x3F9D` | `0x3F9D` | `0x3FA3` | 1 (fails) |
| **mask mutant** `0x4002A18C` `tst r0,#2` (`E3100002`) → `#1` (`E3100001`) | 2 | `0x3F9D` | `0x3F9D` | `0x3FA3` | 0 (fails the expected 1) |
| **live flags value** `0x0100` | `0x0100` | `0x3F9D` | `0x3F9D` | `0x3FA3` | 0 (selects `+0x44`) |
| synthetic bit-1-set `0x0102` | `0x0102` | `0x3F9D` | `0x3F9D` | `0x3FA3` | 1 (selects `+0x48=0x3FA3`) |

Live capture pin: `research/captures/t300-strap-block-2026-12-03.txt` contains
`round 1a src 0x10004054: 00000100` → `[0x10004054]=0x0100`, bit 1 clear → boot reader takes
`moveq r1,#0x22` → byte offset `0x44` (FW1), matching the index-0 handler store.

### 2.6 Fresh checksum arithmetic and HDR1 storage type

- Fresh 16-bit byte sums (independent loops) at split `0x40000`:
  candidate `0x3823` (`[0,0x40000)`) / `0x3F9D` (`[0x40000,0xE38400)`);
  stock `0x3828` / `0x3FA3`. These are the values seeded through the op-3 chain.
- Container HDR1 at offset `0xA2C00`: magic `SUNP BURN HDR 1\0`, `HDR1+0x20 = 5` in both
  stock and signed candidate (storage type 5 = Nand per T-302 §7).

---

## Closure statement for T-483 Conditions 2 and 5

- **T-483 Condition 5 (residual static/flow limits):** the specific **flags-path / parser
  gaps are closed statically and emulatively** by this addendum. The gate now has full
  entry-to-return Unicorn coverage (`0x40485F08`, including early env flags, `flags & 0x20`
  ModelErr, parser inline, decision tree) for flags `0x2b`/`0x2f`; the parser `0x405AE6E4`
  was executed; the flags-path early-Older/ModelErr block was exercised; the two ModelErr
  arms and the V3 threshold were mutated. **Not closed by this addendum:** the menu flow
  and the other two gate call sites, the pre-install verify path end-to-end, and the
  ThreadX↔Linux IPC bridge (still as stated in T-483 Condition 5).
- **T-483 Condition 2 (stock updater writes `+0x42=0x3823`, `+0x44=0x3F9D`):** the
  previously missing **op-3 handler/field mapping is closed statically and emulatively**:
  setter → registrar `+0x60` → updater call site → dispatcher → op-3 stub → handler
  prologue/unpack → index-0 stores `+0x42`/`+0x44` (and index-1 `+0x46`/`+0x48`) → two
  commit calls; commit tail pinned statically; fresh sums at split `0x40000` reproduce
  `0x3823/0x3F9D`. **Still unexecuted on silicon:** the live `*(0x413E4684)` descriptor
  and its `+0x60` value, the reserved-header read `0x400C72A4` and commit body (stubbed
  here; commit write/erase methods `[dev+0x30]`/`[dev+0x34]` not run), the actual NAND
  write fidelity, and the updater's dynamic split `[sp+0x1C]` over the real file bytes.
- **Bottom line:** this addendum removes the flags/parser and op-3-decoding gaps that
  T-483 Condition 2 and Condition 5 flagged; it does not convert any unexecuted hardware
  link into a live-proven one. The T-483 "NEITHER" failure class and the owner/lead
  deployment gates remain unchanged.

## Discrepancies and limitations

1. **Threshold `#5` prompt expectation:** recorded above; `bls` (`<=`) semantics make
   `cmp r3,#5` accept `(2,0,6)`. No evidence pin was weakened; the load-bearing threshold
   checks (`#5` on `(2,0,5)`, `#6` on `(2,0,6)`, `#7` on `(2,0,7)`) all refuse as expected.
2. **HW string copy/compare length:** parser copies 14 bytes (`0x9A2..0x9AF`) but compares
   13 (`strlen("HW_KC36D10_B0")`). The mutant at `0x9AE` is the last compared character;
   the trailing NUL at `0x9AF` is copied but not compared.
3. **String-name nuance:** `0x40BA8822` is the function name `SetupMenuVersionUpCheck`;
   the source-file path is at `0x40BABEDA`.
4. **Commit write geometry:** `r2=0x20` is the write unit count; `32 × 0x200 = 0x4000`
   matches the handler's `malloc(0x4000)` / header-read buffer, but the sector-size
   interpretation is inferred from that buffer size and the `r2=0x20` call sites, not from
   a separate device-geometry read in this addendum.
5. **Stubbed execution boundaries:** in handler emulation `0x400C72A4` and `0x400C7394`
   are stubbed; in updater-chain emulation the updater is entered at `0x405EF584` with
   seeded stack/sl values rather than from `0x405EF18C`. These boundaries are intentional
   for the claims under test and are listed so the PASS is not read as an end-to-end
   updater/flash execution.
6. **Rootfs negative census** from T-485 §7 was not repeated here.
