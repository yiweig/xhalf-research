# T-485 (XHF-737) — FW1 updater op-3 handler decoded: `+0x42=checksum1`, `+0x44=checksum2`

**Task:** T-485 (Linear `XHF-737`; read-only via MCP, no Linear writes made).
**Role:** `disassembly-analyst`. **Date:** 2026-12-31. **Mode:** offline, Tier 0 read-only. HOLD stands; nothing executed, flashed, or copied out of `firmware/`.

**Verdict: PASS** — the op-3 handler targeted by the APP FW1 updater's
`blx ip` at `0x405EF5A8` is **inside the APP slice itself**: NAND op dispatcher
`0x400BD434` → op-3 stub `0x400BD4F0` → handler **`0x400C808C`**, which stores
`checksum1` to reserved-header `+0x42` and `checksum2` to `+0x44` (index 0/FW1)
from the call-site arguments, in a read-modify-write of a 0x4000-byte header
buffer that it then commits through the device write call. Every link below is
pinned to raw instruction words / literal pools in the hash-verified APP (and,
for the control, UPD) slice by `scripts/disassembly/t485_op3_check.py`
(48 PASS, 0 FAIL, exit 0).

## What was NOT done / remaining gaps (read first)

- **No execution.** The handler, dispatcher, setter, and commit function were
  decoded statically from bytes; none was run (emulated or on device). "PASS"
  here is the prompt's static definition: op-3 writes `+0x42=checksum1` /
  `+0x44=checksum2` from the call-site args, proven from bytes.
- **Runtime slot value not observed on device.** `*(0x413E4684)` is a fixed
  runtime slot; the APP setter (§3) stores `device_getter(1)` into it. Which
  media descriptor getter(1) returns is strap-dependent in general
  (T-079: `[0x10000058] & 0xE0` selects SD/NAND/eMMC/SPI). For this unit the
  relevant descriptor is the NAND one: the 2.00 container's HDR1 storage type
  is 5 (`Nand`, T-302 §7), and the NAND registrar (§4) is the code that sets
  descriptor `+0x60 = 0x400BD434`. Non-NAND-strap units would use their own
  media dispatcher; their op-3 bodies were **not** decoded in this task
  (alternative interpretation, §8).
- **Low-level NAND programming not traced.** The commit function calls device
  methods taken from device-object fields (`[dev+0x28/+0x30/+0x34]` → stack
  locals). The final write call's arguments are pinned (§6), but the inside of
  `[dev+0x30]` (flash command sequence) was not followed.
- **Checksum split remains dynamic.** `[sp,#0x1C]` in the updater is set at
  runtime (device-geometry op-4 path, `0x405EF238..0x405EF268`); the numeric
  split `0x40000` rests on T-483's four ground-truth values, not a static
  immediate. This task proves the *transport and field mapping*, which is
  split-independent.
- **REA (MCP) not used.** The `reverse-engineer-anything` skill was loaded;
  the question was answered more directly with exact word pins + Capstone
  5.0.7 cross-decode of the two decisive sites (checks 7b). No REA results are
  cited.

## Inputs (hash-pinned)

| File | Size | SHA-256 |
|---|---:|---|
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (`VA = 0x40000000 + off`) | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (control) | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| `firmware/extracted/2.00/linux-rootfs.unpacked/` (negative census) | 295 ELF files, 59,480,592 B total (incl. all 11 `.ko`) | per-file in script run; census counts pinned |

Prior leads used (verified from bytes, not trusted): T-302/T-302-b (UPD NAND
op-3 at `0x4002DCE8`, `strh sb,[r4,#0x42]` / `strh sl,[r4,#0x44]`), T-079
(descriptor `+0x60` dispatchers), T-214/T-222 (other `0x413E…` globals),
T-476/T-483 (updater call-site args; T-483 Condition 2).

## 1. Correction to the task prompt's arg guess

At the call site, `r2` does **not** stay `checksum2`. Word-exact sequence
(script check 1, Capstone-decode 7b):

```
0x405EF584 ldr r4,[pc,#0x84]   ; -> pool 0x405EF610 = 0x413E4684 (slot ADDRESS in r4)
0x405EF588 ldr r2,[sp,#0x14]   ; r2 = checksum2
0x405EF58C ldr r3,[r4]         ; r3 = *(0x413E4684) = descriptor pointer
0x405EF590 str r2,[sp]         ; outgoing 5th AAPCS arg [sp] = checksum2
0x405EF594 ldr ip,[r3,#0x60]   ; ip = descriptor method slot +0x60
0x405EF598 ldr r2,[sp,#0x18]   ; r2 OVERWRITTEN = [sp,#0x18] = image index
0x405EF59C mov r3,sl           ; r3 = checksum1
0x405EF5A0 mov r0,#3           ; op = 3
0x405EF5A4 ldr r1,[sp,#0x20]   ; r1 = [sp,#0x20] = image byte length (§2)
0x405EF5A8 blx ip
```

So the updater passes `(r0=3, r1=size, r2=index, r3=checksum1, stack=checksum2)`.
T-476's arg list (`r2=[sp+0x18]`, stacked `[sp]=[sp+0x14]`) was correct.

## 2. Where `[sp,#0x18]` (index) and `[sp,#0x20]` (size) come from

Updater entry `0x405EF18C` (push `{r4-r8,sb,sl,fp,lr}`; `sub sp,#0x3C`):

- `0x405EF1A4 str r0,[sp,#0x18]` — incoming `r0` is the image index.
- `0x405EF1BC str r0,[sp,#0x20]` — after `bl 0x405EF0D8(handle)` on the FW1 arm;
  helper `0x405EF0D8` returns `[handle+0x24] − [handle+0x1C]` (FW1 end−start;
  `0xE38400` for 2.00 FW1). The FW2 arm computes `[handle+0x10] − [handle+0x2C]`.
- Exactly two direct `BL` callers of `0x405EF18C` exist in the APP slice;
  the FW1 caller at `0x405F03D4` sets `mov r0,#0` before `bl 0x405EF18C`
  (script check 2, census over all aligned BL words).

`[sp,#0x20]` is therefore **not** a header-buffer pointer or partition handle:
it is the image size in bytes, and it lands in header `+0x1C` (FW1 size).

Checksum provenance (check 3, as in T-483): `sl` accumulates the
`0x40057D40` byte-sum over bytes before the split (`add sl,sl,r0` @
`0x405EF368`); `[sp,#0x14]` accumulates the rest (`0x405EF38C..0x405EF394`).
Stock recomputed here at split `0x40000`: `0x3828 / 0x3FA3`.

## 3. Who writes `*(0x413E4684)` — the slot setter chain (DIRECT)

Setter `0x405EF86C` (a second same-shape setter exists at `0x405EFBE4`;
exploration observation, not script-pinned):

```
0x405EF870 ldr r3,[pc,#0x334]  ; -> pool 0x405EFBAC = 0x40021C7C (device getter)
0x405EF878 mov r5,r0
0x405EF87C mov r0,#1
0x405EF884 blx r3               ; r0 = getter(1) = key-1 device descriptor
0x405EF888 ldr r4,[pc,#0x320]   ; -> pool 0x405EFBB0 = 0x413E4684 (slot address)
0x405EF88C cmp r0,#0
0x405EF890 str r0,[r4]          ; *(0x413E4684) = descriptor   (unconditional)
```

`r4` at the updater call site holds that same slot address
(`ldr r4,[pc,#0x84]` → pool `0x405EF610 = 0x413E4684`), and `ldr r3,[r4]`
dereferences it — reconciling T-483's `[*(0x413E4684)+0x60]` notation exactly.
The APP slice contains 9 aligned literal copies of `0x413E4684` (all pool
entries in the `0x405EE…–0x405F0…` updater/engine region); UPD contains 0
(check 10).

## 4. Who sets descriptor `+0x60` — the NAND registrar (DIRECT)

Registrar `0x400BD608` builds a 0x64-byte stack descriptor template at
`sp+4` and registers it (`bl 0x4004AF08` @ `0x400BD69C`, `r1=#0x64`):

```
0x400BD640 ldr r2,[pc,#0x80]   ; -> pool 0x400BD6C8 = 0x400BD434 (NAND dispatcher)
0x400BD664 str r2,[sp,#0x64]   ; descriptor+0x60 = 0x400BD434
```

(descriptor base = `sp+4`, so `[sp,#0x64]` is template offset `0x60`.)
This is the APP analog of the UPD registrars in T-079; `0x400BD434` is the
only literal copy of that pointer in the APP slice.

## 5. Dispatcher → stub → handler arg mapping (DIRECT)

Dispatcher `0x400BD434` is the varargs shape of T-079/T-302:

```
0x400BD434 push {r0,r1,r2,r3}
0x400BD438 push {r0,r1,r2,r3,r4,lr}
0x400BD43C ldr r3,[sp,#0x18]        ; saved r0 = op
0x400BD440 add r2,sp,#0x1c          ; &saved r1
0x400BD444 str r2,[sp,#0xc]
0x400BD448 cmp r3,#0x14
0x400BD44C ldrls pc,[pc,r3,lsl#2]   ; table base 0x400BD454; entry3 @0x400BD460 = 0x400BD4F0
...
0x400BD4F0 ldr r3,[sp,#0xc]         ; op-3 stub
0x400BD4F4 ldm r3,{r0,r1,r2,r3}      ; load saved r1,r2,r3 + stack arg5
0x400BD4F8 bl 0x400C808C            ; handler
```

The `ldm` shifts every argument down one register. Handler entry registers
are therefore: `r0 = caller r1` (size), `r1 = caller r2` (index),
`r2 = caller r3` (checksum1), `r3 = caller stack arg` (checksum2).

## 6. Handler `0x400C808C` — the field writes and the commit (DIRECT)

Prologue unpack (`0x400C808C..0x400C80A0`):

```
push {r4,r5,r6,r7,r8,sb,sl,lr}
mov r6,r0    ; size
mov sb,r1    ; index
mov sl,r2    ; checksum1
mov r8,r3    ; checksum2
```

Then read-modify-write preparation: allocate `0x4000` via `0x40020D28` →
buffer `r4` (`0x400C80B8/B C`); read the existing reserved header into it via
`bl 0x400C72A4(r0=r4, r1=-1)` @ `0x400C80F8` (the same callee the dispatcher's
op-0xA stub calls — reserved-header read, T-079 APP analog); copy device
fields `+0x38/+0x16C/+0x3C/+0x170` from the device object into the buffer
(`0x400C8120..0x400C8140`, existing fields preserved). Index test:
`cmp sb,#0` @ `0x400C8124`; `bne 0x400C81C8` @ `0x400C8144`.

**Index 0 (FW1) arm — the install path:**

```
0x400C8148 str  r6, [r4,#0x1c]     ; size       -> header +0x1C
0x400C814C strh sl, [r4,#0x42]     ; checksum1  -> header +0x42
0x400C8150 strh r8, [r4,#0x44]     ; checksum2  -> header +0x44
```

**Index 1 (FW2) arm:** `str r6,[r4,#0x20]; strh sl,[r4,#0x46]; strh r8,[r4,#0x48]`
@ `0x400C81C8..0x400C81D0`, then joins the same commit. (This is why the boot
reader's flags-bit-1 path consumes `+0x48`: that is the FW2 slot's checksum2.)

Both arms call commit `0x400C7394` (`bl` @ `0x400C8168`, twice with the
flags-derived phase bit, as in the UPD analog). Commit pins (check 8):
`ldrh r2,[r4,#8]; movw r3,#0xbeef; cmp` — reserved-header signature check;
device method pointers `[dev+0x30]/[dev+0x28]/[dev+0x34]` saved to stack
locals (`0x400C73F0..0x400C7404`); final write
`blx ip` @ `0x400C78B4` with `r0=dev, r1=block<<shift, r2=#0x20 (32 sectors =
0x4000 B), r3=buffer` — i.e. the patched 0x4000-byte header buffer (with
`+0x42/+0x44` updated in place, all other fields as read) is written back to
the reserved block. No hardcoded checksum constant appears anywhere in the
handler; the stored halfwords are exactly the incoming `sl`/`r8` values
(`strh` truncates to 16 bits, matching the `uxth` sums).

Corroboration (exploration, not script-pinned): a second APP op-3 site at
`0x405EFAD0..0x405EFAE8` (header-repair caller) passes size conditionally from
`[r4,#0x1C/#0x20]`, index in `r2`, checksum1-position in `r3`, and the old
`+0x44` halfword as the stack arg — the same arg order.

## 7. UPD mirror (control) and rootfs negative census

- **UPD slice:** the same semantics with different registers — dispatcher
  `0x4001BB80`, stub `bl 0x4001BC50 → 0x4002DCE8`, handler stores
  `strh sb,[r4,#0x42]` (`0x4002DDAC`) / `strh sl,[r4,#0x44]` (`0x4002DDB0`)
  (T-302). The APP handler is its recompiled analog at `0x400C808C`
  (`sl`/`r8` instead of `sb`/`sl`); APP and UPD code differ at equal VAs
  beyond the early boot region, which is why the handler had to be found in
  the APP slice, not assumed from UPD addresses.
- **Linux rootfs (bounded negative):** all 295 ELF files under
  `linux-rootfs.unpacked/` (59,480,592 B, including the 11 `.ko` modules:
  cfg80211, compat, dhd, bcmdhd, ip_gre, xfrm_user, mac80211, lib80211*,
  etc.) were scanned read-only for (a) aligned literal `0x413E4684` — **0
  hits**; (b) aligned A32 `strh …, #0x42` followed within 3 words by
  `strh …, #0x44` with the same base register — 6 incidental pairs in
  `etc/bcm/wl`, `usr/sbin/wl`, `usr/sbin/AbilityWiFi` (×2),
  `usr/lib/libabbsa.so` (×2), none referencing the slot. The handler is not
  in Linux userspace/kernel modules; `0x413E4684` is a ThreadX-side runtime
  slot address hardcoded in APP pools, not a Linux VA.
  Blind spots: aligned A32 words only (Thumb-2 `strh` imm12 encodings,
  unaligned embedded words, and computed addresses would evade (b);
  matched-value construction via `movw/movt` pairs would evade (a) — two
  such `movw #0x4684` sites exist in the APP but neither builds
  `0x413E4684`; a rootfs-wide movw/movt census was not run).

## 8. Effect on T-483 Condition 2 (V1+V3: `+0x42=0x3823`, `+0x44=0x3F9D`)

**Strengthens it materially; the numeric labels are unchanged.**

- The mechanism T-483 flagged as unmodeled ("the updater must write these;
  op-3 handler not decoded") is now decoded end-to-end inside the APP slice:
  setter → registrar → dispatcher `ldm` shift → handler stores →
  read-modify-write commit of the 0x4000-byte reserved-header buffer.
  Field assignment is unambiguous: **index-0 `+0x42 = checksum1`** (caller
  `r3 = sl`, bytes `[0,split)`), **`+0x44 = checksum2`** (caller stack arg,
  bytes `[split,APP_end)`), **`+0x1C = image size`**. No constant is
  substituted for either checksum in the handler.
- This explains the Sitting-2 live read (`[0x3F000044] = 0x8B36`): the
  handler stores the computed checksum2 there, and the boot final hook
  (`0x4002A174`, T-483) compares against `+0x44` (or `+0x48` on the FW2
  flags path). The still-missing APP consumer of `+0x42` is consistent:
  `+0x42` is the FW1 checksum1 field (read back via op-4 selectors in the
  UPD analog, T-302); the boot-integrity path only needs `+0x44`.
- For the V1+V3 candidate, T-483's arithmetic stands (candidate sums
  `0x3823/0x3F9D` at split `0x40000`); with the handler mapping proven, those
  are exactly the values the stock updater will place at `+0x42/+0x44` on a
  NAND-strap unit. Residual risk is now only the unexecuted-runtime class
  (slot value on device, dev-method programming, NAND write fidelity) —
  the same class T-483's "What was NOT emulated" already carries.
- Alternative considered: slot pointing at a non-NAND media descriptor.
  Rejected for this unit (HDR1 storage type 5 = Nand; NAND registrar is in
  the APP image); not excluded for other straps/media, whose APP op-3
  bodies were out of scope.

## 9. Reproduction

```sh
.venv/bin/python3 -B scripts/disassembly/t485_op3_check.py
# exit 0; final lines:
# SUMMARY: 48 PASS, 0 FAIL
# VERDICT: PASS - op-3 handler 0x400C808C (via dispatcher 0x400BD434, ...)
```

Script: `scripts/disassembly/t485_op3_check.py` (314 lines,
SHA-256 `4e6b76a6e8cdc43449a3ef25fc81aea0d61f7d7a202bfe8b4bc3edb79617b962`),
hash-pinned, read-only, `sys.dont_write_bytecode = True`. Three initial
script-side pin errors (non-consecutive helper words, setter word offset,
rootfs pair census truncated in exploration at 200 lines) were caught by the
script's own FAIL output, corrected to the actual bytes, and re-run green
(48/0, deterministic across repeats); no evidence pin was weakened.
