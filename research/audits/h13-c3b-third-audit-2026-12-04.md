# T-310 — third independent audit of the blank-strap default-name routing (H13 / F107 / T-304 C3b)

**Status:** complete. **Date:** 2026-12-04.
**Label:** NON-BLIND to the claim, independent in implementation. This is a third
re-derivation, not a blind first pass.

**Independence statement.** I read the claim records needed to locate the
question: H13 (XHF-27), Failure F107 (XHF-521), Finding F105 (XHF-514),
Finding F104 (XHF-507), the sealed T-304 report, and its reconciliation. I did
**not** read or run `research/audits/t304_*.py`, `tests/t305-n15-brn-compare.py`,
or any other prior audit/validation script. Every loader, decoder, interpreter,
census and control in this task is new code (`t310_*.py`). No REA, no web, no
Linear/Notion writes were used. The firmware was opened read-only; mutations
were made only on in-memory `bytearray` copies.

---

## 1. The claim under test

The claim that H13 originally rested on, from the T-297 validation
(`research/validation/T-297.md`, lines 106–121):

> "When `*[0x100040B9] == 0` the buffer therefore remains `"D:\firmware.brn"` —
> a `.brn` name that routes to the **persistent** card ISP at `0x40001048`,
> never to the volatile branch … the default name can never be volatile
> automatically."

Failure F107 says this is false: with a blank strap name the default
`D:\firmware.brn` goes to the generic boot loader `0x4000F270`, not to the card
ISP `0x4000FC70`. The T-304 blind audit's C3b card is the refutation.

This audit tests three things separately:

1. **C3b routing:** with `*[0x100040B9] == 0`, which routine does the card path
   call — `0x4000FC70` (ISP) or `0x4000F270` (generic loader)?
2. **The inverse:** which strap/extension combinations do reach the ISP, and
   does the code do what F107 says for them?
3. **The stronger sentence:** if the default name goes to `0x4000F270`, is
   there any static path from `0x4000F270` to the ISP in the held UPD slice?

---

## 2. Inputs (hash-verified, read-only)

| Input | Size (B) | SHA-256 | Result |
|---|---|---|---|
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (UPD) | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | match |
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | match |
| container slice `[0x200, 0xA2C00)` | 666,112 | `4bdcdb06…8976` | byte-identical to the UPD slice |

The UPD is therefore the existing extracted `[0x200, 0xA2C00)` component of the
2.00 container, not a different object. No other firmware input was used.

**Live strap input.** `research/captures/t300-strap-block-2026-12-03.txt`
(round 1b, S65) records `0x100040B9..C3` as **all NUL** on this unit. That is a
live measurement, not re-derived here. The static result below is conditional
on it: if the first byte at `0x100040B9` is zero when the card path runs, the
blank-strap arm is taken. The audit does not re-measure the strap.

---

## 3. Method

- **Capstone 5.0.7**, ARM mode, from Python 3. This is the same decoder family
  used elsewhere in the repo, but the decode, operand handling, flags and
  control flow in `t310_model.py` are written from scratch for this task.
- **LLVM objdump** (`/usr/bin/objdump`, Apple LLVM 21.0.0) cross-decodes the
  audited regions through a throw-away ELF32 wrapper. This is a second,
  independent decoder.
- **Execution, not transcription:** `t310_model.py` is a small A32 interpreter
  for exactly the instruction classes in the card-path block. It executes the
  real instructions from the byte slice; external calls are stubs that record
  the hit and return a declared value. The default-name copy is also executed
  through the real `memcpy` call (stubbed as a byte copy) from the real string.
- **Controls:** (a) the index literal is patched in an in-memory copy and the
  blank case must flip to the ISP; (b) a `B 0x4000FC70` is planted in an
  in-memory copy and the reference census must detect it; (c) an absent target
  must return zero hits; (d) the objdump comparator must detect a planted
  conditional-branch mutation.
- **No prior audit script was executed or imported.**

---

## 4. Results

### 4.1 Input identity and load address — PASS

- The UPD slice is the container range `[0x200, 0xA2C00)` byte for byte.
- The reset vector is `0x40000000: EA0000CE b 0x40000340`; the first seven
  vector slots are A32 branches and the FIQ slot is the usual
  `sub lr,lr,#4` stub.
- The reset handler writes VBAR: `0x400003B0 movw r3,#0; 0x400003B4 movt
  r3,#0x4000; 0x400003B8 mcr p15,0,r3,c12,c0,0`. The vector table is installed
  at `0x40000000`.
- Independent string-pointer scoring: **979 of 1,049** NUL-terminated strings
  (length ≥ 6) are the exact target of an aligned literal word at base
  `0x40000000`; the next-best 64 KiB base scores 19. The load address is not
  assumed.

### 4.2 The default name — PASS

```
40000D0C  mov  r2, #0x10
40000D10  add  r0, sp, #0x18
40000D14  ldr  r1, =0x4008F105     ; "D:\firmware.brn"
40000D18  bl   0x400881B4          ; byte copy, 16 bytes
```

The string at `0x4008F105` is `44 3a 5c 66 69 72 6d 77 61 72 65 2e 62 72 6e 00`
= `"D:\firmware.brn"` + NUL (15 chars + terminator; the copy length 0x10 covers
all 16 bytes). The buffer is `sp+0x18`.

### 4.3 The index `i` — the copy loop is NUL-terminated at 8 bytes

```
40000F0C  ldr   r3, =0x100040B9
40000F10  ldr   r0, =0x100040C1
40000F14  ldrb  r1, [r3]
40000F18  ldr   r4, =0xEFFFBF47   ; -0x100040B9
40000F1C  cmp   r1, #0
40000F20  add   r4, r3, r4        ; r4 = r3 - 0x100040B9 = i
40000F24  beq   0x40000F50
40000F28..40000F44  copy one byte; r3++ ; cmp r3,r0 ; bne 0x40000F14
40000F48  mov   r4, #8            ; fall-through after 8 non-NUL bytes
40000F50  cmp   r4, #0
40000F54  beq   0x40000FDC        ; i == 0: skip the extension build
```

The loop re-enters at `0x40000F14`, so each byte is checked for NUL. `i` is the
index of the first NUL in `0x100040B9..C0`, or 8 if all eight bytes are
non-NUL. Hence **i ∈ {0,1,…,8}**; the only special case is 0.

- `i = 0`: nothing is written; the buffer remains `"D:\firmware.brn"`.
- `i = 1..7`: the buffer is `"D:\"` + the `i` strap bytes + `'.'` + the
  extension bytes or `"brn"`; the `'.'` lands at `buf[3+i]`.
- `i = 8`: the buffer is `"D:\"` + 8 strap bytes + `'.'` + the extension
  bytes or `"brn"`; the `'.'` lands at `buf[11]`.

This confirms the reconciliation's statement that shorter non-empty names
(1..7) are coherent. The execution cases below cover the whole range.

### 4.4 The extension test — effective address is `buf[3+i]`

```
40001004  add   r3, sp, #0x28
40001008  add   r4, r3, r4        ; r4 = (sp+0x28) + i
4000100C  ldrb  r3, [r4, #-0xd]   ; (sp+0x18) + 3 + i = buf[3+i]
40001010  cmp   r3, #0x2e         ; '.'
40001014  bne   0x4000107C
40001018  ldrb  r3, [r4, #-0xc]   ; buf[4+i] == 'b'
4000101C  cmp   r3, #0x62
40001020  bne   0x4000107C
40001024  ldrb  r3, [r4, #-0xb]   ; buf[5+i] == 'r'
40001028  cmp   r3, #0x72
4000102C  bne   0x4000107C
40001030  ldrb  r3, [r4, #-0xa]   ; buf[6+i] == 'n'
40001034  cmp   r3, #0x6e
40001038  bne   0x4000107C
4000103C  bl    0x40009CA0
40001048  bl    0x4000FC70       ; card ISP
...
4000107C  mov   r1, #0
40001080  add   r0, sp, #0x18
40001084  bl    0x4000F270       ; generic boot loader
```

With `i = 0`, the four loads read `buf[3..6] = "firm"` (the default name
`"D:\firmware.brn"`), the first compare against `'.'` fails, and control goes
to `0x4000107C` → `0x40001084` → `0x4000F270`. It never reaches the `bl
0x4000FC70` at `0x40001048`.

The T-297 validation's conclusion is exactly here: it says the default name
routes to the ISP. That is true only if the compare base is the fixed
`buffer+11` (the `i = 8` position). The instruction at `0x40001008`
(`add r4,r3,r4`) makes the base `i`-relative, so the fixed-position reading is
what fails. The byte at `0x40001120` is `0xEFFFBF47 = -0x100040B9`; the
counterfactual control below changes it to `-0x100040B9 + 8` and the blank
case flips to the ISP, so the literal is load-bearing.

### 4.5 Executed cases — all PASS

`t310_model.py` executes the real block `[0x40000D0C, 0x40001094)` with the
real default-name copy and the real extension test. Stubs: the copy at
`0x400881B4`, the log at `0x4007AC04`, the open at `0x40041728` (returns 0 on
success; see §6.3), and the two loaders.

| Case | strap `0x100040B9..C0` | ext `0x100040C1..C3` | `i` | final C string | tested bytes | destination |
|---|---|---|---|---|---|---|
| blank default | `00…00` | — | 0 | `D:\firmware.brn` | `firm` | **`0x4000F270`** |
| blank + ext nonzero | `00…00` | `brn` | 0 | `D:\firmware.brn` | `firm` | **`0x4000F270`** |
| full name + `brn` | `firmware` | `brn` | 8 | `D:\firmware.brn` | `.brn` | `0x4000FC70` |
| full name + empty ext | `firmware` | — | 8 | `D:\firmware.brn` | `.brn` | `0x4000FC70` |
| full name + `txt` | `firmware` | `txt` | 8 | `D:\firmware.txt` | `.txt` | `0x4000F270` |
| full name + `BRN` | `firmware` | `BRN` | 8 | `D:\firmware.BRN` | `.BRN` | `0x4000F270` |
| three-byte name | `abc\0…` | `brn` | 3 | `D:\abc.brn` | `.brn` | `0x4000FC70` |
| seven-byte name | `abcdefg\0` | `brn` | 7 | `D:\abcdefg.brn` | `.brn` | `0x4000FC70` |
| one-byte name | `X\0…` | — | 1 | `D:\X.brn` | `.brn` | `0x4000FC70` |
| blank, open fails | `00…00` | — | 0 | `D:\firmware.brn` | none | `0x40001094` reboot |

The last row is the other side of the open call: if the file is not openable,
the code prints `"file not exist"` and goes to the reboot block
`0x40001094`. Neither loader is called. In the blank-strap case **neither open
outcome reaches the ISP**: success goes to `0x4000F270`, failure goes to the
reboot block.

**Counterfactual control.** With `[0x40001120]` changed in memory from
`0xEFFFBF47` to `0xEFFFBF3F` (so `i` would be 8 even for a blank strap), the
same blank case reads `buf[11] = '.'` and reaches `0x4000FC70`. The control
therefore bites: the generic result is caused by `i = 0`, not by a model that
always chooses the generic path.

### 4.6 `r4` survives the calls between its computation and its use — PASS

`r4` is computed at `0x40000F18..F20`/`F48`, then used at `0x40001008` after
two calls: the log at `0x40000FE4` (`0x4007AC04`) and the open at `0x40000FEC`
(`0x40041728`). (The `0x40009CA0` call is only on the ISP arm, after the test.)
The two calls before the use were checked from their own bytes:

| callee | evidence | r4 |
|---|---|---|
| `0x4007AC04` (log) | 11 instructions, `bx lr` at `0x4007AC2C`; no write to r4 | preserved |
| `0x40041728` (open) | `push {r3,r4,r5,lr}`; `ldr r4,[pc,#0x40]`; `pop {r3,r4,r5,pc}` at `0x40041770` | restored |
| `0x400881B4` (copy) | 8 instructions, `bx lr`; no write to r4 | preserved |

The `r4` index is therefore not clobbered before the extension test.

### 4.7 ISP identity — the chain is direct

```
0x40001048  bl 0x4000FC70
0x4000FC70  push {r4,r5,r6,lr}
0x4000FC80  mov r3,#0x5a
0x4000FC88  str r3,[r4],#4       ; tag the buffer
0x4000FC8C  mov r0,r6
0x4000FC94  bl 0x40016C68
0x4000FC98  mov r0,r4
0x4000FC9C  mov r1,r5
0x4000FCA0  bl 0x40088340         ; copy the filename
0x4000FCA8  b 0x400172AC          ; tail-call
```

`0x400172AC` checks the `0x5A` tag (`ldrb r3,[r5,#4]; cmp r3,#0x5a`), then at
`0x4001733C` calls `0x40016F3C`, which at `0x40017238` calls the parser
`0x40016758`. That parser's literal pool at `0x40016BFC`/`0x40016C04` points to
`"SUNP BURN FILE"` (`0x400944FC`) and `"ICAT BURN FILE"` (`0x4009450B`). The
destination is therefore the card ISP / BURN-file engine, not a generic media
driver. This confirms the chain in F105. It is independent of the routing
result.

### 4.8 No static path from `0x4000F270` to the ISP — PASS (scoped)

This is the stronger form of F107. The whole 666,112-byte UPD slice was
scanned per aligned word:

**Constant references to `0x4000FC70`:**

| site | instruction | context |
|---|---|---|
| `0x40001048` | `bl #0x4000fc70` | the card `.brn` arm, after all four `'.'/'b'/'r'/'n'` compares |
| `0x40009E64` | `b #0x4000fc70` | the monitor's `isp` command tail-call |

- **No literal word** anywhere in the slice equals `0x4000FC70`.
- **No `MOVW`/`MOVT`** forms `0xFC70` or `0x72AC`; the only `movt #0x4000` is
  the VBAR write at `0x400003B4`.
- **No PC-relative `add`/`sub`/`adr`** forms either address; the only two
  PC-relative forms are the reset `sub lr,pc,#0x1c` and an unrelated
  `add r2,pc,#8`.
- The `0x400172AC` tail address has exactly one reference: the `b` at
  `0x4000FCA8` inside the ISP entry itself.

**Inside `0x4000F270` [0x4000F270, 0x4000FBE8):** 606 instructions, 85 direct
`BL` sites, 21 direct `B`/tail sites, 16 indirect `blx`/`bx` sites. **No direct
`BL` or `B` targets the ISP or its tail.** The 16 indirect calls are either
media-driver ioctls through `[r8,#0x60]` or values returned by the getter
`0x4001C708`, which reads a three-slot table at `0x400A3A6C`. No held code
stores the ISP constant into that table; the table is written by media/driver
registration paths (not fully traced here). The generic loader's dynamic
handoff is `blx r6` at `0x40012358`, where `r6` is the caller's `r1`
(`mov r6,r1` at `0x400121A8`) — the loaded image's entry argument, not an ISP
constant.

**Controls:** the absent target `0x4000FC74` gives 0 branches, 0 literals, 0
immediates. A `B 0x4000FC70` planted at `0x40007000` in an in-memory copy is
detected at exactly that address. The census is therefore not vacuous.

**Scope.** This is a static negative over the held UPD slice. It does not
exclude (a) a runtime function pointer or RAM table populated from outside the
slice (boot ROM, driver registration, MMIO), (b) the loaded image's own code
after `blx r6`, or (c) the monitor's `isp` command being typed by an operator
over UART. It does establish that the *dispatch* from the default-name card
path reaches `0x4000F270` and that `0x4000F270` has no held-code path to the
ISP. What `0x4000F270` does with a `D:\firmware.brn` file remains UNKNOWN; that
is T-308's question, not this audit's.

### 4.9 Decoder cross-check — PASS

LLVM objdump and Capstone agree on the audited regions:

| region | instructions | compared | mismatches | objdump gaps |
|---|---:|---:|---:|---:|
| card path / extension test `[0x40000D0C,0x40001094)` | 226 | 221 | 0 | 5 |
| generic loader `[0x4000F270,0x4000FBE8)` | 606 | 588 | 0 | 18 |
| ISP entry `[0x4000FC70,0x4000FCAC)` | 15 | 15 | 0 | 0 |
| ISP tail `[0x400172AC,0x400172CC)` | 8 | 7 | 0 | 1 |
| **total** | **855** | **831** | **0** | **24** |

The gaps are all objdump `<unknown>` cases, not disagreements: they fall in the
`MOVW`, `MUL`, `UXTB`, and register-form `BLX` classes (the script prints each).
The planted mutation at `0x40001014` (`bne` → `beq`) is decoded as `beq` by
objdump, so the comparator detects a real change. The cross-check supports the decode of every load/store, compare
and branch that the routing result depends on.

---

## 5. Verdict

**F107 is upheld. The T-297 validation sentence is false. The sealed T-304 C3b
finding is correct.**

- With a blank strap name (`*[0x100040B9] == 0`), `i = 0`, the extension test
  reads `buf[3..6] = "firm"`, and the card path calls **`0x4000F270`**, not
  `0x4000FC70`.
- The ISP is reached automatically only when the strap first byte is non-zero
  **and** the final extension is exactly lowercase `brn` (or empty, in which
  case the code appends `brn`). `BRN` and any other extension go to
  `0x4000F270`.
- The generic loader `0x4000F270` has no static path to `0x4000FC70` in the
  held UPD slice. The only other constant reference is the monitor's `isp`
  command at `0x40009E64`, which is operator-driven.
- The H13 mechanism (the `.brn` card ISP, its container format, its no-crypto
  property and its no-first-stage-source property) is unaffected. The
  automatic entry on this unit is contradicted; recovery reachability remains
  UNKNOWN, pending what `0x4000F270` does with a card file.

This supports the current H13 record: mechanism CONFIRMED, automatic card entry
on this unit CONTRADICTED (F107), reachability UNKNOWN (T-308/T-309).

---

## 6. Corrections and scope notes

### 6.1 The copy loop is NUL-terminated (`i = 0..8`)

The loop re-enters at `0x40000F14` and exits at the first NUL, so
`i ∈ {0,1,…,8}`, not `{0,8}`. This is why the 1..7 rows of the case table are
coherent; only `i = 0` is broken.

### 6.2 The compare base, not the compare constants

The four constants (`'.'`, `'b'`, `'r'`, `'n'`) are correct. The defect is the
base: `0x40001008 add r4,r3,r4` makes the test read `buf[3+i]`. T-297's
validation checked the constants and the branch targets but not the effective
address, which is why the fixed `buffer+11` reading survived. This is the same
diagnosis as T-305 N15, reproduced here from execution.

### 6.3 The open call returns 0 on success

`0x40041728` sets `r5=0` after the `0x4004A9C0` call returns > 0
(`0x4004175C`), and returns 1 when it returns ≤ 0 (`0x40041750`). The card path
branches to the extension test on `r0 == 0` (`0x40000FF0..FF4`), and prints
`"file not exist"` on non-zero. Calling it a "file-exists check" is fine as a
label, but the polarity is 0 = success. This does not change F107; it is
recorded so a future reader does not invert the test.

### 6.4 "FW boot error %x" is printed by the caller

The string at `0x4008F0F3` is loaded at `0x4000108C`, after `0x4000F270`
returns, not inside `0x4000F270`. It is therefore not evidence that the
generic loader itself owns that message. The routing result does not depend on
this attribution.

### 6.5 Drive-letter variant

The `0x400010C8` block (SD2 volume 5) writes `'G'` at `buf[0]` and re-enters
`0x40000F0C`. It changes only the drive letter; the blank-strap case still
reads `buf[3] = 'f'` and goes to `0x4000F270`. No separate case was needed;
the drive letter is not part of the extension test.

---

## 7. What this audit does not establish

- **The live strap value at cold boot.** The static result is conditional on
  `*[0x100040B9] == 0`. The all-NUL value is the T-300 S65 live measurement,
  used here as an input.
- **That the card path is reached at all.** C1/C2 (the `[0x10001300]` early
  exit, the bit-7 force, the key gate, the NAND header gate) are F104/T-297
  questions; this audit starts at the card path. The card path's reachability
  is a separate link.
- **What `0x4000F270` does with the file.** It opens, reads a header, and
  eventually hands off through `blx r6` to the loaded image. Whether it accepts
  a BURN container or any file we can produce is T-308's question. The no-ISP
  result is about the dispatch, not the loaded image's behaviour.
- **A runtime pointer to the ISP.** The static census excludes constants and
  direct branches. A function pointer supplied by the boot ROM, a driver
  registration, or MMIO could in principle differ; no held code writes
  `0x4000FC70` into such a table. This is a bounded negative, not a proof about
  all runtime states.
- **The ISP's device-side write targets and the first-stage flash location.**
  F105's C5 scope stands: only the container-source non-overlap is established.

---

## 8. Reproduction

All commands are read-only against the firmware; outputs are deterministic.

```
cd <repo>
python3 -I -B research/audits/t310_inputs.py   > research/audits/t310_out_inputs.txt
python3 -I -B research/audits/t310_model.py    > research/audits/t310_out_model.txt
python3 -I -B research/audits/t310_noisp.py    > research/audits/t310_out_noisp.txt
python3 -I -B research/audits/t310_xcheck.py   > research/audits/t310_out_xcheck.txt
```

Each script verifies the UPD SHA-256 before doing anything. The model and
no-ISP scripts mutate only in-memory `bytearray` copies; the cross-check writes
only a throw-away ELF under the approved temp root and deletes it.

---

## 9. Artefact hashes

```
9e055a4641e40f0cb6e9a04316cde9682b8142e8971f9a14755eecf4dc8de0c4  t310_inputs.py
a3d0152c607610a67b0fef65d6c5ac213a706ebb7a543f60ce32704c8b18a932  t310_model.py
5ab01e0fdf007dc3cd544f86927e2c54afd7e5e48fd2a1f293a8468da807bb84  t310_noisp.py
1e4336066aa8674dad4d921f14a3cc5eaeb34f4bbadc102ee9c14adbc6a8da94  t310_xcheck.py
a24567ad537f81dbb55ac051140712f784b3194f6dc2ce65266d69b165504a44  t310_out_inputs.txt
c13c91ff719e54410ffae49dee4381d508081121d6b4ee5c140f86ea2d2e627c  t310_out_model.txt
45a5da60745c7dc53eef185371e6befe558084059f467c7b7d7fd81898f74cd0  t310_out_noisp.txt
2a16816a3ad9b3a6f411779f101d0f6598efad958872679d4962abc1cb5b09d2  t310_out_xcheck.txt
```

**Task bookkeeping.** Recorded in Linear as **XHF-526** (T-310, Done) under
P-XHF-2 (H13), with evidence comments on XHF-521 (F107), XHF-514 (F105) and
XHF-27 (H13). No canonical finding grade was changed by this task; the comments
are corroboration and two minor refinements. The audit evidence commit is
`fdfd9f9`; this bookkeeping line is a separate follow-up commit so that the
audit commit remains immutable.

**SEALED** — T-310 third independent audit, 2026-12-04.
