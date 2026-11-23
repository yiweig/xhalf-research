# T-189 — the raw 6-byte RTC write path: **no D setter**, but a sibling shell command writes the record byte

**Task:** T-189 (Linear `XHF-342`). **Investigator:** disassembly-analyst. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`); offline, read-only
static analysis. No device, hardware, network, emulation, firmware execution, or writes under
`firmware/`. **The UPD slice was not opened.** Region is disjoint from T-186; no `T-186-*` /
`t186_*` file was read or written. Nothing here is promoted; the lead owns canonical grades.

**Question (one, falsifiable).** T-187 (`e1096ee`) closed the resolved in-image word stores: no
store into the packed gate word `0x40E4AE64` sets bit 11 (`D`); every one clears or preserves it.
The persistence-bridged route's last residual is therefore `D = 1`, and its last untraced candidate
was the **raw 6-byte RTC write API `0x400283F0`**, reachable from the clock/`Set Time` function
`FUN_4031E060` via `0x40041550`. Does that path (a) exist as a chain, (b) write the **same** six
bytes the gate's getter reads, and (c) put a **1** into byte 1 bit 3 while satisfying the
`b5 = sum(b0..b3)` checksum — i.e. is `D = 1` host-composable (overturning T-187) or strictly a
factory/persisted per-device fact?

---

## 0. Outcome

| Fork | Verdict |
|---|---|
| **PASS-d-setter** (`D = 1` writable through this path, host-influenced source) | **No.** The path exists and targets the right bytes, but it **cannot** write `D = 1` — not because of the checksum and not because of a wrong record, but because the 64-bit value it writes is shifted left by 15 first: **bits 0..14 of the written header are structurally zero for every input**. On top of that, the API snapshots the six registers before writing and rewrites the snapshot afterwards. |
| **PASS-no-d-setter** (this path cannot set `D`) | **This is the result for the assigned path.** The disjunct is *"the bit is not writable through this path"* (mechanical) **and** *"the write is transient/restored"* — **not** "wrong record" and **not** "the checksum blocks". |
| **INCONCLUSIVE** | Only for the *effect of the sibling writer* (§7, C5): `rtcreg <addr> <data>` reaches the same register bank with an operator/host-supplied index and value. Whether a bare mailbox write lands in the at-rest config bank (chip bank-select / write-protect) is a **runtime hardware fact**. |

**The fork's stated consequence does not follow.** "PASS-no-d-setter ⇒ `D = 1` is strictly a
factory/persisted per-device fact" is false as a route statement: the *same* diagnostic command
table — registered by the same registrar, dispatched by the same `strcmp`+`blx` loop — contains
**`rtcreg`**, a documented *write any RTC register* command whose write path is
`r0 = strtoul(argv[0])`, `r1 = strtoul(argv[1])`, `BL 0x40057484`, with **no range check**. That
writes `RTC[0x11] = 0x08` (⇒ `D = 1`) and can complete `RTC[0x15] = sum(b0..b3)` with five more
one-liners. So **T-187's PASS-internal-only is overturned at code level — by a sibling path, not by
the traced one** (§7).

Four results carry the verdict:

1. **(a) The chain is real, and it is `cmd 0`, not `cmd 1`.** `FUN_4031E060` (BL at `0x4031E1DC`,
   `r0 = 0`) → `0x40041550` → the `cmd == 0` arm (`0x400415CC`/`0x400415D8`) → `BL 0x40028124` at
   `0x400415E0` → `BL 0x400283F0` at `0x40028168` → `BL 0x40028368` at `0x4002844C` →
   `BL 0x40057484` at `0x40028384`. Every link is a direct `BL` with the target recomputed from the
   encoding. F55's "direct caller `0x40028168`" is **a call site inside `0x40028124`** (+0x44), not
   a second path; `0x400283F0` has exactly one caller in the whole slice.
2. **(b) Same record, and the API restores it.** `0x400283F0` writes RTC `0x10..0x15` — the exact
   six registers `0x40028584`/`0x4002832C` read into the checksum-gated packer. It reads them into
   `0x40E4B394` first, writes the new time, pulses `0x40057484(0xB0,1)`, then
   `0x400283A4(0x40E4B394,0,6)` — **sets `RTC[0]` bit 3 and writes the snapshot back**.
3. **(c) The value is `t64 << 15`.** `0x40028124` computes `{r1:r0} = {r5:r4} << 15` and passes the
   pair to `0x400283F0`, which `strd`s it at `sp` and writes the low six bytes. Byte 0 = 0, byte 1
   ∈ `{0x00,0x80}` ⇒ **C = 0, D = 0, E = 0, bit 12 = 0**. The `b5` checksum is generally *not*
   satisfied by that value (~1/256 of timestamps) — but that is irrelevant, because the bytes are
   transient and restored.
4. **(c′) The entry is not "the Set Time UI function".** `FUN_4031E060` is the handler for the
   diagnostic command token **`rtct`** (`"To execute the RTC test routine. rtct <Year> <Mon> <Day>
   <Hour> <Min> <Sec>"`) in table `0x40DFC1D0`, registered into the Cmd registry at `0x40FD1210`.
   It is reachable from the **UART console lane** and, at code level, from the **EUC lane**
   (`0x40645970 BL 0x401EFACC`) — i.e. *not* operator-only in principle, though the EUC runtime
   delivery stays UNKNOWN (T-143 L0h).

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Provenance | `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`; 14,910,464 B (`0xE38400`) |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-hashed by `xhalf.load_slice` before the first read; mismatch aborts (exit 1) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5`, 38.5 % coverage — used **only** for orientation; every claim here is derived from bytes |
| Tools | Python **3.14.6**; `scripts/analysis/xhalf.py` (slice pin, address translation); this task's own raw-mask A32 decoders (`scripts/disassembly/t189_rtc_write_d_setter.py`); Capstone **5.0.7** as an *independent cross-check of the pinned words only* |
| Command | `python3 scripts/disassembly/t189_rtc_write_d_setter.py` → **73 checks, 0 FAIL, exit 0**; `--tables` prints the call-site census and the `r0` value at each `0x40041550` call; `--json` is machine-readable. Two consecutive runs are identical |
| Census | one linear pass over 3,727,616 aligned words, **per-word** decode (see §2.3), B/BL/BLX(imm) targets + LDR-literal targets + aligned-word equality + MOVW/MOVT pairs + ADR |

Address convention: `va = 0x40000000 + slice offset` (`xhalf.VA_BASE`; the link base the image's own
reset code installs in `VBAR`; the physical load address remains **UNKNOWN**). Slice offset
`= va − 0x40000000`; container offset `= 0x8FE3D20 + slice offset`. Every range is **end-exclusive**.

**Sealed/validated context cited:** T-187 @ `e1096ee` (the 24-store census; `D` = bit 3 of record
byte 1; the named next experiment); T-181 @ `8590501` (the record family; the persist chain
`0x40041BE8 → 0x4004148C → 0x40028608 → 0x400283A4`); Failure F55 (`XHF-341`) (the `0x40028168`
caller note); T-157 @ `5b6a9e8` (the RTC record structure, the `b5` checksum, the `0x400283F0`
API's existence); T-179 @ `63c41f4` (the two ingress lanes); T-160/T-164 (the formula). Only the
instruction-level facts this task's claims rest on are re-derived here.

### Claim index

| ID | Claim | Status |
|---|---|---|
| T189-C0a–j | Provenance; raw decoders (BL/BLX H-bit, DP-immediate rotation, LDR-literal, STRD, register-shift); Capstone agreement on 77 pinned words | PASS |
| T189-C1a–n | The chain, every target recomputed; `cmd 0` not `cmd 1`; `0x40028168` is a call site; whole-slice call-site census | PASS |
| T189-C2a–p | Same six registers both ways; save/restore of `RTC[0x10..0x15]`; mailbox argument order; bare-write idiom; checksum + packer; `D` extraction | PASS |
| T189-C3a–i | The 64-bit `<< 15`; bits 0..14 zero for every input; negative control; checksum statistics | PASS |
| T189-C4a–l | The entry is `rtct` (table C), registrars, dispatcher, console + EUC ingress | PASS |
| T189-C5a–i | Sibling `rtcreg` writes any RTC register index with an argv value, no range check | PASS (code) / PROVISIONAL (chip effect) |
| T189-C6a–c | Verdict for the assigned path; why the fork's consequence does not follow | PASS |

---

## 2. Method and what the script tests

### 2.1 Decoders

Independent raw-mask decoders, all in `t189_rtc_write_d_setter.py`:

* **B/BL/BLX(immediate)** — bits 27:25 == `101`; `BLX` is the `1111`-condition form with
  `imm24` and the `H` bit, target `va + 8 + (sign_extend(imm24) << 2 | H << 1)`. Covered by a
  positive control (`0xFB000000` → `+0xA`, not `+8`) and a negative control (`BX 0xE12FFF33` is
  not an immediate branch).
* **Data-processing immediate** — bits 27:25 == `001`, with the ARM **modified-immediate**
  rotation `ROR(imm8, 2*rot)` (so `mov r0,#0xB0` is `0xE3A000B0`, not a byte `0xB0` in the
  encoding). Negative control: `0xE1A04000` is a register `MOV`, not DP-immediate.
* **Data-processing register with an immediate shift** — bit 4 == 0, bits 11:7 = shift amount.
  (A first draft treated bit 7 as a register-shift flag and failed the `lsl r1,r5,#15` pin; the pin
  is what caught it, which is why the shift triple is pinned rather than described.)
* **LDR (literal)** — bits 27:26 == `01`, I==0, P==1, B==0, W==0, L==1, Rn==1111, ±imm12.
  Negative control: `ldr r0,[r3]` is not a literal load.
* **Single data transfer (immediate)** — bit 4 == 1 is **excluded** on purpose: with bits 27:25 ==
  `000` that is the `LDRD/STRD/LDRH/STRH` space (the historical trap of reading bit 4 as a
  register-offset flag).
* **STRD (immediate)** — bits 27:25 == 000, bit 22 == 1, bits 7:4 == `1111`, L == 0;
  offset = `(imm4H << 4) | imm4L`, subtracted when U == 0.
* **MOVW/MOVT**, **ADR** (`add|sub rd,pc,#imm`), **BFI/BFC** field extraction.

Capstone 5.0.7 disassembles **one word at a time** and must agree with every pinned word
(`T189-C0j`). It is used as an *independent decoder*, not as the source of truth.

### 2.2 Pinned-word agreement

77 `(VA, word, mnemonic, operands)` tuples are asserted against the slice. A drift fails the
script instead of passing silently. This is the guard against "re-read the bytes and quietly
update the story".

### 2.3 Census shape (and the trap it avoids)

One linear pass over every aligned 32-bit word of the slice, decoding **each word independently**.
This is deliberate: Capstone's *range* decoder stops at the first undefined word — a whole-slice
`md.disasm(len=14 MB)` silently truncates (measured: 128,050 of 3,727,616 words are undecodable,
including real code at `0x401EFB80`). A range scan would therefore have produced a false
"no callers" for functions that sit after an undefined word. The census uses raw masks, so it is
not affected.

Watch set: `0x40028124`, `0x400283F0`, `0x40028368`, `0x4002832C`, `0x400283A4`, `0x40041550`,
`0x40028490`, `0x40057484`, `0x40057524`, `0x401EFACC`. For each: BL/BLX(imm) sites, LDR-literal
targets, raw aligned-word equality, MOVW/MOVT pairs, ADR forms.

### 2.4 What a hit means

A resolved call site proves a **static** edge. It does not prove execution, and a missing site does
not prove absence (computed targets, `blx`, Thumb, other images — §9). The three `cmd 0` sites are
additionally pinned by their own `mov r0,#0` words, not by the scan's guess.

---

## 3. (a) The chain, with link grades

```
rtct  (diagnostic command token, table 0x40DFC1D0 entry 2)
  FUN_4031E060  [0x4031E060,0x4031E320)   "Set Time ...", "Year/Month/Day/Hour/Minute/Second"
    0x4031E1D8  mov r0,#0                        ; cmd = 0
    0x4031E1DC  bl  0x40041550                   ; (cmd 0, &tm at sp+0x18)
        FUN_40041550 [0x40041550,0x40041704)      RTC command dispatcher
          0x40041568  and r6,r6,#0xf              ; cmd = r0 & 0xF
          0x400415B8  (r5 != 0: memcpy 0x24-byte request, field[4] -= 1)
          0x400415CC  cmp r6,#0
          0x400415D8  bne 0x400415EC              ; cmd != 0 leaves this arm
          0x400415E0  bl  0x40028124              ; <-- cmd 0
             FUN_40028124 [0x40028124,0x400281A0)
               0x4002812C  bl 0x4002CBD0          ; tm -> 64-bit "seconds"
               0x4002815C  lsl r1,r5,#15          ; high word << 15
               0x40028160  orr r1,r1,r4,lsr #17
               0x40028164  lsl r0,r4,#15          ; low word << 15
               0x40028168  bl  0x400283F0         ; <-- the raw API (only caller)
                  FUN_400283F0 [0x400283F0,0x40028488)
                    0x400283F8/0x40028410/0x4002841C   read RTC[0x10..0x15] -> 0x40E4B394
                    0x4002842C  bl 0x40057484 (index 0, value 0x0D)
                    0x4002843C  strd r4,r5,[sp,#-8]!   ; the 64-bit arg
                    0x4002844C  bl 0x40028368 (sp, 0x10, 6)   ; write 6 bytes
                    0x40028460  bl 0x40057484 (0xB0, 1)       ; commit
                    0x40028474  bl 0x400283A4 (0x40E4B394, 0, 6)
                                  ; RTC[0] |= 8; write the SNAPSHOT back
                       0x40028368 -> 0x40028384 bl 0x40057484   ; per-byte mailbox write
```

| Link | Claim | Grade |
|---|---|---|
| L1 | `FUN_4031E060` BLs `0x40041550` at `0x4031E1DC` with `r0 = 0` | **DIRECT** (words `E3A00000` / `EBF48CDB`; target recomputed) |
| L2 | `0x40041550` reaches `0x40028124` only on the `cmd == 0` arm | **DIRECT** (`0x40041568`, `0x400415CC`, `0x400415D8`; the `bne` target is `0x400415EC`, past the call) |
| L3 | `0x40028124` BLs `0x400283F0` at `0x40028168` | **DIRECT**; this is a call site inside `[0x40028124,0x400281A0)` (+0x44) |
| L4 | `0x400283F0` has exactly one caller in the slice | **DIRECT** (census; scoped to branch-imm forms) |
| L5 | `0x400283F0` BLs `0x40028368(sp,0x10,6)` and the per-byte writer BLs `0x40057484` | **DIRECT** |
| L6 | the six bytes land in RTC `0x10..0x15` | **DIRECT** (register arithmetic) → **DATA FLOW** to the gate's RAM word (via the boot getter) |
| L7 | the dispatcher reaches `FUN_4031E060` indirectly by name | **INDIRECT-RESOLVED** (table entry → `ldr r3,[node,#4]` → `blx r3`) |

**Correction (a1): T-187 §8 says "`0x40041550` command 1". The `0x40028124` call is on the
command-0 arm.** `cmd 1` takes `0x400415EC` (lock, thread create). Verified by the `cmp r6,#0` /
`bne 0x400415EC` pair and by `FUN_4031E060`'s own `mov r0,#0` (`0x4031E1D8`). The `cmd 1` calls in
`FUN_4031E060` are `0x4031E1F4` and `0x4031E318`.

**Correction (a2): F55's "direct caller `0x40028168`" is not a second path.** It is the `BL`
*inside* `FUN_40028124`. There is no alternate entry into `0x400283F0` and no way to supply a
pre-shifted value.

**The `0x40028124` second caller.** The census finds two sites, not one: `0x400415E0` (cmd 0 above)
and `0x40338F58` (inside the message-driven RTC service at `0x40338E74`), which builds a `tm` from
a stored 64-bit time (it shifts the stored value **right** by 15 before calling). Both enter
`0x40028124`, so both get the `<< 15` applied inside it: **no caller can bypass the shift.**

**The `0x40041550` call sites and their command values** (`--tables`):

| Site | `r0` (cmd) | Note |
|---|---|---|
| `0x4001CC04` | **0** | inside the `"!!RTC Lost(%x)"` repair `[0x4001CBA4,…)`; sets a default date/time |
| `0x40041AF8` | **0** | RTC init from a 6-halfword struct at `0x40E4CCD8` |
| `0x4031E1DC` | **0** | `rtct` (this task) |
| `0x40041D98` | 2 | seconds-normalisation helper |
| `0x4031E1F4`, `0x4031E318` | 1 | `rtct`'s RTC-interrupt/thread arm |
| `0x4031E028` | data-dependent (`r6` = `rtcs` option) | `rtcs` command |
| `0x406826B8` | data-dependent (`r8`) | app-side textual handler in `0x4068xxxx` (strcmp dispatch); role/ingress **UNKNOWN**, not needed here |

All three statically-visible `cmd 0` sites pass through the same shift.

---

## 4. (b) Record identity and the byte mapping

### 4.1 Same six registers, both directions

| Path | Evidence |
|---|---|
| Gate getter | `0x40028584(buf, off, len)`: first chunk register = `off + 0x10` (`0x400285B8`), length `min(6, …)`; second chunk register = `6 + 0x3A = 0x40` (`0x400285E8`) → `RTC[0x10..0x15]` + `RTC[0x40..0x53]` (26 bytes) → `0x40041CA4` |
| Per-byte read | `0x4002832C` loop: `0x40028344 BL 0x40057524` (read mailbox), `0x40028350 strb` into the caller buffer |
| Raw API write | `0x400283F0` → `r1 = 0x10`, `r2 = 6` (`0x40028440`, `0x40028448`) → `0x40028368` → `0x40028384 BL 0x40057484` (write mailbox) |
| Persist path | `0x40041BE8 → 0x4004148C → 0x40028608` → for `off 0`: `0x400283A4(buf, 0, 6)` → `RTC[0x10..0x15]` (T-181; re-derived here) |

**Both directions use the same six register indices through the same mailbox pair
(`0x10000988` index / `0x1000098A` data on write, `0x1000098C` on read).** Register identity is
DIRECT.

### 4.2 What the API does to that bank

`0x400283F0` is a **save / write / commit / restore** sequence:

```
if [0x40E4B390] != 0: return 1                     ; busy flag -> return 1
0x4002832C(0x40E4B394, 0x10, 6)                    ; snapshot the 6 bytes
0x40057484(0, 0xD)                                 ; RTC[0] = 0x0D   (index 0, value 0x0D)
strd r4,r5 -> sp ; 0x40028368(sp, 0x10, 6)         ; write the NEW 6 bytes
0x40057484(0xB0, 1)                                ; commit
0x400283A4(0x40E4B394, 0, 6)                       ; RTC[0] |= 8; write the SNAPSHOT back
```

The mailbox argument order is **`r0` = register index, `r1` = value** (`0x400574D4/DC` `uxtb` both
and store them to `0x10000988`/`0x1000098A`); `0x40028428` sets only `r1` while `r0` is the just-
returned read status (0), so it is `RTC[0] = 0x0D`, not `RTC[0xD] = 0`. This is asserted by
`T189-C2o`.

The restore call is on **both** the success and the error path (`0x40028454 bne 0x40028468`;
`0x40028464` falls through to `0x40028468`). The 6-byte window is a **time-shared mailbox**: the
config record rests there, the time APIs borrow it, and the firmware restores the config
afterwards. The same idiom appears in the read API `0x40028490` (`0x400284C0` writes `RTC[0] = 5`,
`0x400284D4 RTC[0xB1]=1`, poll `RTC[0]` bit 4, read the mailbox, then `RTC[0] |= 8` and restore the
snapshot) — that symmetry is what identifies the mailbox as shared, and it is why the raw write is
not a config writer.

**Two further observations, and their limit.** (i) Both APIs end with `RTC[0]` bit 3 set
(`0x0D`) and the config snapshot restored, so the at-rest register-0 state carries bit 3 = 1.
(ii) The restore itself is a **bare per-byte write** to `0x10..0x15` — `0x400283A4` only does
`RTC[0] |= 8` and then calls `0x40028368`; no `0xB0` command is issued for it. The normal config
persist path uses the same form for its first chunk (`0x40028608` → `0x40028640 BL 0x400283A4`;
`T189-C2p`). So "bare mailbox write to `0x10..0x15`" **is** the firmware's own configuration-write
idiom, which is what makes the sibling `rtcreg` write credible (§7.2). What is *not* established
from the image is the RTC chip's control-register semantics (`RTC[0]` bits 0,2,3; `0xB0`/`0xB1`):
that is a hardware fact and is left **UNKNOWN**.

### 4.3 The written bytes vs the formula's fields

The gate packs `word := b0 | b1<<8 | b2<<16 | b3<<24` into `0x40E4AE64` (`0x40041CF8`) only when
`b5 == (b0+b1+b2+b3)&0xFF` (`0x40041CDC`–`0x40041CE4`), and the formula reads:

```
C = word bits 1:0   = b0 & 0x03   = RTC[0x10] & 3      (0x4001D114/0x4001D118)
D = word bit 11     = b1 & 0x08   = RTC[0x11] & 8      (0x4001D128/0x4001D12C)
E = word bits 14:13 = b1 & 0x60   = RTC[0x11] & 0x60   (0x4001D180/0x4001D184)
```

With `t` the 64-bit value produced by `0x4002CBD0` and `v = (t << 15) mod 2^48`:

| RTC reg | written value | gate field | effect |
|---|---|---|---|
| `0x10` | `v` bits 0..7 = **0** | `b0` | `C = 0` |
| `0x11` | `v` bits 8..15 = `(t & 1) << 7` ∈ {`0x00`,`0x80`} | `b1` | `D = b1&8 = 0`, `E = b1&0x60 = 0`, bit 12 = 0 |
| `0x12` | `(t >> 1) & 0xFF` | `b2` | not read by the formula |
| `0x13` | `(t >> 9) & 0xFF` | `b3` | not read by the formula |
| `0x14` | `(t >> 17) & 0xFF` | `b4` | not read by the formula |
| `0x15` | `(t >> 25) & 0xFF` | `b5` | the checksum slot |

Worked examples (script-verified): `t = 0` → `00 00 00 00 00 00`; `t = 1` → `00 80 00 00 00 00`;
`t = 1767225600` (2026-01-01) → `00 00 80 DC AA 34`; `t = 946684800` → `00 00 C0 A1 36 1C`.
**`b1` is always `0x00` or `0x80`.** `D` is always 0.

---

## 5. (c) Value semantics, checksum, and the shift

### 5.1 The shift is exact

```
0x4002815C  e1a01785  lsl r1, r5, #15          ; r5 = high word of t
0x40028160  e18118a4  orr r1, r1, r4, lsr #17  ; | high word of (t << 15)
0x40028164  e1a00784  lsl r0, r4, #15          ; r0 = low word of t << 15
0x40028168  eb0000a0  bl  0x400283F0
```

`{r1:r0} = {r5:r4} << 15` (AAPCS 64-bit pair `r0` = low, `r1` = high). `0x400283F0` then
`strd r4,r5,[sp,#-8]!` and writes the first six bytes. **Bits 0..14 of the written 48-bit value are
zero by construction.** Verified over 6,109 inputs (0, powers of two around the boundary, `2^32−1`,
`2^64−1`, 2,000 random 64-bit values, 0..4095) — **zero counterexamples**. Negative control: the
same 6,109-value assertion would fail without the shift (`t = 0x800` has bit 11 set).

### 5.2 The checksum

`b5 = (t >> 25) & 0xFF` versus `sum(b0..b3) = ((t&1)<<7) + ((t>>1)&0xFF) + ((t>>9)&0xFF)`. Over a
40-year seconds window sampled at 20,000 points the equality holds far below 1 % (≈1/256); the
first satisfying value found was `946684919` → `00 80 FB A1 36 1C` (`0x1C == 0x80+0xFB+0xA1 & 0xFF`).
`t = 0` also satisfies it (`00 00 00 00 00 00`).

**The checksum is irrelevant to the question.** It cannot be "used" to block or enable `D`: the
bytes are transient and then restored, and `D` is 0 in every value the path can produce anyway.
Note the consequence for `rtct`: a zero/default time writes an all-zero, checksum-valid record —
i.e. the *most* permissive header for the gate's `C/D/E` tests.

### 5.3 Source of `t`

`t` comes from `0x4002CBD0(tm *)` (hour/minute/second recombined as `s + 60*(m + 60*h)`, plus a
day-of-year term from `0x40059174` and a `K * r5` term where `r5` comes from `0x4002C944`). The
exact epoch/scale is **not claimed** and is not needed: the `<< 15` is applied to whatever `0x4002CBD0`
returns, so the low 15 bits are zero regardless of the epoch, the timezone, or the caller.

---

## 6. (c′) The entry: it is the `rtct` diagnostic command, not a UI "Set Time"

| Evidence | Value |
|---|---|
| Table entry `0x40DFC1F0` | `{name → 0x40B58513 "rtct", handler → 0x4031E060, help → 0x40B58518}` |
| Help text | `"To execute the RTC test routine.\n  rtct < Year > < Mon > < Day > < Hour > < Min > < Sec >\n"` |
| Table C | `0x40DFC1D0`: `rtcs`, `rtcg`, `rtct`, `rtcreg`, `htmrs`, `htmre`, `htmrd`, `dly` (16-byte `{name, fn, help, next}` entries) |
| Registration | `0x4031E6C4: ldr r0,=0x40DFC1D0; b 0x401EFC18`; `0x401EFC18` links the entries into the list at `0x40FD1210`; called from `0x40295888` (BL at `0x402958EC`), which the Cmd task body calls at `0x401EFC44` |
| Dispatch | `0x401EFA00`: `strcmp(argv[0], node->name)` (`0x40021768`) → `ldr r3,[node,#4]` → `sub r0,argc,#1` / `add r1,argv,#4` → `blx r3` (`0x401EFA50`) |
| Console ingress | Cmd loop `0x401EFB1C` → `BL 0x401EF994` (line reader) → `BL 0x4002A650` (getchar hook; installed at boot by `0x4000E42C` with reader `0x4000E5C8`, whose fallback is the per-channel UART read `0x4000E55C`) → `BL 0x401EFACC` |
| EUC ingress | `0x40645940 add r0,r4,#4` → `0x40645970 BL 0x401EFACC` — the **same** dispatcher entry (T-179 §3.5) |

`FUN_4031E060` has **0 direct callers** in the index — explained by the `blx r3` dispatch, not by
unreachability. There is no mode or privilege test between the dispatcher and the handler
(`0x401EFA00..0x401EFA54` compares only the strcmp result).

**Reachability classification for the entry:** *operator-reachable via the UART console; reachable
at code level from the EUC lane (host-influenced), with the runtime delivery of a `PcProc` line
UNKNOWN (T-143 L0h).* So T-187's phrase "the clock/`Set Time` function" is a misnomer — it is a
diagnostic test command that logs `"Set Time ..."`. That does **not** change the answer: whichever
lane is used, the handler cannot set `D`.

---

## 7. (d) The verdict — and the sibling that overturns "per-device"

### 7.1 The assigned path: PASS-no-d-setter

**No execution of any path through `0x400283F0` can leave `RTC[0x11]` bit 3 = 1 unless it was
already 1.** Two independent mechanisms:

1. **Structural:** every caller enters `0x40028124`, which applies `<< 15`; bit 11 of a value whose
   low 15 bits are zero is zero. (`D` cannot even be *aimed at* through this API.)
2. **Behavioural:** the API writes the snapshot back last, so the at-rest record is left as found
   (preserve), even if the transient value were something else.

Which disjunct? **"the bit is not writable through this path"** (both mechanisms). Not "wrong
record" (§4.1), not "checksum blocks" (§5.2), not "source not host-influenced" (§6 — the ingress is
host-capable).

### 7.2 The route: T-187's PASS-internal-only is overturned at code level by `rtcreg`

The same table C, registered by the same `0x40295888`, contains:

| Entry | Value |
|---|---|
| `0x40DFC200` | `{name → "rtcreg", handler → 0x4031E524}` |
| Help | `"rtcreg : dump all RTC reg\nrtcreg <addr> : read specified RTC reg\nrtcreg <addr> <data> : write specified RTC reg"` |
| Handler `0x4031E524` | `cmp r0,#1` → read path; otherwise `r0 = strtoul(argv[0], NULL, 0)`, `r1 = strtoul(argv[1], NULL, 0)`, `BL 0x40057484` (`0x4031E560`) |
| Parse | `0x4004B428` with `base = 0`; a `0x`/`0X` prefix selects hex (`0x4004B4E8 cmp r1,#'X'` → `0x4004B4F0 mov r6,#0x10`) |
| Validation | **none on the register index or the value** on the write path; `0x40057484` only `uxtb`s both (`0x400574D4/DC`) before writing the index to `0x10000988` and the data to `0x1000098A` |

So `rtcreg 0x11 0x08` writes `RTC[0x11] = 0x08` — `D = 1`. The checksum can then be completed with
further one-line commands (`0x10:=0`, `0x12:=0`, `0x13:=0`, `0x15:=8`; or read the current
`b0..b3` with `rtcreg 0x10` … and compute `sum & 0xFF`). Each write is a separate command line, so
the intermediate invalid-checksum states never matter: the gate reads the record only at boot.

Concretely, for a record of `b0=0, b1=8, b2=0, b3=0`:

```
rtcreg 0x11 8
rtcreg 0x15 8
# (0x10/0x12/0x13 are already 0 on a typical unit; set them explicitly to be sure)
```

**Grades:** the code path, the table entry, the base-0 parse and the unvalidated mailbox write are
**DIRECT**. The statement that this *changes the at-rest config* is **PROVISIONAL**, and now rests on
a narrower question than first framed: the firmware's **own** config persist/restore writes
`0x10..0x15` as a bare per-byte mailbox write with no commit command (`0x40028640 → 0x400283A4` and
`0x40028474 → 0x400283A4`; `T189-C2p`), and both time APIs leave `RTC[0]` bit 3 set (`0x0D`) at
rest. `rtcreg`'s write is that same bare form, except that it does not first set `RTC[0]` bit 3 —
which is already set at rest. What remains unproven offline is only whether the **chip** treats a
write to `0x11` differently when it is not preceded by the API's `RTC[0]=0x0D` / `0xB0` sequence
(control-register semantics `UNKNOWN`). The register identity is not in doubt: it is the same
mailbox the persist path writes.

### 7.3 What this means for route 2 variant B

* **At code level, `D = 1` is no longer "strictly per-device".** A shell/diagnostic command that
  any host-influenced line can invoke writes the byte.
* The honest classification is: **RTC-record-writable by a diagnostic shell command**, reachable
  from the UART console and (at code level) from the EUC lane; the remaining gate is ingress and
  chip protocol, not code.
* **T-187's "no shell row is statically traced to a record writer" is refuted** — `rtcreg` is not
  a "row" in the T-179 `sys`-command registry; it is an entry in the *diagnostic* table C, which the
  same dispatcher serves. T-187's shell-row census did not cover this table.

---

## 8. Corrections for the lead (not applied to other agents' reports)

1. **T-187 §8 / the task brief: "`0x40041550` command 1" → command 0.** The `0x40028124` call is on
   the `cmp r6,#0` arm; `cmd 1` is the RTC-interrupt/thread arm.
2. **`FUN_4031E060` is not the clock/"Set Time" UI function**; it is the `rtct` diagnostic handler
   (help: "To execute the RTC test routine"). The UI-side "Set Time" is a separate path (one
   candidate is the app-side strcmp handler at `0x406826B8`, ingress unresolved).
3. **F55's "direct caller `0x40028168`"** is the `BL` inside `FUN_40028124`, not a second path;
   `0x400283F0` has exactly one caller.
4. **T-187's residual conclusion needs re-wording:** "`D = 1` must pre-exist in the persisted record
   or come from a writer outside the resolved census" — the writer *is* outside the word-store
   census, because it writes the record **bytes** through `0x40057484`, not the packed word.
5. **T-181 §3.4's persist-path description is unchanged and correct**; `0x400283F0` is a *time*
   writer that borrows the same mailbox and restores it.

---

## 9. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | `0x400283F0` has one caller (`0x40028168`) and `0x40028124` two (`0x400415E0`, `0x40338F58`) | every aligned word; B/BL/BLX(imm), literal pools, raw word equality, MOVW/MOVT, ADR | computed targets, `blx` register dispatch, Thumb, other images/stages |
| N2 | No caller of `0x400283F0` can supply a pre-shifted value | the shift is inside `0x40028124` and is unconditional (`0x4002812C BL 0x4002CBD0` always runs first) | a corrupted/aliased entry (no evidence) |
| N3 | The low 15 bits of the written value are zero | the decoded `lsl/orr/lsl` triple and the `strd` | a hardware mailbox that reinterprets the bytes (no evidence; it is a plain per-byte register write) |
| N4 | The API restores the snapshot on both paths | `0x40028454`/`0x40028468`/`0x40028474` | the chip may reject the restore (then the bank holds a `D=0` value — same conclusion) |
| N5 | `rtcreg`'s write path has no range check | `0x4031E524..0x4031E568`; the only comparison is `cmp r0,#1` on argc | a chip-side write-protect (hardware fact, §7.2) |
| N6 | The three statically-visible `0x40041550` `cmd 0` sites are `0x4001CC04`, `0x40041AF8`, `0x4031E1DC` | same-block `r0` scan + pinned `mov r0,#0` words | data-dependent sites (`0x4031E028`, `0x406826B8`) are not classified |
| N7 | A third dynamic-index mailbox writer exists at `0x4033906C` | inside the message-driven RTC service `0x40338E74`; index/value come from its message buffer | the IPC/message source is **not traced**; it is a secondary candidate for a register write, not claimed |
| N8 | The record's *value* on any unit is not claimed | this is static analysis only | runtime RTC contents |

**Runtime facts deliberately not claimed:** the record's bytes, `D`, `P`, the `rtct` arguments, the
RTC chip's identity/write-protect protocol, whether the EUC lane actually delivers a line.

**Assumption stated:** `va = 0x40000000 + offset` is the link address (the image installs
`VBAR = 0x40000000`); the physical load address remains UNKNOWN.

---

## 10. Alternatives considered

1. **"`0x400283F0` is the config-record writer."** Refuted: it borrows the mailbox and restores the
   snapshot; the config writer is the persist path (`0x40041BE8 → 0x40028608 → 0x400283A4`).
2. **"The checksum blocks `D = 1`."** Not needed and not the mechanism: the value has `D = 0`
   before the checksum is ever consulted, and the write is transient.
3. **"The caller can pass an arbitrary 6-byte value."** Refuted: the only caller builds the value
   inside `0x40028124` from `0x4002CBD0`'s return and shifts it.
4. **"`0x40028124`'s second caller is an alternate raw path."** It is another *time* writer (it
   shifts a stored 64-bit value right by 15 into a `tm`), and it re-enters the same `<< 15`.
5. **"`FUN_4031E060` is the user-facing Set Time, so this is a UI path."** It is the `rtct`
   diagnostic command; the UI path is elsewhere. Either way, no `D`.
6. **"Because the raw API cannot set `D`, `D = 1` is per-device."** False as a route statement:
   `rtcreg` writes the same byte with no validation (§7.2). The per-device claim survives only if
   the chip refuses a bare mailbox write — a hardware question.

---

## 11. Single best next experiment

**Question:** does a bare mailbox write to `RTC[0x11]` land in the at-rest config bank — i.e. is
`rtcreg 0x11 0x08` (plus the checksum bytes) sufficient, or is an unlock sequence required?

**Two bounded halves, in this order:**

1. **Static (offline, ~1 function):** finish the `RTC[0]` control-register picture — every reader and
   writer of `RTC[0]`, `0xB0`/`0xB1` and `0x5`, and whether any existing site writes `0x10..0x15`
   with a *different* pre-sequence than `0x400283A4`'s bare `|= 8` (if none exists, the firmware's own
   config-write idiom is fully characterised and the chip question is isolated). Also trace
   `0x4033906C`'s index/value source (§9 N7) to close the second dynamic writer, and check whether
   the app-side handler at `0x406826B8` is a host-facing set-time ingress.
2. **Runtime (hardware, needs explicit owner approval):** on a booted unit, `rtcreg 0x10` dump →
   `rtcreg 0x11 0x08` → `rtcreg 0x15 <sum>` → power-cycle → read the gate byte `0x40E38074` (or the
   RAM word) and confirm `D = 1` survived. **This is the only experiment that decides the route's
   classification**, and it is read-mostly and reversible (a record edit), but it is still an
   on-device write and remains behind the owner gate.

**Why not something else:** the assigned path is closed (structural), the word-store census is
closed (T-187), and the only remaining lever on `D = 1` is a *byte-level* writer — of which the
image has exactly one hostile candidate (`rtcreg`) plus one unresolved message-driven writer.

---

## 12. Reproduction and key ranges

```sh
python3 scripts/disassembly/t189_rtc_write_d_setter.py            # 73 checks, 0 FAIL, exit 0
python3 scripts/disassembly/t189_rtc_write_d_setter.py --tables   # census + cmd values
python3 scripts/disassembly/t189_rtc_write_d_setter.py --json     # machine-readable
```

The script verifies the slice SHA-256 via `xhalf.load_slice` before the first read (mismatch aborts,
exit 1), re-reads all 77 pinned words, decodes every branch/call target mechanically, and writes
nothing to the repository, the index or the firmware.

| Region | VA range | slice offset | container offset |
|---|---|---|---|
| `FUN_4031E060` (`rtct` handler) | `[0x4031E060,0x4031E320)` | `[0x31E060,0x31E320)` | `[0x9301D80,0x9302040)` |
| `rtct` cmd-0 call + args | `[0x4031E1C8,0x4031E1E0)` | `[0x31E1C8,0x31E1E0)` | `[0x9301EE8,0x9301F00)` |
| `FUN_40041550` RTC dispatcher | `[0x40041550,0x40041704)` | `[0x41550,0x41704)` | `[0x9025270,0x9025424)` |
| cmd-0 arm → `0x40028124` | `[0x400415C0,0x400415E4)` | `[0x415C0,0x415E4)` | `[0x90252E0,0x9025304)` |
| `FUN_40028124` (`<< 15`) | `[0x40028124,0x400281A0)` | `[0x28124,0x281A0)` | `[0x900BE44,0x900BEC0)` |
| `FUN_400283F0` raw API | `[0x400283F0,0x40028488)` | `[0x283F0,0x28488)` | `[0x900C110,0x900C1A8)` |
| `0x400283F0` literal pool | `[0x40028488,0x40028490)` | `[0x28488,0x28490)` | `[0x900C1A8,0x900C1B0)` |
| per-byte write `0x40028368` | `[0x40028368,0x400283A4)` | `[0x28368,0x283A4)` | `[0x900C088,0x900C0C4)` |
| `RTC[0]\|=8` helper `0x400283A4` | `[0x400283A4,0x400283F0)` | `[0x283A4,0x283F0)` | `[0x900C0C4,0x900C110)` |
| per-byte read `0x4002832C` | `[0x4002832C,0x40028368)` | `[0x2832C,0x28368)` | `[0x900C04C,0x900C088)` |
| record getter `0x40028584` | `[0x40028584,0x40028608)` | `[0x28584,0x28608)` | `[0x900C2A4,0x900C328)` |
| gate validate+pack `0x40041CA4` | `[0x40041CA4,0x40041D0C)` | `[0x41CA4,0x41D0C)` | `[0x90259C4,0x9025A2C)` |
| gate `D` extraction `0x4001D128` | `[0x4001D128,0x4001D138)` | `[0x1D128,0x1D138)` | `[0x9000E48,0x9000E58)` |
| RTC write mailbox `0x40057484` | `[0x40057484,0x40057524)` | `[0x57484,0x57524)` | `[0x903B1A4,0x903B244)` |
| RTC read mailbox `0x40057524` | `[0x40057524,0x400575C0)` | `[0x57524,0x575C0)` | `[0x903B244,0x903B2E0)` |
| diag table C | `[0x40DFC1D0,0x40DFC250)` | `[0xDFC1D0,0xDFC250)` | `[0x9DDFEF0,0x9DDFF70)` |
| `rtct` entry | `[0x40DFC1F0,0x40DFC200)` | `[0xDFC1F0,0xDFC200)` | `[0x9DDFF10,0x9DDFF20)` |
| `rtcreg` entry | `[0x40DFC200,0x40DFC210)` | `[0xDFC200,0xDFC210)` | `[0x9DDFF20,0x9DDFF30)` |
| table-C registrar `0x4031E6C4` | `[0x4031E6C4,0x4031E6D0)` | `[0x31E6C4,0x31E6D0)` | `[0x93023E4,0x93023F0)` |
| registry insert `0x401EFC18` | `[0x401EFC18,0x401EFC34)` | `[0x1EFC18,0x1EFC34)` | `[0x91D3938,0x91D3954)` |
| dispatcher `0x401EFA00` | `[0x401EFA00,0x401EFA80)` | `[0x1EFA00,0x1EFA80)` | `[0x91D3720,0x91D37A0)` |
| console line reader `0x401EF994` | `[0x401EF994,0x401EFA00)` | `[0x1EF994,0x1EFA00)` | `[0x91D36B4,0x91D3720)` |
| getchar hook `0x4002A650` | `[0x4002A650,0x4002A6A0)` | `[0x2A650,0x2A6A0)` | `[0x900E370,0x900E3C0)` |
| boot hook install `0x4000E41C` | `[0x4000E41C,0x4000E440)` | `[0xE41C,0xE440)` | `[0x8FF213C,0x8FF2160)` |
| `rtcreg` handler `0x4031E524` | `[0x4031E524,0x4031E5D8)` | `[0x31E524,0x31E5D8)` | `[0x9302244,0x93022F8)` |
| `strtoul` `0x4004B428` | `[0x4004B428,0x4004B528)` | `[0x4B428,0x4B528)` | `[0x902F148,0x902F248)` |
| EUC dispatch `0x40645940` | `[0x40645938,0x40645978)` | `[0x645938,0x645978)` | `[0x9629658,0x9629698)` |

---

## 13. Handoff

* **Result and grade.**
  **(a) PASS** — the chain exists exactly as `rtct → 0x40041550 (cmd 0) → 0x40028124 →
  `0x400283F0` → `0x40028368` → `0x40057484`; every link direct, every target recomputed;
  `cmd 0`, not `cmd 1`; F55's `0x40028168` is a call site inside `0x40028124`.
  **(b) PASS** — same six registers `RTC[0x10..0x15]` as the gate getter, and the API saves and
  restores them around the write.
  **(c) PASS (no setter)** — the value is `t64 << 15`; bits 0..14 are zero for every input, so
  `C = D = E = 0` and bit 12 = 0; the checksum is irrelevant (transient bytes, restored snapshot).
  **(d) Verdict:** the assigned path is **PASS-no-d-setter**; **T-187's PASS-internal-only is
  overturned at code level** by the sibling diagnostic command **`rtcreg <addr> <data>`**, whose
  write path is a range-unchecked `BL 0x40057484` of an argv-supplied index and value.
* **New evidence:** the `cmd 0` correction; the `<< 15` zero-low-bits result (6,109 inputs);
  the save/commit/restore structure of `0x400283F0`; the shared-mailbox identity with `0x40028490`;
  the `rtct`/`rtcreg` table entries and the diagnostic-table registrar chain
  (`0x40295888 → 0x4031E6C4 → 0x401EFC18 → 0x40FD1210`); the `rtcreg` write path and its base-0
  parse; the third dynamic mailbox writer at `0x4033906C`.
* **Remaining uncertainty:** the RTC chip's write protocol for a bare mailbox write (unlock,
  bank-select via `RTC[0]` bit 3); the EUC lane's runtime delivery; the message source of
  `0x4033906C`; the app-side `0x406826B8` handler's ingress.
* **Reproducible artifacts:** `scripts/disassembly/t189_rtc_write_d_setter.py` (73 checks, 0 FAIL),
  this report.
* **Failures/negatives:** no caller of `0x400283F0` can set `D`; no literal/MOVW/MOVT/ADR reference
  to `0x400283F0` or `0x40028124`; no range check in `rtcreg`'s write path.
* **Single best next experiment:** §11 — first the static pre-condition census around `RTC[0]`
  bit 3 / `0xD` / `0x5` and `0x4033906C`; then, behind the owner gate, the read-back
  `rtcreg 0x10` / `rtcreg 0x11 8` / `rtcreg 0x15 <sum>` / power-cycle test.
* Nothing is promoted; promotion remains with the lead after independent validation.

**Validator focus.** (1) Re-derive `0x400415CC/B8/E0` (the `cmd 0` arm) and the `FUN_4031E060`
call-site argument, and confirm `cmd 0` not `cmd 1`. (2) Re-derive the `lsl/orr/lsl` triple and the
`strd`, and independently simulate the written bytes (the low 15 bits are the whole claim).
(3) Confirm the restore call is on both paths and that `0x400283A4` adds `0x10` before writing.
(4) Confirm `RTC[0x10..0x15]` is what `0x40028584` reads (register arithmetic, not the comment).
(5) Independently check `rtcreg`'s table entry, dispatcher reach, base-0 parse and the absence of a
range check — and state separately what would be needed to *disprove* the PROVISIONAL chip-effect
step. (6) Re-run the call-site census with an independent per-word decoder, especially the
`0x40028124` second caller and the `0x4033906C` dynamic writer.
