# T-191 — the RTC control-register picture: the persist gate `RTC[0] |= 8`, and the IPC opcode-5 writer

**Task:** T-191 (Linear `XHF-344`). **Investigator:** disassembly-analyst. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`); offline, read-only
static analysis. No device, hardware, network, emulation, firmware execution, or writes under
`firmware/`. **The UPD slice was not opened.** Region is disjoint from T-190; no `T-190-*` /
`t190_*` file was read or written. Nothing here is promoted; the lead owns canonical grades.

**Question (one, falsifiable).** T-189 (sealed @ `14e3e97`) showed that the `rtcreg <addr> <data>`
diagnostic performs a bare, range-unchecked per-byte RTC write (`rtcreg 0x11 8` ⇒ `D = 1`) and that
the firmware's own config persist uses the same bare form. The residual is whether a bare mailbox
write lands in the at-rest config bank (chip bank-select / write-protect; `RTC[0]` bit-3 semantics
UNKNOWN). Statically: (a) census every write to the RTC control/index registers; (b) compare the
firmware persist with the `rtcreg` path instruction-by-instruction at the register interface;
(c) trace the `0x4033906C` dynamic writer's message source and the app-side `0x406826B8`; (d) grade
the fork **PASS-bare-equivalent / PASS-gated-divergence / INCONCLUSIVE**.

---

## 0. Outcome

| Fork | Verdict |
|---|---|
| **(a) control-register census** | **PASS.** 32 direct writes to the mailbox write API `0x40057484` (28 `BL`, 4 tail `B`) and 16 reads (`0x40057524`); no literal-word reference to either API; no direct RTC-mailbox access outside the two APIs and the RTC init/cleanup. The RTC control register is `RTC[0]`, written at exactly five sites: `0x0F`, `0x0D` (init), `0x0D` (time write), `old|8` (the persist/restore gate), and `0x05` (read window). `0xB0` is written **once** (time-write commit); `0xB1` **once** (read command); the config persist writes **neither**. |
| **(b) divergence** | **PASS-gated-divergence.** The persist path performs one control step the `rtcreg` path skips: a read-modify-write of **`RTC[0]` bit 3** (`read RTC[0]` → `RTC[0] <- old|8`) immediately before its data bytes (`0x400283B8`/`0x400283CC`/`0x400283D0`, reached from `0x40028640`). `rtcreg` (`0x4031E560`) and IPC opcode 5 (`0x4033906C`) issue the bare data write with no `RTC[0]` access. The step is *named precisely*: **`RTC[0] |= 0x08` (bit 3), the only bit that differs between the firmware's read-window state `0x05` and its write state `0x0D`.** |
| **(c) message source** | **PASS (code) / UNKNOWN (sender identity).** `0x4033906C` is opcode 5 of a message service on the IPC channel named `"rtc"`: `RTC[msg[1]] = msg[2]`, no validation. The service thread is created by `0x403390C0` (thread name `"Rtc_resRecv"`, entry `0x40338E74`,
reached from the init-dispatch arm `0x402F39D8`). The channel name `"rtc"` has exactly **one** reference in the APP — the receiver; there is **no sender in this image**. The peer that supplies opcode 5 is therefore another core/firmware (identity UNKNOWN). `0x406826B8` is the `gs irtc set` handler, which reaches the **time-write** API (cmd 0) and cannot set `D`; it does not write the config bytes at rest. |
| **(d) chip effect** | **INCONCLUSIVE (by design, not a blocker).** Whether `RTC[0]` bit 3 is a sticky write-enable/bank-select level or a per-transaction strobe is a datasheet/runtime fact. At rest the firmware leaves `RTC[0] = 0x0D` (bit 3 = 1), and the persist's own **second chunk already relies on that state**, so the residual is now exactly one question: *does a bare write to `0x11` with bit 3 already 1 behave as the persist's gated write?* |

**Route consequence (derived, not promoted).** The gate is host-composable: the read form
`rtcreg 0` plus the write form `rtcreg 0 <v|8>` reproduce the persist's RMW exactly, and the time
API's fixed value `rtcreg 0 0x0d` reproduces the normal at-rest write state. So the divergence does
**not** block host composition; it adds one command (or two, for an exact RMW) and makes the
on-device question narrower.

---

## 1. Inputs, tools, method

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Provenance | `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`; 14,910,464 B (`0xE38400`) |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-hashed at load; mismatch aborts (exit 1) |
| Function index | `research/tooling/firmware-2.00-app-index.json` SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5`, 38.5 % coverage — orientation only; every claim is from bytes |
| Tools | Python **3.14.6**; `scripts/analysis/xhalf.py` (slice pin, address translation, branch targets); this task's own raw-mask decoders in `scripts/disassembly/t191_rtc_control.py`; Capstone **5.0.7** used only as an independent cross-check of the pinned words during development. The committed script depends on neither Capstone nor a disassembler. |
| Command | `python3 scripts/disassembly/t191_rtc_control.py` → **295 checks, 0 FAIL, exit 0**; `--tables` prints the census and sequences; `--json` is machine-readable. Two consecutive runs are byte-identical. |

Address convention: `va = 0x40000000 + slice offset` (`xhalf.VA_BASE`; the link base the image's own
reset code installs in `VBAR`; the physical load address remains **UNKNOWN**). Slice offset
`= va − 0x40000000`; container offset `= 0x8FE3D20 + slice offset`. Every range is **end-exclusive**.

**Method notes (what the census does and does not see).**

* **Write census:** every aligned word is tested with the full A32 branch predicate
  (cond ≠ 0xF, bits 27:25 = `101`, both `B` and `BL`; `BLX(imm)` included by
  `xhalf.branch_target`), and the target is recomputed from `imm24`/`H`. Both a call and a tail
  branch count, because both are register writes.
* **Direct mailbox scan:** every single-data-transfer word with immediate offset in `[0x980,0x98E)`
  whose base register is loaded with `0x10000000` by a preceding `mov` immediate **or** a preceding
  literal load is reported. This is lexical; a base computed across a call is a blind spot (§9).
* **Constant provenance:** a bounded backward scan inside the block (up to 14 words) resolves
  `mov`/`movw`/`movt`/`ldr`-literal/register-copy; conditional branches are stepped over
  (they do not clobber registers), unconditional B/BL/BX/pop stop the scan. The two sites whose
  index is the guarded success return of `0x4002832C` and the init sites guarded by `cmp r0,#0; beq`
  are handled explicitly, and their guard words are pinned (§2, `T191-C1`).
* **No range-check inference from decompiler names:** every function role below is named only as
  far as its instructions show.

### Claim index

| ID | Claim | Status |
|---|---|---|
| T191-C0a–n | Provenance; raw decoders (DP-immediate with rotation, register MOV, MOVW/MOVT, LDR-literal, STRD, B/BL/BLX); 121 pinned words/pools/strings | PASS |
| T191-C1a–v | Write census (32 sites, 5 `RTC[0]` writes, one each `0xB0`/`0xB1`); read census (16); no literal-word API references; no direct mailbox access outside APIs/init; guard words | PASS |
| T191-C2a–q | The eight control sequences; `RTC[0]` bit-3 levels; restore on both paths of both APIs; the persist second chunk is bare | PASS |
| T191-C3a–h | Divergence: persist issues `RTC[0] |= 8`; `rtcreg` and IPC opcode 5 do not; `rtcreg` skips the gate and the mutex; identical mailbox primitive | PASS |
| T191-C4a–n | IPC service: channel `"rtc"`, 0x70-byte payload, opcode 5 = raw write, registration/thread, single name reference, no in-image sender | PASS (code) / UNKNOWN (sender) |
| T191-C5a–j | `0x406826B8` = `gs irtc set` → dispatcher cmd 0 → time-write API; not a config-byte writer | PASS |
| T191-C6a–d | Fork verdict and route consequence | PASS-gated-divergence; chip effect INCONCLUSIVE |

---

## 2. Provenance and pinning

The script re-reads and asserts 121 items before any claim: the 91 instruction words in `PINS`, the
19 pool words in `POOL_PINS`, and the 11 strings in `STRING_PINS`.
Representative pins (all verified from the slice):

| VA | word | instruction | role |
|---|---|---|---|
| `0x400574D4`/`D8` | `E6EF0070`/`E6EF1071` | `uxtb r0,r0`; `uxtb r1,r1` | index and value are bytes |
| `0x400574DC`/`E0` | `E5C30988`/`E5C3198A` | `strb r0,[r3,#0x988]`; `strb r1,[r3,#0x98a]` | mailbox index / data |
| `0x400574E4` | `E5C32984` | `strb r2,[r3,#0x984]` | command 1 = write |
| `0x4005757C` | `E5C23984` | `strb r3,[r2,#0x984]` | command 2 = read |
| `0x400575A8` | `E5D3098C` | `ldrb r0,[r3,#0x98c]` | read data |
| `0x400283B8` | `EB00BC59` | `bl 0x40057524` | gate reads `RTC[0]` |
| `0x400283CC` | `E3811008` | `orr r1,r1,#8` | gate sets bit 3 |
| `0x400283D0` | `EB00BC2B` | `bl 0x40057484` | gate writes `RTC[0]` |
| `0x40028428`/`2C` | `E3A0100D`/`EB00BC14` | `mov r1,#0xd`; `bl 0x40057484` | time write sets `RTC[0]=0x0D` |
| `0x40028458`/`5C`/`60` | `E3A000B0`/`E3A01001`/`EB00BC07` | `0xB0`, `1`, write | time-write commit |
| `0x400284BC`/`C0` | `E3A01005`/`EB00BBEF` | `mov r1,#5`; write | read window `RTC[0]=0x05` |
| `0x400284CC`/`D4` | `E3A000B1`/`EB00BBEA` | `0xB1`, `1`, write | read command |
| `0x40028640` | `EBFFFF57` | `bl 0x400283A4` | persist chunk 0 goes through the gate |
| `0x40028668`/`74` | `E281103A`/`EAFFFF3B` | `add r1,r1,#0x3a`; `b 0x40028368` | persist chunk 1 is bare |
| `0x4031E560` | `EBF4E3C7` | `bl 0x40057484` | `rtcreg` write, no gate |
| `0x4033906C` | `EBF47904` | `bl 0x40057484` | IPC opcode 5 write, no gate |
| `0x40338EB4` | `979FF101` | `ldrls pc,[pc,r1,lsl #2]` | opcode dispatch |
| `0x406826B8` | `EBE6FBA4` | `bl 0x40041550` | `gs irtc set` → RTC dispatcher |

Decoder self-tests include the ARM modified-immediate rotation (`mov r0,#0xB0` = `0xE3A000B0`),
register `MOV` vs shifted register (`0xE1A04000` vs `0xE1A04080`), `STRD` immediate
(`0xE16040F8` = `strd r4,r5,[r0,#-8]!`), and BL/B target recomputation
(`0x400283B8 → 0x40057524`, `0x400283EC → 0x40028368`, `0x4031E560 → 0x40057484`). Negative
controls assert that look-alikes do not decode as the wrong class.

---

## 3. (a) The control-register census

### 3.1 What "control/index register" means here

The RTC is an external chip behind an SoC mailbox. `0x40057484(index, value)` and
`0x40057524(index)` are the only register primitives; they drive SoC registers
`0x10000980` (handshake), `0x10000984` (command 1 = write / 2 = read), `0x10000988` (RTC register
index), `0x1000098A` (write data) and `0x1000098C` (read data). The *chip* registers addressed by
the index argument are what this report calls `RTC[n]`. Both APIs `uxtb` both operands, so an
index or value above `0xFF` is silently truncated — the `rtcreg` path inherits that from the API,
not from a check of its own.

### 3.2 Write census — all 32 `B`/`BL` sites to `0x40057484`

Index/value are resolved immediates, register provenance, or the two explicit guarded cases
(`0 (guarded)` = the snapshot reader's `mov r0,#0` success return; `0 (r4==0)` = the init arm
selected by `cmp r0,#0; beq`).

| site | form | index | value | region |
|---|---|---|---|---|
| `0x40028384` | BL | `base+off` (loop) | `buf[i]` | per-byte writer |
| `0x400283D0` | BL | `0x00` | `RTC[0]|8` | `RTC[0]|=8` gate |
| `0x4002842C` | BL | `0 (guarded)` | `0x0D` | time-write API |
| `0x40028460` | BL | `0xB0` | `0x01` | time-write API |
| `0x400284C0` | BL | `0 (guarded)` | `0x05` | snapshot-read API |
| `0x400284D4` | BL | `0xB1` | `0x01` | snapshot-read API |
| `0x40028730` | B | `0xD1` | bitfield RMW | `RTC[0xD1]` bit writer |
| `0x40041298` | BL | `0xD0` | `0x00` | RTC power state |
| `0x400412C4` | BL | `0xC0` | `0x00` | RTC power state |
| `0x40041444` | BL | `0x02` | `r6` (arg) | `RTC[2]` retry |
| `0x4004146C` | BL | `0x53..0x59` | `0x00` | clear loop |
| `0x40041594` | BL | `0xD0` | `r5` (`NULL` arm) | RTC cmd dispatcher |
| `0x400415A4` | BL | `0xC0` | `r5` (`NULL` arm) | RTC cmd dispatcher |
| `0x400415F8` | BL | `0xD0` | `0x00` | RTC cmd dispatcher |
| `0x400416D4` | BL | `0xC0` | `0x00` | RTC cmd dispatcher |
| `0x400416E4` | BL | `0xD0` | `2` (cmd 1) / `6` | RTC cmd dispatcher |
| `0x40057650` | BL | `0x05` (via `beq`) | `0x03` | RTC init |
| `0x40057660` | BL | `0 (r4==0)` | `0x0F` | RTC init |
| `0x40057670` | BL | `0 (r4==0)` | `0x0D` | RTC init |
| `0x40057680` | BL | `0x57` | `0 (r4==0)` | RTC init |
| `0x40057690` | BL | `0x59` | `0 (r4==0)` | RTC init |
| `0x400576A0` | BL | `0xD0` | `0x00` | RTC init |
| `0x400576B0` | BL | `0xC0` | `0x00` | RTC init |
| `0x400576FC` | BL | `0x05` | `r5` (alarm) | `RTC[5]` alarm write |
| `0x401EED4C` | B | `0x53` | bitfield RMW | `RTC[0x53]` bitfield |
| `0x401EED98` | B | `0x53` | bitfield RMW | `RTC[0x53]` bitfield |
| `0x401EEDC8` | B | `0x53` | bitfield RMW | `RTC[0x53]` bitfield |
| `0x4031E200` | BL | `0xD0` | `0x02` | `rtct` handler |
| `0x4031E210` | BL | `0xC0` | `0x00` | `rtct` handler |
| `0x4031E2F8` | BL | `0xC0` | `0x00` | `rtct` handler |
| `0x4031E560` | BL | `argv[0]` | `argv[1]` | `rtcreg` handler |
| `0x4033906C` | BL | `msg[1]` | `msg[2]` | rtc IPC service |

Read census (16 sites): `0x40028344`, `0x400283B8`, `0x4002850C`, `0x40028718`, `0x40041450`,
`0x400575C8`, `0x400575E4`, `0x40057630`, `0x401EED10`, `0x401EED2C`, `0x401EED58`, `0x401EED74`,
`0x4031E2E4`, `0x4031E58C`, `0x4031E5B0`, `0x40339038`.

**Completeness checks (positive and negative).**

* No literal-pool word in the slice equals `0x40057484` or `0x40057524`: every reference is a
  direct branch (28 + 4 calls / tail calls for the writer, 15 + 1 for the reader). A computed
  indirect target is a blind spot (§9), not a found reference.
* Every single-data-transfer word with offset `[0x980,0x98E)` and a base resolved to `0x10000000`
  lies inside `[0x40057484,0x400575C0)` (the two APIs) or `[0x400575E8,0x400576D4)` (RTC init /
  cleanup). The apparent exception at `0x40003934` is a **different** mailbox block:
  `0x1000A000 + 0x98A`, not `0x10000000 + 0x98A`.
* **`0xB0` is written exactly once and `0xB1` exactly once**, both in the time/read APIs. The
  config persist uses neither.

### 3.3 The control sequences, in order

```
init 0x400575E8
  RTC[5] = 3 ; RTC[0] = 0x0F ; RTC[0] = 0x0D
  RTC[0x57] = 0 ; RTC[0x59] = 0 ; RTC[0xD0] = 0 ; RTC[0xC0] = 0
  (0x0F -> 0x0D clears bit 1 after the 0x0F step; bits 0/2/3 stay 1)

time write 0x400283F0
  read RTC[0x10..0x15] -> snapshot
  RTC[0] = 0x0D
  RTC[0x10..0x15] = new time (the T-189 <<15 value)
  RTC[0xB0] = 1
  restore: read RTC[0] ; RTC[0] = old|8 ; RTC[0x10..0x15] = snapshot
  (restore runs on the success fall-through 0x40028464 AND the error branch 0x40028454->0x40028468)

snapshot read 0x40028490
  read RTC[0x10..0x15] -> snapshot
  RTC[0] = 0x05        <-- the only RTC[0] write with bit 3 clear
  RTC[0xB1] = 1
  poll RTC[0] bit 4
  read RTC[0x10..0x15]
  restore: RTC[0] = old|8 ; RTC[0x10..0x15] = snapshot
  (restore reachable from both the error path 0x400284FC->0x40028548 and success fall-through)

config persist 0x40028608  (bounds: len <= 0x19, off+len <= 0x1A, split at 6)
  chunk 0: read RTC[0] ; RTC[0] = old|8 ; write RTC[0x10..0x15]        (via 0x400283A4)
  chunk 1: write RTC[0x40..0x53]                                        (bare; no control write)

rtcreg 0x4031E524
  RTC[argv[0]] = argv[1]                                                (bare; no control write)

IPC opcode 5 0x40338E74
  RTC[msg[1]] = msg[2]                                                  (bare; no control write)

rtct 0x4031E060
  RTC[0xD0] = 2 ; RTC[0xC0] = 0 ; ... ; RTC[0xC0] = 0
  (the time itself goes through the cmd-0 arm -> 0x40028124 -> 0x400283F0)

RTC cmd dispatcher 0x40041550, non-zero commands
  tm == NULL : RTC[0xD0] = 0 ; RTC[0xC0] = 0
  cmd != 0   : RTC[0xD0] = 0 ; then cmd 1: RTC[0xD0] = 2 ; other: RTC[0xD0] = 6 ; RTC[0xC0] = 0
```

**The `RTC[0]` bit-3 levels.** Five writes touch `RTC[0]`: `0x0F` (init, bit 3 = 1), `0x0D`
(init and time write, bit 3 = 1), `old|8` (the gate, bit 3 = 1 by construction), and `0x05`
(read window, **bit 3 = 0**). Every data **write** to `0x10..0x15` is preceded by a state with
bit 3 = 1; the only state with bit 3 = 0 is entered by the read API and explicitly restored to
`0x0D` afterwards.

**Does the firmware restore/lock after writing?** The persist does **not** write any control
register after its data bytes, and it does **not** clear bit 3. The time API leaves `RTC[0]` at
`0x0D` (bit 3 = 1) via its restore. So the firmware's at-rest state is bit 3 = 1, not a locked
state. The persist's second chunk (`0x40..0x53`) is written with no control write at all — direct
evidence that the firmware itself relies on bit 3 remaining set across consecutive writes.

---

## 4. (b) The divergence: persist vs `rtcreg` vs IPC opcode 5

### 4.1 Instruction-level comparison at the register interface

| Step | config persist `0x40028608` | time write `0x400283F0` | `rtcreg` `0x4031E524` | IPC opcode 5 `0x4033906C` |
|---|---|---|---|---|
| mutex / open | yes (`0x4004148C`: `0x40041384` + `0x400573C0`/`0x40057460`) | yes (same wrapper) | **no** | **no** |
| bounds check | `len<=0x19`, `off+len<=0x1A` | fixed 6 | **none** | **none** |
| control write | `RTC[0] = old|8` (`0x400283CC/D0`) | `RTC[0] = 0x0D` (`0x4002842C`) | **none** | **none** |
| data write | bytes `RTC[0x10..0x15]`, then `0x40..0x53` | bytes `0x10..0x15` | one byte `RTC[argv0]]` | one byte `RTC[msg[1]]` |
| commit cmd | **none** | `RTC[0xB0] = 1` | **none** | **none** |
| restore | none (leaves `old|8`) | snapshot + `old|8` | none | none |

Both paths enter the *same* primitive `0x40057484`, which `uxtb`s both operands and drives the same
mailbox handshake. The **only** control step that the persist performs and `rtcreg` skips is the
`RTC[0]` read-modify-write that sets bit 3. The `0xB0` commit is **not** a config-write gate: the
firmware's own persist never issues it, so a chip that required `0xB0` would break the firmware's
config save. `0xB0` is specific to borrowing the mailbox for the time value.

### 4.2 Naming the gate precisely

* It is **`RTC[0]` bit 3 (`0x08`)**, written by an RMW: `read RTC[0]` (`0x400283B8`),
  `orr r1,r1,#8` (`0x400283CC`), `write RTC[0]` (`0x400283D0`).
* Bit 3 is the **only** bit that differs between the firmware's read-window state (`0x05`,
  bits 0/2 set) and its write state (`0x0D`, bits 0/2/3 set). Whether that bit is a
  write-enable, a bank-select, or a burst-direction control is the chip-semantics fact that remains
  UNKNOWN; the code pattern is "bit 3 = 1 for writes, 0 for the read window".
* The persist issues the gate **once per persist call**, before chunk 0; chunk 1 relies on the
  same state. The gate is therefore a *level*, not a per-byte strobe, as far as the firmware is
  concerned.
* `rtcreg` and IPC opcode 5 are strictly **bare**: no `RTC[0]` read, no `RTC[0]` write, no `0xB0`,
  no `0xB1`, no mutex, no bounds check.

### 4.3 Two second-order divergences (not chip gates)

1. **Mutex.** The persist path is serialized by `0x400573C0`/`0x40057460`; `rtcreg` is not. A
   concurrent read API temporarily sets `RTC[0] = 0x05`, so an `rtcreg` byte written during that
   window would run with bit 3 = 0. This is a runtime race, not a static sequence property.
2. **Length/range.** The persist validates the offset and length; `rtcreg` passes any byte index
   and value. That is T-189's finding and is unchanged.

### 4.4 Fork grade

**PASS-gated-divergence**, with the gate named as `RTC[0] |= 0x08`. The forms are **not**
control-register-equivalent: the persist writes `RTC[0]`, `rtcreg` does not. But the practical
residual is minimal, for two demonstrated reasons:

1. The at-rest state already has bit 3 = 1 (init `0x0D`; every API restore uses `old|8`; the
   persist's own chunk 1 relies on it).
2. The gate is host-composable through the same command: `rtcreg 0` (read) then
   `rtcreg 0 <v|8>` reproduces the exact RMW; `rtcreg 0 0x0d` reproduces the normal at-rest write
   state. So the divergence does not block the route; it adds commands, and the remaining question
   is purely the chip's treatment of bit 3.

---

## 5. (c) The `0x4033906C` message source and the app-side handler

### 5.1 The IPC service

`0x40338E74` is a thread body that loops on a message receive:

```
0x40338E7C  ldr r0,=0x40B5A198        ; "rtc"
0x40338E80  add r1,sp,#4              ; &channel/handle
0x40338E84  add r2,sp,#0x38           ; &payload (0x70 bytes)
0x40338E88  bl 0x40022E60             ; receive from named channel
0x40338EAC  ldr r1,[sp,#0x38]         ; opcode = payload[0]
0x40338EB4  ldrls pc,[pc,r1,lsl#2]    ; 6-entry jump table at 0x40338EBC
```

| opcode | target | action |
|---|---|---|
| 0 | `0x40338ED4` | build time (0x400280F4/0x4002CBD0), `<<15`, reply |
| 1 | `0x40338F24` | take msg[1]:msg[2] 64-bit, `>>15`, 0x40057BC4 → 0x40028124 (time write) |
| 2 | `0x40338F84` | build time (0x400281A4/0x4002CBD0), `<<15`, reply |
| 3 | `0x40338FD4` | take msg 64-bit, `>>15`, 0x40057BC4 → 0x400281E4 |
| 4 | `0x40339034` | `r0 = msg[1]`; `0x40057524(r0)`; reply value (raw register read) |
| 5 | `0x40339064` | `r1 = msg[2]`; `r0 = msg[1]`; `0x40057484(r0, r1)` (raw register write) |

`0x40022E60` is a receive-by-name API (`strcmp` against a name registry at `0x40022EBC`; the
0x70-byte payload is copied out at `0x40022F70` / `0x40023018`). Payload offsets: `[sp+0x38]` =
word 0 = opcode, `[sp+0x3c]` = word 1, `[sp+0x40]` = word 2. So opcode 5 writes
**`RTC[arbitrary byte] = arbitrary byte`** with no validation — the same bare form as `rtcreg`.

### 5.2 Who drives it

* The service is started by `0x403390C0`, reached from the init-dispatch case arm
  `0x402F39D8 bl 0x403390C0` (static call edge; runtime execution of that boot arm is not
  separately proven here).
  `0x403390C0` calls `0x4000C420(name="Rtc_resRecv", 0x19, entry=0x40338E74, 1, 0xFFE)` and logs
  `"Create RTC IPC response receive thread error !!!"` on failure, then `"amprtc init done"`.
* The channel is named **`"rtc"`**. In the whole APP slice the string `"rtc"` (`0x40B5A198`) has
  exactly **one** literal reference: the receiver at `0x403390AC`. The service entry `0x40338E74`
  has **no direct branch** into it; its only pointer is the registration word at `0x40339144`.
* **Conclusion (scoped):** no code in this image constructs a request for this channel. The
  opcode-5 sender is the channel's **peer** — another core/firmware (or a runtime-created peer) —
  not an APP function. Its identity and whether any host-influenced lane can reach it are **UNKNOWN**
  from this image. Do **not** treat opcode 5 as a host path; treat it as a second **code-level**
  raw writer whose ingress is unresolved.
* Does it write the config bytes? **Only if the peer sends index `0x10..0x15`.** The code places no
  restriction on the index, so it can write `0x11`; the APP itself never asks it to. This is the same
  chip-effect question as `rtcreg`, and it does not change the verdict.

### 5.3 The app-side handler `0x406826B8`

`0x406826B8` is not a standalone function; it is the `gs irtc set` branch of a large strcmp
dispatcher `[0x40680E4C,0x4068302C)`:

```
[0x406825E4] compare token with "irtc"   (pool 0x4068211C -> 0x40CE6F77)
[0x406825F8] compare sub-token with "get"
[0x4068264C] compare sub-token with "set"
[0x40682654] subs r8, r0, #0        ; r8 = 0 when "set" matched
[0x406826B0] mov r0, r8             ; cmd = 0
[0x406826B8] bl 0x40041550          ; RTC cmd 0 = time write
```

Dispatcher cmd 0 is the `0x40028124` time-write arm (T-189): it applies `<<15` and writes the six
time bytes, then restores the snapshot. So `gs irtc set` **cannot set `D`** and **does not leave a
config-byte change**. The `gs` group is reached from a parent dispatcher (`0x406795E0` compares
`"pbf"`/`"setup"`/`"LensSYS"`/`"gs"`), whose handler `0x4067880C` is installed into a RAM slot
`0x412C702C` by the stub at `0x4067D3D8` (called from init contexts `0x4001CDC8` and
`0x40158DB8`). The runtime invoker of that RAM slot is not traced here; it is an app-internal UI /
command dispatch, not a demonstrated host lane.

---

## 6. Verdict per the fork

| Fork option | Grade | Why |
|---|---|---|
| **PASS-bare-equivalent** | **No** | The persist writes `RTC[0]` (an RMW setting bit 3) before its bytes; `rtcreg`/IPC opcode 5 do not. The sequences are not register-level identical. |
| **PASS-gated-divergence** | **Yes** | The persist performs exactly one control step the `rtcreg` path skips: `RTC[0] |= 0x08` (bit 3) at `0x400283CC`/`0x400283D0`, issued once per persist from `0x40028640`. The second persist chunk and both time/read API restores already rely on that level. The gate is host-composable (`rtcreg 0 <v|8>`), so the divergence adds commands but does not block composition. |
| **INCONCLUSIVE (control registers opaque)** | **Only for the chip semantics.** | The *code-level* sequence is fully determined; what bit 3 *means* inside the chip and whether it is sticky or consumed by a transaction cannot be settled without the datasheet or hardware. This is the residual the on-device check must answer, and it is now a single-question residual: **with `RTC[0]` bit 3 already 1 at rest, is a bare write to `0x11` equivalent to the gated persist write?** |

**Route statement (derived, for the lead; not promoted).** `D = 1` remains host-composable at code
level through `rtcreg`. The persist difference is one host-composable control write:
`rtcreg 0 <read|8>` (or `rtcreg 0 0x0d` in the normal at-rest state). The remaining question is
narrower than T-189 left it: it is the chip's at-rest bit-3 behavior, not a missing firmware step.

---

## 7. Scoped negatives and blind spots

| # | Negative / limitation | Scope | Blind spots |
|---|---|---|---|
| N1 | 32 write sites / 16 read sites to the two mailbox APIs | every aligned word; B, BL, BLX(imm); both linked and unlinked; targets recomputed | `blx` register dispatch, computed branch targets, Thumb, other images/stages |
| N2 | No literal-word reference to `0x40057484`/`0x40057524` | all aligned words; equality with the two VAs | a pointer stored split/encoded, or a runtime-computed address |
| N3 | No direct `0x1000098x` access outside the APIs and RTC init | single-data-transfer immediates with a base resolved by `mov`/literal within 12 words | bases computed across calls, base held in a callee-saved register from far away, `ldm/stm`, `strd` |
| N4 | `0xB0`/`0xB1` each written once; persist uses neither | the same branch census | indirect writes inside a not-yet-indexed function (would still have to call the API) |
| N5 | `rtcreg` has no control write, no mutex, no bounds check | `[0x4031E524,0x4031E5D0)`; one branch site to the write API | the chip's own write-protect (hardware) |
| N6 | The persist's chunk 1 has no control write | `0x40028664..0x40028674` | a chip that auto-clears bit 3 between the two calls (runtime fact) |
| N7 | `"rtc"` channel name has one reference; no in-image sender | all aligned words equal to `0x40B5A198`; all branches/literals to `0x40338E74` | a sender that obtains the channel by a runtime-built name or a stored id; another image/core |
| N8 | `0x406826B8` reaches only the time-write path | the strcmp chain 0x406825E4–0x406826B8 and cmd 0 | the runtime invoker of the RAM slot `0x412C702C` |
| N9 | The chip meaning of `RTC[0]` bits 0/2/3, `0xB0`, `0xB1`, `0xC0`, `0xD0` | — | datasheet / hardware only |

**Runtime facts deliberately not claimed:** the chip's write-protect/bank behavior, the at-rest
`RTC[0]` value on any unit, which peer drives opcode 5, and whether the EUC/UART lane can reach the
`gs` dispatcher.

---

## 8. Alternatives considered

1. **"The persist and `rtcreg` are already equivalent."** Refuted at the register level: the
   persist performs `RTC[0]` RMW; `rtcreg` does not. Whether the difference is *functionally* inert
   is the chip question, not a code equivalence.
2. **"`0xB0` is the missing unlock/commit."** Refuted for the config path: the firmware's own
   persist never writes `0xB0`; so `0xB0` cannot be a precondition for config writes on a working
   unit. It belongs to the time-write API.
3. **"The gate is `RTC[0] = 0x0D` (the time API's value), not `old|8`."** Both set bit 3; the
   persist's form is an RMW that preserves bits 0/2, which are already 1 at rest. The register-level
   gate is bit 3; the exact value is not the point.
4. **"`0x4033906C` is a host path."** Not shown. The service is an IPC endpoint whose peer is not in
   this image; code-level write capability is established, ingress is UNKNOWN.
5. **"`0x406826B8` writes the config bytes."** No: it is `gs irtc set` → dispatcher cmd 0 → the
   time-write API, which cannot produce `D = 1` and restores the snapshot.

---

## 9. Single best next experiment

**Static first (small, ~1 function):** identify the `"rtc"` channel's peer by finding the **channel
creation/open** call that registers the name. The receiver looks the name up in a global registry
(`0x40022E60` → `strcmp` over `[entry+8]`); the creator is the missing half. Search for calls to the
IPC create/open API (the same family as `0x40022D0C`/`0x40022E60`) whose name argument resolves to a
table containing `"rtc"`, or for a boot-time table that installs it. This would say whether opcode 5
is a same-core service, a cross-core service, or a test hook — and whether its ingress is worth
pursuing. It does not change the `rtcreg` verdict.

**Then the owner-gated on-device check (unchanged in kind, narrower in question):**

1. `rtcreg 0` — read `RTC[0]`; expect `0x0D` at rest (bit 3 = 1).
2. If bit 3 is 1: `rtcreg 0x11 0x08`, `rtcreg 0x15 <sum>` (plus `0x10/0x12/0x13` as needed),
   power-cycle, read the gate byte `0x40E38074` / the packed word `0x40E4AE64`, and confirm `D = 1`.
3. If bit 3 is 0: add `rtcreg 0 0x0d` before the data writes and repeat — this distinguishes the
   gated form from the bare form directly.
4. Optionally, do the same via the IPC opcode-5 endpoint only if step 1 of the static experiment
   shows a reachable sender; otherwise leave it alone.

**Why this and not more static work:** the code-level sequence is now fully characterized; the
only remaining variable is the chip's treatment of bit 3, which no further reading of this image can
settle. The on-device test is a record edit (reversible and read-mostly) but remains an on-device
write behind the owner gate.

---

## 10. Reproduction, key ranges

```sh
python3 scripts/disassembly/t191_rtc_control.py            # 295 checks, 0 FAIL, exit 0
python3 scripts/disassembly/t191_rtc_control.py --tables   # census, sequences, divergence
python3 scripts/disassembly/t191_rtc_control.py --json     # machine-readable
```

The script verifies the slice SHA-256 through `xhalf.load_slice` before the first read (mismatch
aborts, exit 1), pins every cited word/pool/string, re-decodes every branch target mechanically,
and writes nothing to the repository, the index or the firmware. Two runs are byte-identical.

| Region | VA range | slice offset | container offset |
|---|---|---|---|
| write mailbox `0x40057484` | `[0x40057484,0x40057524)` | `[0x57484,0x57524)` | `[0x903B1A4,0x903B244)` |
| read mailbox `0x40057524` | `[0x40057524,0x400575C0)` | `[0x57524,0x575C0)` | `[0x903B244,0x903B2E0)` |
| `RTC[0]|=8` gate `0x400283A4` | `[0x400283A4,0x400283F0)` | `[0x283A4,0x283F0)` | `[0x900C0C4,0x900C110)` |
| time write `0x400283F0` | `[0x400283F0,0x40028488)` | `[0x283F0,0x28488)` | `[0x900C110,0x900C1A8)` |
| snapshot read `0x40028490` | `[0x40028490,0x40028584)` | `[0x28490,0x28584)` | `[0x900C1B0,0x900C2A4)` |
| config persist `0x40028608` | `[0x40028608,0x40028688)` | `[0x28608,0x28688)` | `[0x900C328,0x900C3A8)` |
| RTC init `0x400575E8` | `[0x400575E8,0x400576D4)` | `[0x575E8,0x576D4)` | `[0x903B308,0x903B3F4)` |
| `rtcreg` handler `0x4031E524` | `[0x4031E524,0x4031E5D8)` | `[0x31E524,0x31E5D8)` | `[0x9302244,0x93022F8)` |
| `rtct` handler `0x4031E060` | `[0x4031E060,0x4031E320)` | `[0x31E060,0x31E320)` | `[0x9301D80,0x9302040)` |
| rtc IPC service `0x40338E74` | `[0x40338E74,0x403390B0)` | `[0x338E74,0x3390B0)` | `[0x931CB94,0x931CDD0)` |
| rtc IPC init `0x403390C0` | `[0x403390C0,0x40339134)` | `[0x3390C0,0x339134)` | `[0x931CDE0,0x931CE54)` |
| `gs` group handler `0x40680E4C` | `[0x40680E4C,0x4068302C)` | `[0x680E4C,0x68302C)` | `[0x9664B6C,0x9666D4C)` |
| `gs` dispatcher `0x4067880C` | `[0x4067880C,0x4067963C)` | `[0x67880C,0x67963C)` | `[0x965C52C,0x965D35C)` |

---

## 11. Handoff

* **Result and grade.**
  **(a) PASS** — the full control-register census: 32 write / 16 read sites; five `RTC[0]` writes
  (`0x0F`, `0x0D`, `0x0D`, `old|8`, `0x05`); `0xB0`/`0xB1` once each and absent from the persist;
  no direct mailbox access outside the APIs and init.
  **(b) PASS-gated-divergence** — the persist performs `RTC[0] |= 0x08` (bit 3) once per persist
  (`0x400283B8`/`CC`/`D0`, from `0x40028640`); `rtcreg` (`0x4031E560`) and IPC opcode 5
  (`0x4033906C`) skip it. The persist's own chunk 1 shows the firmware treats bit 3 as a level;
  the gate is host-composable.
  **(c) PASS (code) / UNKNOWN (sender)** — the dynamic writer is IPC opcode 5 on the `"rtc"` channel,
  `RTC[msg[1]] = msg[2]`, served by the `Rtc_resRecv` thread created at init; the channel has no
  in-image sender. `0x406826B8` is `gs irtc set` → time write, not a config writer.
  **(d)** the chip-effect residual is **INCONCLUSIVE** and narrowed to the chip's at-rest `RTC[0]`
  bit-3 behavior.
* **New evidence:** the write/read census with resolved operands; the five `RTC[0]` writes and their
  bit-3 levels; the persist chunk-1 bare-write fact; the `0xB0`-is-not-a-config-gate fact; the IPC
  opcode table and opcode-5 semantics; the single `"rtc"` name reference and the thread registration;
  the `gs irtc set` chain.
* **Remaining uncertainty:** `RTC[0]` bit-3 semantics/stickiness (datasheet/hardware); the IPC
  channel's peer; the runtime invoker of `0x412C702C`; any concurrency race around `rtcreg`.
* **Reproducible artifacts:** `scripts/disassembly/t191_rtc_control.py` (295 checks, 0 FAIL), this
  report.
* **Failures/negatives:** no literal-word API references; no direct RTC-mailbox access outside the
  APIs/init; no in-image `"rtc"` sender; no direct branch to the IPC service.
* **Single best next experiment:** §9 — first find the `"rtc"` channel's creator/peer; then, behind
  the owner gate, `rtcreg 0` → (if bit 3 = 1) `rtcreg 0x11 8` + checksum → power-cycle → read the
  gate.
* Nothing is promoted; promotion remains with the lead after independent validation.

**Validator focus.** (1) Re-derive the 32 write sites and confirm both `B` and `BL` are counted.
(2) Re-derive the five `RTC[0]` writes and their bit-3 values; confirm `0x05` is the only one with
bit 3 = 0. (3) Re-derive the persist chunk-0 gate (`0x40028640`→`0x400283A4`) and the chunk-1 bare
tail call (`0x40028674`); confirm chunk 1 has no control write. (4) Confirm `rtcreg` and IPC opcode 5
have exactly one write-site each and no `RTC[0]`/`0xB0`/`0xB1` access. (5) Re-derive the opcode
table, the payload offsets (`+0x38/0x3c/0x40`), and the single `"rtc"` name reference. (6) State
separately what would disprove the chip-effect residual: a datasheet showing bit 3 is a per-write
strobe, or an on-device read showing `RTC[0] != 0x0D` at rest.
