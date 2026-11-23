# T-194 — the `"rtc"` IPC channel: no in-image creator (create-census + verdict)

**Task:** T-194 (Linear `XHF-349`). **Investigator:** disassembly-analyst. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`); offline, read-only
static analysis. No device, hardware, network, emulation, firmware execution, or writes under
`firmware/`. **The UPD slice was not opened.** Region is disjoint from T-192; no `T-192-*` /
`t192_*` file was read or written. Nothing here is promoted; the lead owns canonical grades.

**Question (one, falsifiable).** T-191 (sealed @ `3588f6b`) found the second bare-RTC-write path —
**IPC opcode 5 on the channel named `"rtc"`** (`0x4033906C`: `RTC[msg[1]] = msg[2]`, no validation;
service thread `"Rtc_resRecv"` created by `0x403390C0` from the init-dispatch arm `0x402F39D8`) —
with **no in-image sender** and the `"rtc"` name having exactly one literal reference (the receiver).
The receive-by-name registry is at `0x40022EBC`; the **creator** was the missing half. Is any channel
named `"rtc"` created anywhere in this image?

---

## 0. Outcome

| Fork | Verdict |
|---|---|
| **(a) create censused** | **PASS.** The named-resource registry has exactly **one** builder — `initResInfo` `0x4005202C(table, count)` — with exactly **one** caller, `ampIpcInit` `0x40022778`, reached through the 8-entry API-alias thunk `0x402F38D8` from exactly **two** init sites (`0x402957EC`, `0x40644D9C`). Both sites pass **31 name pointers** (`count = 0x1F`) copied from static tables (`0x40B30868`, `0x40C13640`) whose contents are **byte-for-byte identical**. **`"rtc"` is not among them.** 30 distinct names; `nand` is listed twice. |
| **(b) creator exists?** | **No.** No third call site, no function-pointer alias, no MOVW/MOVT construction, and no message handler that inserts a name. The build sits behind `ampIpcInit`'s once-only guard, so even both init sites cannot extend the list. |
| **(c) consequence** | **PASS-no-in-image-creator.** `ampIpcResRecv("rtc", …)` cannot resolve a name that is not in the array: the lookup exhausts `count` and returns **−6**. The receiver's non-zero branch logs and **loops back to the same receive**, so opcode 5's dispatch (`0x40338EB4`) is **statically unreachable in this image**. The second, message-driven D-setter ingress does not exist in-image; the opcode-5 path closes as APP context. |
| **(d) verdict** | **PASS-no-in-image-creator.** Not host-influenced: there is no in-image create path, no create-by-message path, and the only name-consumer besides the receiver (the `"Inquiry"` responder) only *reads* the array. |

**Why this matters (for the lead).** Finding F72's composed D-setter (`rtcreg`) is unchanged. The
second code-level raw writer found by T-191 is not merely "sender unknown": the channel it listens on
is **never created by this image**, so its ingress is not a hidden host lane — it is an absent one.
The D-setter arc's last open ingress question resolves to *closed*, with one named residual (a
cross-image writer of an APP heap structure; §6).

---

## 1. Inputs, tools, method

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Provenance | `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`; 14,910,464 B (`0xE38400`) |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-hashed at load; mismatch aborts (exit 1) |
| Function index | `research/tooling/firmware-2.00-app-index.json` SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5`, 38.5 % coverage — **orientation only**; every claim below is re-derived from bytes |
| Tools | Python **3.14.6**; `scripts/analysis/xhalf.py` (hash-pinned slice, VA translation, branch targets); this task's script `scripts/disassembly/t194_rtc_channel.py` (explicit A32 masks: B/BL/BLX(imm), LDR-literal, STR/LDR-immediate, MOV/MVN-immediate, MOVW/MOVT, block loads). Capstone **5.0.7** was used only as an interactive cross-check while reading; the committed script depends on neither Capstone nor a disassembler. |
| Command | `python3 scripts/disassembly/t194_rtc_channel.py` → **65 checks, 0 FAIL, exit 0**; `--tables` prints the census; `--json` is machine-readable. Two runs are byte-identical. |

Address convention: `va = 0x40000000 + slice offset` (`xhalf.VA_BASE`; the link base the image's
reset code installs in `VBAR`; the physical load address remains **UNKNOWN**). Slice offset
`= va − 0x40000000`; container offset `= 0x8FE3D20 + slice offset`. Every range is **end-exclusive**.

**Census methodology (what it sees and what it does not).**

* **Branch census:** every aligned 32-bit word is tested with the full A32 predicate — cond ≠ `0xF`,
  bits 27:25 = `101` for `B`/`BL` (bit 24 distinguishes them), and `BLX(imm)` (cond = `0xF`, same
  bits) — and the target is recomputed from `imm24` (plus `H<<1` for BLX). **Both `B` and `BL` count**,
  because a tail branch is how the alias table forwards into the API (this is exactly why the
  committed index — direct `BL`/`BLX(imm)` edges only — records **0 callers** for `ampIpcInit`).
* **Literal census:** every aligned word is compared with candidate VAs; a hit is then treated as a
  pool value and its `LDR`-literal users are located by decoding `P=1,W=0,L=1,Rn=PC` with both `U`
  directions.
* **Address construction:** MOVW/MOVT pairs are paired within a 16-byte window and tested against the
  candidate VAs.
* **Argument provenance:** the immediate/literal arguments at each init call site are resolved
  (memcpy length, count, table pointer) and the table contents are read as data.

---

## 2. Claim index

| ID | Claim | Status |
|---|---|---|
| T194-C1a–l | Provenance; 86 pinned instruction words, 13 pool words, 8 strings; decoder self-tests and two negative controls | PASS |
| T194-C2a–o | `initResInfo` is the registry builder (3 allocations, name array, count); `ampIpcInit` forwards its args and is idempotent; `strcmp` is a correct byte comparison | PASS |
| T194-C3a | The 8-entry `B`-thunk alias table `0x402F38D8..0x402F38F4` maps entry 0 → `ampIpcInit` | PASS |
| T194-C4a–j | Call census: exactly one branch into `ampIpcInit` (the thunk), one into `initResInfo` (`ampIpcInit`), two into the thunk (`0x4029580C`, `0x40644DD0`); no literal alias, no MOVW/MOVT construction; both sites pass 31 pointers from a `0x7C`-byte table | PASS |
| T194-C5a–h | The two name tables are content-identical, 31 slots / 30 distinct, all in-slice, printable, `"rtc"` absent (case-insensitive), `"upgrade"` present as a positive control; the `"rtc"` string has exactly one literal word | PASS |
| T194-C6a–l | The receiver's name, its lookup into that exact array, the −6 not-found return, the log-and-retry loop, opcode 5's site, and the RTC init step's thread-only creation | PASS |
| T194-C7a–f | Registry-writer census: 4 pool uses of `0x40E4E574`, 14 of `0x40E4E570`; the only store to `[0x40E4E570+4]` is `initResInfo`; no other writer of `[registry+4]`/`[registry+8]`; three allocations, semaphore array at `+0xC` | PASS |

---

## 3. The create chain, with link grades

```
[init site A]  0x402957EC   memcpy(sp+0xC, 0x40B30868, 0x7C); ampIpcInit(sp+0xC, 0x1F)
[init site B]  0x40644D9C   memcpy(sp+0x4, 0x40C13640, 0x7C); ampIpcInit(sp+0x4, 0x1F)
        │ DIRECT (BL)
        ▼
  0x402F38D8   b 0x40022778            ← 8-entry API-alias thunk table
        │ DIRECT (B; LR untouched, so it is a transparent call)
        ▼
  0x40022778   ampIpcInit(nameTable, count)
        │ guard: if [0x40E4AFC4] != 0 → "%s has been called, do nothing"; return 0
        │ DIRECT (BL, r0/r1 forwarded by mov r0,r7 / mov r1,r6)
        ▼
  0x4005202C   initResInfo(nameTable, count)
        ├ malloc(0x10F0)                → [0x40E4E574]        registry struct
        ├ malloc(count*0x20)            → [reg+8]             name array (0x20-B entries)
        ├ memset(array, 0, count*0x20)
        ├ for i in [0,count): memcpy(&array[i*0x20], table[i], strlen(table[i]))
        ├ malloc(count*4)               → [reg+0xC]           per-name semaphores
        └ [reg+4] = count
```

The registry struct itself is `0x10F0` B = `0x10` header + 18 × `0xF0` message blocks, with the
header `+0` mutex, `+4` count, `+8` name-array pointer, `+0xC` semaphore-array pointer.

| Link | Grade | Raw evidence |
|---|---|---|
| site → thunk | **DIRECT** | `0x4029580C EB017831` (`BL` → `0x402F38D8`); `0x40644DD0 EBF2BAC0` (`BL` → `0x402F38D8`) |
| thunk[0] → `ampIpcInit` | **DIRECT** | `0x402F38D8 EAF4BBA6` (`B` → `0x40022778`) |
| `ampIpcInit` → `initResInfo` | **DIRECT** | `0x400227C8 EB00BE17` (`BL` → `0x4005202C`); args `0x400227C0 E1A00007`, `0x400227C4 E1A01006` |
| table pointer | **DATA FLOW** | `0x402957FC E59F107C` → pool `0x40295880` = `0x40B30868`; `0x40644DAC E59F1050` → pool `0x40644E04` = `0x40C13640` |
| count | **DIRECT (immediate)** | `0x40295808 E3A0101F`, `0x40644DC8 E3A0101F` (`r1 = 0x1F`); memcpy length `0x402957F4`/`0x40644DB0` = `0x7C` = 31 × 4 |
| table[i] → registry entry | **DATA FLOW** | `0x400520E4 E7987104` (`ldr r7,[r8,r4,lsl #2]`), `0x400520F4` strlen, `0x400520F8` stride `0x20`, `0x40052108` memcpy |
| which init site actually executes | **UNKNOWN** | static edges only; no runtime evidence, and neither site is required — both carry the same table |

`ampIpcInit` is guarded (`0x4002278C E3530000` / `0x40022790 0A000004` → early return; flag set at
`0x40022850 E5853000`), so the second site cannot append or replace the list. `initResInfo` has no
other caller, and `initResInfo`'s registry-pointer store (`0x4005204C E5850004`) is the **only** store
to `[0x40E4E570+4]` in the slice within a bounded scan of every use of that global.

---

## 4. (a) The create census — every channel name created in-image

Both init sites pass identical lists (verified string-by-string; `T194-C5b`). The table is static data
in the image: table A `[0x40B30868,0x40B308E4)`, table B `[0x40C13640,0x40C136BC)`.

| idx | name | idx | name | idx | name |
|---|---|---|---|---|---|
| 0 | `inquiry` | 11 | `stream` | 22 | `tul2_T` |
| 1 | `demo1` | 12 | `video0` | 23 | `tul2_L` |
| 2 | `demo2` | 13 | `video1` | 24 | `tul3_T` |
| 3 | `frame_send` | 14 | `video2` | 25 | `tul3_L` |
| 4 | `nand` | 15 | `video3` | 26 | `tul4_T` |
| 5 | `ampfs` | 16 | `alsa` | 27 | `tul4_L` |
| 6 | `nand` (duplicate) | 17 | `ampgpio` | 28 | `tul5_T` |
| 7 | `upgrade` | 18 | `tul0_T` | 29 | `tul5_L` |
| 8 | `power_I2L` | 19 | `tul0_L` | 30 | `end` |
| 9 | `power_L2I` | 20 | `tul1_T` | | |
| 10 | `boot_trace` | 21 | `tul1_L` | | |

**Caller of record:** `ampIpcInit` `0x40022778` via thunk `0x402F38D8`, from init site A `0x402957EC`
and init site B `0x40644D9C`. **Index `"rtc"` is absent** (`T194-C5e`, `T194-C5g`). Positive control:
`upgrade` is present (`T194-C5f`), so a failed table read would fail the check rather than silently
produce an empty list.

**Who *reads* the array (for completeness, no inserts):** `ampIpcResRecv` `0x40022E60` (linear strcmp
over `[reg+8]`, `count` from `[reg+4]`, stride `0x20`); `procInquiry` `0x4002306C` (the `"Inquiry"`
responder strcmp's the *message bytes* against the same entries at `0x400230B4` and replies with the
resolved index — it never writes an entry). No other reader, no writer beyond `initResInfo`.

---

## 5. (c) Consequence for the opcode-5 path

```
0x40338E7C  ldr r0,=0x40B5A198            ; "rtc"   (the only literal word for this string)
0x40338E88  bl  0x40022E60                ; ampIpcResRecv("rtc", &optId, &payload)
0x40338E8C  cmn r0,#2 ; beq 0x40338E7C    ; quiet retry on -2
0x40338E98  cmp r0,#0                     ; any other error:
0x40338EA8  bne 0x40339098                ;   log "[error]%s %d ret:%d" (line 0x49)
0x4033909C  b   0x40338E7C                ;   …and retry the same receive
```

`ampIpcResRecv` resolves `r0` (name) against `[reg+8]`/`[reg+4]`. With `"rtc"` absent the loop runs
`count = 31` comparisons and falls through to `0x40022F04 E3E06006` (`MVN r6,#6` → **−6**, logged with
`optId:-1`). The receiver's non-zero branch then logs and **branches back to the same receive**
(`0x4033909C EAFFFF76` → `0x40338E7C`).

**Therefore, statically:**

1. The channel is never registered in this image, so the name lookup cannot succeed.
2. `ampIpcResRecv` never returns 0 for this name, so the opcode dispatch at `0x40338EB4`
   (`ldrls pc,[pc,r1,lsl #2]`) is never reached and opcode 5 (`0x4033906C`,
   `RTC[msg[1]] = msg[2]`) is **statically unreachable in this image** (given the registry built
   once at init).
3. The receiver thread is created (`0x40339108 EBF34CC4` → `0x4000C420`; entry word `0x40339144` =
   `0x40338E74`); statically, a failed lookup is routed to the log-and-retry loop rather than to the
   dispatch. The RTC init step `0x403390C0`
   contains **no** channel-create call (`T194-C6j`, `T194-C6k`).
4. No message source can make it succeed: the only message-driven handler that touches the namespace
   (`procInquiry`) reads it. There is no "create channel" message opcode in this image.

**Classification.** The `"rtc"` channel is **external/absent**, not merely sender-less. The opcode-5
path closes as **APP context**: it is a second *code-level* raw writer (as T-191 established) whose
*ingress does not exist in this image*. It does not change the F72/`rtcreg` D-setter picture and must
not be treated as a host path.

---

## 6. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | Exactly one registry builder (`initResInfo`), one caller (`ampIpcInit`), two init sites | every aligned word; `B`, `BL`, `BLX(imm)`; targets recomputed | computed branch targets, `BX`/`BLX`-register dispatch, Thumb, non-word-aligned code, other images |
| N2 | No literal word and no MOVW/MOVT pair builds `0x40022778`, `0x4005202C` or `0x402F38D8..F4` | all aligned words; 16-byte pairing window | an address derived through other arithmetic (e.g. from a base register) |
| N3 | `"rtc"` absent from both 31-slot tables | 62 pointers, resolved as C strings, compared byte-for-byte and case-insensitively | a name assembled at runtime (no such code found), a peer-written entry |
| N4 | No writer of `[registry+4]` (count) or `[registry+8]` (name array) beyond `initResInfo` | 4 pool uses of `0x40E4E574`; bounded forward windows with register-redefinition invalidation; apparent `[r4,#4]`/`[r4,#8]` stores at `0x40052920/38` are queue-block fields after `r4` is re-pointed | a store reached through a long register chain or across a call |
| N5 | No create-by-message handler | `procInquiry` `0x4002306C`, `ampIpcInquiry` `0x40022B08` fully read | an opcode inside a *different* IPC implementation |
| N6 | The receiver never resolves the name | lookup loop `0x40022EBC..0x40022EEC`, −6 path `0x40022F04` | runtime patching; a different registry instance |
| N7 | **Cross-image creator** | none found; the registry pointer is a malloc'd, APP-private global (`0x40E4E574`) with no publish step observed | **not positively excluded.** A peer core that shares RAM and knows the pointer could in principle write the array/count; no such protocol was found here. UPD/other images were **out of scope** by charter |
| N8 | Runtime execution of either init site / of the RTC init step | static edges only | boot-path selection on this product |

The allocation arithmetic (`0x10F0` = `0x10` + 18 × `0xF0`) gives 18 message blocks while the
namespace holds 31 names; how names beyond the block set are serviced is **not** resolved here and
does **not** affect the verdict (the name still must exist in the array to be found).

---

## 7. Alternatives considered

1. **"The 31-name table is a sender-side list; receive names come from elsewhere."** Refuted: the
   receiver's own lookup reads `count` from `[reg+4]` and entries from `[reg+8]`, and those are
   exactly what `initResInfo` writes from that table (`T194-C6c`, `T194-C2g/H/K`).
2. **"Another init site passes a different table."** Refuted: the two sites' tables are identical
   string-for-string, and `ampIpcInit`'s idempotence guard prevents a second build anyway.
3. **"A channel is created lazily on first receive."** Refuted for this API: a failed lookup returns
   −6; there is no insert path. (Compare `open(O_CREAT)` semantics — not present here.)
4. **"`procInquiry` adds names requested by the peer."** Refuted: it only strcmp's and replies.
5. **"The receiver is dead, so the whole finding is moot."** The conclusion is the same either way,
   but note the thread *is* created and loops; the code is live, the *channel* is not.
6. **"Cross-core creation explains the missing name."** Architecturally unlikely (heap pointer, no
   publish step, no mutation protocol) but not excluded — retained as N7.

---

## 8. Single best next experiment

**Static, ~1–2 functions, no new charter needed:** close N7 by testing whether the registry pointer or
its array is ever *published* to the peer core — i.e. whether any of `0x40E4E570/0x40E4E574/0x40E4E578`
(or the registry struct address) is stored into a fixed-address shared structure used by the doorbell
path (T-174's `0x10401F00` peer lane). A cheap, decisive form: list every store whose *value* is a
pointer derived from `0x40E4E574` or from the `0x4005202C` return, and check what address it lands in.
If nothing publishes it, N7 is positively excluded for this image and the opcode-5 path can be marked
closed outright.

**Not proposed:** any UPD/other-image work (needs a new charter), any on-device step (unchanged owner
gate), or re-derivation of T-191's control-register census.

---

## 9. Reproduction and key ranges

```sh
python3 scripts/disassembly/t194_rtc_channel.py            # 65 checks, 0 FAIL, exit 0
python3 scripts/disassembly/t194_rtc_channel.py --tables    # census, globals, store scan
python3 scripts/disassembly/t194_rtc_channel.py --json      # machine-readable
```

The script verifies the slice SHA-256 through `xhalf.load_slice` before the first read (mismatch
aborts, exit 1), pins every cited word/pool/string, re-decodes every branch target mechanically, and
writes nothing to the repository, the index or the firmware. Two runs are byte-identical.

| Region | VA range (end-exclusive) | slice offset | container offset |
|---|---|---|---|
| `initResInfo` `0x4005202C` | `[0x4005202C,0x400521CC)` | `[0x05202C,0x0521CC)` | `[0x9035D4C,0x9035EEC)` |
| `ampIpcInit` `0x40022778` | `[0x40022778,0x40022860)` | `[0x022778,0x022860)` | `[0x9006498,0x9006580)` |
| alias table `0x402F38D8` | `[0x402F38D8,0x402F38F8)` | `[0x2F38D8,0x2F38F8)` | `[0x92D75F8,0x92D7618)` |
| init site A `0x402957EC` | `[0x402957EC,0x40295880)` | `[0x2957EC,0x295880)` | `[0x927950C,0x92795A0)` |
| init site B `0x40644D9C` | `[0x40644D9C,0x40644DFC)` | `[0x644D9C,0x644DFC)` | `[0x9628ABC,0x9628B1C)` |
| name table A | `[0x40B30868,0x40B308E4)` | `[0x0B30868,0x0B308E4)` | `[0x9B14588,0x9B14604)` |
| name table B | `[0x40C13640,0x40C136BC)` | `[0x0C13640,0x0C136BC)` | `[0x9BF7360,0x9BF73DC)` |
| `ampIpcResRecv` `0x40022E60` | `[0x40022E60,0x40023054)` | `[0x022E60,0x023054)` | `[0x9006B80,0x9006D74)` |
| `strcmp` `0x40021768` | `[0x40021768,0x40021784)` | `[0x021768,0x021784)` | `[0x9005488,0x90054A4)` |
| rtc receiver `0x40338E74` | `[0x40338E74,0x403390B0)` | `[0x338E74,0x3390B0)` | `[0x931CB94,0x931CDD0)` |
| rtc init `0x403390C0` | `[0x403390C0,0x40339134)` | `[0x3390C0,0x339134)` | `[0x931CDE0,0x931CE54)` |

---

## 10. Handoff

* **Result and grade.** **(a) PASS** — create census complete: one builder (`initResInfo`), one caller
  (`ampIpcInit`), two init sites, **31 name slots / 30 distinct**, `"rtc"` absent.
  **(b) No creator.** **(c) PASS-no-in-image-creator** — `ampIpcResRecv("rtc")` returns −6 and the
  receiver loops; opcode 5 is statically unreachable. **(d) PASS-no-in-image-creator.**
* **New evidence.** The registry builder and its three allocations; the API-alias thunk table that
  hides `ampIpcInit` from a `BL`-only index (2 sites, both with identical static tables); the complete
  31-name census; the reader/writer split (only `initResInfo` writes; `procInquiry` reads); the −6
  not-found path and the receiver's log-and-retry loop; the RTC init step's thread-only creation.
* **Remaining uncertainty.** (1) N7 — whether the registry pointer is published to a peer core
  (§8 test). (2) Which init site runs at boot (irrelevant to the name set). (3) How names beyond the
  18 message blocks are serviced (does not affect the verdict).
* **Reproducible artifacts.** `scripts/disassembly/t194_rtc_channel.py` (65 checks, 0 FAIL), this
  report. Commit URL(s) in the handoff message.
* **Failures/negatives.** No third create call site; no function-pointer alias (literal or MOVW/MOVT);
  no create-by-message handler; `"rtc"` absent from both tables; no writer of the registry count or
  name array outside `initResInfo`; no create call from the RTC module.
* **Single best next experiment.** §8 — test whether the registry pointer/array is published to the
  peer-core lane; that would positively close N7.
* Nothing is promoted; promotion remains with the lead after independent validation.

**Validator focus.** (1) Re-derive the branch census into `0x40022778` (expect exactly `0x402F38D8`)
and into `0x4005202C` (expect exactly `0x400227C8`), counting **both `B` and `BL`**. (2) Re-read both
`0x7C`-byte tables and confirm the 31 strings and the absence of `"rtc"` (positive control:
`"upgrade"`). (3) Confirm `initResInfo`'s store `0x4005204C` targets `0x40E4E574` and that
`ampIpcResRecv` reads `count`/array from `[reg+4]`/`[reg+8]` with stride `0x20`. (4) Confirm the −6
return and that the receiver's error branch loops back to the receive. (5) Check the two excluded
apparent stores (`0x40052920`, `0x40052938`) really follow a redefinition of `r4`. (6) State
separately what would overturn the verdict: an in-image writer of the registry array or count, a
third create site, or evidence that a peer core writes the APP heap structure.
