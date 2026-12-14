# T-409 — the `H:\` write lane: who consumes the registered `state+0x20` name, and does any of it write?

**Task:** T-409 (Linear `XHF-649`). **Role:** `disassembly-analyst` (continuing session).
**Date:** 2026-12-13. **Mode:** offline, read-only, in-slice. No camera, no live work, no build,
no new extraction; the `.brn` route untouched.

**Question.** The T-407 validation (commit `5cd8613`, `research/validation/T-407.md`, Failure
X116) refuted the single-op-write reading: opcode `0x9040` *registers* a name at `state+0x20`
and creates no file. Does **any** `H:\` write lane exist — i.e. does the data-phase consumer of
`state+0x20` perform an `fopen`/`fwrite`-class creation/write of `H:\<name>`, driven by a
host-reachable op sequence, with `H:\FW_TEMP.DAT` nameable as the target?

**Verdict (two layers, graded separately).**

| Layer | Verdict | Grade |
|---|---|---|
| **In-slice (ThreadX APP)** — the data-phase consumer of `state+0x20` | The consumer set of `state+0x20` is **registration + echo + OTA-verify-input only**. **No in-slice `fopen`/`fwrite`-class consumer exists.** | **PASS** (10 checks, 9 byte mutants) |
| **Cross-image** — where the actual `H:\<name>` write lands | The disk write is the **Linux `AbilityWiFi` daemon `0x71A74`** (`fopen("/media/diskh/<name>","a")`), driven by ops `0x9041`/`0x9042`, consuming the **ThreadX-echoed** name (`state+0x23`), not `state+0x20` directly. `H:\FW_TEMP.DAT` is nameable (11 chars ≤ `0x28`). | Structurally **DIRECT** (reused T-139/T-144 L10); **runtime liveness UNKNOWN** |

**Implication for the strategy package's option (B).** As a **ThreadX-controlled single-op**
write (`0x9040` creates `H:\FW_TEMP.DAT`), option (B) **closes** — the case is query/registration
only, and no in-slice consumer writes the name. As a **host-reachable `H:\<name>` write lane**,
option (B) is **not** closed by the in-slice evidence: a write lane exists, but its executor is
the Linux daemon, with its remaining unknowns stated (§9). Option mapping and strategy are the
lead's / owner's; this report is descriptive.

---

## 1. Provenance

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` — 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-hashed by `xhalf.load_slice`) |
| VA model | `VA = 0x40000000 + file_offset` (PROVISIONAL, carried as in all prior reports; every claim below is offset-based and model-independent) |
| Tooling | `scripts/analysis/xhalf.py` (hash-pinned slice loader + `literal_refs` only); own A32 decoders and censuses in `scripts/disassembly/t409_hwrite_consumer.py` (SHA-256 below). All ranges end-exclusive. |
| Script | `scripts/disassembly/t409_hwrite_consumer.py` — SHA-256 `dc6e4ea1600558c429a398db51a05f806688a6223a6ca9873f8cb04400bdc322`; default stdout `4ef6e2c3…550bb2`, self-test `8b1e069e…6336542`; deterministic (two runs byte-identical) |

**Corrections carried from the T-407 validation** (folded into this report, not re-litigated):
the `0x4057ECD0` call is a PIMA path-lookup query on `H:\FW_DUMMY.TMP` (op `0x202`), **not** an
open; the destination is `memcpy`'d to `state+0x20` *after* that call; `[0x413DA514]==1` is not a
dispatcher gate (both head legs converge at `0x40580380`); the WiFi-only transport is
**PROVISIONAL** (Confirmed item 30 / T-142 / T-269 / T-273); the name `FW_TEMP.DAT` is **11** chars.

---

## 2. The consumer census of `state+0x20` — the core

`state` base = `0x413DA514`; the registered `"H:\<name>"` is a `0x28`-byte buffer at
`state+0x20 = 0x413DA534`.

### 2.1 Whole-word census — the address has exactly one literal

| Fact | Evidence |
|---|---|
| Exactly **one** aligned word in the 14,910,464 B slice equals `0x413DA534` | `[0x40579E10]` — the getter's literal pool. No code can load the *address of the name* as a 32-bit literal except the getter. |
| The getter `0x40579E08` | `E59F0000` `ldr r0,[pc]` (pool `0x40579E10 = 0x413DA534`); `E12FFF1E` `bx lr`. Returns the name pointer. |
| Getter callers (whole slice, BL + BLX(imm)) | **exactly** `BL 0x404DE174` and `BL 0x404DE194`; `BLX(imm) = []`. |
| Getter address materialised indirectly? | aligned words `== 0x40579E08` = `[]`; `movw #0x9E08` = `[]`. No function-pointer/table indirection. |

### 2.2 Base-register trace — only the writer and the echo touch the name bytes

A bounded alias trace over all **178** LDR-literal sites that load `0x413DA514` (call-clobber of
`r0-r3,r12`, kill-on-Rd-write, `mov`/`add #0` aliasing) finds the accesses to `state+[0x20,0x28)`:

| VA | Access | Meaning |
|---|---|---|
| `0x4057ECE4` | `add r0,r5,#0x20` → `0x413DA534` | `0x9040` writer: `memset` destination |
| `0x4057ED00` | `add r0,r5,#0x20` → `0x413DA534` | `0x9040` writer: `memcpy` destination |
| `0x40579D18` | `add r1,r4,#0x23` → `0x413DA537` | reply builder: reads `state+0x23` (the echo) |

No other reader of the name bytes. (The trace is corroborative; §2.1's one-word census already
bounds any reader to the getter. The one earlier false positive, a `+0x30` at `0x40581410`, is a
reassigned `r3` storing to `0x40E0F540`, not the state base — excluded by kill-on-write and by the
`0x20..0x28` window.)

**So the entire consumer set of `state+0x20` is: the `0x9040` writer, the `0x40579D00` echo-reader
(`state+0x23`), and the getter `0x40579E08` with its two callers.** Nothing else reads it.

---

## 3. The two getter consumers — both read-only

### 3.1 Site A — log only (`0x404DE174`)

`0x404DE174 bl getter` → `0x404DE178 E1A01000 mov r1,r0` (name) → `0x404DE17C` LDR-literal pool
`0x404DE744 = 0x40BBB662` = `"\x1b[32mMSG_UI_WIFI_APCMD_FW_UPDATE_START [%s]\n\x1b[m"` →
`0x404DE180 bl 0x40004064` (printf-class). **Logs the name; opens/writes nothing.**

### 3.2 Site B — OTA signature-verify request (`0x404DE194`)

`0x404DE194 bl getter` → `0x404DE198 bl 0x404869CC`. In `0x404869CC`
(`[0x404869CC, 0x40486CDC)`, `push {r4-r7,lr}` `E92D40F0` … `pop` `0x40486CDC`):

- `0x404869D8 E1A06000 mov r6,r0` — keeps the name in the callee-saved `r6` (no instruction writes
  `r6` before `0x40486B24`);
- the flow logs `"**** WifiFW Upgrade done. wait PWR key..."` and, at `0x40486B20 E1A00006 mov
  r0,r6` / `0x40486B24 bl 0x40583FC0`, passes **the name** to the OTA verifier.

`0x40583FC0` (`[0x40583FC0,0x40584088)`, `push {r0-r2,r4-r5,lr}` `E92D4037` … `pop` `0x40584088`) is
`NetLib_Wifisystem_OTAFWVerify`: it logs `"Verify OTA FW [%s] [%d]"` and calls
`WifiInterface_FWVerifyStart` (the Linux OTA-verify request) via `0x404C9C38`/`0x404CA1DC`. It
does **not** open the file locally — the read/verify is done by the Linux service
(T-405 §2.1, `HceWiFi_OTA_FW_SignatureVerify_Start`, `H:`→`/media/diskh/%s`).

**Census:** neither `0x404869CC` nor `0x40583FC0` contains a `BL`/`BLX(imm)` to the open wrapper
`0x4013F4AC`, `vfs_open_like` `0x4001019C`, or `fwrite` `0x4013F598`. The name is consumed as a
**verify input**, not written.

**Driving sequence (part of the question).** Both getter sites sit in the UI WiFi-AP command
dispatcher `0x404DB500`, whose own callers include `0x4057E89C` and `0x4057E938` — the vendor
dispatcher `Customer_Opration_Handle` (`0x4057AE4C`) invokes it **synchronously** with FW-progress
message IDs `0xfc000131` (`0x4057E890`) and `0xfc000132` (`0x4057E930`), from the case block that
precedes the `0x9040` registration case. So the name consumer is reached from the host packet path
(packet engine → vendor dispatcher → UI dispatcher). The exact vendor opcode of that block is a
minor UNKNOWN (the block is inside `[0x4057DF6C,0x4057E9E0)`, the `0x9056`-class case); the
registration itself is `0x9040` (§4).

---

## 4. In-slice file-op censuses — none writes the name

### 4.1 The `0x9040` case is registration-only

Case extent `[0x4057E9E0,0x4057EE40)` (push/pop-verified by T-407). Reproduced file-op
`BL`s:

| VA | Target | Role |
|---|---|---|
| `0x4057EC50` / `0x4057ED54` | `0x4013F604` close | close probe handle |
| `0x4057ECB8` | `0x4013F4AC` open | open `H:\FW_DUMMY.TMP`, mode `4` — **space probe** |
| `0x4057ECD8` | `0x405E6A18` PIMA query | path-lookup query on `H:\FW_DUMMY.TMP` (op `0x202`, T-407 §2.4) |
| `0x4057ED80` | `0x40140948` unlink | delete the probe |

Destination registration: `0x4057ECE4 add r0,r5,#0x20` + `0x4057ECEC bl 0x4000CDF0` (`memset`
`state+0x20`, `0x28`) and `0x4057ED00 add r0,r5,#0x20` + `0x4057ED04 bl 0x40008B8C` (`memcpy`
`state+0x20 ← formatted "H:\<name>"`). **No `fwrite` (`0x4013F598`) `BL` is in the case.**

### 4.2 The only in-PTPIP `fwrite` targets a fixed RAM path

Whole-slice `BL`/`BLX(imm)` census to `fwrite` `0x4013F598` inside the PTPIP module
`[0x40577000,0x40583000)` = **exactly** `0x4057E218`. Its path is
`0x4057E1D0 ldrne r0,=0x413DA6B5` (fixed RAM buffer, **not** `0x413DA534`) or a stack buffer,
selected by `[state+0x1A0]`. Context strings are `wCurDirKey`, `Film_State`, `ExPartialObj`,
`Dir key` — the **directory-key / film-state / partial-object metadata rewrite** (read whole file,
modify, write back), keyed on a fixed internal path, not the registered name. (Only one aligned
word equals `0x413DA6B5`; no `state+0x1A0/0x1A1` store is reachable from any of the 178 base loads.)

### 4.3 The echo is not a write

`0x40579D00` (`[0x40579D00,0x40579D30)`, T-141/T-142 validated): `0x40579D18 add r1,r4,#0x23`
(`state+0x23`), `mov r2,#0x25`, `bl memcpy` → `reply+4`. This copies the registered name (minus
`"H:\"`) into a **reply buffer** for the peer. No file op.

---

## 5. Gates before the name is used

- **Request shape** (T-407 §2.2): the `0x9040` case requires `[sb+0xC]==0` and `[sb+0x10]==0`
  (else the `0x4057ED90` error reply). Name source `[sb+0x58]` length / `[sb+0x59]` bytes
  (UTF-16LE), converted to ASCII, **capped at `0x28` chars** (`0x4057EB64 cmp r3,#0x28`).
- **No path/extension filter**: literal/immediate census over the case finds no `.DAT`, no `.`, no
  blacklist (T-407 §2.2); the conversion loop contains no such compare. The drive is hardcoded
  `"H:\%s"` (`0x40BDA6DF`); the request **StorageID is log-only** (`0x4057EA6C`), not an argument
  to the `snprintf`.
- **Name fit:** `FW_TEMP.DAT` = **11** chars; formatted `H:\FW_TEMP.DAT` = 14 bytes — inside both
  the `0x28` conversion cap and the `0x28` `snprintf` destination. **So the name is registerable
  as the target** by `0x9040`. (Registration ≠ write; see §4.)

---

## 6. The cross-image writer (referenced; out of the APP slice)

The **actual** `H:\<name>` disk write is the Linux `AbilityWiFi` daemon, already mapped and
validated in T-139/T-144 (reused here, not re-derived):

| Link | Fact | Source |
|---|---|---|
| L8 | `0x9040` request string → `"H:\%s"` → `state+0x20 = 0x413DA534` | T-142/T-144 |
| L9 | Linux `0x5152` → `0xF80E` (`SEND_OBJECT_INIT`) → ThreadX `0x405B73BC` → `0x40579D00` → `state+0x23` (`0x413DA537`) → `reply+4` | T-141/T-142 |
| L10 | Linux `reply[0x1C]` → `snprintf("/media/diskh/%s")` → `fopen(path,"a")` + write chunks | T-139 §3/§4 |
| driver | Linux receive callback `0x72218`: **`0x9041`/`0x9042` → `0x71A74(pkt,len)`** (the write path); `0x9040` → `memset(0x1CD4F8)` (reset the cached name) | T-139 §4 |

So the op sequence that reaches a write to `H:\<name>` is: **`0x9040`** (name → `state+0x20`,
echoed to Linux) then **`0x9041`/`0x9042`** (data chunks → Linux `0x71A74` →
`fopen("/media/diskh/<name>","a")` + write). The former (`0x9040`, registration) and the echo are
ThreadX; the write is entirely Linux. **The ThreadX `state+0x20` consumer does not perform this
write.** T-139 graded this writer **DIRECT** structurally, with runtime reachability/persistence
"unchanged from T-136/F60" — **UNKNOWN**.

*(Distinction: Finding F60's "second edge" is a different `/media/diskc/DCIM/test.txt` debug dump
gated by `0x1C6D71` (T-138), not the firmware `/media/diskh` write; it does not bear on this lane.)*

---

## 7. Graded verdict

**In-slice (ThreadX APP): PASS — the `0x9040` case is registration-only.** `state+0x20` has
exactly one literal (the getter pool); the getter's only two callers are a **log** and an
**OTA-verify request** (which forwards the name to Linux, opening nothing); a base-register trace
over 178 sites finds only the writer and the reply echo; the case itself has no `fwrite`; the sole
in-PTPIP `fwrite` targets a fixed internal path. **No in-slice `fopen`/`fwrite`-class consumer of
`state+0x20` exists.**

**End-to-end `H:\<name>` write lane: EXISTS, hosted by Linux.** A host-reachable write to
`H:\<name>` (`/media/diskh/<name>`) is performed by the Linux `AbilityWiFi` daemon `0x71A74`
(`fopen "a"` + chunk write), driven by `0x9041`/`0x9042`, consuming the ThreadX-echoed name
(`state+0x23`). `FW_TEMP.DAT` is nameable as the target. This is **not** a ThreadX consumer of
`state+0x20`; it is the reused T-139/T-144 L10 link with **runtime liveness UNKNOWN**.

**Option (B):** as a ThreadX-controlled single-op write → **closes**. As "any host-reachable
`H:\<name>` write lane" → **stays open** on the Linux side, with the remaining unknowns:
(1) the Linux writer's runtime reachability and persistence on a retail device during the update
window (T-139, UNKNOWN); (2) the ThreadX↔Linux name-bridge instance identity (T-144 L5,
first-writer-wins, PROVISIONAL); (3) whether the written file is the one the update flow verifies
(the Linux verify reads `/media/diskh/<name>`, T-405 §2.1). The lead decides the option mapping.

---

## 8. Mutants (byte-level; Failure X116 — each mutant flips its targeted check)

All operate on a byte copy fed back through the checks; none is an arithmetic tautology; BL
censuses include BLX(imm); ranges are push/pop-verified.

| # | Mutation (bytes) | Check that fails |
|---|---|---|
| M1 | getter pool word `0x413DA534→0x413DA535` | getter identity |
| M2 | flip one byte of `BL getter` at `0x404DE194` | getter callers (≠ site A+B) |
| M3 | inject `BL 0x4013F598` at `0x40486B00` (wifi-fw flow) | consumers contain no open/write |
| M4 | inject `BL 0x4013F4AC` at `0x40584030` (verifier) | consumers contain no open/write |
| M5 | inject `BL 0x4013F598` at `0x4057ECEC` (`0x9040` case) | `0x9040` registration-only |
| M6 | fixed path pool `0x413DA6B5→0x413DA534` at `0x4057DC20` | sole fwrite uses fixed path |
| M7 | plant a second aligned word `0x413DA534` at `0x4057DC24` | "exactly one aligned word" |
| M8 | reply read `add r1,r4,#0x23` → `#0x60` | base-trace set |
| M9 | site A `mov r1,r0` → `mov r1,r3` | site A logs the name |

Result: **9/9 caught**; default 10/10 checks PASS.

```sh
.venv/bin/python3 scripts/disassembly/t409_hwrite_consumer.py            # 10 checks, exit 0
.venv/bin/python3 scripts/disassembly/t409_hwrite_consumer.py --self-test # 9 byte mutants, exit 0
```

---

## 9. Blind spots (scoped)

1. **Indirect/computed dispatch**: all negatives are scoped to direct `BL`/`BLX(imm)`, aligned-4
   data words, `movw` immediates, and LDR-literal pools in the APP slice. Computed targets
   (`add pc`, `blx reg`), runtime-filled tables, and other instruction modes are not covered. The
   getter's one-word census (§2.1) is the strongest form available: no reader can obtain the
   `0x413DA534` address except the getter, whose callers are enumerated (BL + BLX(imm) + data +
   `movw`). A base-register reader is additionally bounded by the 178-site trace (§2.2), which is a
   heuristic alias trace — it may miss a reader that forms `state+0x20` through unmodelled
   arithmetic or a media/DSP-instruction write it does not recognise.
2. **Other images**: the actual write is in the Linux `AbilityWiFi` (SquashFS) and is reused from
   T-139/T-144, not re-derived here; its own reachability/persistence is UNKNOWN.
3. **Runtime state**: WiFi AP / PTP-IP session up, card mounted, `[state+0x322]` — none is statically
   pinned; the transport is PROVISIONAL (Confirmed item 30).
4. **The exact vendor opcode** that posts the UI FW-progress messages `0xfc000131/2` is the
   `0x9056`-class case block `[0x4057DF6C,0x4057E9E0)`; not individually decoded (minor — the
   registration is `0x9040`, which is decided).

---

## 10. Single best next experiment

**On the Linux side, decode `0x71A74`'s `fopen("/media/diskh/<name>","a")` write reachability and
persistence for a host-driven `0x9041`/`0x9042` sequence** — i.e. confirm (a) the `0x5152` name
request fires before the first chunk write, (b) the appended file is the same path the OTA verify
reads (`/media/diskh/<name>`), and (c) nothing bounds its size/extension. That is the one link
that decides whether option (B) survives as a *system* write lane (it is out of the ThreadX APP
slice, so it is a T-139/T-144 follow-up, offline and bounded). If the lead only needs the
ThreadX-controlled write question, it is answered here: **it does not exist** (registration-only).
No live round is well-posed until the Linux write-lane reachability is settled.

---

*Offline, read-only, in-slice. `firmware/original` never written; nothing executed. No Linear/Notion
writes; report defects, do not fix. The lead owns canonical grades and the Linear record.*
