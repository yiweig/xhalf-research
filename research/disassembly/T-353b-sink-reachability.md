# T-353 Part B — the T-351 wedge: generic-filter (H-b) and hot-sink (H-c) reachability

**Task:** XHF-587 (`T-353` Part B). **Date:** 2026-12-07.
**Owner:** disassembly-analyst. **Mode:** offline, read-only, **NO CAMERA.** No fix, no
redesign. Part A (H-a/H-d/payload unmodeled) is the patch-engineer's
`research/patches/T-353a-payload-differential.md`; this file covers **H-b and H-c only**.

**Inputs (hash-verified by `xhalf.load_slice`):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Size / SHA-256 | 14,910,464 B (`0xE38400`) / `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Sink manifest | `build/payloads/t350_manifest.json` (14 sinks; IDs/VA/patch words) |
| Handler/filter | `scripts/patches/t350_handler.s` (lines 1–86) |
| T-350 record | `research/patches/T-350-sink-logger.md` §1/§3/§6 |
| Round log | `research/captures/t351-sink-logger-round-2026-12-07.log` |
| Index | `research/tooling/firmware-2.00-app-index.json` (direct `BL`/`BLX(imm)` only) |

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t353b_census.py --check`
(0 failures; prints the H-b classes and the H-c per-sink table).
All ranges are `[start, end)`, end-exclusive.

---

## 1. Verdict

| Hypothesis | Verdict | Grade |
|---|---|---|
| **H-b** — the #11 generic filter's unbounded argument dereference | **NEGATIVE (refuted)** | The filter **bounds** the pointer to `[0x40000000, 0x40E38400)` and caps the scan at 80 bytes with a NUL stop (`t350_handler.s` 8–44). The census finds **no statically-visible non-pointer r2**: 256 call sites pass a pc-relative in-range rodata pointer, 215 a runtime struct field, 21 a register move, 1 an add/sub. A runtime non-pointer is `< 0x40000000` or `>= 0x40E38400` and is skipped before any dereference. **CONFIRMED** |
| **H-c** — hot sinks reachable from the USB-mode UI / PTP task | **Two hot: #9, #10** | Over the 2-level direct-edge closure from the USB-mode/PTP/VFS entry set (240 functions): **#9 `View_Tup_Config`** and **#10 `ViewClearMainOSD`** are in the set with hot callers; **#8, #0–#7, #12, #13 are cold**; **#11** is broadly called (153 callers) but is not in the 2-level set and its filter is bounded. **CONFIRMED-scoped** |

**Top two wedge-likelihood sinks: #9 `View_Tup_Config` then #10 `ViewClearMainOSD`** — both
reachable from the UI view/key handlers, both with **unconditional** handlers (every hit
reaches the H-a LDREX/STREX claim loop). The owner's #11 candidate is **refuted as the wedge
cause** (bounded filter; not in the 2-level USB set); #8 is **refuted** (not in the set).

---

## 2. H-b — the #11 generic filter (NEGATIVE)

### 2.1 The filter's bound (bytes)

`scripts/patches/t350_handler.s` lines 4–44, the ID-11 arm:

```
handler_start:  push {r0-r3, ip, lr}      ; sp+8 = caller r2
                cmp ip, #11
                bne log_label
                ldr r3, [sp, #8]           ; r3 = r2 (path)
                cmp r3, #0x40000000
                bcc done_label             ; r2 <  slice base -> skip, NO deref
                ldr ip, =0x40E38400
                cmp r3, ip
                bhs done_label             ; r2 >= slice end  -> skip, NO deref
                mov r0, r3
                mov r1, #80                ; scan cap = 80 bytes
scan_loop:      ldrb r3, [r0], #1
                cmp r3, #0
                beq done_label             ; NUL stop
                ...                        ; 'F' then 'S'/'I','L','M'
                subs r1, r1, #1
                bne scan_loop
```

The filter is **bounded in both dimensions**: a range gate on the pointer and an 80-byte
cap with a NUL stop. The only values dereferenced are `[0x40000000, 0x40E38400)` — the APP
image, which is contiguous mapped DRAM (the heap follows the image). A small integer, a
length, a flag or an MMIO pointer is `< 0x40000000` or `>= 0x40E38400` and is skipped
**without a memory access**. The 80-byte cap means even an in-range non-string pointer is
read bounded within mapped memory — no data abort.

### 2.2 The 153-caller census (433 BL/BLX(imm) + 60 tail-B sites)

The index's 153 caller functions resolve to **433 direct `BL`/`BLX(imm)` sites** plus
**60 tail-`B` sites**. Backward classification of the last write to `r2` at each site:

| r2 source class | sites | meaning |
|---|---|---|
| pc-relative literal pointer, in `[0x40000000,0x40E38400)` | **256** | a rodata string path (e.g. `0x40B22162`, `0x40B233DD`, `0x40B23A71`); the filter scans it |
| struct-field load (`ldr r2,[rX,#imm]`) | **215** | runtime value; the filter range-checks it |
| register move (`mov r2,rX`) | **21** | runtime value; range-checked |
| add/sub of a register | **1** | pointer arithmetic; range-checked |
| **statically-visible non-pointer** | **0** | none |
| out-of-range literal | **0** | none |

**No caller passes a statically-visible non-pointer in the path position.** The 256 literal
pointers are all in-range rodata strings (well below `0x40E38400`, so the 80-byte scan stays
in the rodata region). The 215 struct-field and 21 register values are runtime and are
covered by the filter's range gate.

Examples (verified by disassembly):
- `0x402210C4`: `ldr r2,[pc,#0x690]` → `0x40B22162` (in-range string).
- `0x40227720`: `ldreq/ldrne r2,[pc,#0x3c]` → `0x40B233DD` (in-range string).
- `0x40221138`: `ldr r2,[r2,#-0xb0]` (struct field; runtime).
- `0x40432FFC`: `ldreq r2,[r6]` / `ldrne r2,[r6,#-4]` (struct field; runtime).

### 2.3 The T-350 gate corroboration

T-350 §6 "Generic filter" gate: **PASS** — "FSIM logs, FILMMODE logs, FT1 skipped, small-int
skipped without fault, out-of-range skipped, unterminated 80 B bounded without fault". The
static bound above is exactly what the gate exercised; the gate cannot be cited as live
evidence, but it agrees with the bytes.

### 2.4 H-b conclusion

A non-pointer in `r2` does **not** produce a wild read: the filter skips it before any
dereference. A runtime in-range non-string is read at most 80 bytes inside mapped DRAM
(no fault). **H-b is refuted as the wedge cause.** The residual (an in-range, mapped,
non-string pointer) is a bounded read, not a data abort.

---

## 3. H-c — hot-sink reachability in USB mode

### 3.1 The method

Entry set (byte-anchored; the USB-mode UI state + the PTP/VFS processing path):

| entry | role |
|---|---|
| `0x405802A0` `ptp_packet_engine` | PTP task (the 0x1008 requests) |
| `0x40580690` | the 0x1008 GetObject handler arm (branch target of `cmp …,#0x1008` at `0x4058042C`) |
| `0x405E6A18` | the GetObject file-open callee |
| `0x406086B4` `PtpMode_TransferEnter` | PTP transfer mode entry |
| `0x4041AB6C` | UI view/message handler (`MSG_UI_VIEW_*`) |
| `0x4041F930` | UI key handler (`MSG_KEY_*`) |
| `0x40422F28` | `View_ConfigSettings` / `MSG_UI_VIEW_WITHOUT_INIT` |
| `0x40408100` | `View Mode Change` (directly calls `ViewClearMainOSD`) |
| `0x40400D50` | `InitUIPara` / USB connection disable path |

2-level direct-edge closure = **240 functions**. The PTP-only closure
(`ptp_packet_engine` + 0x1008 handler + file-open) is **29 functions** and reaches **none**
of the 14 sinks or their callers — the file request itself does **not** draw an OSD icon.

### 3.2 Per-sink USB-mode reachability table

| ID | sink | in A? | callers | hot callers in A |
|---|---|---|---|---|
| 0 | `ViewOsdSubDrawFilmSimulatio` `0x4043B580` | no | 1 | — |
| 1 | `PlaybackOsdMainDrawIconFilmFilterType` `0x40508FB0` | no | 0 | — |
| 2 | `FUN_405621D4` `0x405621D4` | no | 2 | — |
| 3 | `ViewOsdMainDrawFilmCameraModeMain` `0x404341C4` | no | 1 | — |
| 4 | `ViewOsdMainDrawFilmCameraModeCaptureNum` `0x404336D0` | no | 1 | — |
| 5 | `FUN_40433E98_FILMMODE_charge` `0x40433E98` | no | 1 | — |
| 6 | `FUN_40433EE4_FILMMODE` `0x40433EE4` | no | 2 | — |
| 7 | `FUN_4043BA24_FILMMODE_alt` `0x4043BA24` | no | 1 | — |
| 8 | `ViewOsdMainDrawIcon2in1Mode` `0x4042D784` | no | 3 | — |
| **9** | **`View_Tup_Config` `0x40232030`** | **yes** | 10 | `0x4023226C`, `0x4041AB6C`, `0x4041F930`, `0x40422F28` |
| **10** | **`ViewClearMainOSD` `0x4044ADB0`** | **yes** | 3 | `0x40408100`, `0x40422F28` |
| 11 | `FUN_401FF348_generic_shim` `0x401FF348` | no | 153 | — (not in the 2-level set) |
| 12 | `FUN_402294D4_FSIP_preview` `0x402294D4` | no | 1 | — |
| 13 | `GetFilmImgRes_PATORONE` `0x404323A4` | no | 3 | — |

### 3.3 The named candidates, confirmed or refuted

- **#11 — REFUTED as the wedge cause.** It is the broadest *execution* target (153 caller
  functions), but (a) it is not reachable from the USB-mode entry set within 2 direct
  levels, and (b) its filter (H-b) is bounded and gates the claim loop to FSIM/FILM paths,
  which the USB-mode UI does not draw. A #11 hit in USB mode does the bounded scan and
  returns; the LDREX/STREX claim loop does **not** run.
- **#10 `ViewClearMainOSD` — CONFIRMED hot.** Directly called by `View Mode Change`
  (`FUN_40408100` at `0x40408100`: `… bl 0x4044ADB0`) and by
  `View_ConfigSettings` (`FUN_40422F28`). Any USB-mode view/mode change after the install
  fires it; its handler is unconditional (no path filter) → the claim loop runs.
- **#9 `View_Tup_Config` — CONFIRMED hot.** Called from the UI view/message handler
  (`FUN_4041AB6C`), the UI key handler (`FUN_4041F930`), `View_ConfigSettings`
  (`FUN_40422F28`) and `FUN_4023226C`. Those handlers process the USB-mode UI messages; any
  config draw after the install fires it; its handler is unconditional → the claim loop
  runs.
- **#8 `ViewOsdMainDrawIcon2in1Mode` — REFUTED.** Its callers
  (`FUN_404BE688`, `FUN_404E8764`, `FUN_4066C888`) are not in the USB-mode set; it draws a
  FilmCamMode/2-in-1 icon, not a USB indicator.

---

## 4. The corollary for the redesign (stated, not designed)

The **FSIM/FILMMODE-specific sinks are COLD in USB mode**: #0, #1, #2, #3–#7, #8, #12, #13
are not in the USB-mode 2-level closure and have no hot callers. Only **#9** and **#10**
(the generic UI/config drawers) are hot. #11 is broad but filter-gated. This **justifies the
owner's drop-the-hot-sinks constraint against the bytes**: removing #9/#10 (and leaving #11
un-instrumented or filter-only) removes the sinks that can fire in USB mode, while the
FSIM/FILMMODE instrumentation (#0–#7, #12, #13) can stay — it will not fire during the USB
arc.

---

## 5. Top-two wedge-likelihood ranking

The wedge requires a sink that **fires after the install** and reaches the **unconditional**
handler (the H-a LDREX/STREX claim loop). The PTP 0x1008 path itself does not draw (§3.1);
the firing sink is a concurrent UI draw or a view/config message.

1. **#9 `View_Tup_Config` (`0x40232030`).** The widest hot path: three UI handlers
   (`FUN_4041AB6C`, `FUN_4041F930`, `FUN_40422F28`) reach it; unconditional handler. If the
   USB-mode UI processes a config/view message between the install and the reply, #9 fires
   and runs the claim loop.
2. **#10 `ViewClearMainOSD` (`0x4044ADB0`).** Directly on the **View Mode Change**
   (`FUN_40408100`) and `View_ConfigSettings`; unconditional handler. The USB-mode entry
   redraw precedes the round, but any later view/mode change (or a config message) re-fires
   it.

**#11 is not in the top two**: its filter is bounded (H-b) and gates the claim loop to
FSIM/FILM paths that the USB-mode UI does not draw. **#8 and the FSIM/FILMMODE sinks are
cold.**

**Caveat.** This ranking is over the **direct-edge 2-level** closure; the index covers 38.5 %
of slice bytes and misses `BX`/`BLX Rn`, registered callbacks and stored pointers (the same
blind spots as T-344). A sink reached only through a runtime callback would be missed. The
top two are nevertheless reachable through ordinary direct calls, which is the stronger
evidence.

---

## 6. Evidence index (exact VAs / ranges)

| Item | VA / offset | Source |
|---|---|---|
| filter bound | `t350_handler.s` 8–44 | range `[0x40000000,0x40E38400)`, 80-byte cap, NUL |
| generic shim | `0x401FF348` | 433 BL/BLX(imm) + 60 tail-B sites; 153 caller functions |
| in-range literal samples | `0x40B22162`, `0x40B233DD`, `0x40B23A71` | H-b census |
| 0x1008 dispatch | `0x4058042C` (`movw r2,#0x1008`), branch to `0x40580690` | PTP engine |
| PTP-only closure | 29 functions from `{0x405802A0,0x40580690,0x405E6A18}` | no sink reached |
| USB-mode closure | 240 functions | #9/#10 in, #0–#8/#11–#13 out |
| #9 `View_Tup_Config` | `0x40232030` | callers `0x4023226C`, `0x4041AB6C`, `0x4041F930`, `0x40422F28` |
| #10 `ViewClearMainOSD` | `0x4044ADB0` | callers `0x40408100`, `0x40422F28` |
| View Mode Change | `0x40408100` | `bl 0x4044ADB0` (direct) |
| View_ConfigSettings | `0x40422F28` | calls #9 and #10 |
| UI key/view handlers | `0x4041F930`, `0x4041AB6C` | call #9 |
| PtpMode transfer enter | `0x406086B4` | posts messages; no drawer |
| USB mass create handler | `0x405C8918` | calls `usb_mode_setter 0x4038D6D0`; no OSD |

---

## 7. Scanned classes and blind spots

**Classes scanned:** direct `BL`/`BLX(imm)` and tail-`B` sites (word-level, data-safe);
literal-pool and pc-relative pointer values; struct-field and register sources (bounded
backward slice, conditional-suffix-aware); 2-level direct-edge closure; per-sink caller
resolution (index + raw scans).

**Blind spots:** `BX`/`BLX Rn`, computed/table-dispatched calls, registered callbacks and
stored function pointers (the index's documented limit; 38.5 % byte coverage); tasks
outside the APP slice; pre-main stages. The H-c "cold" labels are scoped to the 2-level
direct-edge set; a runtime callback could reach a "cold" sink (no evidence of one in the
USB path). The H-b census classifies the *last write to r2 in a 0x60-byte window*; a value
set farther back is classified by its nearer context and could be misattributed — the
dominant classes (in-range literal, struct field) are directly observed at the call site.

---

## 8. Self-check

1. **Bytes/operands/ranges** — the filter bound is quoted from `t350_handler.s` lines 8–44;
   every census count is reproduced by `t353b_census.py --check` (0 failures); all ranges
   are end-exclusive.
2. **Branch targets/edges** — the 0x1008 dispatch is at `0x4058042C` (`movw r2,#0x1008;
   cmp r1,r2; beq 0x40580690`); the closure uses the index's direct edges.
3. **Value flow** — the r2 classification is a bounded backward slice with conditional-
   suffix handling (a bug caught and fixed during this pass: capstone register IDs and
   `ldreq/ldrne` were initially misread); the 256 literal pointers are read from their
   pools.
4. **Alternative interpretation** — the hot sink could fire through a runtime callback not
   in the direct-edge closure (stated); the filter could see a runtime in-range non-string
   (bounded read, no fault, stated).
5. **Label fit** — H-b is a CONFIRMED negative (bytes + gate); H-c is CONFIRMED-scoped over
   the 2-level direct-edge set.

---

## 9. Handoff

**Claims:** C353b-1 (the #11 filter bounds the pointer `[0x40000000,0x40E38400)` and the
scan 80 bytes + NUL) **CONFIRMED**; C353b-2 (no statically-visible non-pointer r2 among the
153 callers; 256 in-range literals, 215 struct fields, 21 register moves) **CONFIRMED**;
C353b-3 (H-b refuted as the wedge cause) **CONFIRMED**; C353b-4 (#9 and #10 are the only
USB-mode-reachable sinks in the 2-level set) **CONFIRMED-scoped**; C353b-5 (#11 refuted as
the wedge cause; #8 refuted hot) **CONFIRMED-scoped**; C353b-6 (the FSIM/FILMMODE sinks
#0–#7, #12, #13 are cold in USB mode) **CONFIRMED-scoped**.

**Report:** `research/disassembly/T-353b-sink-reachability.md`.
**Script:** `scripts/disassembly/t353b_census.py` (`--check`).

**Remaining uncertainty:** a runtime-callback path to a "cold" sink (no evidence in the USB
path); the exact sink that fired (if any) is a live question — the top two are #9/#10.

**For the lead's integration:** the static differential ranks **#9/#10 (a hot unconditional
sink reaching the H-a claim loop)** as the top sink-side wedge cause, with **H-b refuted**
and **#11/#8 refuted**; the discriminating live step is the lead's (a verify-only or
sink-subset install makes the install-vs-hot-sink split observable).
