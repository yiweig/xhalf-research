# T-061 — Calibration-mode initialization and persistent-write risk (2.00 main app)

**Task:** owner-authorized, narrowly bounded exception to the T-056 static-analysis STOP.
**Scope actually touched:** the named windows only, plus the callees needed to classify a call
(`0x40125e4c`, `0x4015b840`, `0x40125d94/0x4015ba48`, `0x4051d918`, `0x40613da8`,
`0x4029a364`, `0x4038d6d0`, `0x400de164/16c/174`, `0x4006f330`, `0x405e6828`,
context at `0x405183fc–0x40518428`).
**No execution, no emulation of the image, no camera/USB/SD interaction, no extraction, no REA.**

## 0. Input provenance

| Item | Value |
|---|---|
| File | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| SHA-256 (re-computed at start of every script) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Size | 14,910,464 bytes (`0xE3D20`) |
| Mapping | VA = `0x40000000` + f, f = file offset. **PROVISIONAL** link mapping; physical base UNKNOWN |
| Original container range | `[0x8FE3D20, 0x9E1C120)` (end-exclusive) |
| Record buffer `0x40e4df02` | **outside the image** (`0x40000000+0xE3D20 = 0x40E3D20`) ⇒ RAM |

Tooling: Capstone 5.0.7 (`ARM`, `CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN`) for listing, plus an
independent non-Capstone re-implementation of branch arithmetic and the flag idiom in
`t061_verify.py`. Prior T-012 conclusion (A32-LE) was re-confirmed at this image's first word
(`0x40000000: ea0003ae → 0x40000ec0`); big-endian control word `ae0300ea` is not a branch opcode.

Scripts (all deterministic, read-only, hash-checked, exit-coded):

| Script | Purpose | Result |
|---|---|---|
| `scripts/disassembly/t061_dis.py` | window disassembly, branch targets, PC-relative literals, string/byte/word dump | `--verify` → 7/7 controls pass, exit 0 |
| `scripts/disassembly/t061_xref.py` | whole-image direct B/BL/BLX + literal-pointer xrefs with negative control | exit 0 |
| `scripts/disassembly/t061_verify.py` | independent recomputation of the cited instruction words and branch targets, save-wrapper operands, path strings, and the 16-value gate truth table; 3 negative controls | 57 positive, 3 negative, 0 failures, exit 0 |
| `scripts/disassembly/t061_cfg.py` | proof-by-inventory: no intra-function branch skips the save; single `BL` to init; single exit from entry prefix | problems=0, exit 0 |

## 1. Per-question verdicts

### Investigation A — initialization ordering

| # | Question | Verdict | Basis |
|---|---|---|---|
| A1 | What conditions let the entry routine proceed? | **PASS** | Exactly one conditional exit before the initializer: `0x405dd660 bl 0x4029a364; 0x405dd664 subs r4,r0,#0; 0x405dd668 0a000005 beq 0x405dd684`. If the uxtb'd query result is **non-zero**, the routine tail-branches to `0x4006f330` with `r0=0xf2000083` (event-post-shaped: it stores `r0..r3` and calls `0x4006993c(1,sp)`) (`0x405dd680 eaea472a b 0x4006f330`), never reaching init. No other exit exists in `[0x405dd4f0,0x405dd724)`. |
| A2 | Is USB API mode 4 selected before calibration-data init? | **PASS (conditional)** | On the zero-selector branch: `0x405dd6c8 e3a00004 mov r0,#4` → `0x405dd6cc ebf6bfff bl 0x4038d6d0` (mode-table select) → `0x405dd6d4 ebf6c022 bl 0x4038d764`, all *before* `0x405dd724 ebfff4c0 bl 0x405daa2c`. But this block is reached only when `[0x413e6034] == 0` (`0x405dd6a4 eb00d9bf bl 0x40613da8; 0x405dd6a8 e3500000 cmp r0,#0; 0x405dd6ac 0a000003 beq 0x405dd6c0`). |
| A3 | What diverts/bypasses the ordering? | **PASS** | (a) display gate non-zero → event + return, *before* both personality selection and init; (b) `[0x413e6034] != 0` → `0x405dd6b4 bl 0x405e6828` (registers a handler named `"uvctestcmd"` with callback `0x405e67e4` via `0x4004118c`), prints `"[Clbt] UVC interface start..."`, then `0x405dd6bc ea000006 b 0x405dd6dc` **rejoins before init**; (c) the two saved-variable byte tests at `0x405dd6f0–0x405dd714` compute `r0 = (byte@0x40e65950+0x102d == 1)` only when `byte@+0x101a == 0`, and do not skip init. |
| A4 | Does init necessarily execute on the identified successful-entry path? | **PASS** | Single fall-through `bl` at `0x405dd724`; no conditional branch targets past it; the only direct branch to `0x405daa2c` in the whole image is this call (`t061_xref.py`). Caveat: assumes the intervening calls return normally (standard static assumption). |
| A5 | Can any branch reach the loader/USB personality without invoking the initializer? | **No (PASS for the negative)** | Both personality branches (`0x405dd6c0–0x405dd6d4` and `0x405dd6b0–0x405dd6bc`) merge at `0x405dd6dc`, which is upstream of `0x405dd724`. The only exit that precedes personality selection is the display-gate exit, which also precedes init — so it cannot reach the personality either. Scoped to direct branches in this image. |

Entry CFG (paths enumerated, all addresses VA; `f = VA-0x40000000`,
orig = `0x8FE3D20+f`):

```
0x405dd4f0 prologue
  ├─ 0x405dd564..578  ldrb [0x10009000+0x4c] & 0x20 ; beq 0x405dd5a0
  │     └─ (bit set) 0x405dd580 bl 0x405365fc(0) ; beq 0x405dd5a0
  │           └─ (!=0) print "Mount NAND error!!" ; bl 0x405aee70 ; falls into 0x405dd5a0
  ├─ 0x405dd5a0..5fc  RAM/UI setup (see §4)
  ├─ 0x405dd660 display gate
  │     ├─ r0 != 0 → 0x405dd66c..67c arg 0xf2000083 → 0x405dd680 b 0x4006f330  [EXIT, no init]
  │     └─ r0 == 0 → 0x405dd684
  ├─ 0x405dd6a4 selector query r0 = [0x413e6034]
  │     ├─ r0 != 0 → 0x405dd6b0 bl 0x405e6828 ; r0 = "UVC interface start" ; b 0x405dd6dc
  │     └─ r0 == 0 → 0x405dd6c0 bl 0x405cbb84(1) ; bl 0x4038d6d0(4) ; bl 0x4038d764(1)
  │                   ; r0 = "API Test mode interface start"
  ├─ 0x405dd6dc print ; 0x405dd6e0 bl 0x4006a074(3,0x14)  [delay]
  ├─ 0x405dd6ec..714 r0 = (byte@0x40e65950+0x102d == 1), or 0 ; bl 0x40205fc4(r0)
  ├─ 0x405dd71c bl 0x401fe838(1)
  ├─ 0x405dd724 bl 0x405daa2c                                        [INIT — unconditional here]
  └─ 0x405dd728..7a0 post-init UI/state (RAM), strh 0xe000 @0x40e65950+0x1008
```

### Investigation B — factory-record save

| # | Question | Verdict | Basis |
|---|---|---|---|
| B1 | Is a record-saving routine invoked, from where, with what arguments? | **PASS** | `0x405dad44 ebfcf7b1 bl 0x40518c10`. Wrapper stores `r0→rec+4`, `r1→rec+6`, `r2→rec+8` (`0x40518c14 e1c300b4`, `0x40518c1c e1c310b6`, `0x40518c20 e1c320b8`) where `rec = [0x40518c30]=0x40e4df02`, then `0x40518c24 mov r1,#0`, `0x40518c28 mov r2,#0x400` (1024), `r0 = [0x40518c34]=0x40c0366e` ("`A:\RO_RES\COLDDATA.BIN`"), `0x40518c2c eaf03486 b 0x40125e4c`. Arguments at the caller: `r0,r1,r2 = uxth(2), uxth(0), uxth(6)` from `0x400de164/16c/174` (`e3a00002`, `e3a00000`, `e3a00006`), i.e. the **entire 1024-byte record**, not selected fields. |
| B2 | Every condition guarding that invocation | **PASS** | **Guard set is empty inside init.** Between `0x405dad20 bl 0x405da858` and `0x405dad44 bl 0x40518c10` the instructions are straight-line (`0x405dad24/2c/34 bl 0x400de164/16c/174`, `0x405dad38 e6ff1074 uxth`, `0x405dad3c e6ff2070 uxth`, `0x405dad40 e6ff0075 uxth`). Upstream predicates are only: display gate (A1) and, on the selection branch, `(rec[+0x62]&8)==0 ∨ (rec[+0x52]&8)==0 ∨ (rec[+0x56]&8)==0` (`0x405daa98/…/0x405daad8`) and `(rec[+0x6c]&0xf)==8` (`0x405daadc`) — both converge on `0x405daaf4`, after which control is again straight-line to `0x405dad44`. |
| B3 | Does invocation depend on `FgAutoClbt`, located by data flow? | **PASS (no dependence)** | The field is `u16 @ rec+0x6c`, tested by `0x4051d918`: `0x4051d91c e1d306bc ldrh r0,[r3,#0x6c]; 0x4051d920 e200000f and r0,r0,#0xf; 0x4051d924 e2503008 subs r3,r0,#8; 0x4051d928 e2730000 rsbs r0,r3,#0; 0x4051d92c e0b00003 adcs r0,r0,r3`. Independent emulation over all 16 nibbles (`t061_verify.py`) shows `r0 == 1` **iff** nibble == 8 (exactly the historical reading; the "≤ 8" alternative is falsified by two negative controls). Its only use in init is to permit `bl 0x405da930` (item selector) and store the result at `0x413e3d98+4`; the save is after the merge. The same gate is re-used downstream at `0x405dd964`. So *role* = item-selection/scheduling predicate; it does **not** guard the save. (Name "FgAutoClbt" is inherited historical label, not established here.) |
| B4 | Is selecting/confirming a calibration item necessary? | **No (FAIL for "necessary")** | Selection only writes state `0x413e3d98+4` (`0x405daae8..0x405daaf0`), which is read at `0x405daaf8` for `bl 0x40584e28` and printed later. The save call does not consume it. |
| B5 | Can the save be skipped when stored values already match? | **No skip found (FAIL for "skip exists")** | No value comparison on the record anywhere in `0x405daa2c→0x405dad44→0x40518c10→0x40125e4c`. `0x40125e4c` compares only (i) path string via `0x4015bb4c` against `0x40b000b5` (same `A:\RO_RES\COLDDATA.BIN` text) and (ii) `len==0x400 && offset==0`; then recomputes the 16-bit value at `+0x3fe` and always calls the writer. The writer compares only the number of bytes written (`0x4015b8b0 cmp r0,r6`), not content. |
| B6 | What happens when record loading fails? | **PASS** | Return value of `0x405daa5c ebed2ccd bl 0x40125d98` is ignored (next instruction `0x405daa60 ldr r1,[pc,#0x330]`). The read helper (`0x40125d94 eaff... → 0x4015ba48`) on open failure branches to `0x4015bb08` (print + `r5=1` + return) **without touching the destination buffer**; on short read it likewise errors out. So: no early exit, **no default-fill**, stale RAM contents are then checksummed and written. |
| B7 | What persistent-storage destination is actually established? | **PASS (classification)** | Call chain `0x40518c10 → 0x40125e4c → (0x4015b928 = b 0x4015b840) → 0x4015b840`: `0x4013f4ac(path, 0x20)` (open-like, returns a handle), `0x40150e20` (positioning call), `0x401408e8(handle,buf,len)` (transfer, return compared with `len`), `0x4013f604` (close-like); returns 0 on success / 1 on failure. Role labels here are structural, not symbol names. `0x40125e4c` returns that status; **init discards it** (`0x405dad48` immediately calls `0x400de164`). Classification of `0x40125e4c`: not a bare wrapper — it adds the checksum step; classification of `0x4015b840`: file-level write function. **Stop here** at the VFS/FAT layer; the underlying storage driver is not inspected. |

Extracted key words (all re-verified in `t061_verify.py`):

```
0x405dad44  ebfcf7b1  bl   0x40518c10      ; target = 0x405dad4c + (-0x3084f<<2)
0x40518c14  e1c300b4  strh r0,[r3,#4]     ; rec+0x04 = 2
0x40518c1c  e1c310b6  strh r1,[r3,#6]     ; rec+0x06 = 0
0x40518c20  e1c320b8  strh r2,[r3,#8]     ; rec+0x08 = 6
0x40518c24  e3a01000  mov  r1,#0          ; offset
0x40518c28  e3a02b01  mov  r2,#0x400      ; length (whole record)
0x40518c2c  eaf03486  b    0x40125e4c
0x40125e8c  e3560b01  cmp  r6,#0x400      ; checksum branch requires len==0x400
0x40125e90  03570000  cmpeq r7,#0         ;   and offset==0
0x40125edc  eb00d691  bl   0x4015b928     ; writer (b 0x4015b840)
```

## 2. Five evidence thresholds — strictly separated

| # | Threshold | Status | Reason |
|---|---|---|---|
| 1 | A function contains a call to a save helper | **PASS** | `0x405dad44 bl 0x40518c10` inside `0x405daa2c`. |
| 2 | The call is reached on the successful calibration-entry path | **PASS (scoped)** | No branch between init entry and the call; init is called unconditionally at `0x405dd724` after the display gate returns 0. |
| 3 | The save helper attempts a write | **PASS** | `0x40125e4c` calls `0x4015b840`, which opens `A:\RO_RES\COLDDATA.BIN` mode `0x20` and writes 0x400 bytes at offset 0. |
| 4 | A persistent write actually succeeds | **UNKNOWN / INCONCLUSIVE** | Static analysis cannot show open success, media writability, FAT/block effects. Status is returned and discarded. |
| 5 | Persistent bytes are modified | **UNKNOWN / INCONCLUSIVE** | Requires runtime media inspection or a before/after hash of the member; not available statically. |

Static analysis **caps at threshold 3**. Anything stronger needs an owner-approved read-only
media observation (outside this task).

## 3. Decision table

| Question | Answer | Confidence |
|---|---|---|
| Is a persistent-write **attempt** unconditional for every entry into the identified initializer? | **YES** — no branch between `0x405daa2c` and `0x405dad44`; single direct caller. | HIGH (static) |
| Is it conditional on a specific entry path? | **NO** — both personality branches merge before init; only the display gate avoids init altogether. | HIGH (static) |
| Is it conditional on saved configuration (`FgAutoClbt` / record fields)? | **NO** — those fields gate item selection only (`0x405daadc`, `0x405daae8`), not the save. | HIGH (static) |
| Is it avoidable on some demonstrated path that still performs calibration entry? | **NO demonstrated path.** The only avoidance is a non-entry exit (display gate ≠ 0 → `0xf2000083`, `0x4006f330`). | MEDIUM-HIGH (direct-branch scope only) |
| Unresolved | Whether the write reaches media (thresholds 4–5), and the display gate's runtime value. | UNKNOWN |

## 4. Investigation C — side-effect classification

| Operation (locus) | Demonstrated effect | Class |
|---|---|---|
| Factory-record load `0x405daa5c bl 0x40125d98` | open `A:\RO_RES\COLDDATA.BIN` mode `0x10`, seek, read 0x400 into RAM `0x40e4df02`; on failure buffer untouched; status discarded | **READ-ONLY** on media (writes the RAM buffer only) |
| Version-field stores `0x405dad44→0x40518c14/1c/20` | RAM record `+4=2, +6=0, +8=6` | **RAM-ONLY STATE CHANGE** |
| Checksum handling `0x40125e98–0x40125ec8` | 16-bit value computed over 0x3fe bytes and stored at RAM record `+0x3fe` (only when path matches and len==0x400, offset==0); log line `0x40b00116` | **RAM-ONLY STATE CHANGE** |
| Filesystem write `0x40125edc → 0x4015b840` | open-like `A:\RO_RES\COLDDATA.BIN` mode `0x20`, position 0, transfer 0x400 bytes with return compared to length, close-like; 0/1 status ignored by caller | **PERSISTENT-WRITE ATTEMPT** (threshold 3) |
| Calibration-item selection / worker scheduling `0x405daadc–0x405daaf0`, `0x40584e28`, later `0x405dd964` | writes state `0x413e3d98+8/+0xa/+4`, `+0xc=0x4b`; prints `"CurCalibItemSelect : %d"`; no worker body executed here | **RAM-ONLY STATE CHANGE**; downstream worker execution **UNKNOWN-RUNTIME-DEPENDENT** |
| USB-mode initialization `0x405dd6c0 bl 0x405cbb84(1)`, `0x4038d6d0(4)` (copies 7 bytes `ff 03 01 02 00 01 04` from `0x40b74837`, uses entry[4]=0x00), `0x4038d764(1)`, and `0x405e6828` (registers `"uvctestcmd"`) | device/USB stack state + handler registration; no filesystem path in the inspected layers | **RAM-ONLY STATE CHANGE** (callee internals beyond one level not inspected) |
| Conditional auto-calibration gate `0x4051d918` | reads `u16 @ 0x40e4df02+0x6c`, returns `(nibble == 8)`; decides only whether to select an item | **READ-ONLY** predicate |
| RAM table fixups `0x405daa48–0x405dad14`, `0x405da858` | copies record halfwords into `0x40e13dec+…`; rewrites `+0x2e` of 30 entries stepping 0xb4 from `0x40e13dec` to `0x40e15304` | **RAM-ONLY STATE CHANGE** |
| Entry NAND/mount check + UI state `0x405dd564–0x405dd5a0`, `0x405dd730–0x405dd79c` | reads `0x10009000+0x4c` bit 5, ROM string `"FONTENG.SFN"`, struct init at `0x40e7ab74`, `strh 0xe000 @0x40e65950+0x1008` | **RAM-ONLY STATE CHANGE** (mount call itself not inspected) |

**Does a minimal successful entry path exist that avoids ALL demonstrated persistent-write
attempts?** **INCONCLUSIVE.** No such path is demonstrated: the save attempt is on the only
path through the initializer, and the only way to skip it is to fail the display gate, which
means not entering calibration at all. Calling that "impossible" would overreach — the CFG
proof covers direct branches in this image only.

## 5. Corrections, negative evidence, blind spots

- **Self-correction (recorded deliberately):** my first hand-derivation read the flag idiom as
  `(x <= 8)`. The independent emulator in `t061_verify.py` produced `1` only at `x == 8`;
  my `<= 8` checks failed and were replaced with `== 8` plus two negative controls. The
  historical "== 8" reading is **corroborated**; the "≤ 8" variant is **falsified**.
- `t061_xref.py` scope: exact direct `B`/`BL`/`BLX-imm` encodings plus aligned literal words.
  It cannot see computed/register-indirect calls, jump tables whose entries are built at
  runtime, or code outside this image. Results are stated as counts in this slice:
  - `0x405daa2c`: 1 direct `BL` (`0x405dd724`), 0 `B`, 0 literal pointers.
  - `0x40518c10`: 1 direct `BL` (`0x405dad44`), 0 `B`, 0 literal pointers.
  - `0x405dd4f0`: 0 `BL`, 1 direct `B` (tail branch from `0x40518424`), 0 literal pointers.
  - `0x40125d98`: 5 `BL` (incl. `0x405daa5c`); `0x4051d918`: 3 `BL`; `0x405da930`: 1 `BL`.
  - Negative control target `0x40100000`: 0 direct `BL`.
- **Skip-proof inventory (`t061_cfg.py`):** in `0x405daa2c–0x405dad90` the only
  intra-function transfers are seven conditional forward merges (targets `0x405daadc`,
  `0x405daaf4`, `0x405dacec`, `0x405dacf8`) plus the post-save epilogue tail `b 0x4043d8bc`;
  none targets `0x405dad44` onwards from before it, and there is exactly one `BL 0x40518c10`
  (at `0x405dad44`). In `0x405dd4f0–0x405dd728` there are eight intra-window transfers and
  exactly one branch that leaves the window before init — `0x405dd680 → 0x4006f330`; exactly
  one `BL 0x405daa2c` (at `0x405dd724`).
- **Tooling defect found and fixed during this task:** the first version of `t061_xref.py`
  masked the opcode to 4 bits, so `BL` words (`0xEB……`) were counted as `B` and `BLX` could be
  misclassified. Counts above are from the corrected scan (BLX first, then `BL`=0xEB, then
  `B` with cond≠0xF); target arithmetic was unaffected and the negative control still passes.
- `0x40125e4c` has 62 direct `BL` + 9 direct `B` = 71 direct branches in-image (other save
  users); this task did **not** enumerate them. No claim is made about other callers'
  parameters.
- Not inspected (deliberately): `0x4013f4ac`, `0x40150e20`, `0x401408e8`, `0x4013f604`
  (VFS/FAT layer), the mount callee `0x405aee70`, the display/selector query internals
  (`0x401f2104`, `0x40613dc8` state machine), and worker bodies. Therefore: no claim that
  `A:` is writable, nor that mode `0x20` is O_WRONLY/O_CREAT.
- The display gate's runtime value and `[0x413e6034]`'s runtime value are UNKNOWN; both are
  RAM/query results not derivable from bytes.
- Consistency (secondary, not authority): the three stored constants `2/0/6` at `+4/+6/+8`
  are compatible with the historical 3-byte live diff (`+0x004`, `+0x008`, `+0x3fe`).

## 6. Proposed shared-findings text (for the research lead; not written to findings/*)

> **T-061 (2.00 main app, SHA `80350bd2…d923`), static, thresholds 1–3:**
> `EnterCalibrationMode` (`0x405dd4f0`) reaches `InitClbtData` (`0x405daa2c`) by an
> unconditional `bl` at `0x405dd724` after a display-status gate (`0x405dd660`) that, if
> non-zero, tail-calls `0x4006f330` with `0xf2000083` and exits. USB mode-4 selection (`0x405dd6c8`/`0x405dd6cc`)
> precedes init but only on the `[0x413e6034]==0` branch; the non-zero branch registers a
> `"uvctestcmd"` handler and rejoins before init. Init's tail (`0x405dad44`) calls
> `0x40518c10`, stores constants 2/0/6 at record `+4/+6/+8`, and tail-calls `0x40125e4c`,
> which recomputes the `+0x3fe` checksum for a 0x400-byte `A:\RO_RES\COLDDATA.BIN` write and
> calls `0x4015b840` (open mode `0x20`, write, close). No branch, record-value comparison, or
> dirty check guards the call; the record field at `+0x6c & 0xf == 8` gates only item
> selection. Load failure is ignored (buffer left stale). Status returned by the writer is
> discarded. **Persistence (thresholds 4–5) is not shown statically.**

## 7. Next smallest experiment / stop

**Stop here** for the assigned question: threshold 3 is established and 4–5 cannot be reached
statically. If the lead wants one more bounded static step, the single best is:
disassemble **only** `0x4013f4ac` to decode the mode word `0x20` and determine whether the
path is opened for writing/creation and whether the FS layer can target `A:` (one function,
no new extraction, no execution). Anything about actual persistence requires an owner-approved
read-only before/after hash of the `COLDDATA.BIN` member on the camera's media — outside this
task's permissions.
