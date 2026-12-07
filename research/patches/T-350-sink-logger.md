# T-350 — the sink-logger artifacts (XHF-584)

**Status: ARTIFACTS ONLY — static + emulated, no live work.** No payload was sent,
no session was run, no image was built or flashed. Owner GO 2026-12-07 §2.
Track 2 route (i) redesign after T-348 OUTCOME 1 (RAM persists across USB-mode
exit, `research/captures/t348-marker-round-2026-12-07.log`).

**Report:** `research/patches/T-350-sink-logger.md` (this file).
**Builders:** `scripts/patches/t350_build2.py` (trampoline), `scripts/patches/t350_build_install.py`
(install payload), handler/install assembly `scripts/patches/t350_handler.s` /
`t350_install.s`. Census evidence: `scripts/patches/t350_census.py`,
`t350_census2.py` (read-only, hash-pinned).
**Gates:** `scripts/patches/t350_gates.py` — **203 checks, 0 failures** (exit 0;
exit non-zero on any pin mismatch or failed gate). Deterministic: the gates
script rebuilds both builders and asserts byte-identical SHAs.
**Artifacts (git-ignored, `build/payloads/` — bytes NOT committed):**

| Artifact | VA / window offset | Size | SHA-256 |
|---|---|---|---|
| `t350_trampoline_placement.bin` (14 stubs + handler C1+C2+B) | `0x40E4E900`, off `0x9FE` | 432 B | `e0ac7a1c…ddc56f` |
| `t350_trampoline_output.bin` (handler C3 + buffer) | `0x40E4EB00`, off `0xBFE` | 416 B | `a127305b…fea9` |
| `t350_install.bin` (install payload + sink table + save words) | `0x40E4EF10`, off `0x100E` | 384 B | `0dfcb603…544f07f` |
| `t350_buffer_prestate.bin` (header + sentinel records) | written at `BUF=0x40E4EB70` | 304 B | (in manifest) |
| `t350_manifest.json` | — | — | sink table, patch words, layout |

Full SHAs are in `build/payloads/t350_manifest.json` (rebuilt deterministically
by the gates script). APP slice `80350bd2…d923`, `tools/h12/sidc-payload.py`
`5cc2c9b5…`, L1 map `a3a49196…` — all re-verified fail-closed by both builders.

---

## 0. STEP 0 — writability gate (re-derived, PASS)

From `research/captures/l1-map-complete.json` (SHA `a3a49196…`, re-hashed):
every index `0x400..0x40E` carries `(index<<20)|0x15406`. Bit decode of `0x15406`
(re-derived in `t350_build2.py`, not recalled): bits[1:0]=`10` (section),
XN(bit4)=**0** (executable), TEX[14:12]=`101`, AP[2](bit15)=`0`, AP[1:0]=`01`,
C=0, B=1, S=1, nG=0. With the measured `SCTLR.AFE=1` the AP[2:1] model applies
(T-289 §15 correction): AP[2:1]=`00` ⇒ **PL1 read-write / PL0 no access**.
So APP code sections are PL1-writable, and the H12 hook context is PL1 (prior
payloads' CP15/page-table writes). **T-218's memory-type UNKNOWN stands**
(TEX=101 + TRE=0 routes through PRRR/NMRR, never programmed in held images) —
hence the cache publish in §4 is non-negotiable, not optional. If this
derivation disagreed the approach would change; it agrees.

## 1. Sink inventory (14 instrumented, exclusions with reasons)

Method: `xhalf` literal-ref census + whole-slice raw-word census + MOVW/ADR
scan + index callees/callers + string-literal census per function
(`t350_census*.py`). All ranges `[start,end)`.

**FSIM table `0x40B957C0` census (the §1 ask):** 14 entries,
`[0]=A:\RO_RES\PNG\FIC\FSIM\PRO.PNG` (Provia) … `[13]=SE.PNG`. Exactly
**one** LDR-literal reference to the table base (site inside `0x4043B580`,
pool `0x4043B6DC`), exactly **one** raw aligned word equal to the base
(the pool word itself at `0x4043B6DC`), no literal refs to any element VA,
no MOVW/MOVT pair forming the base, no ADR into `[0x40B957C0,0x40B957F8)`.
**Sole consumer: `ViewOsdSubDrawFilmSimulatio` (`0x4043B580`)** — no other
table consumer exists to instrument. A second FSIM string family lives in
`FUN_402294D4` (own literal table at `0x402296B0`, sites `0x402295CC…`) —
instrumented below as its own drawer.

| ID | VA | Sink | Evidence it can draw the Provia icon |
|---|---|---|---|
| 0 | `0x4043B580` | `ViewOsdSubDrawFilmSimulatio` | FSIM table + `>13→0` clamp (`cmp #0xD`/`movhi` @`0x4043B6A0`); sole table consumer; tails to generic shim with `(6,0x53,resource)` |
| 1 | `0x40508FB0` | `PlaybackOsdMainDrawIconFilmFilterType` | `ICO_MAIN_PLAY_FSIM_*` literals inside (13 sites); normal-playback FSIM drawer; index 0 = Provia |
| 2 | `0x405621D4` | `FUN_405621D4` dispatcher | Reads `[image+0x1A0]` index, dispatches to `0x402294D4`/`0x402298E0`/`0x4022A338`/tail `0x40508FB0` |
| 3 | `0x404341C4` | FILMMODE main (spec list) | T-344 review-reachable layer-`0x14` set |
| 4 | `0x404336D0` | FILMMODE CaptureNum (spec list) | T-344 set; FILMMODE SHOTNUM literals |
| 5 | `0x40433E98` | FILMMODE charge/flash (spec list) | T-344 set; `FILMMODE_CHARGE_*` literals |
| 6 | `0x40433EE4` | FILMMODE (spec list) | T-344 set; `FILMMODE_*` literals |
| 7 | `0x4043BA24` | FILMMODE alt (spec list) | T-344 set |
| 8 | `0x4042D784` | `ViewOsdMainDrawIcon2in1Mode` (spec list) | T-344 layer-`0x14` set (its own strings are 2IN1GUIDE — kept per spec list; see §7) |
| 9 | `0x40232030` | `View_Tup_Config` (spec list) | T-344 layer-`0x14` set (config family — kept per spec list; §7) |
| 10 | `0x4044ADB0` | `ViewClearMainOSD` (spec list) | T-344 layer-`0x14` set (kept per spec list; §7) |
| 11 | `0x401FF348` | generic icon-draw shim | 153 callers; FSIM drawers funnel through it (0x4043B580 tail, 0x402294D4 `bl`); permutes `(r0,r1,r2)→(r2,r0,r1,1)` then `b 0x402ACD64`. **Path-filtered** (only FSIM/FILMMODE paths log) — §3 |
| 12 | `0x402294D4` | FSIM preview drawer | Own `FIC\FSIM\*` literal table; dispatcher FSIM target; called by `FUN_404E05DC` |
| 13 | `0x404323A4` | `GetFilmImgRes` (PATORONE) | `PATORONE_FSIM_*` literals (`PROVIA` included); FilmCamMode Start/Exit drawer |

**Excluded (with reason):**
- `FUN_402298E0` (FT1 drawer), `FilmFilterSubLcdDrawer 0x4022A5A4` (tails to it),
  `FUN_4022A338` (FT2 drawer): draw **FT1/FT2 filter** families, cannot draw
  `FSIM\PRO.PNG` (T-343/T-345 CONFIRMED FT1≠FSIM). Generic filter would also
  skip their paths.
- `FUN_40561F64` (display mapper): mapper, not a drawer. The log's slot
  `+6/+0x5E` values let the host recompute its output offline with the
  T-345 corrected table (7 pairs from `+0x5E`, 5 from `+6`).
- `FUN_404E05DC` (FSIM-preview caller): caller, not a drawer; captured by the
  LR field of ID 12 hits.
- `FUN_402CF61C` (PATORONE mapper, PATORONE_FSIM literals at `0x402CF840…`):
  mapper/dispatcher (`movw r3,#0x1007; cmp r0,r3` entry), no drawer callee in
  index; its output is drawn via ID 13 / generic.
- `FUN_402D75B0` (single FSIM string `AR_S.PNG`): draws one fixed icon,
  cannot draw Provia.
- `FUN_404B876C` (contact sheet, `ICO_SHEET_*`): sheet thumbnails, not the
  sub-LCD FSIM draw (broad-vocab substring only).
- `FUN_4066C888` (debug `command:dosd` handler): debug-only caller of ID 0
  with hardcoded index 9.
- `FUN_404E3C80` (descriptor fill, Bluetooth pairing menu): stores the ID-12
  caller pointer into a descriptor; not review-reachable at 2 levels (T-345);
  its draw (if invoked) is ID 12.
- Lower-level draw helpers `0x401FB8B0`/`0x402ACD64`: universal helpers for
  all icon types; instrumenting them would log every icon and their LR is
  drawer-internal (less useful than drawer-entry LR). ID 11 captures the
  FSIM/FILMMODE funnel one level up.

## 2. What each hit logs — buffer layout

First-N (N=12), stop when full, **never wrap**. Record = 24 B (6 words),
little-endian, at `BUF=0x40E4EB70` (window off `0xC6E`):

| Word | Content |
|---|---|
| W0 | `seq | (sinkID << 8)` — seq is the record index (0-based) |
| W1/W2 | CNTPCT timestamp lo/hi (`mrrc p15,0,Rt,Rt2,c14`, Rt=lo/Rt2=hi — encoding taken from the firmware's own word `0xEC515F0E` @`0x4000CD18`) |
| W3 | caller's LR (lr at sink entry) |
| W4 | arg1: orig `r1` (index for ID 0/1/12…), orig `r2` for generic ID 11 (path pointer; remapped in-handler, §3) |
| W5 | packed slot: bits[15:0]=`*(0x40E0F51C)+6`, bits[31:16]=`+0x5E` (0 if slot ptr is null — null check, no deref) |

Header at `BUF+0` (16 B): `[0]=0x474F4C53 "SLOG"`, `[4]=count` (next seq,
claimed atomically — §3), `[8]=12`, `[12]=install status` (1 = installed,
`0xE0` = refused). Records at `BUF+16`, 12×24 B. Unwritten records hold the
**NOTHING-COPIED sentinel** `0xA5C3C3A5` per word (host prestate), except
record 0 W0 which is the install counter (§4) — the sentinel gate in the
gates script checks exactly that exception. Every store is bounded: the
record address is computed only after the atomic claim proves `seq < 12`;
all 6 stores are fixed offsets inside that record.

Capacity note (validator, please look): 12 records at 24 B is the maximum that
fits the 416 B output span after handler C3 (112 B). Known-drawer hits and
generic hits for the same draw are two records; a shoot+lever arc with
~3 draw events per phase fits, but a chatty phase could fill the buffer
before the lever press (then the lever hit is missed — pre-declared
outcome 2/3 in the lead's plan, not a silent pass).

## 3. Behaviour — trampolines, AAPCS, re-entrancy, generic filter

Each sink's first word (4 B) is overwritten by `b stub`. Stub (16 B):
`mov ip,#id; b handler; <displaced original word>; b sink+4`.
**Per-sink displaced-instruction hazard: NONE of the 14 first words is
PC-relative** (builder asserts this with a PC-relative classifier over
LDR-literal/B/BL/ADR and fails closed otherwise; capstone agrees). Every
displaced word is therefore copied **verbatim**: 10× `push {…}` (stack
restored by the handler before the displaced push, so the pushed `lr` is the
caller's), 2× `sub sp,sp,#0x10`, 1× `mov ip,r0` (generic — handler restores
`ip=id`, displaced then sets `ip=r0` exactly as stock), 1× `movw` — wait,
count: 11 push-class, 2 sub, 1 mov (generic). No relocation is needed;
the gates script re-derives this per sink from the slice.

**Handler** (split across spans — §5): `push {r0-r3,ip,lr}`, then for
non-generic sinks straight to the log core; for generic (ID 11) a
**path filter** first: orig `r2` must lie in `[0x40000000,0x40E38400)`
(slice range — a small-int resource ID or MMIO pointer is skipped without
dereferencing), then a **bounded 80-byte substring scan** for `FSIM` or
`FILM` (the FILMMODE prefix; no other `FILM*` family exists in the census),
stopping at NUL. Non-matching paths skip logging entirely (no count
increment, sentinel intact). Log core: **LDREX/STREX atomic claim** of
`seq = count` on the count word (CPU0 interrupt re-entrancy and any other
core's concurrent hit get distinct seqs or retry — no lock, no hang),
bounds check `seq < 12` *before* any store, CNTPCT read, slot null check +
packed halves, 6 bounded stores, `pop` restore, computed jump
(`ip = id*16 + 0x40E4E908` via rotated-immediate adds) `bx ip` to the
displaced word. **Flags are not preserved** (AAPCS caller-clobbered; the
displaced+following instructions all set flags before any conditional use —
checked per sink in the gates script by stopping before the first branch).
`r4–r11`, `sp`, `lr` are preserved (push/pop; emulation asserts this on
every path including filter-skip and buffer-full).

## 4. Install payload — one-shot, restores its own hook

Layout-B image (384 B, entry `0x40E4EF10`): prior one-shot shape
(T-289 C': counter guard before any state change, CPSR save + `cpsid if`,
verify-before-patch, tail-call to the installed worker). It runs via the
**k=1 AllocNode hook** (`ZP_HOOK_OFF 0x124A`, VA `0x40E4F14C`, worker
`0x4005B8C4` — constants from `tools/h12/sidc-payload.py`).
Order: save `r0/r1` (every invocation, so n=2 restores its own) → counter
guard at `BUF+16` (host prestate seed `0x5A5A0000`; acts only at
`seed+1`; second invocation increments to `seed+2` and exits — pure no-op,
touches nothing) → save CPSR, mask → **verify loop** (every sink word
equals its stub's displaced copy — fail-closed, *no* patch on mismatch) →
**patch loop** (compute each `b stub` word on the fly, `STR` to the sink,
`DCCMVAU` that sink's line immediately) → `ICIALLU` + `DSB` + `ISB` →
**hook restore** (dword1 must equal the payload VA, store worker, read
back and compare) → status=1 → restore CPSR → tail-call worker.
Refusal (verify or hook-check failure) sets status `0xE0`, restores CPSR,
tail-calls; the host restores the hook slot by RMW afterwards (prior
rounds' P4 discipline). The payload never writes window `[0x000,0x400)`,
never touches COLDDATA, never writes outside its spans + sink words +
buffer header/status + its own save words.

**Host sequence the artifacts require** (lead's driver, not run here):
write trampoline placement + output images and buffer prestate via
`0x1027` → readback-verify both images → **merged-gadget pop**
(`0x40002740`, DCCSW+ICIALLU) to publish the host-written trampoline code
(prior proven recipe) → overwrite `BUF+16` with the counter seed →
install-payload pop → read back status/counter/hook slot. The payload's
own publication covers only its sink patches (per-line DCCMVAU +
ICIALLU); trampoline-code publication is the merged-gadget pop's job.
**Buffer data needs no D-clean for host readback**: host reads and logger
writes are same-core (PTP handler / UI thread on CPU0), so D-cache
coherence is within one observer; the code publication above is the
I-cache-critical part. (Validator: scrutinise this paragraph hardest —
see §7.)

## 5. Placement (why the handler is split)

Placement span `[0x9FE,0xBAE)` (432 B, T-236) holds the 14 stubs (224 B)
plus handler chunks C1+C2+B (208 B) = **432 B exactly**. Output span
`[0xBFE,0xD9E)` (416 B, T-245) holds handler chunk C3 (112 B) plus the
buffer (304 B) = **416 B exactly**. Layout-B span (432 B, T-255/T-289)
holds the install payload (384 B). The handler (316 B with pool) cannot
fit in a single 432 B span alongside 224 B of stubs, and the buffer
cannot share that span with the whole handler — hence the C1/C2/C3 split
at `log_label` and 56 B into the log core, with an inserted `b C3` at the
C2→C3 fallthrough and builder-patched cross-chunk branches **and**
cross-chunk LDR-literal pool references (both classes are patched and
capstone-verified at final VAs). Handler part2 executes from the output
span: XN is per-1 MiB-section (`0x40E` section, XN=0 for the whole
section), so executability transfers from the placement span to the
output span by the same descriptor; T-348 proved both spans persist
across the arc (M2 intact at `0x9FE` and `0xBFE`). The lead/validator
should treat the split (not the sink list) as the highest-risk layout
decision.

## 6. Gates — ALL PASS (203 checks, `t350_gates.py` exit 0)

| Gate | Result (evidence in gates output) |
|---|---|
| Dual decode (clang assembler vs capstone) | PASS — every code word in all three artifacts decodes; all B/BL targets land in spans/APP/worker; stub patch/displaced/return words byte-exact per sink (14×5) |
| S4 emulation, patched vs stock per sink | PASS 14/14 — regs r0–r11/sp/lr identical at the stop point (before each sink's first outside branch), record fields exact (seq/id, LR, arg, packed slot halves), record 1 sentinel intact |
| ABI write-set (static + emulation) | PASS — no data-proc dest r4–r11/sp in trampoline/handler/install code (displaced stock words excluded by design, scanned separately); emulation asserts preservation on every path incl. filter-skip/full |
| Generic filter | PASS — FSIM logs, FILMMODE logs, FT1 skipped (sentinel intact), small-int skipped without fault, out-of-range skipped, unterminated 80 B bounded without fault |
| Planted buffer-full (count=12, all 14 sinks) | PASS 14/14 — zero buffer bytes change, count stays 12 (guard never wraps) |
| Slot-null | PASS — record written, packed=0, no fault |
| Re-entrancy (forced STREX failure) | PASS — claim retries, single record, no OOB |
| Install emulation (success) | PASS — 14/14 sinks patched to `b stub`, hook 16 B block differs only in dword1 (=worker), status=1, counter=seed+1, records sentinel (except counter), r0/r1/r4–r11/sp/CPSR restored |
| Install n=2 | PASS — counter=seed+2, status still 1, patches unchanged, own r0/r1 restored (no-op) |
| Install refusal (corrupt sink word) | PASS — status `0xE0`, zero sinks patched, hook still armed |
| Cache publish | PASS — ≥14 DCCMVAU ops, every sink 64 B line covered, exactly one ICIALLU after them (emulator-recorded MCR addresses) |
| Restore dry run + sentinel | PASS — hook block byte-compare; NOTHING-COPIED sentinel on all unwritten records |
| Address/base mutants (owner 2026-12-04 rule) | PASS 6/6 bite: cap `12→13` ⇒ planted-full writes into the guard region; slot base `…51C→…518` ⇒ packed halves wrong; generic ID `11→12` ⇒ FT1 path now logs (filter bypassed); FSIM `'F'→'G'` ⇒ FSIM path no longer logs; range-lo base ⇒ FSIM path skipped; install table sink-VA `+4` ⇒ verify refuses |

Mutant note: the cap mutant proves the bounds compare is load-bearing
(guard-region write); the slot-base mutant is the T-345-class base change
(wrong slot word ⇒ wrong halves, not just a changed branch).

## 7. Failure modes (modification-claim statement)

**What changes:** RAM only — 14 sink first-words (4 B each) become `b stub`;
stubs/handler/buffer/install image in window RAM. **No APP flash byte, no
first-stage byte, no NAND header byte changes** (this is not an APP patch;
no update image is built).
**What must be preserved:** callee-saved regs/sp/lr (proven by emulation),
sink behaviour after logging (displaced word verbatim + identical
regs/stack at the stop point), the buffer bounds (atomic claim + check),
the hook slot (restored+verified by the payload on success).
**If it is wrong:** worst realistic cases are a data-abort on a bad slot
dereference (slot ptr garbage non-null) or a hang from a bad patch —
both are **volatile**: a power cycle (or battery pull if hung) returns the
camera to stock. **H13 is neither needed nor applicable** (nothing
persistent was written; H13 covers first-stage load failure, checkpoint 3
§3.3 S2 — and this cannot stop the APP before USB/PTP comes up, because
the trampolines are installed only from within an already-running USB
session and cleared by the same power cycle that would be needed anyway).
Disabling without reflashing: power cycle (no reflash exists to undo —
there is no flash image in this design).
**Integrity checks disturbed:** none of checkpoint 3 §3.5's checks run
against runtime RAM copies after handoff — the APP backdoor checksum
runs at handoff over the flash image (untouched), the first-stage load
sum is over the loaded image at boot (untouched), the multiboot hook
table is runtime state in a different region (untouched; the only hook
touched is the k=1 VFS slot, restored+verified). State this as
PROVISIONAL for the "not re-run during normal use" step (no live
evidence is claimed here).

## 8. Handoff

- **Sink list:** §1 table (14). Exclusions with reasons: §1 list under
  "Excluded".
- **Payload SHAs:** placement `e0ac7a1c…`, output `a127305b…`, install
  `0dfcb603…` (full SHAs in manifest; gates script re-derives them).
- **Buffer layout:** §2 (BUF `0x40E4EB70`, 12×24 B records, sentinel
  `0xA5C3C3A5`).
- **Displaced hazards:** §3 (none PC-relative; verbatim copies; per-sink
  first words in manifest).
- **Gate results:** §6 (203/203, mutants listed).
- **Validator should re-derive first:** (1) the STEP 0 L1 decode from
  held bytes; (2) the FSIM-table sole-consumer census (literal + raw +
  MOVW/ADR classes); (3) the split-handler cross-chunk branch *and*
  LDR-literal patching at final VAs (the builder's two patch classes —
  an unpatched pool reference was caught by emulation during this task
  and is now covered by the capstone target checks); (4) the same-core
  D-cache argument for buffer readback in §4.
- **Single best next check for the validator:** re-run
  `.venv/bin/python3 scripts/patches/t350_gates.py` (it rebuilds both
  builders, asserts determinism, and re-runs all 203 gates) and spot-check
  one sink's patched-vs-stock emulation trace against the slice bytes.

*No live work was performed for this task. The lead owns the session plan
and Linear integration; nothing here is promoted.*
