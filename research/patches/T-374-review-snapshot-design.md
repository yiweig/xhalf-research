# T-374 — DESIGN ONLY: the review-time one-shot read-only snapshot (XHF-609)

**Status: DESIGN ONLY — no build, no compiled payload, nothing in `build/`, no
camera/USB/live work, no Linear writes.** No existing file is modified. Pseudocode,
declared tables and cited byte excerpts are design text, not artifacts. Nothing
here is presented as working; no payload exists from this task.

**Task:** T-374 (Linear XHF-609), `patch-engineer`, 2026-12-11.
**Owner's decision (2026-12-11):** design (only) a review-time one-shot read-only
snapshot to capture the one runtime observation Finding F118 (XHF-579) is missing.
This is a **new risk class — the hook stays ARMED DURING NORMAL CAMERA USE** — so
the owner decides whether it ever runs only after reading (a) this design, (b) the
lead's risk analysis, and (c) the validator's view. Nothing gets built until then.

**Inputs read (all read-only):** `tools/h12/sidc-payload.py` (tool SHA pinned
`5cc2c9b5…` per `scripts/disassembly/t367_read_driver.py:29`),
`scripts/disassembly/t367_read_driver.py`, Finding F118 (XHF-579, via Linear),
T-340/T-342/T-343/T-344 (`research/disassembly/`), T-370 + T-373
(`research/disassembly/T-370-state-map.md`, `research/validation/T-373.md`),
T-363 Part 1 (`research/disassembly/T-363-dispatch-structures.md`), T-364
(`research/disassembly/T-364-address-range-protection.md`), Finding F119
(XHF-608, via Linear; live S80 capture `research/captures/t371-r12-2026-12-11.log`
+ runbook S80 @ `2776534`), T-216 (`research/disassembly/T-216-0x1027-window-map.md`),
the held L1 map (`research/captures/l1-map-complete.json`), the T-348 plan
(`research/plans/2026-12-07-t348-ram-persistence-marker.md`, S69 outcome 1),
and the AllocNode/open-chain record (T-269/T-276/T-283, `tests/t286-jpg-open-count-validation.py`).
The APP slice is `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`,
14,910,464 B, SHA-256 `80350bd2…62f1d923` (re-verified via `xhalf.load_slice`
during background byte checks for this design; VA = `0x40000000 + file_offset`,
**PROVISIONAL**). All ranges are `[start, end)`, end-exclusive.

**Design-aid check:** `tests/t374_design_check.py` (offline; §8) — read-set
arithmetic, L1 descriptor pins, slot/span arithmetic. It compiles nothing.

---

## 0. What this design is, and what it is not

**The one runtime fact needed (F118 §5, PROVISIONAL root cause):** where does the
lever-review sub-LCD film-sim draw read from — the call site a fix must route?
Static work is closed: the draw is runtime-registered (T-344: A∩FSIM = EMPTY,
`|A| = 555` per F118's corrected count), and the value + conversion already exist
(tag `0x1401` → `*(0x40E0F51C)+0x5E` → `FUN_40561F64` bitfield→index, unmatched → 0
= Provia). The snapshot answers one question: **at the lever-review moment, what
is `[node+0x20]` (the draw callback) and what surrounds it?**

**The mechanism (the owner's):** arm the H12 filesystem hook slot (a DATA pointer,
outside CodeSentry's regions per F119) with a read-only payload that fires on the
filesystem activity of a lever review. On its first QUALIFYING invocation it
copies the active view descriptor, `[desc+0x20]`, the OSD/sub-LCD context and
other declared reads into the window output area, then restores the hook slot
itself (one-shot) and returns.

**What this design does NOT do:** it does not select a fix, route any draw, or
change any APP byte. It does not claim the qualifying condition is sufficient by
itself (see §2.5 — sufficiency comes from the human protocol, §5). It does not
claim a qualifying filesystem open is guaranteed to occur in the lever-review
window (see §2.4 — the central timing risk, pre-declared INCONCLUSIVE outcome).

**Pre-declared outcomes (the owner's, in XHF-609):** (i) the callback/caller
named; (ii) not qualified / not fired; (iii) INCONCLUSIVE. §5.4 states the exact
readback classification that maps captured bytes to these outcomes.

---

## 1. The arm and the hook mechanics, as they exist today

### 1.1 Which slot is armed

The armed slot is the **k=1 AllocNode hook grain at window offset `0x124A`,
VA `0x40E4F14C`** (`ZP_HOOK_OFF = 0x124A`, `ZP_WORKER = 0x4005B8C4` in
`sidc-payload.py:780-781`; the same constants in `t367_read_driver.py:30`).
It is the 16-byte block `[0x40E4F14C, 0x40E4F15C)`: dword 0 = the hook function
pointer, dword 1/2 = the k=1 record's `+0x890`/`+0x894`-family slots (must be 0),
dword 3 = `K0_BASE`, the k0 pool's node-0 link word — **a live list word, never a
constant** (Failure F98; `sidc-payload.py:768-771`).

Static provenance (T-216 §4.2): the VFS per-record function-pointer array is
`0x40E4F12C + 0x20·k`; `k=1` → `0x40E4F14C`. `FUN_4005BC7C` installs code
addresses into the records at init (`+0x88C ← 0x4005B8E4` family); the k=1
worker `0x4005B8C4` is the installed value. The consumer is `AllocNode`
(`FUN_4005C5F4`): `ldr r3,[r2,#0x88C]` @ `0x4005C6D8`, null-check, then
`mov r0,r5` (id), `mov r1,r4` (node), `blx r3` @ `0x4005C6EC` (T-216 §4.2;
re-read during this design — §1.3).

CodeSentry position (F119, live): region 0 covers the APP code
`[0x40001820, 0x40D5EFD0)`, region 1 the low DRAM `[0x40000000, 0x40000950)`,
`[0x10015873] = 0x03`, masks `w = 0x7FFF, r = 0x0000` (monitor masks, not
allow-lists). The hook window `[0x40E4DF02, 0x40E5DF11)`, `0x413D2014` and
`0x413D2180` lie **OUTSIDE** every enabled region; the slot `0x40E4F14C` is
inside the window, hence outside. **The arm itself (a 4-byte data-pointer write
to the slot) is fence-safe** — it is the same write class as every clean round
in the S75–S77 elimination arc (F119 cross-check). The payload's own stores are
likewise window-only plus the slot restore (§4).

### 1.2 How it is written and restored today (the live-proven pattern)

`t367_read_driver.py` (the most recent live-proven pattern, T-371 R12 round)
and `sidc-payload.py:go_zeropop_run` do the same RMW discipline:

1. **Baseline:** read the 16-byte block at `0x124A` (op `0x1027` Send via
   `read16`); require dword 0 `== ZP_WORKER (0x4005B8C4)` and dwords 1–2 `== 0`;
   double-read must be stable (`sidc-payload.py:4326-4338`). The block must match
   *before* arming or the round refuses.
2. **Arm:** `write16(ZP_HOOK_OFF, [target, blk[1], blk[2], blk[3]])` — dwords 1–3
   copied from the read **immediately before the write** (the 16-byte write is
   the transport's fixed granularity; a stale dword 3 corrupts the k0 list link
   — Failure F98). Read back and require byte-equality
   (`sidc-payload.py:4287-4322`; `t367_read_driver.py:211-225`).
3. **Fire:** exactly one host trigger. In the zero-pop pattern this is one PTP
   `0x1008 GetObjectInfo` on a JPG object (`fileType == 0x3801`): the handler's
   wrapped-open site `0x402E9BF8` and stat-open site `0x402E9F4C` reach the k=1
   slot **twice** (`ZP_EXPECTED_N = 2`, `sidc-payload.py:786-791`; T-283).
4. **Restore:** `_zp_restore` (`sidc-payload.py:4217-4230`) re-reads the block,
   writes `[ZP_WORKER, 0, 0, blk[3]]` (dword 3 again from the fresh read), and
   verifies readback. The driver calls it after every invocation and in the
   `finally` (restore-first abort). `t367_read_driver.py:237-239,302,310-313`.

The payload itself, in every proven image (T-367 `t367_read.s` included),
**does not self-restore**: it tail-calls the installed worker
(`ldr pc, =0x4005B8C4`, `t367_read.s:88`) and the *host* restores the slot after
the trigger command completes. §4 changes exactly this one point.

### 1.3 What the k1 worker does when the slot holds a foreign entry

The payload is entered as a **callee** from `AllocNode` (`blx r3` @ `0x4005C6EC`,
`lr = 0x4005C6F0`, `r0` = id, `r1` = node). Every proven image restores `r0/r1`
from its saved copies (`[ip+0x18]/[ip+0x1C]` in the T-367 layout,
`t367_read.s:85-88`) and tail-branches to the worker. The worker
(`0x4005B8C4`, re-read during this design) is:

```
4005B8C4  push {r4, lr}
4005B8C8  mov  r0, r1          ; r0 = node
4005B8CC  mov  r4, r1          ; r4 = node (callee-saved, restored by pop)
4005B8D0  mov  r2, #0x18
4005B8D4  mov  r1, #0
4005B8D8  bl   0x4000CDF0      ; memset(node, 0, 0x18)
4005B8DC  mov  r0, r4          ; r0 = node
4005B8E0  pop  {r4, pc}        ; return to AllocNode (lr restored via stack)
```

So a foreign entry inherits the worker's contract: **the payload must preserve
`r4–r11`, `sp`, and return through `lr` (via the tail-call), and must hand the
worker its original `r0/r1`** — the m2s wedge (AllocNode stores through `r4`
after the hook, `str r3,[r4]` @ `0x4005C71C`; a payload that leaves `r4=1`
stores to address 1 → data abort → USB-stack death) is the standing warning
(`sidc-payload.py:543-558`). The proven write-set is `r0–r3, ip` only
(T-367 gates; T-300 ABI gates). §6 carries this as a hard requirement, not an
aspiration: the future build's gates must include the static write-set scan and
the emulation `r4–r11/sp/lr` sentinels on **every** path, including the
not-qualified and refuse paths.

After the worker returns, `AllocNode` continues at `0x4005C6F0` (`subs r7,r0,#0`),
pops/links the node, and at `0x4005C71C` stores through `r4` (the node) — the
exact sequence the m2s broke. The payload's tail-call preserves it iff `r0`
(node) and `r4` (worker-restored) are intact.

### 1.4 Everything that changes for an ARMED-DURING-UNPLUG round

Today every round arms and fires **within one PTP session**; the host is present
for the trigger, the capture, and the restore. This design arms, then the cable
is unplugged and the owner uses the camera normally. The deltas, exhaustively:

| Aspect | Today (in-session) | Armed-during-unplug (this design) |
|---|---|---|
| **Trigger** | Host sends one `0x1008`; the two k=1 entries are the header-read open and the stat open of that same JPG (T-283) | **No host trigger exists.** Entries come from the camera's own filesystem activity (§2.2). The host must send **no `0x1008` after the final arm** — the `.brn` guard's own sweeps are `0x1008`s and would fire the hook |
| **`.brn` guard ordering** | Guard runs before the round; re-runs safely whenever the slot holds the worker (the guard's `0x1008`s then hit the worker) | Guard must run **before the final arm** and **after the replug read + restore**, never while armed. On replug the order is: `0x1027` Send reads (slot + output) → restore if still armed → **then** `.brn` guard. A guard-first replug could consume or corrupt the shot (§5.3) |
| **Session lifecycle** | One `Link`/session; `reconnect()` + generation counter detect reseats; a reconnect while armed restores and stops (`t367_read_driver.py:211-225`) | **Two sessions.** Session 1: install, publish, seed, arm, verify, close. Session 2 (replug): read, classify, restore, guard. The generation/reconnect logic does not apply across the unplug; instead §5.2's persistence discriminators (markers + pool heads) prove the arm survived the gap. There is no host observer during the gap — the payload's output block is the only witness |
| **Restore timing** | Host restores after the trigger command, seconds later, in-session | **The payload restores the slot itself on the qualifying shot** (§4) — the only restore that can happen while unplugged. If the shot never fires, the slot is **still armed on replug** and the host restores then (§5.3). If the camera is power-cycled (or auto-off) during the gap, RAM clears — arm, code and output all vanish (fail-safe; §6) |
| **Power state** | Camera on USB power, in USB mode, awake for the round | Camera on battery, in normal mode, **must not power off** (auto-off defeats the round silently — output sentinel proves it never fired, but the owner cannot distinguish "never fired" from "fired and arrived" without the sentinel/classification in §5.4). USB disconnect on unplug is itself a mode transition: whether the APP restarts, re-installs the VFS slot, or opens files on exit is **UNKNOWN** (§7, OQ-5) |
| **Publication** | Gadget pop + payload pop happen in-session, each fired by a host `0x1008` | Same two pops, but they happen **before unplug**, and the payload pop is a *publication invocation* that must be benign (enable=0 → no copy, tail worker). The final arm after publication is a slot write only — **never fired by the host** (§5.1) |
| **Counter semantics** | Counter seeded per round; the driver accepts `status==1 && counter != seed && count == total` (`t367_read_driver.py:269-298`) | The counter becomes an **entry count** (every invocation, qualified or not) plus a separate `done` flag and a NOTHING-COPIED sentinel MAGIC. The host classifies on replug from these three (§5.4), not from a single status word |

One further delta deserves emphasis: **the card-event path.** The camera's
card-in/out handler reaches `FsOpenFile_S` through the posix/UI branch
(T-236 graph: `0x404D665C → … → 0x4005B49C → 0x40033664`). Card reseats while
armed are therefore hook entries. The protocol (§5) forbids reseating the card
during the gap; the entry count on replug is the witness if it happens anyway.

---

## 2. The qualifying condition

### 2.1 The payload's invocation context (what "every invocation" means)

The payload is entered **only** from `AllocNode`'s `blx r3` @ `0x4005C6EC`,
i.e. only on a **successful `FsOpenFile_S` → `PathWalk` → `FileDentry2FileID` →
`AllocNode(rec, 1)`** sequence (`0x400336F4 bl 0x4005C8E8`; `0x4005C904 mov r1,#1`;
`0x4005C908 bl 0x4005C5F4` — T-269/T-276/T-286, re-read during this design).
Whole-slice `AllocNode` census: **6 direct call sites** —
`0x40031DB4, 0x40031F44, 0x40032C10, 0x4005C908, 0x40064AB4, 0x4007C9E4` —
of which **exactly one is k=1** (`0x4005C908`; the others set `r1 = 0`, re-read
during this design). Reads, closes, and the fd→node resolver do **not** allocate
(`0x4005C970..0x4005CA20` contains no `AllocNode`/`FileDentry` call — T-286 R15).
So: **one hook entry per file open, zero per file read/close.** The payload runs
mid-open, after `PathWalk` succeeded and before `FileDentry2FileID` fills the
node. It is a leaf callee; it must not open, read, or close any file itself.

### 2.2 What fires the hook in the interim (normal use, cable unplugged)

The k=1 chain is `posix_open → [descriptor+0x38] → FsOpenFile_S (0x40033664) →
FileDentry2FileID (0x4005C8E8) → AllocNode(k=1)`. Direct-BL censuses (T-286):
`posix_open` has **14 direct call sites** (including the PTP stat open at
`0x40011C28`), `FsOpenFile_S` has **15 call sites** (FAT/exFAT module only,
T-283). The held bytes prove the *chain* and the *counts*; they do not name
every normal-use activity that opens a file. As far as the held bytes allow,
the interim entry set while armed is:

1. **Any `posix_open`/`FsOpenFile_S` in normal camera use** — capture save,
   thumbnail generation, playback file-open (`FUN_404470BC`), config/database
   opens, menu resource opens, card-event opens (§1.4). Each successful open
   that reaches `FileDentry2FileID` is one payload entry. (Reads/closes during
   those flows do not enter the payload.)
2. **Mode-transition opens** — USB-exit, wake, return-to-shooting, card-in
   (§1.4). Whether any occur, and what they open, is **UNKNOWN** from the held
   bytes (§7, OQ-3/OQ-5). The T-367-era PTP entries (`0x1008` header + stat
   opens) are *absent* while unplugged — that is the only entry class the
   unplug removes.
3. **The lever-review opens themselves** — the playback file-open orchestrator
   `FUN_404470BC` (still branch @ `0x404471E8 bl 0x4055E304`) and any decode/
   thumbnail opens the review performs. How many opens the review does, and in
   what order relative to the view-push and the MakerNote parse, is **UNKNOWN**
   (§2.4).

The payload runs the qualifying test (§2.3) at **every** one of these entries and
tail-calls the worker on a miss. The test must be cheap and read-only: a handful
of loads and compares, no loops over unbounded data, no deref before a null/
section check.

### 2.3 The candidates, evaluated

**(a) The `UIMode_ViewSnapOneHold` UI state — NOT a readable word; rejected as a gate.**
`UIMode_ViewSnapOneHold` is a **log string** (`0x40B900DE`), printed by the
`MSG_KEY_SNAP2` arm in `FUN_4041F930` (`0x4042047C/0x40420490`, T-342 §2.3;
pool values re-read during this design). No held byte loads it as a state word,
and T-344's stored-pointer scan of the review view found no descriptor pointer.
The only state byte the lever path writes near the UI queue is the **key byte**
`[*(0x40D65428)+0x6C]` (`strb r0,[sl,#0x6C]` @ `0x401F1580`, with
`sl = [0x401F16E0] = 0x40D65428`, re-read during this design; `0xF40000C4` is a
queue handle passed to `bl 0x4006F330`, not a readable state word). Its value
domain is the Silego source→key table (`0x401F121C` / `0x40B18AF6`) and **which
key code is SNAP2 is UNKNOWN** (the source→physical-lever map is a device
property, T-342 §2.4). Gating on "key byte ≠ 0" would fire on any lever key and
persist until the next key overwrites it. **Verdict: candidate (a) cannot be a
gate today.** It is retained as a *captured diagnostic* (§3: the key byte is in
the read set) so the round itself can correlate "lever pressed" with the key
byte — the resolver for OQ-2 is the capture, not a prior static fact.

**(b) The PB-info record being populated — necessary, not sufficient; freshness-blind.**
The still parser `FUN_4055D75C` writes tag `0x1401` into `*(0x40E0F51C)+0x5E`
(`0x4055D8D4..0x4055D8E0`, T-343 §2.2). Two corrections from F118 constrain this
candidate: the still parser **always writes `+0x5C = 0`** (`strb r8,[r6,#0x5C]`
@ `0x4055D8EC` with `r8 = 0`) — **the `+0x5C` gate is dead for stills** — and the
parser zeroes `+6` and `+0x5E` before each tag read (`strh r8,[r3,#6]!`
@ `0x4055D8AC`, `strh r8,[r3,#0x5E]!` @ `0x4055D8CC`). The usable freshness-blind
test is therefore on the **film-type word and the bitfield**, exactly as the
display reader `FUN_40561F64` gates them (re-read during this design):
`[pb+6] == 0x8000` (`cmp r3,#0x8000` @ `0x40561FE4`, after the
`0x310/0x500-0x503` early arms) and `[pb+0x5E]` in the writer's value set
`{0x0000, 0x0120, 0x0200, 0x0600, 0x0700, 0x0800, 0x0A00, 0x0B00}` (T-342 §3;
F118 §1), **or** `[pb+6] in {0x0310, 0x0500, 0x0501, 0x0502, 0x0503}` (the
early arms @ `0x40561F9C..0x40561FE0` that decode `[+6]` itself - F118 §1).
Including `0x0000` is a dilemma: the writer emits it for index 1
(Velvia), but the parser also leaves `0` when the tag is absent - the test
cannot distinguish them. A photo in the `0x310/0x500` family qualifies via
the second arm; a photo in neither film family never qualifies (by design). **But the deeper flaw is staleness:** at the hook moment
the parser may not have run for *this* review yet (the hook fires mid-open;
the MakerNote parse runs after the open completes, via `FUN_404470BC`), so
`+0x5E` may be the **previous** photo's value — and if the previous photo was a
film-sim photo, the test passes on stale data. Candidate (b) proves "a film-sim
still was parsed since boot (most recently)", never "this review's photo was
just parsed". **Verdict: keep as one conjunct (it is cheap, read-only, and
rejects all non-film opens), never alone.**

**(c) The current-view node `[0x413B5B94]` non-null — necessary, not review-specific.**
T-370 (validated T-373, with three wording corrections): the slot is a generic
current-view node pointer; 52 of 68 store sites do `*slot = (*slot)->[+0x14]`
(advance), 12 push from an argument, 2 install the default node `0x413CB274`,
and the classifier-`CLEAR` site is `FUN_40469B18` (`PBMainMenuReturnToMain`),
with a second semantic zero store at `0x4020F354`. "No boot writer" is scoped
to the searched classes (direct/nearby literals + `MOVW`/`MOVT` pairs).
In USB mode the live value is 0 (T-367 capture) because no view is active —
consistent with per-view state. During **any** active view (shooting, normal
playback, menus, BT pairing) the node is expected non-null, so (c) alone fires
on every view's filesystem activity. **Verdict: keep as a conjunct (it is the
only cheap proof that *some* view is live, and it supplies the descriptor the
round exists to capture), never alone.**

### 2.4 The chosen qualifying condition (conjunction, all read-only)

The payload qualifies an invocation iff **all** of Q1–Q3 hold at that invocation:

- **Q1 (live view):** `node = [0x413B5B94]`; `node != 0`; `node` is 4-aligned and
  its L1 section is `0x413` with descriptor `0x41315406` (full-word check
  against the held map, T-367 `desc_for` discipline — the check that makes a wild
  pointer a *refuse*, not a fault; §6.2).
- **Q2 (film-sim record present):** `pb = *(0x40E0F51C)`; `pb != 0`;
  ( `[pb+6] == 0x8000` and `[pb+0x5E] ∈ {0x0000, 0x0120, 0x0200, 0x0600, 0x0700,
  0x0800, 0x0A00, 0x0B00}` ) or `[pb+6] ∈ {0x0310, 0x0500, 0x0501, 0x0502, 0x0503}`.
  (The `0x0000` ambiguity is accepted and stated:
  excluding it would miss a Velvia photo; including it admits absent-tag
  opens. Q3 is the discriminator for those.)
- **Q3 (not a known non-review draw):** `cb = [node+0x20]`; `cb != 0`;
  `cb ∈ [0x40000000, 0x40E38400)` (APP code range sanity); and
  `cb ∉ {0x404E05DC, 0x404E014C}` (the BT-pairing fixed-Provia callbacks,
  T-370 §2.3 — the only two FSIM-drawer callbacks with constant index 0 whose
  slots are proven; a BT-menu open must not consume the shot).

On qualify: copy the §3 read set, set `done`/`status`, **restore the slot**
(§4), tail-call the worker. On any Q failure or L1-check failure: **do nothing
except increment the entry count and tail-call the worker — the slot stays
armed.** A refuse (bad section/null) is distinct from a miss (Q false): both
leave the slot armed, but the entry count still increments so the replug
classification can count interim invocations (§5.4).

**Why each interim invocation fails (as far as the held bytes allow):**

| Interim entry class | Q1 | Q2 | Q3 | Outcome |
|---|---|---|---|---|
| Boot / USB-exit / wake opens | node = 0 (no boot writer in searched classes; USB capture = 0) | PB BSS zeroed → `[+6] ≠ 0x8000` | — | **Miss at Q1/Q2** |
| Config/database/menu resource opens (no active view, or non-film PB) | often 0 | `[+6] ≠ 0x8000` or bitfield ∉ set | — | **Miss** |
| BT-pairing menu opens | non-null | stale film family **possible** | `cb == 0x404E05DC/0x404E014C` | **Miss at Q3** (the exclusion set exists for exactly this case) |
| Shooting-mode opens (capture save, thumbnail) | non-null if shooting view pushed | stale film family **possible** | unknown callback, may pass | **May FALSE-FIRE** — protocol forbids taking a photo while armed (§5); if it happens, the captured `cb` + entry count classify it as not-the-review-answer (§5.4) |
| Normal playback opens | non-null | passes (the orchestrator parses the still) | passes | **FALSE-FIRES by construction** — Q1–Q3 cannot distinguish normal playback from lever review. **Protocol forbids normal playback while armed** (§5). This is the condition's stated limit, not a hidden one |
| Lever-review opens | non-null **iff** the view was pushed before the open | passes **iff** the parser ran before this open, else stale-pass or (for a non-film previous photo) miss | passes iff the review descriptor's `+0x20` is a code VA outside the exclusion set | **Intended fire — timing-dependent (§2.5)** |

### 2.5 The central timing risk (stated plainly)

The hook fires **mid-open, before the MakerNote parse and possibly before the
view-push** for the file being opened. Three sub-cases, all consistent with the
held bytes:

1. **View pushed and parser already ran, open still to come** (e.g. a second
   review open for decode/thumbnail after the first open populated PB-info):
   Q1–Q3 pass, the shot fires, and the captured descriptor/PB pair is the
   review's. **This is the only sub-case that yields the intended answer
   cleanly.**
2. **Review open arrives before the parser/view-push:** Q1 or Q2 misses (or
   passes stale), the hook stays armed, and the shot depends on a *later* open
   in the same review episode. If no later open occurs before the draw, the
   payload **never fires** — pre-declared outcome (ii), not a failure of the
   payload.
3. **The review draw uses no filesystem open at all** (cached decode, in-memory
   thumbnail): the payload is never entered. Outcome (ii).

**The design cannot guarantee sub-case 1.** Whether the lever review performs
≥2 opens with the parser between them is **UNKNOWN** (§7, OQ-1). The round is
therefore a *capture attempt with a pre-declared negative outcome*, not a
guaranteed observation. The lead's risk analysis (§1.4, §6) and the validator
must weigh: the exposure window buys a chance at sub-case 1, at the cost of
§6's armed-during-use risk. There is no static way to close this gap — the
file-open orchestrator `FUN_404470BC` has **0 direct callers** in the index
(indirect/registered callers are the blind spot), so its review call chain
cannot be enumerated from the held bytes.

### 2.6 The not-qualified end state

If no invocation qualifies, **the hook stays armed until power-off** (or until
the replug restore, §5.3). There is no timeout, no self-disarm on entry count,
and no card-file kill switch in this design (a card-file gate would itself
require a filesystem open to read — the very activity the hook fires on — and
the standing `.brn` rule forbids the obvious filenames). The NOTHING-COPIED
sentinel (§5.4) makes this end state visible on replug: entry count > 0,
`done` clear, MAGIC = sentinel. Power-off is the only autonomous disarm; the
battery is the recovery (§6.4).

---

## 3. The declared read set

Every address below is read **only on the qualifying shot**, only after Q1–Q3,
only through the L1 full-word descriptor check (static VAs) or the section
check (runtime `node`/`pb`), and only into the window output data area
(`[0x40E4EB00+0x40, +0x40+352)` — the T-367 data area; total below is 284 B ≤
352 B). **Read-only: no stores beyond the window output area, the slot restore
(§4), and the payload's own header words. Nothing is saved to the card** (the
payload opens no file; the only filesystem activity is the host open that
entered it).

| # | Address (static or runtime) | Len | Citation | Expected descriptor class (held L1 map) | What it answers |
|---|---|---|---|---|---|
| R1 | `0x413B5B94` (the slot word itself) | 4 | T-370 §1 (validated T-373) | section `0x413` → `0x41315406` | The live view-node pointer at the shot (the chain head for R2) |
| R2 | `[node]` — the live view descriptor | 64 | T-363 §4.1 (`FUN_404E3BAC`: `r3=[r2+0x20]`, `r0=[r2+8]`, `r2=[r2+0x28]`, `blx r3` @ `0x404E3C08`); T-370 §4 | section `0x413` (node validated by Q1) → `0x41315406` | **`[node+0x20]` = the draw callback — THE call-site answer**; `[+8]` id, `[+0x28]` arg (the dispatch chain) |
| R3 | `[pb]` — the PB-info struct head | 80 | T-343 §2.2 (`FUN_4055D75C` writes `+0x5E`); T-370 §3.2 (`[0x40E0F51C] = 0x413DA2D4`) | section `0x413` (pb validated in Q2) → `0x41315406` | The cross-check: `[+6]` film-type, `[+0x48]` mode flag, `[+0x4C]` advanced code, `+0x5C` (dead gate, still captured), **`+0x5E` the photo's bitfield** — the value the review draw *should* have used |
| R4 | `0x40D7BCE0` — the OSD context | 64 | T-343 §3.1 (layer setter `FUN_401FF9D4`, `strb r0,[r3,#0x14]`); T-363 §1 | section `0x40D` → `0x40D15406` | The OSD/sub-LCD context incl. the active-layer byte `+0x14` at the shot |
| R5 | `0x40D65418` (psViewEffect slot) + `[psVE]` | 4 + 32 | T-340 §3.2 (`FilmFilterSubLcdDrawer` reads `psViewEffect+7`); T-370 §3.2 (`[0x40D65418] = 0x40E65930`) | section `0x40D` → `0x40D15406`; psVE section `0x40E` → `0x40E15406` (pointer validated before deref) | The live `nXFilterSelect` at `+7` — the *wrong-source* value F118 says the review draw defaults from. Captured for the contrast with R3 |
| R6 | `0x40D65428` (key-struct slot) + `[ks+0x60]` | 4 + 16 | T-342 §2.2 (`strb r0,[sl,#0x6C]` @ `0x401F1580`, `sl = *(0x40D65428)`) | section `0x40D` → `0x40D15406`; ks section `0x40E` → `0x40E15406` (validated) | The lever key byte at `+0x6C` — the (a)-proxy diagnostic (§2.3); correlates the shot with the physical lever press |
| R7 | `0x40E4F14C` — the hook slot block | 16 | §1.1 | section `0x40E` → `0x40E15406` | The slot's own dwords at the shot (dword 3 = the live `K0_BASE`; proves what the payload restores in §4) |

**Total: 4 + 64 + 80 + 64 + 4 + 32 + 4 + 16 + 16 = 284 B ≤ 352 B** (the per-round
data budget; `tests/t374_design_check.py` asserts it). Header words (entry
count, `done`, status, count, MAGIC/sentinel) live at `[0x40E4EB00, +0x40)` as
in T-367 and are not counted against the 352 B.

**Deliberately excluded (bounded read set, per the task budget):**

- The `0x413D1C28` BT descriptor block and siblings (T-363 §6): T-370 §2 proved
  they are BT-menu state drawing fixed Provia — reading them cannot answer the
  review question. The exclusion set in Q3 already handles the BT case.
- The static FSIM byte table `0x40BD5984` (T-363 §4.2): image bytes, already
  held; a RAM read adds nothing.
- The `FUN_40561F64` image argument (`r0`, `[image+0x1A0]`): its provenance is
  **UNKNOWN** (the image pointer is not traced in the held bytes — F118's
  patch condition (b) presets `[image+0x1A0] = 0x29` precisely because it is
  not readable from the known anchors). Reading it would require a second
  deref chain the held bytes do not supply (§7, OQ-6). If the captured
  `[node+0x28]` turns out to be an image pointer, the lead can pursue it in a
  follow-up — the descriptor capture is what makes that checkable.
- CodeSentry registers (already captured live in F119): re-reading them spends
  budget and answers nothing for F118.

**Runtime derefs (R2, R3, R5-psVE, R6-ks) and their guards.** `node` and `pb`
are runtime pointers; the payload validates each against its L1 section
descriptor **before** dereferencing (Q1/Q2 checks, T-367 full-word
discipline). A wild pointer *within* the mapped 1 MB section reads garbage
(no fault — the section is mapped Normal WB) and then fails the Q3 code-range
check or the Q2 value-set check → miss, slot stays armed. A pointer into an
unmapped/MMIO section fails the descriptor check → refuse, slot stays armed.
**No read in the set can fault on address grounds once the section check
passes** — that is the fault-bounding argument (§6.2). The same guard applies
to `psVE` (`*(0x40D65418)`) and `ks` (`*(0x40D65428)`): if the pointer is null
or fails its section check, that entry is captured as a refuse marker for its
slot and the copy continues for the static entries (declared per-entry status,
not all-or-nothing — the callback answer R2 must not be lost because the key
byte's struct is unmapped).

---

## 4. The one-shot self-restore semantics

### 4.1 The restore itself

The slot is a **data pointer in the window** (`0x40E4F14C`), outside
CodeSentry's regions (F119) — the payload can store to it, and the store is
fence-safe. The payload restores **dword 0 only**:

```
str  rX, [0x40E4F14C]      ; rX = 0x4005B8C4 (ZP_WORKER)
```

- **Dword 0 only.** Dwords 1–2 are 0 and stay 0; dword 3 is the live `K0_BASE`
  and must **never** be overwritten by the payload (Failure F98). The host's
  replug verify (§5.3) checks the full 16-byte block and RMW-restores if needed.
- **No cache maintenance is required for the data write** (same-core data
  visibility; T-363 §2 makes the same statement for the data-pointer install).
  A `DCCMVAU` on the slot line is belt-and-braces and may be included; an
  `ICIALLU` would be harmless but is omitted because no code byte changed.
  The payload *code* was published by the merged-gadget pop while plugged
  (§5.1) — that publication is the only I-cache event in the round.
- **The restored value makes the next entry go to the worker.** After the
  restore store, the payload tail-calls the worker with the original `r0/r1`
  (§1.3); the worker memsets the node and returns to `AllocNode` normally.
  From the next file open onward, the slot holds the stock worker and the
  payload is unreachable. **Nothing stays armed after the shot.**

### 4.2 Order of operations on the qualifying shot (and why)

```
enter (r0=id, r1=node, lr=AllocNode)
  save r0/r1; entry_count++
  if done flag set: tail worker          ; hypothetical 2nd entry: no-op (§4.3)
  run Q1-Q3 (read-only; §2.4)
  if miss/refuse: tail worker            ; slot stays armed
  copy R1-R7 into the output data area (per-entry status; §3)
  write count, MAGIC=READ, status=1 (LAST, after the copy)
  write done flag = 1
  store ZP_WORKER -> [0x40E4F14C]        ; one-shot restore (dword 0 only)
  restore CPSR; restore r0/r1; tail worker
```

The restore is **after** the copy and **before** the tail-call: the current
invocation still completes through the worker (the open that entered the
payload finishes normally — the payload never strands an in-flight open), and
every *subsequent* open finds the stock slot. Setting `done` before the restore
means a hypothetical second entry (however it arises) no-ops on the flag even
if it somehow still reaches the payload.

### 4.3 The double-entry hazard

Live rounds observe **n=2**: one host `0x1008` reaches the k=1 slot twice
(T-283; `ZP_EXPECTED_N = 2`). In T-367 the payload does not self-restore, so
both entries run the payload (counter +2; the counter guard makes the second a
no-op copy). Here the semantics differ and must survive both shapes:

1. **Sequential double-entry within one trigger** (the T-283 shape): the first
   entry qualifies, copies, restores the slot, tail-calls the worker, and
   returns. The second entry's `AllocNode` call now loads the **worker** from
   the restored slot — the payload is not entered a second time. Entry count
   advances by exactly 1 for the shot. **The self-restore *is* the double-entry
   guard.**
2. **A second qualifying open later in the same review episode** (e.g. the
   review opens the file twice): the slot is already restored, so the payload
   is unreachable. The first shot wins; later opens are invisible to the
   payload (entry count does not advance — the host cannot distinguish "one
   shot, no further opens" from "one shot, further opens went to the worker".
   Stated as a limit; it does not affect the captured answer).
3. **A hypothetical interleaved/re-entrant entry** (interrupt or nested
   `AllocNode` while the payload runs): the design assumes sequential
   single-threaded entry — `AllocNode`'s hook call is a leaf `blx` with no
   intervening FS activity, and the payload masks IRQ/FIQ during the copy
   (the T-367 CPSR shape) for a bounded ~284-byte copy. The `done` flag
   check at entry makes even an interleaved second entry a no-op copy-wise.
   **Whether `AllocNode` can be entered re-entrantly (from interrupt context)
   is UNKNOWN** (§7, OQ-4) — the emulation gate for any future build must
   include a double-entry test (enter, qualify, restore, re-enter → second
   entry must tail the worker without copying or re-restoring).

The emulation mutants the future build must show biting (design requirement,
not a claim): entry-count mutant (second entry copies again → fail);
restore-value mutant (restore writes anything but `0x4005B8C4` → fail);
dword-3 mutant (restore writes dword 3 → fail); `r4` mutant (payload writes
`r4` → ABI gate fail); Q3-exclusion mutant (`0x404E05DC` qualifies → fail);
section-check mutant (wild node in an unmapped section derefs → fail).

---

## 5. The output and the post-round read

### 5.1 Session 1 protocol (plugged): install → publish → seed → arm → unplug

1. `.brn` guard (fail-closed, `brn_guard`) + day-of card attestation
   (no `.brn` of any name; `EnablePTPAP.txt` at the root), owner at the camera.
2. Baseline: read the `0x124A` block (must be the stock worker block, §1.2) and
   the output area; write the payload code + header prestate into the layout-B
   spans (code from `0x40E4EF10`, output at `0x40E4EB00`; install span ≤ 432 B
   as in T-367, output `[0x40E4EB00, 0x40E4ECA0)`; all offsets ≥ `0x400`, never
   in the COLDDATA record `[0x000, 0x400)`). Read back and verify every block.
3. **Publish:** arm the merged gadget `0x40002740`, fire one `0x1008`, restore
   and verify (the T-367 shape). Then arm the payload, fire one `0x1008` — the
   **publication invocation**: the payload runs with `enable = 0`, increments
   the entry count, does no copy, tail-calls the worker. Restore and verify.
   (This proves the code is published *and* executable before the gap, at the
   cost of one benign entry.)
4. **Seed:** write the output header to the armed state — entry count = seed,
   `done = 0`, status = 0, MAGIC = **NOTHING-COPIED sentinel** (a distinct
   constant, e.g. the T-367 `0x5A5A0001`-family seed plus a snapshot tag; the
   exact constant is a build-time choice, the *property* is that a success
   MAGIC can never be mistaken for it — §5.4). Verify readback.
5. **Final arm:** RMW-arm the slot to the payload (dword 3 from the fresh read,
   §1.2), verify readback. **From this point the host sends no `0x1008`,
   no `0x1007`, nothing that opens a file.** Close the session
   (`link.close()`; whether the camera's USB-disconnect handling opens files
   is OQ-5).
6. **Unplug.** Owner confirms the camera is on battery, awake, card seated,
   no `.brn` on the card, Image Capture/Photos quit, `icdd` stopped.

### 5.2 The gap protocol (owner, exposure-minimized)

**Arm → unplug → press the lever on the latest EXISTING photo WITHOUT taking a
new one → (optionally, only if the first press visibly did nothing, press
again on the same existing photo) → re-plug → read → power-cycle.**

- **No new photo** (capture save is a hook entry class that false-fires, §2.4).
- **No normal playback, no menus, no BT pairing** (all false-fire classes).
- **No card reseat** (card-event opens, §1.4).
- The lever press is on the **latest existing photo with a known non-Provia
  film sim** (owner records which photo/sim — the R3 cross-check in §3 is
  interpreted against it; §7, OQ-7).
- **Nothing is saved while armed** (the payload stores only to the window +
  slot; §3). The camera's own writes during a lever review are the review's,
  not the payload's.

Persistence discriminators (written in Session 1, read in Session 2 — the T-348
§4 set): two marker patterns in window scratch (offsets ≥ `0x400`, backed up
first) plus the pool-head words at window offset `0x123A` (the per-boot
free/in-use heads; S49 contract value `0x40E62C58`). Markers intact + heads
unchanged → RAM persisted, no restart. Markers gone + heads at boot values →
restart-leaning (arm lost, fail-safe). Markers gone + heads unchanged →
region-reuse-leaning (ambiguous — report, do not conclude).

### 5.3 Session 2 protocol (replug): read FIRST, guard LAST

1. Reconnect (fresh session). **Send only `0x1027` Send reads** (`read16`):
   the slot block at `0x124A`, the output header + data area, the markers,
   the pool heads.
2. **Classify** the capture (§5.4). If the slot still holds the payload
   (never fired), RMW-restore it to the worker and verify (`_zp_restore`).
   If the slot holds the worker (fired, or restart), verify and proceed.
3. **Only now** run the `.brn` guard (its `0x1008` sweeps are safe once the
   slot is the worker).
4. Power-cycle the camera (clears code, output, markers — the round's end
   state is a clean RAM, as in every proven round).

### 5.4 The replug classification (pre-declared)

| Output state | Meaning | Outcome |
|---|---|---|
| MAGIC = sentinel, entry count = seed (0 entries) | Payload never entered (restart, power-off, or no FS open at all) | **(ii) not fired** |
| MAGIC = sentinel, entry count > seed, `done` = 0 | Payload entered N times, never qualified | **(ii) not qualified** (entry count = the interim-invocation count — itself evidence for OQ-3) |
| MAGIC = READ, `done` = 1, status = 1 | Qualifying shot taken; R1–R7 valid | Read R2 `[node+0x20]`: if `cb` is a code VA, disassemble it offline — **(i) the callback/caller named** (the lead/validator name it from the bytes; this design does not pre-name it) |
| MAGIC = READ but R2 `cb == 0` or `cb` outside the code range, or R2 failed its section check | Shot fired on a transient/garbage descriptor | **(iii) INCONCLUSIVE** (do not interpret as the review draw) |
| MAGIC = READ with R2 `cb ∈ {0x404E05DC, 0x404E014C}` | Shot consumed by the BT menu (protocol breach) | **(iii) INCONCLUSIVE** for F118 (the exclusion set missed, or the protocol was breached — entry count + R6 key byte discriminate) |
| MAGIC = READ, R3 `[+0x5E]` ≠ the owner-recorded photo sim | Shot fired, but PB was stale or the photo record differs | Descriptor answer still stands; PB cross-check flagged — lead interprets (stale-parse sub-case, §2.5) |

**The NOTHING-COPIED sentinel is load-bearing:** a result that looks like
success when nothing ran is a defect (standing rule). The sentinel + entry
count + `done` flag make "nothing ran", "ran but never qualified", and "ran
and captured" three distinct, host-checkable states. The driver must accept a
capture **only** on MAGIC = READ ∧ `done` = 1 ∧ status = 1 ∧ count = 284
(the T-367 acceptance shape: `t367_read_driver.py:290-298`), and must treat
anything else as the named negative outcome, never as a partial success.

---

## 6. The failure modes (the standing claim discipline)

### 6.1 What the design changes, and what it preserves

**Changes (RAM only, volatile):** the slot dword at `0x40E4F14C` (host arm →
payload self-restore); the payload code bytes in the layout-B span
(`[0x40E4EF10, …)`); the output header + data area (`[0x40E4EB00, 0x40E4ECA0)`);
the marker scratch words. **No APP code byte changes; no flash byte changes;
no first-stage (UPD) byte changes; no NAND header changes.** The whole round is
volatile RAM — a power cycle returns the camera to stock by construction.

**Preserves (hard requirements for any build):**

- **AAPCS exactly:** the payload writes only `r0–r3, ip` (+ CPSR save/restore);
  preserves `r4–r11, sp, lr`; restores `r0/r1` for the worker tail-call.
  Proven by the static write-set scan and the emulation sentinels on every
  path (§4.3 mutants).
- **No register the host still needs is clobbered:** `AllocNode`'s `r4` (node),
  `r5` (id), `r6` (index) live across the hook call; the worker itself uses
  `r4` and restores it. The payload touches none of them.
- **COLDDATA `[0x000, 0x400)` untouched:** every host write and every payload
  store is at window offset ≥ `0x400` (the tool's `RECORD_HI` refusal, plus the
  emulation store-log gate — every store must land in the output area, the
  header, or the slot dword).
- **Dword 3 of the slot block untouched** by the payload (Failure F98).
- **The worker contract:** the payload always tail-calls `0x4005B8C4` with the
  original `r0/r1` on every path (qualify, miss, refuse, done) — the in-flight
  open always completes as if the payload were absent, plus the copy on the
  qualifying path.

### 6.2 What happens if the qualifying condition is wrong

| Wrongness | Consequence | Bounded by |
|---|---|---|
| **Fires early** (shooting/playback/menu open passes Q1–Q3) | One-shot consumed; output holds the wrong moment's descriptor. The payload then restores the slot — the review, if it comes later, gets nothing | Classification (§5.4): the captured `cb` is a *known* non-review callback or the entry count/R6 discriminate it. The lead must treat it as INCONCLUSIVE, never as the review answer. Protocol (§5.2) is the primary defense; Q3's exclusion set is the second |
| **Never fires** (no qualifying open, or review uses no FS activity) | Slot stays armed until power-off/replug restore; sentinel proves it | §5.4 outcomes (ii); power-cycle clears. No harm beyond the exposure window itself |
| **Fires on stale PB** (parser not yet run) | Descriptor captured is the review's (if the view was pushed) but R3 is the previous photo's — the cross-check mismatches the recorded sim | §5.4 last row: descriptor stands, PB flagged. The owner-recorded sim (OQ-7) is what makes this detectable |
| **Q3 exclusion misses a non-review callback** (a menu callback not in the known set passes) | Early fire on a menu open | Entry count + R4 layer byte + R6 key byte give the lead the material to classify it as not-the-review; protocol forbids menus |

### 6.3 What happens if the payload bugs in the armed state

The interim invocations (§2.2) are where a bug bites — **during normal use,
with the owner at the camera and the card seated.** Enumerated bug classes and
their worst credible outcomes for the **scratch card**:

1. **ABI violation** (payload writes `r4`/`r5`, or returns with a bad `r0`):
   `AllocNode` stores through `r4` @ `0x4005C71C` — a corrupted `r4` is a
   store to a wild address (data abort) or a corrupted node link (RAM dentry
   corruption). Precedent: the m2s wedge killed the USB stack. In normal use
   the same abort wedges the camera mid-filesystem-op. **Worst credible:**
   wedge requiring a battery pull; if the corrupted node feeds a subsequent
   card write (config/database save), that save could write garbage — **card
   config corruption is not ruled out by the design alone.** Bounded by:
   protocol (no new photo, no save-triggering action while armed — the only
   card writes in the window are the camera's own review/config activity),
   the write-set + sentinel gates (§6.1), and the section-check discipline
   (no unbounded deref). The payload itself **never stores to a card-facing
   pointer** — its only non-window store is the slot dword.
2. **Return-path corruption** (payload tail-calls with wrong `r0/r1`, or falls
   through instead of tail-calling): the worker memsets the wrong node (or
   none), `AllocNode` proceeds with a bad node → open failure or RAM heap
   corruption. Bounded by the same gates; the emulation gate must include a
   "worker receives original r0/r1 on every path" check.
3. **Fault in the copy** (wild `node`/`pb` deref): bounded by the L1 section
   checks (§3) — a wild pointer within a mapped section reads garbage (miss),
   never faults; a pointer outside mapped sections is refused before deref.
   The residual fault class is a *mapped but side-effecting* address — the
   read set contains none (no MMIO; the CodeSentry status/hit registers are
   excluded, T-367 §2 discipline).
4. **Runaway copy** (count/length bug copies beyond the 352 B data area into
   the code span or the slot block): bounded by the fixed 284 B declared
   lengths (no table walk — the read set is *fixed*, unlike T-367's host
   table; the copy lengths are immediates, mutant-gated per §4.3) and the
   emulation store-log gate (every store in the output area/header/slot).
5. **Interrupt-mask overrun** (CPSR not restored): the camera would run with
   IRQ/FIQ masked after the shot. Bounded by the restore-before-tail order
   (§4.2) and an emulation check that CPSR is restored on every path. Worst
   credible if it happened: a wedged interrupt system → battery pull.

**The standing `.brn`/card rules bound the tail risk:** the payload creates no
`.brn`, no `firmware*`, no file of any name; it opens no file; the card's
exposure while armed is exactly the camera's own activity during one lever
review, with the payload read-only in between. The scratch card is the
designated card for the round (the lead's risk analysis to confirm); the
owner's card-state attestation is taken before arming (§5.1) and the
`.brn` guard runs before arming and after the replug restore (§5.3).

### 6.4 Recovery for each failure

| Failure | Recovery |
|---|---|
| Payload wedge / abort during normal use | **Battery pull.** All round state is volatile RAM (window, slot, output). Reboot is stock. The card is left as the camera left it — with the protocol's no-new-photo rule, no in-flight capture exists to lose |
| Shot consumed early / never fired / INCONCLUSIVE | Replug read → classify → restore slot if still armed → `.brn` guard → **power-cycle**. No camera state persists |
| Any doubt about slot state on replug | The slot readback (§5.3) is authoritative: worker → proceed; payload → RMW-restore + verify; anything else → restore-first abort, power-cycle, report. **Never run the `.brn` guard against a non-worker slot** |
| APP crash after handoff (post-round) | **H13 does not cover this** — H13 covers a first-stage *load* failure; an APP that faults after a clean handoff reboots into the same APP. This design changes no APP byte, so the class does not apply to the round itself; it is stated because the standing claim discipline requires it for any *future* fix built on this observation, not for this read-only snapshot |

---

## 7. The open questions for the lead's risk analysis and the validator

Each question names its resolver. None is silently assumed away.

| # | Question | Why it matters | Resolver |
|---|---|---|---|
| OQ-1 | **Does a qualifying FS open occur after the view-push + MakerNote parse and before the draw in the lever review?** (§2.5 sub-case 1) | Decides whether the round can succeed at all | The round itself (outcome (i) vs (ii)); no static resolver — `FUN_404470BC` has 0 direct callers in the index, so its review call chain is indirect and unenumerable from the held bytes |
| OQ-2 | **What is the `UIMode_ViewSnapOneHold` state word, and which Silego key code is SNAP2?** (§2.3a) | A true UI-state gate would replace the Q1–Q3 conjunction | The R6 key-byte capture (correlate lever press ↔ key byte) + the Silego register map (device property, absent from the APP — T-342 §2.4) |
| OQ-3 | **What is the k1 worker's full live invocation set in normal use?** (§2.2) | The interim set is proven as a *chain* (14 `posix_open` sites, 15 `FsOpenFile_S` sites, 1 k=1 site), not as named activities | The replug entry count (N interim entries) + the lead's activity log of the gap; a static caller-naming pass was budgeted out |
| OQ-4 | **Can `AllocNode` be entered re-entrantly** (interrupt/nested) while the payload runs? (§4.3) | Decides whether the `done`-flag-only guard suffices or a claim lock is needed | Emulation double-entry test (mandated in §4.3) + the entry count on replug; no held byte proves single-threaded entry |
| OQ-5 | **What does the camera do on USB disconnect** — restart, VFS re-init (slot re-install), or autonomous FS opens? (§1.4) | A restart/re-install silently disarms (fail-safe but a wasted round); autonomous opens are armed-state entries | The §5.2 persistence discriminators (markers + pool heads at `0x123A`) + the slot readback on replug |
| OQ-6 | **Is the review view's descriptor dispatch the same `[+0x20]` layout as `FUN_404E3BAC`'s, and what is `FUN_40561F64`'s image pointer?** (§3) | The captured `[node+0x20]` is only interpretable if the layout carries over; the `[image+0x1A0]` cross-check needs the image chain | Offline disassembly of the captured callback VA (lead/validator, after the round); the image pointer is a follow-up read, not in this round's set |
| OQ-7 | **Which existing photo/sim did the owner lever?** (§5.2) | Without it, a stale-PB capture (§5.4 last row) is undetectable | Owner record at the gap (photo identity + film sim); the R3 cross-check is interpreted against it |
| OQ-8 | **`[node+0x20]` for the review descriptor vs the BT descriptor — same object class?** (T-370 §3: the `0x413B5B94` descriptor's provenance is PROVISIONAL; the BT fill is a fixed BSS descriptor) | If the review descriptor is heap-allocated per view, the capture is still valid (it reads the live node) but the *fix* built on it must handle heap provenance | The captured R1/R2 (node VA + callback VA) + offline provenance work; the capture answers it by showing the live values |

---

## 8. Design-aid check and budget summary

`tests/t374_design_check.py` (offline, deterministic, exit non-zero on any
failure) pins: the read-set arithmetic (284 ≤ 352), the L1 descriptor words
for sections `0x413/0x40E/0x40D` from the held map, the slot/span arithmetic
(code span, output span, `0x124A` grain clearance, COLDDATA clearance), and the
Q3 exclusion set + Q2 value set against their source reports' tables. It does
not assemble, execute, or contact anything.

**Budget summary (design, not a build):**

| Span | VA | Budget | This design |
|---|---|---|---|
| Payload code (layout B) | `0x40E4EF10` | ≤ 432 B install span (T-367 proven; ends clear of the `0x124A` grain at `0x40E4F14C`) | Fixed code + pool; must fit 432 B incl. pool — validator to check the future build against this |
| Output area | `0x40E4EB00` | `[0x40E4EB00, 0x40E4ECA0)` (416 B; data `+0x40`, 352 B) | 284 B data + header |
| Hook slot | `0x40E4F14C` | 16 B block, dword 0 = worker after the shot | Restored by the payload (§4) |

---

## 9. Handoff

- **Deliverable:** `research/patches/T-374-review-snapshot-design.md` (this
  file) + `tests/t374_design_check.py`. No build, no `build/` artifacts, no
  live work.
- **Sections strongest:** §2 (the qualifying condition with its stated
  insufficiency — Q1–Q3 as necessary-not-sufficient, the freshness-blindness
  of (b), the normal-playback identity of b+c, and the §2.5 timing trilemma
  with the pre-declared negative outcome) and §4 (self-restore order +
  double-entry semantics, where the restore *is* the guard).
- **Sections weakest:** §2.2's interim enumeration (the chain is proven, the
  named activities are not — OQ-3) and §3's descriptor-provenance assumption
  (the `[+0x20]` layout is BT-proven, review-assumed — OQ-6/OQ-8). Both are
  named as open questions with resolvers rather than papered over.
- **Single best design-level question for the validator to attack first:**
  *Is there any held-byte evidence that a qualifying filesystem open occurs in
  the lever review after both the view-push and the MakerNote parse — i.e.
  does sub-case 1 (§2.5) exist at all?* If the validator finds the review's
  open/parse/draw order proves sub-case 1 impossible (e.g. the draw precedes
  any post-parse open, or the review opens no file), the design's expected
  value collapses to outcome (ii) and the armed-during-use exposure is
  unjustified — the owner should then decline the round. The `FUN_404470BC`
  call chain (0 direct callers) and the review's open count are the bytes to
  attack.

*Design only. The lead owns the risk analysis, the validator reviews this
design, the owner decides. Nothing here is built, tested on a camera, or
promoted.*
