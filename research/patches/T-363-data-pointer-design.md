# T-363 Part 2 — data-pointer hooking design (XHF-597)

**Status: DESIGN ONLY — no build, no live work, no camera.** No APP code
byte is written by this design. The sealed T-350/T-354/T-361 artifacts
are history; nothing here is presented as working. Targets are Part 1's
ranked intercept set (`research/disassembly/T-363-dispatch-structures.md`
@ `3d21be4`); CodeSentry context is T-364/T-365.

**Premise (owner's):** H12 redirects control by writing a function
pointer *in data* and has been safe throughout; the wedge cause is
evidenced as the code-address write (T-361 elimination). This design
avoids the code hazard entirely: **every control redirection is a
4-byte data-pointer write; every code byte lives in the window.**

## 1. Slot choice (trade-off stated)

| | Rank 1: global `0x413B5B94` → `[desc+0x20]` | Rank 2: fixed slot `0x413D2014` (element 4) |
|---|---|---|
| Intercepts | **every** draw of the *current* view | **only FSIM-preview** draws (`FUN_404E05DC` → `0x402294D4`) |
| Coverage | widest (review + any view) | exact family the bug lives in (Finding F118) |
| Noise | high — wrapper fires for arbitrary views; buffer fills with non-FSIM draws unless the wrapper filters by original-callback VA (bounded compare table — doable, adds code) | low — every hit is FSIM-preview by construction |
| Stability | descriptor object provenance PROVISIONAL (global may re-point to heap per view; a view switch silently drops the logger — safe loss, not a wedge) | fixed BSS address; menu re-init would overwrite wrapper with original (silent loss, safe) |
| Wrapper context | arbitrary dispatch contexts (mode/stack hazards multiply) | one dispatch context (`FUN_404E3BAC` blx path) |

**Choice: Rank 2 primary** (exact family, minimal noise, single bounded
context), **Rank 1 alternative** if the §4 snapshot shows the live
descriptor's `+0x20` **is** `0x404E05DC` (then both intercept the same
draw and Rank 1's global is the single stable point). The install
shape below is slot-parameterized (slot VA + saved-original differ).

## 2. Wrapper + install/restore (every write enumerated)

**Wrapper (window placement span, T-354-proven 432 B; no APP code
written):** entered via `blx r3` with `r0`=id, `r2`=arg, `lr`=return.
`push {r0-r3,ip,lr}` (24 B) + CPSR save/mask (4 B) → **masked bounded
claim** (T-354 handler claim verbatim: load/cmp/add/store, 9-instruction
masked window, zero backward branches — bounded by construction) →
log core (see §3) → unmask → `pop` restore → tail-call original via
`ldr pc,[=saved_original]` (saved original VA lives in a window data
word next to the wrapper, written by the install payload) with `lr`
restored. **Preserves:** r4–r11/sp/lr (push/pop), r0–r2 args for the
original call-through (stack-restored), layer/OSD state (wrapper
touches no OSD register — layer byte untouched).

**Install payload (window layout-B, k=1 slot data write — the proven
H12 class):**
1. Read slot `[0x413D2014]` (data read).
2. Save original → window data word (payload-private RAM).
3. **Write wrapper VA → slot** — one 4-byte **data** write.
4. `DCCMVAU` slot line (belt-and-braces; same-core data visibility needs
   no maintenance, wrapper code already published by the merged-gadget
   pop *before* install — **no ICIALLU needed for a data write**; state
   explicitly: ICIALLU in the payload would be harmless but is omitted
   because no code byte changed).
5. Verify readback (slot == wrapper), status=1, hook restore+verify
   (index 0), CPSR restore, tail-call (T-354 shape).

**Restore:** write saved original back to the slot + readback verify
(payload or driver RMW); power cycle clears (slot is BSS RAM, wrapper
is window RAM). **Complete write enumeration:** host 0x1027 writes are
window images + prestate + seed (data); payload writes are slot (data),
window save words, status (data), hook slot (data). **Zero writes to
APP code VAs** — bytes: slot `0x413D2014` (BSS data, Part 1 §2),
wrapper/install VAs in window (`0x40E4…`), buffer in window.

## 3. Timestamp decision (H4 lesson)

Wrapper runs in the dispatch context (mode UNKNOWN, same PL0 hazard
class as T-356a H4). Options: (a) keep `mrrc` CNTPCT with the hazard
stated; (b) RTOS tick counter in RAM (owner B′ direction — **needs a
tick-address census first**, unheld, so not buildable today); (c) omit.
**Chosen: (c) omit for logger v1.** Seq ordering + LR + args + packed
slot values answer Finding F118's missing fact (which call site, what
value); absolute time adds the exact H4 fault class for zero
logger-critical information. Record shrinks to **20 B** (seq/id,
LR, arg0, arg1, packed; no time words) → cap 14 in the 304 B buffer.
Tick-counter route (b) is the named upgrade if timing deltas are later
needed (after a tick-census task).

## 4. Read-only snapshot (live learning a)

**Read-payload class only** (memread bounded-copy precedent; plain
`0x1027` reads cannot reach these VAs — lead correction confirmed:
every address below is outside the window). Static image reads excluded
(byte tables already held in the slice). Minimal RAM set:

| Range | Bytes | Answers |
|---|---|---|
| `0x413B5B94` | 4 | live descriptor pointer |
| `[0x413B5B94]` | 64 | live `+0x08`/`+0x20`/`+0x28` — **rank 1 vs 2 decision** |
| `0x413D1C28` | 1376 (0x560) | 27 RAM-copied callbacks; element 4 at `+0x3EC` |
| `0x413D228C` | 576 (0x240) | sibling descriptor |
| 5 siblings (`2504/2550/259C/2640/21F4`) | 64 ea (320) | sibling descriptors |
| `0x40D7BCE0` | 64 | OSD context + layer byte |
| CodeSentry `0x10015800..0x100158AC` + alias `0x3F00F800` | ~172+16 | **live regions/masks/enable** — the fence line T-365 left open |

Total ≈ **2500 B**. Round arithmetic vs the 352 B/round read budget
(`0x160` proven): 4 B→1, 64 B→1, 1376 B→4, 576 B→2, 5×64 B→5 (non-
contiguous), 64 B→1, CodeSentry ~172 B contiguous→1 + alias 16 B→1
= **~16 memread rounds**. Clean history stated, not assumed: prior
memread rounds (T-261, T-289 m4c strings, T-326 PA-0 reads) completed
without wedge — read payloads have never wedged; each new read round
still needs its own owner go.

## 5. W-data variant (live learning b)

Store+cache sequence (same form as W-target: store identical word +
`DCCMVAU` + `ICIALLU`) targeting **data address `0x413D2180`** —
descriptor-section class (`0x413`, same `0x15406` descriptor class as
the descriptors per the held L1 map), the first padding word of
descriptor `0x413D1C28` (`+0x558..+0x55F`: copy ends at `+0x558`,
sibling bases start at `0x413D21F4` — gap unwritten by every fill
store enumerated in Part 1 §3 and unread by dispatch, which reads only
`+0x08/+0x20/+0x28`). **Pre-declared:** CLEAN 10 min ⇒ ordinary data
stores outside the window are as safe as window stores ⇒ the
data-pointer route is installable. WEDGE ⇒ hazard broader than the
code range (wider fence or second mechanism) ⇒ route blocked.

## 6. Outcomes tables (pre-declared)

**Read-only snapshot:** live `+0x20 == 0x404E05DC` ⇒ ranks coincide,
Rank 2 primary stands; live `+0x20` = other callback ⇒ Rank 1
intercepts a different draw (Rank 2 stays FSIM-exact; Rank 1 needs the
filter-by-original-VA wrapper variant); CodeSentry region covering
`[0x40000000,0x40E38400)` with CPU write mask clear ⇒ fence line
closed (code-write hazard mechanistically explains T-361); region
otherwise/monitor-only ⇒ fence hypothesis refuted, mechanism elsewhere.
**W-data:** per §5. No live round without the owner's go (read round
first); each round its own go.

*DESIGN ONLY — no build. The gates that will be required before any
build (bounded claim proof, AAPCS, mutants, cache, restore, sentinel,
buffer-full) are the T-354 set adapted to the wrapper (tail-call
original, no stubs) and are NOT claimed as passed here. The lead owns
validation sequencing; nothing is promoted.*
